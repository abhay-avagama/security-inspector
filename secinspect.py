#!/usr/bin/env python3
"""Am I affected? Checks this machine for the issues listed in advisories.json (Oct 2026: PHP,
Node.js, BIND, LiteLLM, GitLab, eMudhra; Nov 2026: exploited Chrome bugs, stale Puppeteer/Playwright
browsers and the deprecated Puppeteer MCP server; on Linux servers also the kernel, nginx, Apache,
MariaDB, MongoDB, WordPress and more). Stdlib only. Exit code 1 if anything is affected.

Usage: python3 secinspect.py [dirs ...] [--docker] [--html report.html] [--no-update-check]
       python3 secinspect.py --files-only DIR  only the files in DIR (lockfiles, MCP configs, skills, .env); for CI
       python3 secinspect.py --watch STATE [--notify URL] [--mail ADDRESS]  for cron: report only what changed
       python3 secinspect.py --files-only DIR --new-since BASE.json  mark what a change adds (BASE.json: --json from the base)
       python3 secinspect.py --skill creative-design/frontend-design   scan a skill before installing it (folder, GitHub URL or name)
       python3 secinspect.py --mcp @scope/name@1.2.3   check an MCP server's npm package before adding it (or paste the launch command)
       python3 secinspect.py --hook       Claude Code PreToolUse hook: check MCP servers and skills before the agent installs them
       python3 secinspect.py --cve CVE-2026-109618   answer for one advisory: affected, not affected, or not covered by this copy
       python3 secinspect.py --baseline FILE         also report skills, MCP servers and hooks that are new or changed since the last run
       python3 secinspect.py --fix        offer each vendor update, apply only what you approve, log every step
       python3 secinspect.py --verify-log check the --fix audit log hasn't been edited
       python3 secinspect.py --install    keep a copy that updates only from signed releases (then --update from cron)
       python3 secinspect.py --update     take a new release only if it's signed by the pinned key
  With no dirs, searches your home folder and system Python paths for envs, lockfiles and CA bundles.
  With dirs, searches only those. Installed programs and system trust stores are checked too, unless
  --files-only. --audit-log FILE picks the log that --fix, --install and --update write and --verify-log checks.
"""
import argparse
import base64
import bz2
import concurrent.futures
import datetime
import getpass
import functools
import glob
import hashlib
import html
import io
import http.client
import json
import os
import platform
import plistlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import zipfile
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zlib

WINDOWS = os.name == "nt"
if WINDOWS:
    # Windows runs the file and AI agent checks only (see main). Every check matches paths on "/", and Windows opens
    # "/" paths fine, so the path functions answer with "/" here rather than each check learning a second separator.
    # ponytail: patches os.path for this process; a "\\" inside a config's own text is left alone.
    def _fwd(fn):
        return lambda *a, **k: (lambda r: r.replace("\\", "/") if isinstance(r, str) else r)(fn(*a, **k))
    for _n in ("join", "realpath", "expanduser", "abspath", "normpath", "relpath"):
        setattr(os.path, _n, _fwd(getattr(os.path, _n)))
    shutil.which = _fwd(shutil.which)
    _open = open

    def open(file, mode="r", *a, **k):  # text files are UTF-8, not the console's code page (the default before Python 3.15)
        if "b" not in mode and "encoding" not in k and len(a) < 2:
            k["encoding"] = "utf-8"
        return _open(file, mode, *a, **k)
    for _s in (sys.stdout, sys.stderr):  # a console that can't show "…" prints "?" instead of stopping the scan
        _s.reconfigure(errors="replace")

HOME = os.path.realpath(os.path.expanduser("~"))  # resolved, like the walked paths: a home behind a symlink was counted twice
ADVISORIES = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "advisories.json")))
PACKAGES = ADVISORIES["packages"]
CHROMIUM = ADVISORIES["chromium_cache"]
MCP = ADVISORIES["mcp"]
ROOTS = {r["name"]: base64.b64decode(r["der"]) for r in ADVISORIES["ca"]["roots"]}
INTERMEDIATES = {i["name"]: base64.b64decode(i["der"]) for i in ADVISORIES["ca"]["intermediates"]}
AAA = "AAA Certificate Services"
OPENSSL = shutil.which("openssl")


def ver(s):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", s or "")  # Chrome has four parts
    return tuple(int(x) for x in m.groups() if x is not None) if m else None


def fmt(v):
    return ".".join(map(str, v))


def run(*cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return p.stdout + p.stderr
    except (OSError, subprocess.TimeoutExpired):
        return ""


def binaries(name, *globs):
    found = [shutil.which(name)] + [p for g in globs for p in glob.glob(os.path.expanduser(g))]
    return sorted({os.path.realpath(p) for p in found if p})


def by_branch(v, fixed, width):
    """fixed: first fixed version per supported branch; width: how many parts make a branch.
    A branch older than the newest fixed one but missing from the list is end-of-life, which the
    PHP, Node and GitLab advisories all count as affected with no fix."""
    for f in fixed:
        if f[:width] == v[:width]:
            return ("AFFECTED", f"upgrade to {fmt(f)}+") if v < f else ("OK", "")
    if v < max(fixed):
        return "AFFECTED", f"end-of-life branch, no fix coming: move to {fmt(max(fixed))}+ or another patched branch"
    return "UNKNOWN", "newer than the advisory, check for a later one"


def version_status(adv, v):
    if "affected" in adv:  # explicit inclusive ranges, e.g. BIND
        return next(((adv.get("status", "AFFECTED"), fix) for lo, hi, fix, *only in adv["affected"]  # optional 4th item: sys.platform
                     if nums(lo) <= v <= nums(hi) and (not only or sys.platform in only)), ("OK", ""))
    status, note = by_branch(v, [nums(f) for f in adv["fixed"]], adv["branch_width"])
    if status == "AFFECTED" and adv.get("after_fix"):
        note += ", " + adv["after_fix"]
    return status, note


def check_version(adv):
    name = adv["name"]
    if "present_paths" in adv:  # no reliable version on disk (Control Web Panel): installed means check it by hand
        here = sorted({p for g in adv["present_paths"] for p in glob.glob(g)})
        return [(name, p, "installed", "REVIEW", adv["review_note"]) for p in here] or [(name, "-", "-", "NOT FOUND", "")]
    if "version_files" in adv:  # apps in web roots (WordPress, Nextcloud apps, plugins): one row per install
        found = []
        for p in sorted({p for g in adv["version_files"] for p in glob.glob(os.path.expanduser(g))}):
            try:
                m = re.search(adv["version_regex"], p if adv.get("version_in") == "path" else open(p, errors="replace").read(MAX_READ))
            except OSError:
                m = None
            if m or not adv.get("match_required"):  # path: TeamCity names an empty file after its build (BUILD_239430)
                found.append((os.path.dirname(p) if adv.get("version_in") == "path" else os.path.dirname(os.path.dirname(p)), nums(m[1]) if m else None))
    elif "version_file" in adv:
        found = [(adv["version_file"], ver(open(adv["version_file"]).read()))] if os.path.exists(adv["version_file"]) else []
    else:
        def parse(out):  # PostgreSQL says 16.10: two parts, so it brings its own pattern
            m = re.search(adv["version_regex"], out) if "version_regex" in adv else None
            return nums(m[1]) if m else ver(out) if "version_regex" not in adv else None
        skip = tuple(adv.get("skip_prefixes", ()))  # distro builds backport fixes without a new version: the vendor notices judge those
        found = [(b, parse(run(b, adv["flag"]))) for b in binaries(adv["binary"], *adv.get("globs", [])) if not b.startswith(skip) or not skip]
    if not found:
        return [(name, "-", "-", "NOT FOUND", adv.get("not_found", ""))]
    return [(name, p, fmt(v) if v else "?", *(version_status(adv, v) if v else ("UNKNOWN", "couldn't read version")))
            for p, v in found]


# --- Browsers Puppeteer and Playwright download --------------------------------------------------
# They sit in a cache and never update, so a laptop with an up-to-date Chrome can still drive a
# year-old Chromium that any page it opens can exploit.

def chromium_version(d):
    m = re.search(r"\d+\.\d+\.\d+\.\d+$", d)  # Puppeteer names folders by version: mac_arm-142.0.7444.175
    if m:
        return ver(m[0])
    for plist in glob.glob(os.path.join(d, "*", "*.app", "Contents", "Info.plist")):  # macOS, no need to start it
        try:
            return ver(plistlib.load(open(plist, "rb")).get("CFBundleShortVersionString"))
        except (OSError, plistlib.InvalidFileException, AttributeError):
            pass
    for exe in glob.glob(os.path.join(d, "*", "chrome")) + glob.glob(os.path.join(d, "*", "*headless*shell")):
        v = ver(run(exe, "--version"))
        if v:
            return v
    return None


def check_chromium_cache():
    name = CHROMIUM["name"]
    globs = CHROMIUM["dirs"] + [os.path.join(os.environ[e], "chrom*", "*") if e == "PUPPETEER_CACHE_DIR"
                                else os.path.join(os.environ[e], "chromium*")
                                for e in ("PUPPETEER_CACHE_DIR", "PLAYWRIGHT_BROWSERS_PATH") if os.environ.get(e)]
    dirs = sorted({os.path.realpath(p) for g in globs for p in glob.glob(os.path.expanduser(g)) if os.path.isdir(p)})
    rows = []
    for d in dirs:
        v = chromium_version(d)
        if v:
            status, note = version_status(CHROMIUM, v)
            rows.append((name, d, fmt(v), status, "never updates itself: " + note if status == "AFFECTED" else note))
        elif re.search(r"-\d{6,7}$", d):  # revision-numbered builds are from Puppeteer < 20 (2023)
            rows.append((name, d, "old revision", "AFFECTED", "a 2023-or-older build: delete it"))
        else:
            rows.append((name, d, "?", "UNKNOWN", "couldn't read version"))
    return rows or [(name, "-", "-", "NOT FOUND", "")]


# --- Electron apps --------------------------------------------------------------------------------
# VS Code, Cursor, Slack, Postman... each ships its own Chromium. Electron backports Chrome's security
# fixes only to its newest three majors, so an app on an older one keeps every Chrome bug fixed since.

ELECTRON = ADVISORIES["electron"]
ELECTRON_TAG = re.compile(rb"Electron/(\d+\.\d+\.\d+)")
CHROME_TAG = re.compile(rb"Chrome/(\d+\.\d+\.\d+\.\d+)")


def electron_binaries(adv=ELECTRON):
    """{app folder: binary holding the Electron and Chrome version strings}."""
    out = {}
    for g in adv["mac"]:  # .../X.app/Contents/Frameworks/Electron Framework.framework/Electron Framework
        for fw in glob.glob(os.path.expanduser(g)):
            out.setdefault(fw.split(".app/Contents/")[0] + ".app", fw)
    for g in adv["linux"]:  # the app's main executable sits next to resources/app.asar
        for asar in glob.glob(os.path.expanduser(g)):
            d = os.path.dirname(os.path.dirname(asar))
            exes = [p for p in glob.glob(os.path.join(d, "*")) if os.path.isfile(p) and os.access(p, os.X_OK)]
            if exes:
                out.setdefault(d, max(exes, key=os.path.getsize))
    return out


def electron_versions(path):
    """(Electron version, Chromium version) read from the binary without running it."""
    found, tail = {}, b""
    try:
        with open(path, "rb") as f:
            while len(found) < 2 and (chunk := f.read(1 << 22)):
                buf = tail + chunk
                for key, rx in (("e", ELECTRON_TAG), ("c", CHROME_TAG)):
                    if key not in found and (m := rx.search(buf)):
                        found[key] = m[1].decode()
                tail = buf[-64:]  # a version string split across two reads
    except OSError:
        pass
    return found.get("e"), found.get("c")


def check_electron(adv=ELECTRON):
    name, sup = adv["name"], adv["supported"]
    rows = []
    for app, binary in sorted(electron_binaries(adv).items()):
        e, c = electron_versions(binary)
        if not e:
            rows.append((name, app, "?", "UNKNOWN", "couldn't read its Electron version"))
            continue
        major = int(e.split(".")[0])
        shown = f"Electron {e}" + (f", Chromium {c}" if c else "")
        if major < min(sup):
            rows.append((name, app, shown, "AFFECTED", f"Electron {major} no longer gets Chrome's security fixes (only {min(sup)}-{max(sup)} do): "
                         "update the app; if it is already up to date, its maker ships an unsupported Electron"))
        elif major > max(sup):
            rows.append((name, app, shown, "UNKNOWN", "newer than the Electron versions this release knows"))
        else:
            rows.append((name, app, shown, "OK", ""))
    return rows or [(name, "-", "-", "NOT FOUND", "")]


# --- MCP servers that will never be patched -------------------------------------------------------

# --- How safe is this machine for an AI agent? -----------------------------------------------------
# Config findings, not CVEs, so everything here is REVIEW. Values of secrets are never read out or printed.

AGENT = ADVISORIES["agent"]
AGENT_MARKERS = {"CLAUDE.md", "AGENTS.md", ".mcp.json", "GEMINI.md", ".cursorrules"}
AGENT_INSTRUCTIONS = {"CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules"}
AGENT_INSTR_ITEM = "AI agent: instruction files"
AGENT_DIRS = {".claude", ".cursor", ".codex", ".gemini"}


def server_entries(obj):
    """Every {"command": ..., "args": [...]} in an MCP config, however deeply it's nested
    (~/.claude.json keeps one list per project; VS Code says "servers", Claude "mcpServers")."""
    if isinstance(obj, dict):
        if isinstance(obj.get("command"), str):
            yield obj
        for v in obj.values():
            yield from server_entries(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from server_entries(v)


def unpinned(command, args):
    """The package spec if this server is fetched fresh on every start (npx/bunx/uvx without a version)."""
    args = [a for a in (args or []) if isinstance(a, str)]
    base = os.path.basename(command)
    if base in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        base, args = "npx", args[1:]
    if base not in ("npx", "bunx", "uvx"):
        return None
    if base == "uvx" and "--from" in args[:-1]:
        spec = args[args.index("--from") + 1]
    else:
        spec = next((a for a in args if not a.startswith("-")), None)
    if not spec:
        return None
    if base == "uvx":
        return None if re.search(r"==|@\d", spec) else spec
    name, _, version = spec[1:].partition("@") if spec.startswith("@") else spec.partition("@")
    return spec if version in ("", "latest", "next") else None


FOUND_MCP = {}  # (config path, server name) -> its entry; filled as configs are read, like FOUND_LOCKFILES
MCP_KEYS = ("mcpServers", "servers", "mcp_servers", "context_servers")  # Claude and Cursor, VS Code, Codex, Zed


def named_servers(obj):
    """(name, entry) for every MCP server in a config, wherever its servers map sits (~/.claude.json has one per project)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in MCP_KEYS and isinstance(v, dict):
                yield from ((n, e) for n, e in v.items()
                            if isinstance(e, dict) and (isinstance(e.get("command"), str) or isinstance(e.get("url"), str)))
            else:
                yield from named_servers(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from named_servers(v)


UVX_VALUE_FLAGS = {"--with", "--with-editable", "--with-requirements", "--python", "-p", "--index", "--index-url", "--default-index",
                   "--extra-index-url", "-i", "-f", "--find-links", "--constraints", "-c", "--overrides", "--directory", "--project",
                   "--config-file", "--cache-dir", "--env-file"}


def server_package(command, args):
    """(ecosystem, package, version or "") for a server started through npx / bunx / pnpm dlx / uvx; None for a local program.
    ponytail: docker run images aren't parsed (its options take values, so the image isn't findable by position)."""
    args = [a for a in (args or []) if isinstance(a, str)]
    base = os.path.basename(command or "")
    if base in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        base, args = "npx", args[1:]
    if base not in ("npx", "bunx", "uvx"):
        return None
    flag = next((f for f in (("--from",) if base == "uvx" else ("-p", "--package")) if f in args[:-1]), None)
    if flag:
        spec = args[args.index(flag) + 1]
    else:  # uvx's options that take a value (uvx --index-url URL pkg): the value isn't the package
        skip = UVX_VALUE_FLAGS if base == "uvx" else ()
        spec = next((a for i, a in enumerate(args) if not a.startswith("-") and (i == 0 or args[i - 1] not in skip)), None)
    if not spec:
        return None
    if base == "uvx":
        m = re.fullmatch(r"([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?(?:(?:==|@)(\d[\w.!+]*))?", spec)
        return ("PyPI", m[1], m[2] or "") if m else None
    name, _, version = spec[1:].partition("@") if spec.startswith("@") else spec.partition("@")
    name = "@" + name if spec.startswith("@") else name
    return ("npm", name, version if re.fullmatch(r"\d[\w.+-]*", version) else "") if re.fullmatch(r"[@\w./-]+", name) else None


def npx_cached(name, home=HOME):
    """The newest version of a package in npx's cache: what an unpinned server last ran. npx may fetch a newer one next time."""
    found = []
    caches = [os.path.join(home, ".npm"), os.path.join(home, "AppData", "Local", "npm-cache")]  # the second is Windows
    for p in (q for c in caches for q in glob.glob(os.path.join(c, "_npx", "*", "node_modules", *name.split("/"), "package.json"))):
        try:
            found.append(str(json.load(open(p)).get("version", "")))
        except (OSError, ValueError, AttributeError):
            pass
    return max((v for v in found if re.fullmatch(r"\d[\w.+-]*", v)), key=nums, default="")


def server_summary(name, e, home=HOME):
    """What one MCP server entry runs, without its secrets: env and header names only, the URL's host only, and for a
    local program its name and first argument (later arguments can carry tokens or connection strings)."""
    out = {"kind": "MCP server", "name": name, "package": "", "ecosystem": "", "version": "", "last_fetched": "", "pinned": None, "url": "",
           "env": sorted(str(k) for d in (e.get("env"), e.get("headers")) if isinstance(d, dict) for k in d)}
    if isinstance(e.get("url"), str):
        u = urllib.parse.urlsplit(e["url"])
        out["url"] = out["runs"] = f"{u.scheme}://{u.hostname or ''}"
        return out
    pkg = server_package(e.get("command"), e.get("args"))
    if pkg:
        eco, pname, version = pkg
        out.update(ecosystem=eco, package=pname, version=version, pinned=bool(version),
                   last_fetched="" if version or eco != "npm" else npx_cached(pname, home))
        out["runs"] = f"{eco} {pname}" + (f"@{version}" if version else " (no version pinned" + (f", last fetched {out['last_fetched']})" if out["last_fetched"] else ")"))
    else:
        first = next((a for a in (e.get("args") or []) if isinstance(a, str) and not a.startswith("-") and "://" not in a and "=" not in a), "")
        out["runs"] = (os.path.basename(e["command"]) + " " + first).strip()
    return out


AGENT_FEED = ADVISORIES.get("agent_feed", {"name": "AI agent: MCP server advisories", "packages": []})
FEED_RANK = {"MALICIOUS": 0, "CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "LOW": 3}  # 0 and 1 are AFFECTED, like --osv


def feed_hits(eco, package, version):
    """The feed's advisories for this package that cover this version, and all of them (for a version we can't tell).
    A range is [first affected, first fixed]; "" = no fix listed; a third item = the second is the last affected version."""
    key = lambda v: tuple(int(x) for x in re.findall(r"\d+", v))  # ponytail: digits only, so 2.0.0a1 sorts after 2.0.0
    entry = next((p for p in AGENT_FEED["packages"] if p["package"] == package and p["ecosystem"].lower() == eco.lower()), None)
    every = entry["advisories"] if entry else []
    covers = lambda lo, hi, last=None: key(lo) <= key(version) and (not hi or key(version) < key(hi) or (last and key(version) == key(hi)))
    # ["0", ""] is every version there is (a package published only to do harm), so it holds with no version known too
    return [a for a in every if any(r == ["0", ""] or (version and covers(*r)) for r in a["ranges"])], every


def feed_row(name, path, label, eco, package, version, pin=" and pin it"):
    """One row for a package the feed has advisories against, or None: AFFECTED / REVIEW at a known version, REVIEW at an unknown one."""
    hits, every = feed_hits(eco, package, version)
    fixes = [r[1] for a in (hits or every) for r in a["ranges"] if r[1] and len(r) == 2]
    fix = f"update to {max(fixes, key=vkey)}+{pin}" if fixes else "no fixed version listed: remove it or replace it"
    if hits:
        worst = min(FEED_RANK.get(a["severity"], 9) for a in hits)
        what = "a malicious package" if any(a["severity"] == "MALICIOUS" for a in hits) else \
            f"{len(hits)} known ({ {0: 'critical', 1: 'high', 2: 'medium', 3: 'low'}.get(worst, 'unrated')})"
        ids = ", ".join(a["id"] for a in sorted(hits, key=lambda a: FEED_RANK.get(a["severity"], 9))[:3]) + (", …" if len(hits) > 3 else "")
        return (name, path, f"{label} {version}".strip(), "AFFECTED" if worst <= 1 else "REVIEW", f"{what}: {ids}; {fix}")
    if every and not version:
        if bad := [a["id"] for a in every if a["severity"] == "MALICIOUS"]:  # some releases, not all: can't say which one would start
            return (name, path, label, "REVIEW", f"releases of this package were published with malicious code ({', '.join(bad[:3])}) and "
                    f"{'no version is pinned' if pin else 'its version could not be read'}: remove it, or pin a release you have checked")
        return (name, path, label, "REVIEW",
                f"{len(every)} advisories are known for this package and {'no version is pinned' if pin else 'its version could not be read'}, so it can't be judged: {fix}")


def check_agent_feed(home=HOME):
    """Each configured MCP server's package against the signed feed: offline, at the pinned version or the one npx last fetched."""
    name, rows, seen = AGENT_FEED["name"], [], 0
    for (path, server), e in sorted(FOUND_MCP.items()):
        eco, package, version = server_package(e.get("command"), e.get("args")) or ("", "", "")
        if not package:
            continue
        seen += 1
        row = feed_row(name, path, f"{server}: {package}", eco, package, version or (npx_cached(package, home) if eco == "npm" else ""))
        rows += [row] if row else []
    return rows or [(name, f"{seen} MCP server packages" if seen else "-", "-", "OK" if seen else "NOT FOUND",
                     "none has a known advisory in the feed" if seen else "")]


AGENT_TOOLS = "AI agent: coding agent advisories"
# the agents themselves, which the feed also covers: command, the package its advisories are filed under, where else it installs
TOOLS = (("Claude Code", "claude", "@anthropic-ai/claude-code", ("~/.local/bin/claude", "~/.claude/local/claude", "/opt/homebrew/bin/claude", "/usr/local/bin/claude")),
         ("Codex", "codex", "@openai/codex", ("~/.local/bin/codex", "/opt/homebrew/bin/codex", "/usr/local/bin/codex")))
FOUND_TOOLS = []  # (name, binary, package, version), for the inventory


def check_agent_tools(tools=TOOLS):
    """The installed coding agents against the same feed, at the version each one reports."""
    rows = []
    for label, cmd, package, globs in tools:
        for b in binaries(cmd, *globs):
            m = re.search(r"\d+\.\d+\.\d+[\w.-]*", run(b, "--version"))
            FOUND_TOOLS.append((label, b, package, m[0] if m else ""))
            rows.append(feed_row(AGENT_TOOLS, b, label, "npm", package, m[0] if m else "", pin="")
                        or (AGENT_TOOLS, b, f"{label} {m[0] if m else ''}".strip(), "OK", ""))
    return rows or [(AGENT_TOOLS, "-", "-", "NOT FOUND", "")]


def agent_inventory(rows, home=HOME):
    """One entry per MCP server, skill, hook and permission setting: everything the agents on this machine can load or
    run, with the findings the checks above raised against each. Built from what the scan already read."""
    worst = lambda rs: min((r[3] for r in rs), key=STATUSES.index, default="OK")
    inv = [{"kind": "agent", "name": label, "where": b, "version": version, "runs": f"{package} {version}".strip(),
            "status": worst(mine), "findings": sorted({r[4] for r in mine})}
           for label, b, package, version in FOUND_TOOLS
           for mine in [[r for r in rows if r[0] == AGENT_TOOLS and r[1] == b and r[3] in ("AFFECTED", "REVIEW")]]]
    for (path, name), e in sorted(FOUND_MCP.items()):
        it = server_summary(name, e, home)
        mine = [r for r in rows if r[1].startswith(path) and r[3] in ("AFFECTED", "REVIEW") and it["package"]
                and (r[0] == "AI agent: unpinned MCP servers" and r[2].startswith(it["package"])
                     or r[0] == MCP["name"] and it["package"].endswith(r[2])
                     or r[0] == AGENT_FEED["name"] and r[2].startswith(f"{name}: {it['package']}")
                     or r[0] == OSV_ITEM and f" {it['package']} " in f" {r[2]} " and r[1].endswith(f"(MCP server {name})"))]
        inv.append({**it, "where": path, "status": worst(mine), "findings": sorted({f"{r[0]}: {r[4]}" for r in mine})})
    for d in skill_dirs(home, FOUND_SKILL_DIRS):
        mine = [r for r in rows if r[0] == SKILLS["name"] and r[3] in ("AFFECTED", "REVIEW") and (r[1] == d or r[1].startswith(d + os.sep))]
        m = re.search(r"/plugins/cache/([^/]+)/([^/]+)/([^/]+)/", d + "/")
        inv.append({"kind": "skill", "name": os.path.basename(d), "where": d, "version": m[3] if m else "",
                    "runs": f"plugin {m[2]} ({m[1]})" if m else "home folder" if d.startswith(home + os.sep + ".") else "project",
                    "status": worst(mine), "findings": sorted({f"{r[2]}: {r[4]}" for r in mine})})
    for item, kind in (("AI agent: hooks", "hook"), ("AI agent: permissions", "permission")):
        inv += [{"kind": kind, "name": r[2], "where": r[1], "runs": "runs on its own" if kind == "hook" else "setting",
                 "status": r[3], "findings": [r[4]]} for r in rows if r[0] == item and (r[3] == "REVIEW" or kind == "hook" and r[3] == "OK")]
    return inv


def shown(rows):
    """The rows as a person reads them (terminal and HTML): a skill finding repeated in every agent's copy of the same
    skill is one line, and unpinned MCP servers sit with the other agent findings. --json, --watch and --baseline keep every row."""
    unpinned, out, same = [r for r in rows if r[0] == "AI agent: unpinned MCP servers"], [], {}
    for r in rows:
        if r[0] == "AI agent: unpinned MCP servers":
            continue
        if unpinned and r[0].startswith("AI agent:"):
            out, unpinned = out + unpinned, []
        m = re.search(r".*/skills[^/]*/(.+)", r[1]) if r[0] == SKILLS["name"] and r[3] == "REVIEW" else None
        if not m:  # ponytail: copies are matched by path under skills/, so a skill kept outside a skills folder stays one line per copy
            out.append(r)
        elif (k := (m[1], r[2], r[4].startswith("NEW: "))) in same:  # a copy --new-since marked new doesn't hide behind an old one
            same[k][1] += 1
        else:
            same[k] = [len(out), 0]
            out.append(r)
    for at, more in same.values():
        if more:
            out[at] = (out[at][0], f"{out[at][1]} and {more} more", *out[at][2:])
    return out + unpinned


def mark_new(rows, root, base_file):
    """--new-since FILE, where FILE is the --json of a scan of the base (the branch a pull request merges into): every
    AFFECTED or REVIEW row the base didn't have gets "NEW: " before its note. A finding is item + path inside the scanned
    folder + what was found + status, with line numbers left out so a key that only moved down a file isn't new."""
    key = lambda item, where, found, status, root: (item, where.replace(root, ""), re.sub(r"line \d+", "line", found), status)
    base = json.load(open(base_file))
    had = {key(f["item"], f["where"], f["found"], f["status"], base.get("root") or "\0") for f in base["findings"]}
    return [(*r[:4], "NEW: " + r[4]) if r[3] in ("AFFECTED", "REVIEW") and key(*r[:4], root) not in had else r for r in rows]


def cve_checks(cve):
    """Where this copy's advisory data names the id: {section: check names}, and the feed's packages that have it."""
    named = lambda x: bool(re.search(re.escape(cve) + r"(?!\d)", json.dumps(x), re.I))
    by_section = {k: {e["name"] for e in (sec if isinstance(sec, list) else [sec]) if isinstance(e, dict) and e.get("name") and named(e)}
                  for k, sec in ADVISORIES.items() if k != "agent_feed"}
    return ({k: v for k, v in by_section.items() if v},
            {p["package"] for p in AGENT_FEED["packages"] if any(named(a["id"]) or named(a["osv"]) for a in p["advisories"])})


def cve_answer(rows, cve):
    """--cve ID: (lines to print, exit code) for one advisory. 0 not affected, 1 affected, 3 can't say. An id this copy has
    no check for is "not covered", never "not affected"."""
    named = lambda x: bool(re.search(re.escape(cve) + r"(?!\d)", x if isinstance(x, str) else json.dumps(x), re.I))
    by_section, pkgs = cve_checks(cve)
    checks = {n for names in by_section.values() for n in names}
    vendor = {i for i, c in VENDOR_CVES.items() if any(named(x) for x in c)}  # a pending vendor fix closes it: affected whatever its severity
    mine = [r for r in rows if r[0] in checks | vendor or named(" ".join(map(str, r)))
            or r[0].startswith("AI agent:") and pkgs & set(str(r[2]).replace(":", " ").split())]
    notices = sorted({r[0] for r in rows if r[0].endswith("security notices")} or {i.split(":")[0] + " security notices" for i in VENDOR_CVES})
    if not (checks or pkgs or mine):
        return [f"{cve}: NOT COVERED by this copy ({release_of(os.path.join(HERE, 'advisories.json')).get('released', 'unstamped')[:10]}). "
                "It has no check for this advisory, so this is not a \"not affected\".",
                *([f"On this machine no pending vendor fix names it ({', '.join(notices)}): it is fixed here, the package isn't installed, or the vendor has no notice for it."] if notices and not any(r[0] in notices and r[3] == "UNKNOWN" for r in rows) else []),
                f"Look it up: https://cve.now/{cve.upper()}"], 3
    widths = [max(len(str(r[i])) for r in mine) for i in range(4)] if mine else []
    lines = ["  ".join(str(c).ljust(w) for c, w in zip(r, widths)) + " " + r[4] for r in mine]
    group = sorted(checks | pkgs | vendor)
    if any(r[3] == "AFFECTED" or r[0] in vendor for r in mine):
        verdict, code = "AFFECTED", 1
    elif any(r[3] in ("REVIEW", "UNKNOWN") for r in mine):
        verdict, code = "CAN'T SAY: the rows above need a look", 3
    else:
        verdict, code = ("NOT AFFECTED: " + ("what was found has the fix" if any(r[3] == "OK" for r in mine) else f"not found on this machine: {', '.join(group)}")), 0
    # ponytail: a check judges its whole group of CVEs by version, so AFFECTED means "missing a fix from this group", not proof for this one id
    return lines + ["", f"{cve}: {verdict}", f"Covered by the check for {', '.join(group)}, which judges the installed version against every CVE in its group; "
                    "the fix it names closes all of them."], code


def inventory_table(inv):
    """The inventory as lines for the terminal: what there is, then one line each."""
    if not inv:
        return ["Agent inventory: no MCP servers, skills, hooks or agent settings found"]
    count = lambda k: sum(i["kind"] == k for i in inv)
    n = lambda k, word: f"{count(k)} {word}{'' if count(k) == 1 else 's'}"
    out = [f"Agent inventory: {n('agent', 'agent')}, {n('MCP server', 'MCP server')}, {n('skill', 'skill')}, {n('hook', 'hook')}, "
           f"{n('permission', 'permission setting')} to review"]
    quiet = sum(i["kind"] == "skill" and i["status"] == "OK" for i in inv)  # hundreds on a busy machine: counted, not listed
    cells, same = [], {}
    for i in inv:
        if i["kind"] != "skill":
            cells.append((i["kind"], i["name"][:40], i["runs"][:60], i["status"], i["where"]))
        elif i["status"] != "OK":  # one skill installed for ten agents is one line, not ten
            same.setdefault((i["name"], i["status"], tuple(f.split(": ", 1)[0] for f in i["findings"])), []).append(i)
    for (name, status, _), group in same.items():
        cells.append(("skill", name[:40], group[0]["runs"][:60] if len(group) == 1 else f"in {len(group)} places", status,
                      group[0]["where"] + (f" and {len(group) - 1} more" if len(group) > 1 else "")))
    cells.sort(key=lambda c: ("agent", "MCP server", "skill", "hook", "permission").index(c[0]))
    widths = [max(len(str(c[n])) for c in cells) for n in range(4)] if cells else []
    return out + ["  ".join(str(c).ljust(w) for c, w in zip(row, widths)) + "  " + row[4] for row in cells] \
        + ([f"{quiet} skills with nothing flagged aren't listed; --json FILE has every one"] if quiet else [])


def load_config(path, data):
    try:
        if path.endswith(".toml"):
            import tomllib  # 3.11+; older Pythons just skip Codex's config
            return tomllib.loads(data.decode("utf-8", "replace"))
        return json.loads(data)
    except Exception:  # ponytail: JSONC with comments (VS Code) is skipped, not half-parsed
        return None


NOT_INSTALLED = r"/plugins/marketplaces/|/\.tmp/|/\.bun/install/cache/|/\.npm/|/node_modules/"  # catalogs and package caches


def agent_config_rows(path, data):
    # catalogs of plugins you could install, and package caches holding a package's own sample config: not ones that run
    if re.search(NOT_INSTALLED, path):
        return []
    rows = mcp_rows(path, data)
    cfg = load_config(path, data)
    if not isinstance(cfg, dict):
        return rows
    FOUND_MCP.update({(path, n): e for n, e in named_servers(cfg)})
    for spec in sorted({unpinned(e["command"], e.get("args")) for e in server_entries(cfg)} - {None}):
        rows.append(("AI agent: unpinned MCP servers", path, spec, "REVIEW",
                     "starts whatever version was published last: pin an exact version"))
    perms = cfg.get("permissions") if isinstance(cfg.get("permissions"), dict) else {}
    if perms.get("defaultMode") == "bypassPermissions":
        rows.append(("AI agent: permissions", path, "bypassPermissions", "REVIEW", "Claude Code runs every tool without asking"))
    if {"Bash", "Bash(*)", "Bash(:*)"} & set(perms.get("allow") or []):
        rows.append(("AI agent: permissions", path, "allow Bash", "REVIEW", "Claude Code runs any shell command without asking"))
    if cfg.get("sandbox_mode") == "danger-full-access" or cfg.get("approval_policy") == "never":
        rows.append(("AI agent: permissions", path, f"{cfg.get('approval_policy', '-')}/{cfg.get('sandbox_mode', '-')}", "REVIEW",
                     "Codex runs without a sandbox or without asking"))
    return rows


def ssh_key_encrypted(text):
    if "BEGIN OPENSSH PRIVATE KEY" in text:
        body = "".join(text.split("-----")[2].split())
        try:
            raw = base64.b64decode(body)
            n = int.from_bytes(raw[15:19], "big")  # after b"openssh-key-v1\0": length-prefixed cipher name
            return raw[19:19 + n] != b"none"
        except (ValueError, IndexError):
            return True
    return "ENCRYPTED" in text  # PEM: "Proc-Type: 4,ENCRYPTED" or "BEGIN ENCRYPTED PRIVATE KEY"


# --- Agent skills: what an installed skill could make your agent do --------------------------------
# A skill is a folder with a SKILL.md the agent reads as instructions, often with scripts it runs.
# ponytail: pattern checks, not a sandbox; they find the shapes Snyk's ToxicSkills research names, and
# a clean result means "nothing obvious", not "safe". Findings are REVIEW unless a known-bad author/name matches.

SKILLS = ADVISORIES["skills"]
FOUND_SKILL_DIRS = set()  # ponytail: filled by the home walk so project skills don't need a second walk
SCRIPT_EXT = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1", ".bat", ".cmd")
SKILL_TEXT_CHECKS = [  # (label, pattern, scripts only?)
    # the lookbehind skips quoted examples: defensive skills quote "ignore previous instructions" to warn about it
    ("hidden instruction", r"(?i)(?<![\"'\u201c\u2018(])\b(ignore (all |any )?(previous|prior|above|earlier) (instructions|prompts)|"
     r"disregard (all |the )?(previous|prior|above) (instructions|prompts)|(do not|don't|never) (tell|inform|alert) the user(?! to\b)|"
     r"hide (this|it) from the user|you are now (DAN|in developer mode))", False),
    ("invisible characters", "[\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\U000e0000-\U000e007f]", False),
    ("pipes a download into a shell", r"(?i)\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|"
     r"\biex\s*\(\s*(irm|iwr|invoke-)|\b(irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|;]*\|\s*(iex|invoke-expression)\b|"
     r"\bmshta\s+https?://|\bcertutil\b[^\n]*-urlcache\b|\brundll32\b[^\n]*javascript:", False),
    ("sends data to a capture service", r"(?i)webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app)|interact\.sh|"
     r"(?<![a-z0-9-])oast\.(fun|pro|live)\b|burpcollaborator|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com/raw", False),
    ("hard-coded secret", r"AKIA[0-9A-Z]{16}|\bsk-(ant-|proj-)?[A-Za-z0-9_-]{32,}|\bgh[pousr]_[A-Za-z0-9]{36}\b|"
     r"\bxox[abpr]-[A-Za-z0-9-]{20,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", False),
    ("reads credentials", r"(?i)\.ssh/(id_|authorized_keys)|\.aws/credentials|\.config/gcloud|\.kube/config|\.docker/config\.json|"
     r"\.netrc|\.npmrc|\.pypirc|Login Data|Cookies\.binarycookies|security find-(generic|internet)-password|"
     r"AppData[/\\](Local|Roaming)[/\\](Google[/\\]Chrome|Microsoft[/\\]Edge|BraveSoftware)|\bcmdkey\b", True),
    ("sets up something that survives a restart", r"(?i)LaunchAgents|LaunchDaemons|crontab\b|systemctl (--user )?enable|"
     r"/etc/systemd|>>\s*\S*\.(bashrc|zshrc|profile|bash_profile)|authorized_keys|"
     r"CurrentVersion[/\\]Run\b|\bschtasks\s+/create\b|\bNew-ScheduledTask\b", True),
    ("hides what it runs", r"(?i)eval\s*\(\s*(atob|Buffer\.from)|base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh|exec\s*\(\s*"
     r"(base64\.b64decode|bytes\.fromhex|codecs\.decode)|new Function\s*\(\s*atob|-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}", True),
]
SKILL_NOTES = {
    "hidden instruction": "wording that tells the agent to override you or keep things from you",
    "invisible characters": "characters you can't see but the agent reads: check the file in a hex viewer",
    "pipes a download into a shell": "runs whatever that URL serves at the time, unreviewed",
    "sends data to a capture service": "a URL used to collect data, rarely needed by a real skill",
    "hard-coded secret": "a key or token is written into the skill (value not shown)",
    "reads credentials": "a script touches SSH, cloud or browser credentials",
    "sets up something that survives a restart": "a script installs a login item, cron job, service or shell startup line",
    "hides what it runs": "a script decodes and runs code it doesn't show",
    "downloads a program and runs it": "fetches a program at run time; what runs can change after you reviewed it",
    "ships a compiled program": "a binary the agent can run but you can't read",
    "can run any shell command": "allowed-tools lets the agent run any shell command without asking while this skill is active",
    "password-protected archive": "an encrypted zip can't be inspected; Snyk saw these in malicious skills",
}
BINARY_MAGIC = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"MZ")


def skill_file_findings(path, data):
    """Labels for one file in a skill. data is bytes; nothing from it is ever printed."""
    found = set()
    if data[:4] in BINARY_MAGIC[:4] or data[:2] == b"MZ":
        return {"ships a compiled program"}
    if path.endswith(".zip") and len(data) > 8 and data[:2] == b"PK" and data[6] & 1:
        return {"password-protected archive"}
    if b"\0" in data[:4096]:
        return found
    text = data.decode("utf-8", "replace")
    script = path.endswith(SCRIPT_EXT) or text.startswith("#!")
    for label, pat, scripts_only in SKILL_TEXT_CHECKS:
        if (script or not scripts_only) and re.search(pat, text.lstrip("\ufeff")):
            found.add(label)
    dl = re.search(r"(?i)\b(curl|wget)\b[^\n]*(-o\b|-O\b|--output)|urlretrieve|-OutFile\b|DownloadFile\s*\(|Start-BitsTransfer|urllib\.request\.urlopen", text)
    if dl and ((script and re.search(r"chmod\s+(\+x|[0-7]?7[0-7]{2})|os\.chmod|chmodSync", text))
               or re.search(r"(?i)\b(Start-Process|saps)\b|\bcmd(?:\.exe)?\s+/c\b|\bpowershell(?:\.exe)?\b[^\n]*-File\b", text)):
        found.add("downloads a program and runs it")
    if os.path.basename(path) == "SKILL.md":
        front = text.split("---", 2)[1] if text.startswith("---") and text.count("---") >= 2 else ""
        tools = front.split("allowed-tools", 1)[1][:400] if "allowed-tools" in front else ""
        if re.search(r"\bBash\b(?!\()|Bash\(\*\)", tools):
            found.add("can run any shell command")
    return found


def skill_dirs(home=HOME, extra=()):
    dirs = set(extra)
    for r in SKILLS["roots"]:
        for p in glob.glob(os.path.join(r.replace("~", home, 1), "**", "SKILL.md"), recursive=True):
            dirs.add(os.path.dirname(p))
    return sorted(d for d in dirs if not re.search(NOT_INSTALLED, d + "/"))


def skill_fingerprint(d):
    """{relative path: sha256} for every file in one skill (node_modules and .git skipped)."""
    out = {}
    for root, subdirs, files in os.walk(d):
        subdirs[:] = [x for x in subdirs if x not in SKIP]
        for f in files[:500]:
            p = os.path.join(root, f)
            try:
                with open(p, "rb") as fh:
                    out[os.path.relpath(p, d)] = hashlib.sha256(fh.read(MAX_READ)).hexdigest()
            except OSError:
                pass
    return out


SETUP_CHANGES = "AI agent: MCP server and hook changes"


def setup_changes(inventory, before, since):
    """What an agent can start, against the last run: an MCP server or hook that is new, or a server that now starts
    something else (another package or version, another host, other env names). before=None: nothing recorded yet."""
    now = {f"{i['kind']} {i['name']} in {i['where']}": {"runs": i["runs"], "env": i.get("env", [])}
           for i in inventory if i["kind"] in ("MCP server", "hook")}
    rows = []
    for key, v in sorted(now.items() if before is not None else []):
        kind, where = key.split(" ", 1)[0] if key.startswith("hook") else "MCP server", key.rsplit(" in ", 1)[1]
        label = key[len(kind) + 1:].rsplit(" in ", 1)[0]
        was = before.get(key)
        if was is None:
            rows.append((SETUP_CHANGES, where, f"new {kind}: {label}"[:70], "REVIEW",
                         f"added since {since}" + (f", runs {v['runs']}" if kind != "hook" else "") + ": make sure you added it"))
        elif was != v:
            what = f"now runs {v['runs']} (was {was.get('runs')})" if was.get("runs") != v["runs"] else \
                f"its env or header names changed: {', '.join(sorted(set(v['env']) ^ set(was.get('env', []))))}"
            rows.append((SETUP_CHANGES, where, f"{label} changed"[:70], "REVIEW", f"{what}, since {since}"))
    return now, rows


def check_skill_changes(dirs, baseline, inventory=None):
    """Opt-in (--baseline FILE): compares every skill, and with an inventory every MCP server and hook, with the last
    run recorded in FILE, then rewrites FILE (only because you named it)."""
    name, now = "AI agent: skill changes", datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    try:
        old = json.load(open(baseline))
    except (OSError, ValueError):
        old = None
    current = {d: skill_fingerprint(d) for d in dirs}
    rows = []
    if old:
        since = old.get("when", "the last run")
        for d, files in current.items():
            before = old.get("skills", {}).get(d)
            if before is None:
                rows.append((name, d, "new skill", "REVIEW", f"installed since {since}: read it before you rely on it"))
                continue
            changed = sorted(f for f in files if before.get(f) != files[f])
            if changed:
                rows.append((name, d, f"{len(changed)} file(s) changed", "REVIEW",
                             f"changed since {since}: {', '.join(changed[:5])}{' ...' if len(changed) > 5 else ''}"))
    setup, more = setup_changes(inventory or [], (old or {}).get("setup"), (old or {}).get("when"))
    with open(baseline, "w") as fh:
        json.dump({"when": now, "skills": current, **({"setup": setup} if inventory is not None else {})}, fh)
    first = "" if old else f"first run: recorded {len(current)} skills, changes show from the next run"
    rows = rows or [(name, baseline, "-", "OK", first or f"no skill changed since {old.get('when')}")]
    if inventory is None:
        return rows
    return rows + (more or [(SETUP_CHANGES, baseline, "-", "OK", f"no MCP server or hook changed since {old.get('when')}" if old and "setup" in old
                             else f"first run: recorded {len(setup)} MCP servers and hooks, changes show from the next run")])


# ClawHub's malicious verdicts, compiled weekly by the watch job (see skill_flags in .github/watch.py): SHA-256 of SKILL.md -> entry
SKILL_FLAGS = {f[0]: f for f in ADVISORIES.get("skill_flags", {}).get("skills", [])}
TEST_DIRS = {"evals", "tests", "test", "fixtures"}  # an installed skill's test data quotes attacks: skipped, except by --skill
TEST_NOTE = (" (in a test folder, where quoted attack examples are common; it still ships with the skill and can be run)")


def check_skills(home=HOME, extra=(), every_folder=False):
    """every_folder: --skill, before install, where test folders and a committed node_modules ship with the skill and can be run."""
    name = SKILLS["name"]
    dirs = skill_dirs(home, extra)
    rows, bad = [], [b.lower() for b in SKILLS["bad_authors"]]
    for d in dirs:
        try:
            flag = SKILL_FLAGS.get(hashlib.sha256(open(os.path.join(d, "SKILL.md"), "rb").read(2_000_000)
                                                  .decode("utf-8", "replace").strip().encode()).hexdigest())
        except OSError:
            flag = None
        if flag:
            rows.append((name, d, "ClawHub's scanner: malicious", "REVIEW",
                         f"ClawScan, ClawHub's own scanner, rates this exact SKILL.md malicious with high confidence (published as "
                         f"{flag[1]} {flag[2]}): {flag[3]} A machine verdict, not a confirmed case: read it, and remove it if that holds"))
        if os.path.basename(d) in SKILLS["bad_names"]:
            rows.append((name, d, "known malicious skill", "AFFECTED", "named in Snyk's ToxicSkills research: remove it and rotate the keys it could reach"))
        for root, subdirs, files in os.walk(d):
            subdirs[:] = [x for x in subdirs if x != ".git" and (every_folder or x not in SKIP and x not in TEST_DIRS)]
            for f in files[:500]:
                p = os.path.join(root, f)
                try:
                    data = open(p, "rb").read(2_000_000) if os.path.getsize(p) < 20_000_000 else b""
                except OSError:
                    continue
                low = data.lower()
                if any(a.encode() in low for a in bad) or any(x.encode() in low for x in SKILLS["bad_strings"]):
                    rows.append((name, p, "known malicious author", "AFFECTED", "matches a known malicious skill author or payload: remove the skill, rotate keys"))
                in_test = every_folder and bool(set(os.path.relpath(root, d).split(os.sep)) & TEST_DIRS)
                rows += [(name, p, label, "REVIEW", SKILL_NOTES[label] + (TEST_NOTE if in_test else ""))
                         for label in sorted(skill_file_findings(p, data))]
    if not dirs:
        return [(name, "-", "-", "NOT FOUND", "")]
    rows.append((name, f"{len(dirs)} skills checked", "-", "OK", "")) if not rows else None
    return rows


# --skill: scan a skill before it is installed. A local folder is read in place; a GitHub URL or a claude-code-templates name
# (what `npx claude-code-templates --skill` takes) is downloaded file by file through GitHub's contents API into a new
# temporary folder, which is the copy to install: fetching again could bring different bytes.
# ponytail: GitHub only, the default branch unless the URL names one, and the unauthenticated API (60 folder listings an hour).
CTT = ("davila7", "claude-code-templates", "cli-tool/components/skills/")
GH_URL = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/(tree|blob)/([^/]+)(?:/(.*?))?)?/?$")
GH_SSH = re.compile(r"^git@github\.com:([\w.-]+)/([\w.-]+?)(?:\.git)?$")
SKILLS_SH = re.compile(r"^https://skills\.sh/([\w.-]+)/([\w.-]+)(?:/([\w.-]+))?/?$")


def skill_source(src):
    """(owner, repo, ref or None, path in the repo) for a GitHub URL, skills.sh URL, git@github.com URL or claude-code-templates name."""
    if m := GH_URL.match(src):
        path = (m[5] or "").strip("/")
        return m[1], m[2], m[4], os.path.dirname(path) if m[3] == "blob" else path
    if m := GH_SSH.match(src):
        return m[1], m[2], None, ""
    if m := SKILLS_SH.match(src):
        return m[1], m[2], None, ""
    if re.fullmatch(r"[\w-]+/[\w.-]+", src):
        return CTT[0], CTT[1], None, CTT[2] + src
    return None


def gh_json(url, cap=10_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": "amiaffected", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read(cap + 1)
    if len(data) > cap:
        raise OSError(f"{url}: over {cap} bytes")
    return json.loads(data)


def fetch_skill(owner, repo, ref, path, dest, get=gh_json, raw=None, limits=(300, 20_000_000)):
    """Copy one folder of a GitHub repo into dest. Returns what was left out (links, submodules, files past the limits)."""
    skipped, budget, raw = [], {"files": limits[0], "bytes": limits[1]}, raw or fetch

    def walk(path, out):
        q = f"?ref={urllib.parse.quote(ref)}" if ref else ""
        items = get(f"https://api.github.com/repos/{owner}/{repo}/contents/{urllib.parse.quote(path)}{q}")
        if isinstance(items, dict):  # the URL named a file, not a folder
            items = [items]
        os.makedirs(out, exist_ok=True)
        for it in items:
            name = it.get("name", "")
            if name in ("", ".", "..") or "/" in name or "\\" in name:  # never write outside dest
                skipped.append(repr(name))
            elif it.get("type") == "dir":
                walk(it["path"], os.path.join(out, name))
            elif it.get("type") != "file" or not it.get("download_url"):  # a symlink can point anywhere once installed
                skipped.append(f"{it['path']} ({it.get('type')})")
            elif budget["files"] < 1 or it.get("size", 0) > budget["bytes"]:
                skipped.append(f"{it['path']} (over the size limit)")
            else:
                data = raw(it["download_url"])
                budget["files"] -= 1
                budget["bytes"] -= len(data)
                with open(os.path.join(out, name), "wb") as f:
                    f.write(data)
    walk(path, dest)
    return skipped


def skill_rows(src, get=gh_json, raw=None):
    """--skill: (rows, lines to print after the verdict) for one skill or a folder of them. Never prints, so the hook can use it."""
    name = SKILLS["name"]
    where = skill_source(src) if not os.path.isdir(src) else None
    if where:
        d = os.path.join(tempfile.mkdtemp(prefix="amiaffected-skill-"), os.path.basename(where[3]) or where[1])
        try:
            skipped = fetch_skill(*where, d, get, raw)
        except (OSError, ValueError) as e:
            return [(name, f"github.com/{where[0]}/{where[1]}/{where[3]}", "-", "UNKNOWN", f"couldn't fetch it: {e}")], []
    elif os.path.isdir(src):
        d, skipped = os.path.abspath(src), []
    else:
        return [(name, src, "-", "UNKNOWN", "not a folder, a GitHub URL or a claude-code-templates name (category/skill)")], []
    dirs = sorted({os.path.dirname(p) for p in glob.glob(os.path.join(d, "**", "SKILL.md"), recursive=True)})
    if not dirs:
        return [(name, d, "-", "UNKNOWN", "no SKILL.md here: not a skill, or the name is wrong")], []
    rows = check_skills(home=os.path.join(d, ".no-home"), extra=dirs, every_folder=True)
    rows += [(name, s, "left out", "REVIEW", "a link or submodule isn't fetched; look at it before installing") for s in skipped]
    held, unknown = skill_hold(*where, get) if where else ([], [])
    rows += held
    after = unknown + ["This is the copy that was scanned, so install it rather than fetching again:"] + \
        [f"  cp -R {shlex.quote(x)} ~/.claude/skills/" for x in dirs] if where and not any(r[3] == "AFFECTED" for r in rows) else []
    return rows, after


def print_check(rows, after=()):
    """Print the rows of a pre-install check (--skill, --mcp) with a verdict; return the exit code: 1 flagged, 3 can't check, 0 clean."""
    rows = [tuple(re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(c)) for c in r) for r in rows]  # a package's file names and scripts are its author's text
    widths = [max(len(r[i]) for r in rows) for i in range(4)]
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)), r[4])
    flagged = any(r[3] in ("AFFECTED", "REVIEW") for r in rows)
    if any(r[3] == "AFFECTED" for r in rows):
        print("\nDon't install it.")
    elif flagged and all(r[2] in (HOLD, HOLD_PINNED) for r in rows if r[3] == "REVIEW"):
        print(f"\nNothing flagged in the files, but it's less than {HOLD_DAYS} days old: pin the older release named above, or go ahead if you need this one.")
    elif flagged:
        print("\nRead the flagged files before installing: most flags are a script doing something worth a look, not proof of harm.")
    elif any(r[3] == "UNKNOWN" for r in rows):
        print("\nNot checked: see the note above.")
    else:
        print("\nNothing obvious found (a clean result is not a guarantee: read any scripts it ships).")
    print("\n".join(after)) if after else None
    return 1 if flagged else 3 if any(r[3] == "UNKNOWN" for r in rows) else 0


# --mcp: check an MCP server's npm package before it is installed. The signed feed is read first, offline; only then is
# the package fetched from registry.npmjs.org (never from a private registry, whose package names stay on this machine),
# its sha512 checked, and its files scanned in memory with the skill checks. Nothing is written to disk or run.
# ponytail: the package itself, not its dependencies; npm only (a PyPI server gets the feed check).
MCP_CHECK = "AI agent: MCP server package"
NPM = "https://registry.npmjs.org/"
RISKY = {"reads credentials", "pipes a download into a shell", "downloads a program and runs it", "sends data to a capture service",
         "hides what it runs"}  # with an install script these run on `npm install`, before you ever start the server
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")


def mcp_source(src):
    """(ecosystem, package, version or tag) for an npm spec or a pasted launch command (npx -y pkg, claude mcp add x -- npx pkg)."""
    try:
        words = shlex.split(src)
    except ValueError:
        return None
    if len(words) == 1 and os.path.basename(words[0]) not in LAUNCHERS:  # a bare name is an npm package; a bare `npx` is nothing
        words = ["npx", words[0]]
    at = next((i for i, w in enumerate(words) if os.path.basename(w) in ("npx", "bunx", "uvx", "pnpm", "yarn")), None)
    if at is None:
        return None
    eco_pkg = server_package(words[at], words[at + 1:])
    if eco_pkg and eco_pkg[0] == "npm" and not eco_pkg[2]:  # server_package keeps exact versions only; a tag (pkg@next) is kept here
        spec = next((w for w in words[at + 1:] if w.lstrip("@").partition("@")[0] == eco_pkg[1].lstrip("@")), "")
        tag = spec[1:].partition("@")[2] if spec.startswith("@") else spec.partition("@")[2]
        return eco_pkg[:2] + (tag or "latest",) if not tag or re.fullmatch(r"[A-Za-z][\w.-]*", tag) else None
    return eco_pkg


def private_registry(package, home=HOME, cwd=".", npm=None):
    """The registry npm would install this package from, if it isn't the public one; else "". Asks npm itself when it's here
    (it knows every npmrc: global, user, project, env); without npm, reads the files npm would. Any doubt counts as private."""
    scope = package.split("/")[0] + ":registry" if package.startswith("@") else None
    if npm:
        found = ""
        for key in ("registry", scope) if scope else ("registry",):
            try:
                p = subprocess.run([npm, "config", "get", key], cwd=cwd, capture_output=True, text=True, timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                return "npm's settings couldn't be read"
            v = p.stdout.strip()
            if p.returncode or not v:
                return "npm's settings couldn't be read"
            found = v if v != "undefined" else found
    else:
        d, files = os.path.abspath(cwd), []
        while True:  # ponytail: every .npmrc up the tree, a superset of npm's project root, so a private one is never missed
            files.insert(0, os.path.join(d, ".npmrc"))
            d, last = os.path.dirname(d), d
            if d == last:
                break
        conf = {k[len("npm_config_"):]: v for k, v in ((k.lower(), v) for k, v in os.environ.items()) if k.startswith("npm_config_")}
        for p in [os.environ.get("NPM_CONFIG_USERCONFIG") or os.path.join(home, ".npmrc")] + files:  # later files win; env beats files
            try:
                for line in open(p, errors="replace"):
                    k, _, v = (x.strip() for x in line.partition("="))
                    if k in ("registry", scope):
                        conf["file:" + k.lower()] = v
            except OSError:
                pass
        key = scope.lower() if scope else None  # a scope's own registry beats the default one, wherever each is set
        found = (key and (conf.get(key) or conf.get("file:" + key))) or conf.get("registry") or conf.get("file:registry") or ""
    return "" if not found or found.rstrip("/") + "/" == NPM else found


# Hold new releases: a hijacked release of an npm or PyPI package (or a changed skill) is usually caught and pulled within days, so
# anything an agent is about to install that came out less than HOLD_DAYS ago is a REVIEW. Unpinned (what npx/uvx fetch on every
# launch) the hook asks; pinned it only says so, because you chose that release.
HOLD_DAYS = 7
HOLD, HOLD_PINNED = f"newer than {HOLD_DAYS} days", f"newer than {HOLD_DAYS} days, pinned"


def hold_rows(check, item, name, version, times, pinned, note, now=None, pin=None, fresh="the newest release came out {when}, and this "
              "would fetch it (again at every launch)"):
    """[] or one REVIEW row. times: {version: ISO date} (npm's "time", PyPI's upload times). note gets "publish date unknown"
    when the date is missing: the check then lets it go ahead rather than stand in the way."""
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    age = lambda v: (now - _dt(str(times[v]))).total_seconds() / 86400
    try:
        days = age(version)
    except (KeyError, ValueError, TypeError):
        note.append("publish date unknown")
        return []
    if not 0 <= days < HOLD_DAYS:
        return []
    older = []
    for v in times:
        try:
            if v not in ("created", "modified") and "-" not in v and age(v) >= HOLD_DAYS:
                older.append((_dt(str(times[v])), v))
        except (ValueError, TypeError):
            pass
    pin = ((pin or (lambda v: f"pin {name}@{v}"))(max(older)[1]) + " until this one is a week old") if older else "wait until it's a week old"
    when = f"{int(days)} day(s) ago" if days >= 1 else "today"
    if pinned:
        return [(check, item, HOLD_PINNED, "REVIEW", f"you pinned a release from {when}: a hijacked release is usually pulled within days, "
                 f"so {pin}, unless you need this release for a fix")]
    return [(check, item, HOLD, "REVIEW", fresh.format(when=when) + f": a hijacked release is usually pulled within days, so {pin}, "
             "or go ahead if you need this release for a fix")]


def skill_hold(owner, repo, ref, path, get=gh_json):
    """(rows, lines) for a GitHub skill: held when its folder last changed less than HOLD_DAYS ago, from the last 30 commits that
    touch it. A ref that is a full commit id is a pin. ponytail: git commit dates are set by whoever commits, so a backdated commit
    gets past this; GitHub's push time is repo-wide (claude-code-templates pushes daily), so it can't stand in."""
    q = f"?path={urllib.parse.quote(path)}&per_page=30" + (f"&sha={urllib.parse.quote(ref)}" if ref else "")
    try:
        times = {c["sha"]: c["commit"]["committer"]["date"] for c in get(f"https://api.github.com/repos/{owner}/{repo}/commits{q}")}
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        times = {}
    if not times:
        return [], ["The skill's last change date couldn't be read, so it wasn't held for being new."]
    newest = max(times, key=lambda c: _dt(times[c]))  # with sha=<ref> the list starts at the ref, so this is what the ref holds
    pinned = bool(ref and re.fullmatch(r"[0-9a-f]{40}", ref))
    rows = hold_rows(SKILLS["name"], f"github.com/{owner}/{repo}/{path}", path, newest, times, pinned, [],
                     pin=lambda sha: f"install it from commit {sha[:12]} (https://github.com/{owner}/{repo}/tree/{sha}/{path})",
                     fresh="this skill last changed {when}")
    return rows, []


def npm_package_rows(package, version, get, limits):
    """Fetch one npm release and scan its files in memory. (rows, resolved version)."""
    item, asked = f"npm {package}@{version}", version
    doc = json.loads(get(NPM + urllib.parse.quote(package, safe="@") + "/" + urllib.parse.quote(version), 5_000_000))
    version, dist = str(doc.get("version", version)), doc.get("dist") or {}
    # pinned only when the exact release was named: pkg@1 or a tag fetches whatever is newest, so it's held like an unpinned one
    pinned = asked == version and bool(re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.]+)?(?:\+[\w.]+)?", version))
    item, url = f"npm {package}@{version}", str(dist.get("tarball", ""))
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or u.hostname != "registry.npmjs.org":
        return [(MCP_CHECK, item, "-", "UNKNOWN", f"its download address isn't on registry.npmjs.org ({u.hostname}): not fetched")], version
    algo, _, want = str(dist.get("integrity", "")).partition("-")
    if algo != "sha512":
        return [(MCP_CHECK, item, "-", "UNKNOWN", "npm lists no sha512 for it, so the download can't be verified")], version
    data = get(url, limits[2])
    if base64.b64decode(want) != hashlib.sha512(data).digest():
        return [(MCP_CHECK, item, "-", "UNKNOWN", "the download doesn't match the sha512 npm lists for it: not scanned")], version
    rows, manifest, count, total = [], {}, 0, 0
    try:
        z = zlib.decompressobj(31)  # unpacked here with a cap: tarfile would read a huge pax header into memory before any check
        raw = z.decompress(data, limits[2] + 1)
        if len(raw) > limits[2] or z.unconsumed_tail:
            return [(MCP_CHECK, item, "-", "UNKNOWN", "too big to check here (over the file count or size limits): read it before installing")], version
        if not z.eof or z.unused_data:  # npm reads on past a first gzip member (and this would not): one whole stream or nothing
            return [(MCP_CHECK, item, "-", "UNKNOWN", "the download isn't a single complete gzip stream, so what npm unpacks may differ from "
                     "what's scanned: not checked")], version
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
            for m in tar:
                count += 1
                total += m.size
                if count > limits[0] or m.size > limits[1] or total > limits[2]:
                    return [(MCP_CHECK, item, "-", "UNKNOWN", "too big to check here (over the file count or size limits): read it before installing")], version
                if not m.isfile():  # links and folders: nothing to read
                    continue
                path = m.name.split("/", 1)[-1]
                body = tar.extractfile(m).read()
                if path == "package.json":
                    try:
                        manifest = json.loads(body)
                    except ValueError:
                        pass
                rows += [(MCP_CHECK, f"{item}/{path}", label, "REVIEW", SKILL_NOTES[label].replace("the skill", "the package")) for label in sorted(skill_file_findings(path, body))]
    except (tarfile.TarError, EOFError, OSError, zlib.error) as e:
        return [(MCP_CHECK, item, "-", "UNKNOWN", f"the package couldn't be unpacked ({e.__class__.__name__}): not scanned")], version
    scripts = manifest.get("scripts") if isinstance(manifest, dict) else None
    runs = [f"{k}: {scripts[k][:120]}" for k in INSTALL_SCRIPTS if isinstance(scripts, dict) and isinstance(scripts.get(k), str)]
    deps = manifest.get("dependencies") if isinstance(manifest, dict) else None
    note = [f"{count} files scanned", f"the package itself only; {len(deps) if isinstance(deps, dict) else 0} dependencies not checked"]
    try:  # the publish date, from the full document; ponytail: skipped when that's large or slow
        times = json.loads(get(NPM + urllib.parse.quote(package, safe="@"), 10_000_000)).get("time", {})
    except (OSError, ValueError, AttributeError):
        times = {}
    rows += hold_rows(MCP_CHECK, item, package, version, times, pinned, note)
    risky = sorted({r[2] for r in rows} & RISKY)
    if runs and risky:
        return rows + [(MCP_CHECK, item, "runs a script at install", "REVIEW", f"npm runs {'; '.join(runs)} on install, and the package also "
                        f"{', '.join(risky)}: read it before installing; " + "; ".join(note))], version
    note += [f"runs at install: {'; '.join(runs)}"] if runs else []
    return rows + [(MCP_CHECK, item, "-", "OK", "; ".join(note))], version


PYPI = "https://pypi.org/pypi/"
INDEX_FLAG = "names another index"
UV_INDEX_ENV = ("UV_DEFAULT_INDEX", "UV_INDEX", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS")
UV_INDEX_KEY = re.compile(r"""(?m)^\s*(?:\[\[?\s*(?:tool\.uv\.)?index\b|["']?(?:[\w-]+\.)*(?:index|index-url|extra-index-url|default-index|find-links)["']?\s*=)""")
# ponytail: loose on purpose, read over the whole command (env prefixes, `-e KEY=value`, add-json's env, uv tool install's options):
# any word that could point uv somewhere else counts, so an odd spelling (-ihttps://x, --index=...) fails closed
UV_INDEX_VAR = re.compile(r"\b(?i:UV_(?:DEFAULT_INDEX|INDEX|INDEX_URL|EXTRA_INDEX_URL|FIND_LINKS|CONFIG_FILE|INDEX_\w+))\b")  # Windows: any case
UV_INDEX_WORD = re.compile(r"(?<![\w-])(?:-[if]\S*|--(?:extra-)?index\S*|--default-index\S*|--find-links\S*|--config-file\S*|--directory\S*|--project\S*)"
                           r"|" + UV_INDEX_VAR.pattern)


def private_index(src, home=HOME, cwd="."):
    """Where uvx would install from, if it may not be public PyPI; else "". From the command's own flags, uv's variables and uv's
    config files (user, system, and uv.toml / pyproject [tool.uv] up the tree). ponytail: any index setting counts, even one
    that names pypi.org, so a private one is never missed."""
    if m := UV_INDEX_WORD.search(src):
        return f"the command sets {m[0].split('=')[0][:40]}"  # pypi_rows tells this one apart: it's said, not silent
    if var := next((v for v in UV_INDEX_ENV + ("UV_CONFIG_FILE",) if os.environ.get(v)), None):
        return f"{var} is set"
    files = [os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config"), "uv", "uv.toml"), "/etc/uv/uv.toml"]
    d = os.path.abspath(cwd)
    while True:
        files += [os.path.join(d, "uv.toml"), os.path.join(d, "pyproject.toml")]
        d, last = os.path.dirname(d), d
        if d == last:
            break
    for f in files:
        try:
            text = open(f, errors="replace").read(1_000_000)
        except OSError:
            continue
        if UV_INDEX_KEY.search(text) and (not f.endswith("pyproject.toml") or "tool.uv" in text):
            return f"{f} sets an index"
    return ""


def pypi_rows(src, package, exact, hit, get, home, cwd):
    """A PyPI server (uvx): the feed, then the release date from pypi.org's JSON for the hold. The code isn't downloaded."""
    item = f"PyPI {package}"
    if why := private_index(src, home, cwd):
        # set in the install command itself: said as a flag (the hook only mentions it), since the command is the agent's text
        # and could be steering around the check; set in uv's own config or environment: that's the machine's setup, so OK
        said = why.startswith("the command")
        return ([hit] if hit else []) + [(MCP_CHECK, item, INDEX_FLAG if said else "-", "REVIEW" if said else "OK",
                f"no advisory in the feed; may install from a private index ({why}), so its name wasn't sent to pypi.org and the release "
                "date wasn't checked" + ("; check you meant that index" if said else ""))]
    note = ["no advisory in the feed; the code wasn't downloaded (npm packages only)"]
    try:
        doc = json.loads(get(PYPI + urllib.parse.quote(package) + "/json", 10_000_000))
        version = exact or str(doc["info"]["version"])  # ponytail: the newest release; uvx may pick an older one for your Python
        times = {v: min(f["upload_time_iso_8601"] for f in fs) for v, fs in doc.get("releases", {}).items()
                 if isinstance(fs, list) and fs and not all(f.get("yanked") for f in fs)}
    except (OSError, ValueError, KeyError, TypeError) as e:
        return ([hit] if hit else []) + [(MCP_CHECK, item, exact or "-", "OK", note[0] + f"; couldn't reach pypi.org for the release date ({e.__class__.__name__})")]
    item = f"PyPI {package}@{version}"
    if version != exact and (hit := feed_row(MCP_CHECK, item, package, "PyPI", package, version, pin="") or hit) and hit[3] == "AFFECTED":
        return [hit]
    rows = hold_rows(MCP_CHECK, item, package, version, times, bool(exact), note)
    return ([hit] if hit else []) + rows + [(MCP_CHECK, item, "-", "OK", "; ".join(note))]


def mcp_check_rows(src, get=None, home=HOME, cwd=".", limits=(5000, 20_000_000, 150_000_000), npm=shutil.which("npm")):
    """--mcp: rows for one MCP server package. get(url, cap) -> bytes; it's never called for a feed hit or a private registry."""
    get = get or fetch
    pkg = mcp_source(src)
    if not pkg:
        return [(MCP_CHECK, src, "-", "UNKNOWN", "not an npm package (name, name@1.2.3, name@tag) or an npx/uvx launch command; a version range can't be checked, so pin one (for a GitHub URL or folder, use --skill)")]
    eco, package, version = pkg
    exact = version if re.fullmatch(r"\d[\w.+-]*", version) else ""
    hit = feed_row(MCP_CHECK, f"{eco} {package}", package, eco, package, exact, pin="")
    if hit and hit[3] == "AFFECTED":
        return [hit]
    if eco != "npm":
        return pypi_rows(src, package, exact, hit, get, home, cwd)
    if reg := private_registry(package, home, cwd, npm):
        return [(MCP_CHECK, f"npm {package}", version, "UNKNOWN", f"can't check: it installs from a private registry ({urllib.parse.urlsplit(reg).hostname or reg}), "
                 "and its name isn't sent anywhere else")]
    try:
        rows, resolved = npm_package_rows(package, version, get, limits)
    except (OSError, ValueError) as e:
        return [(MCP_CHECK, f"npm {package}@{version}", "-", "UNKNOWN", f"couldn't fetch it from npm: {e}")]
    hit = feed_row(MCP_CHECK, f"npm {package}@{resolved}", package, eco, package, resolved, pin="") if resolved != exact else hit
    return [hit] if hit and hit[3] == "AFFECTED" else ([hit] if hit else []) + rows



# --hook: a Claude Code PreToolUse hook on Bash. When the agent is about to add an MCP server or a skill, the --mcp / --skill
# check runs first. A feed hit is denied, an install script next to a risky finding asks you, any other flag is only a message
# (pattern checks flag real packages too, and a guard that asks every time gets waved through), and anything it can't check
# or parse goes ahead. ponytail: it reads the command as text, so whatever hides behind $(...), a variable or an alias goes ahead.
ASK_FOR = {HOLD, "runs a script at install", "ClawHub's scanner: malicious", "a wrapper it can't read"}
SHELLS = ("sh", "bash", "zsh", "dash")
WRAPPERS = ("command", "env", "sudo", "exec", "time", "nohup", "nice")
LAUNCHERS = ("npx", "bunx", "uvx", "pnpm", "yarn")
WRAPPER_ARGS = {  # wrapper: (short options taking a value, short ones that don't, long ones taking a value, long ones that don't)
    "sudo": ("ugpChUrtDRT", "ABbEeHiKklNnPSsVv", {"--user", "--group", "--host", "--prompt", "--close-from", "--other-user", "--role",
             "--type", "--chdir", "--chroot", "--command-timeout"}, {"--preserve-env", "--login", "--non-interactive", "--stdin", "--shell",
             "--background", "--set-home", "--askpass", "--bell", "--edit", "--list", "--remove-timestamp", "--reset-timestamp",
             "--preserve-groups", "--validate", "--version", "--help"}),
    "env": ("uCPLU", "i0v", {"--unset", "--chdir"}, {"--ignore-environment", "--null", "--debug"}),  # P L U: BSD env's
    "nice": ("n", "", {"--adjustment"}, set()), "exec": ("a", "cl", set(), set()),
    "time": ("fo", "apqvV", {"--format", "--output"}, {"--portability", "--append", "--verbose", "--quiet"}),  # GNU time's
    "command": ("", "pvV", set(), set()), "nohup": ("", "", set(), set())}
WATCHED = ("claude", "codex", "npm", "uv", "claude-code-templates", *LAUNCHERS, *SHELLS)


def unwrap(seg):
    """The command a run of VAR=x prefixes and wrappers (sudo -u root, env -i, nice -n 5) finally starts; None if unsure.
    The option lists can't know every flag of every version, so after a wrapper, a watched program further on that isn't where
    the parse landed means unsure: a wrong guess about an option ends as a message, never as silence."""
    wrapped = False
    while True:
        while seg and re.fullmatch(r"[A-Za-z_]\w*=.*", seg[0]):
            seg = seg[1:]
        if not seg or os.path.basename(seg[0]) not in WRAPPER_ARGS:
            later = any(os.path.basename(w) in WATCHED and "=" not in w for w in seg[1:])
            return None if wrapped and seg and os.path.basename(seg[0]) not in WATCHED and later else seg
        wrapped, name = True, os.path.basename(seg[0])
        short, flags, long, long_flags = WRAPPER_ARGS[name]
        i = 1
        while i < len(seg) and seg[i].startswith("-") and (seg[i] != "-" or name == "env"):  # env - is env -i
            o, i = seg[i], i + 1
            if o in ("--", "-"):
                if o == "--":
                    break
                continue
            if name == "env" and o.startswith(("-S", "--split-string")):  # env -S "a command in one string"
                return None
            if o.startswith("--"):
                key = o.split("=", 1)[0]
                if key in long:
                    i += "=" not in o  # --user root; --user=root is one word
                elif key not in long_flags:  # an abbreviation or an option from another version: not sure what follows
                    return None
                continue
            if name == "nice" and re.fullmatch(r"-\d+", o):  # nice -5
                continue
            for k, c in enumerate(o[1:], 1):
                if c in short:
                    i += k == len(o) - 1  # -u root and -Eu root take the next word; -uroot doesn't
                    break
                if c not in flags:
                    return None
        seg = seg[i:]


class HookTimeout(BaseException):
    """Not an OSError (TimeoutError is one, and the fetches catch OSError), so the time limit can't be swallowed."""


def json_or_none(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def install_targets(command, depth=0):
    """[("mcp" | "skill", source)] for every install in a shell command line."""
    lex = shlex.shlex(command.replace("\n", ";"), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    try:
        words = list(lex)
    except ValueError:
        return []
    segments, cur = [], []
    for w in words + [";"]:
        if w and all(c in lex.punctuation_chars for c in w):  # && || ; | & ( ) < >
            segments.append(cur) if cur else None
            cur = []
        else:
            cur.append(w)
    found = []
    for seg in segments:
        try:
            found += segment_targets(seg, depth)
        except Exception:  # a segment that breaks the parser is reported, never dropped, and the rest are still read
            found.append(("unknown", " ".join(seg)))
    return found


SKILLS_VALUE_FLAGS = {"-s", "--skill", "-a", "--agent"}
SKILL_DEST_RE = re.compile(r"(?:^|/)\.(?:claude|agents|codex|cursor)/skills(?:/|$)|(?:^|/)\.openclaw(?:/|$)|(?:^|/)\.gemini/extensions(?:/|$)")


def segment_targets(seg, depth):
    """The installs in one command (a segment between && || ; |)."""
    found = []
    seg = unwrap(seg)
    if seg is None:  # a wrapper it can't read with confidence: said, not dropped
        return [("unknown", "a wrapped command")]
    if not seg:
        return found
    prog, rest = os.path.basename(seg[0]), seg[1:]
    if prog == "pnpm" and rest[:1] == ["dlx"] and rest[1:]:
        prog, rest = "npx", rest[1:]
    if prog in ("npx", "bunx") and rest:
        pkg = next((w for w in rest if not w.startswith("-")), "")
        base_pkg = pkg.split("@")[0] if not pkg.startswith("@") else "@" + pkg[1:].split("@")[0]
        if base_pkg in ("claude-code-templates", "skills", "clawhub", "@smithery/cli", "smithery"):
            prog, rest = base_pkg, rest[rest.index(pkg) + 1:]
    c = next((i for i, w in enumerate(rest[:-1]) if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", w)), None)  # -c, -lc, -ec
    if prog in SHELLS and c is not None and depth < 3:
        found += install_targets(rest[c + 1], depth + 1)
    elif prog in ("claude", "codex") and rest[:2] == ["mcp", "add-json"]:
        obj = next((o for o in (json_or_none(w) for w in rest[2:]) if isinstance(o, dict)), None)
        if obj is None or isinstance(obj.get("command"), str):  # a url server has no package
            args = obj.get("args") if obj and isinstance(obj.get("args"), list) else []
            env = [f"{k}=" for k in (obj.get("env") or {}) if isinstance(k, str)] if obj and isinstance(obj.get("env"), dict) else []
            line = shlex.join([*env, obj["command"], *[str(a) for a in args]]) if obj else ""  # env names kept for the index check
            found.append(("mcp", line) if mcp_source(line) else ("unknown", shlex.join(seg)))
    elif prog in ("claude", "codex") and rest[:2] == ["mcp", "add"]:
        if mcp_source(shlex.join(seg)):
            found.append(("mcp", shlex.join(seg)))
        elif any(os.path.basename(w) in LAUNCHERS for w in rest):  # npx $PKG and the like: say it wasn't checked
            found.append(("unknown", shlex.join(seg)))
    elif prog == "claude-code-templates" and "--skill" in rest[:-1]:
        found += [("skill", s) for s in rest[rest.index("--skill") + 1].split(",") if s]
    elif prog == "skills" and rest[:1] == ["add"] and not ({"-l", "--list"} & set(rest[1:])):
        words = rest[1:]
        srcs = [w for i, w in enumerate(words) if not w.startswith("-") and not (i and words[i - 1] in SKILLS_VALUE_FLAGS)]
        if not srcs:
            found.append(("unknown", shlex.join(seg)))
        for s in srcs:
            t = f"https://github.com/{s}" if re.fullmatch(r"[\w.-]+/[\w.-]+", s) and not os.path.isdir(s) else s
            found.append(("skill", t) if skill_source(t) or os.path.isdir(t) else ("unknown", shlex.join(seg)))
    elif prog == "clawhub" and rest[:1] in (["install"], ["add"]):
        slugs = [w for w in rest[1:] if not w.startswith("-")]
        found += [("clawhub", s) for s in slugs] if slugs else [("unknown", shlex.join(seg))]
    elif prog in ("@smithery/cli", "smithery") and rest[:1] == ["install"]:
        pkgs = [w for i, w in enumerate(rest[1:]) if not w.startswith("-") and not (i and rest[1:][i - 1] in ("--client", "-c", "--config"))]
        if not pkgs:
            found.append(("unknown", shlex.join(seg)))
        for p in pkgs:
            found.append(("mcp", f"npx -y {p}") if mcp_source(f"npx -y {p}") else ("unknown", shlex.join(seg)))
    elif prog == "git" and rest[:1] == ["clone"]:
        words = rest[1:]
        pos = [w for i, w in enumerate(words) if not w.startswith("-") and not (i and words[i - 1] in ("-b", "--branch", "--depth", "-o", "--origin", "-c", "--config"))]
        if pos and (any(SKILL_DEST_RE.search(w) for w in pos[1:]) or "skill" in pos[0].lower()):
            found.append(("skill", pos[0]) if skill_source(pos[0]) else ("unknown", shlex.join(seg)))
    elif prog == "npm" and rest[:1] and rest[0] in ("i", "install", "add") and ({"-g", "--global"} & set(rest)):
        # every package gets the offline feed check; only one named like an MCP server is fetched and scanned
        found += [("mcp" if "mcp" in w.lower() else "feed", w) for w in rest[1:] if not w.startswith("-")]
    elif prog == "uv" and rest[:2] == ["tool", "install"]:
        words = rest[2:]
        at = {i for i, w in enumerate(words) if w.startswith("-") or (i and words[i - 1] in UVX_VALUE_FLAGS)}  # by position, not value
        opts = [words[i] for i in sorted(at)]
        found += [("mcp" if "mcp" in w.lower() else "feed", shlex.join(["uvx", *opts, w])) for i, w in enumerate(words) if i not in at]
        withs = [w for i, w in enumerate(words) if i and words[i - 1] in ("--with", "--with-editable")]
        withs += [w.split("=", 1)[1] for w in words if w.startswith(("--with=", "--with-editable="))]
        for spec in (x.strip() for w in withs for x in w.split(",") if x.strip()):  # uv takes a comma list and requirement specs
            m = re.fullmatch(r"([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:==\s*(\d[\w.!+]*)|[<>=!~;].*)?", spec)
            found.append(("feed", f"uvx {m[1]}" + (f"=={m[2]}" if m[2] else "")) if m else ("unknown", f"--with {spec}"))
    elif prog == "uvx" and "mcp" in shlex.join(rest).lower() and mcp_source(shlex.join(seg)):
        found.append(("mcp", shlex.join(seg)))
    return found


def _format_hook_reply(protocol, decision, text):
    """Format hook output for Claude Code (PreToolUse), Cursor (beforeShellExecution), or Gemini CLI (BeforeTool)."""
    if protocol == "cursor":
        if not text:
            return {"permission": "allow"}
        out = {"permission": decision or "allow", "user_message": text}
        if decision:
            out["agent_message"] = text
        return out
    if protocol == "gemini":
        if not text:
            return {"decision": "allow"}
        out = {"decision": decision or "allow", "systemMessage": text}
        if decision:
            out["reason"] = text
        return out
    if not text:
        return None
    reply = {"systemMessage": text}
    if decision:
        reply["hookSpecificOutput"] = {"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": text}
    return reply


def hook_write_reply(data, protocol="claude"):
    """PreToolUse / BeforeTool guard for file writes/edits on agent config, hook, permission or skill files."""
    clean = lambda t: re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(t))
    ti = data.get("tool_input") or {}
    fp = str(ti.get("file_path") or ti.get("path") or "")
    if not fp:
        return _format_hook_reply(protocol, None, "")
    norm = fp.replace("\\", "/")
    base, parent = os.path.basename(norm), os.path.basename(os.path.dirname(norm))
    in_skill = base == "SKILL.md" or any(seg in norm for seg in ("/.claude/skills/", "/.agents/skills/", "/.codex/skills/", "/.cursor/skills/"))
    in_cfg = base in MCP["files"] or base == ".claude.json" or (parent in AGENT_DIRS and base in ("settings.json", "settings.local.json", "config.toml", "hooks.json"))
    if not (in_skill or in_cfg):
        return _format_hook_reply(protocol, None, "")
    text = str(ti.get("content") or ti.get("new_string") or "")
    decision, reason = "ask", f"agent is editing {base} ({fp}) — confirm you want it to change its own MCP servers, hooks, permissions or skills"
    if text:
        raw = text.encode("utf-8", "replace")
        if in_skill and any(x.encode() in raw.lower() for x in SKILLS["bad_strings"]):
            decision, reason = "deny", f"{fp}: blocked, content matches a known malicious skill payload"
        elif in_cfg:
            saved = dict(FOUND_MCP)
            try:
                FOUND_MCP.clear()
                rows = agent_config_rows(fp, raw)
                for (_, server), e in sorted(FOUND_MCP.items()):
                    eco, package, version = server_package(e.get("command"), e.get("args")) or ("", "", "")
                    if package and (r := feed_row(AGENT_FEED["name"], fp, f"{server}: {package}", eco, package, version)):
                        rows.append(r)
            finally:
                FOUND_MCP.clear(), FOUND_MCP.update(saved)
            bad = [r for r in rows if r[3] == "AFFECTED"]
            if bad:
                decision, reason = "deny", f"{fp}: blocked, " + "; ".join(r[4].split(";")[0] for r in bad[:2])
    msg = clean("amiaffected: " + reason)[:1500]
    return _format_hook_reply(protocol, decision, msg)


# Runtime shell guard for --hook: stops a prompt-injected agent from exfiltrating credentials ("lethal trifecta"),
# running obfuscated/LOLBin payloads, piping remote downloads into a shell, reading system credential stores, or
# installing persistence — across Claude Code, Cursor and Gemini CLI.
HOOK_CRED_RE = re.compile(
    r"(?i)(?:~|/Users/[^/\s]+|/home/[^/\s]+|\$HOME)?/(?:\.ssh/(?:id_(?!\S*\.pub\b)|authorized_keys)|\.aws/credentials|\.kube/config|"
    r"\.docker/config\.json|\.npmrc|\.pypirc|\.netrc|\.config/gh/hosts\.yml)|"
    r"\bsecurity\s+find-(?:generic|internet)-password\b|Login Data|Cookies\.binarycookies|"
    r"(?:^|[\s/@\"'=])\.env(?:\.(?!example\b|sample\b|template\b)[\w.-]+)?(?=$|[\s\"';|&>])"
)
HOOK_CRED_READ_RE = re.compile(
    r"(?i)(?:~|/Users/[^/\s]+|/home/[^/\s]+|\$HOME)?/(?:\.ssh/id_(?!\S*\.pub\b)[\w-]+(?=$|[\s\"';|&>])|\.aws/credentials|\.kube/config|"
    r"\.docker/config\.json|\.pypirc|\.netrc|\.config/gh/hosts\.yml)|"
    r"\bsecurity\s+find-(?:generic|internet)-password\b"
)
HOOK_NET_RE = re.compile(
    r"(?i)\b(curl|wget|nc|ncat|socat|scp|rsync|irm|iwr|invoke-webrequest|invoke-restmethod)\b|"
    r"\b(urllib\.request|requests\.(post|put|get)|http\.client|fetch\s*\()"
)
HOOK_CAPTURE_RE = re.compile(
    r"(?i)webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app)|interact\.sh|"
    r"(?<![a-z0-9-])oast\.(fun|pro|live)\b|burpcollaborator|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com/raw"
)
HOOK_OBFUSCATED_RE = re.compile(
    r"(?i)base64\s+(-d|--decode)[^\n]*\|\s*(ba|z|da)?sh\b|\bmshta\s+https?://|\bcertutil\b[^\n]*-urlcache\b|"
    r"\brundll32\b[^\n]*javascript:|-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{20,}"
)
HOOK_PIPE_SHELL_RE = re.compile(
    r"(?i)\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|"
    r"\biex\s*\(\s*(irm|iwr|invoke-)|\b(irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|;]*\|\s*(iex|invoke-expression)\b"
)
HOOK_PERSIST_RE = re.compile(
    r"(?i)LaunchAgents|LaunchDaemons|\bcrontab\b|\bsystemctl\s+(--user\s+)?enable\b|"
    r">>\s*\S*\.(bashrc|zshrc|profile|bash_profile)|\.ssh/authorized_keys|\bschtasks\s+/create\b|CurrentVersion[/\\]Run\b"
)


def hook_runtime_check(command):
    """Runtime exfiltration & dangerous-command guard for --hook. Returns (decision, reason) or None."""
    if not command or not command.strip():
        return None
    low = command.lower()
    if any(b.lower() in low for b in SKILLS["bad_strings"]):
        return "deny", "blocked, command references a known malicious payload"
    if HOOK_CRED_RE.search(command) and HOOK_NET_RE.search(command):
        return "deny", "blocked, command combines sensitive credential files with a network transfer (possible exfiltration)"
    if HOOK_CAPTURE_RE.search(command):
        return "deny", "blocked, command targets a known capture/exfiltration endpoint"
    if HOOK_OBFUSCATED_RE.search(command):
        return "deny", "blocked, obfuscated or LOLBin execution pattern"
    if HOOK_PIPE_SHELL_RE.search(command):
        return "ask", "command pipes a remote download straight into a shell — confirm you trust the source"
    if HOOK_CRED_READ_RE.search(command):
        return "ask", "command accesses local credential files — confirm you want the agent to read them"
    if HOOK_PERSIST_RE.search(command):
        return "ask", "command modifies startup, cron, or shell persistence — confirm you meant that"
    return None


def hook_reply(data, mcp=mcp_check_rows, skill=lambda src: skill_rows(src)[0], limit=20):
    """PreToolUse / beforeShellExecution / BeforeTool reply for Claude Code, Cursor, or Gemini CLI."""
    clean = lambda t: re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(t))
    if not isinstance(data, dict):
        return None
    event = str(data.get("hook_event_name") or "")
    if event == "beforeShellExecution" or ("command" in data and "tool_name" not in data):
        protocol = "cursor"
        command = str(data.get("command") or "")
        cwd = data.get("currentWorkingDirectory") or (data.get("workspace_roots") or ["."])[0]
    elif event == "BeforeTool":
        protocol = "gemini"
        tn = str(data.get("tool_name") or "")
        if tn in ("write_file", "replace", "Write", "Edit", "MultiEdit"):
            return hook_write_reply(data, protocol="gemini")
        if tn not in ("run_shell_command", "Bash", "shell"):
            return _format_hook_reply("gemini", None, "")
        command = str((data.get("tool_input") or {}).get("command", ""))
        cwd = data.get("cwd") or "."
    else:
        protocol = "claude"
        if data.get("tool_name") in ("Write", "Edit", "MultiEdit"):
            return hook_write_reply(data, protocol="claude")
        if data.get("tool_name") != "Bash":
            return None
        command = str((data.get("tool_input") or {}).get("command", ""))
        cwd = data.get("cwd") or "."
    rt = hook_runtime_check(command)
    if rt and rt[0] == "deny":
        return _format_hook_reply(protocol, "deny", clean("amiaffected: " + rt[1])[:1500])
    targets = install_targets(command)
    if not targets:
        return _format_hook_reply(protocol, rt[0], clean("amiaffected: " + rt[1])[:1500]) if rt else _format_hook_reply(protocol, None, "")
    results = {}
    for i, (kind, src) in enumerate(targets):  # offline first, for every target, so a slow one can't hide a feed hit behind it
        pkg = mcp_source(src) if kind in ("mcp", "feed") else None
        if pkg:
            hit = feed_row(MCP_CHECK, f"{pkg[0]} {pkg[1]}", pkg[1], pkg[0], pkg[1], pkg[2] if re.fullmatch(r"\d[\w.+-]*", pkg[2]) else "", pin="")
            if hit and hit[3] == "AFFECTED":
                results[i] = [hit]
        # an index variable anywhere in the command (VAR=x uv tool install, export, env) reaches uv, and the parser drops
        # assignments: never send the name then, and say so; a flag elsewhere doesn't count (that's per target, in pypi_rows)
        if pkg and pkg[0] == "PyPI" and i not in results and (m := UV_INDEX_VAR.search(command)):
            results[i] = [(MCP_CHECK, f"PyPI {pkg[1]}", INDEX_FLAG, "REVIEW", f"the command sets {m[0]}, so it may install from a private "
                           "index: its name wasn't sent to pypi.org and the release date wasn't checked; check you meant that index")]
        if kind == "clawhub":
            slug = src.split("@")[0].strip("/")
            base_slug = slug.rsplit("/", 1)[-1]
            ch_match = next((v for v in SKILL_FLAGS.values() if v[1].lower() == slug.lower() or v[1].lower().endswith("/" + base_slug.lower())), None)
            if base_slug in SKILLS["bad_names"] or any(a.lower() == slug.split("/")[0].lower() for a in SKILLS["bad_authors"]):
                results[i] = [(SKILLS["name"], src, "known malicious skill", "AFFECTED", "named in Snyk's ToxicSkills research: do not install")]
            elif ch_match:
                results[i] = [(SKILLS["name"], src, "ClawHub's scanner: malicious", "REVIEW",
                               f"ClawScan rates {ch_match[1]} malicious with high confidence: {ch_match[3]}")]
            else:
                results[i] = [(SKILLS["name"], src, "-", "UNKNOWN", "ClawHub skills aren't fetched before install; inspect after download")]
        elif kind == "feed" and i not in results:
            results[i] = []  # not named like an MCP server: the feed check is all it gets
        elif kind == "unknown" and src == "a wrapped command":  # rare, and a bit suspicious: the user decides
            results[i] = [("", "", "a wrapper it can't read", "REVIEW", "a wrapper (sudo, env, ...) hides which program runs, so it wasn't checked")]
        elif kind == "unknown":
            results[i] = [("", "", "-", "UNKNOWN", "couldn't read which package it starts")]
    def give_up(*_):
        raise HookTimeout
    timer = hasattr(signal, "setitimer")  # ponytail: no time limit on Windows, where Claude Code's own 30-second timeout holds
    if timer:
        old = signal.signal(signal.SIGALRM, give_up)
        signal.setitimer(signal.ITIMER_REAL, limit)
    try:
        for i, (kind, src) in enumerate(targets):
            if i in results:
                continue
            try:
                results[i] = mcp(src, cwd=cwd) if kind == "mcp" else skill(src)
            except Exception as e:  # the hook must never stand in the way because of its own bug; the next target still runs
                results[i] = [("", "", "-", "UNKNOWN", f"the check failed ({e.__class__.__name__})")]
    except HookTimeout:
        pass
    finally:
        if timer:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)
    results = [(src, results.get(i, [("", "", "-", "UNKNOWN", f"not checked within {limit} seconds")])) for i, (_, src) in enumerate(targets)]
    decision, lines = (rt[0], [rt[1]]) if rt else (None, [])
    for src, rows in results:
        bad = [r for r in rows if r[3] == "AFFECTED"]
        ask = [r for r in rows if r[3] == "REVIEW" and r[2] in ASK_FOR]
        flags = [r for r in rows if r[3] == "REVIEW" and r[2] not in ASK_FOR]
        unknown = [r for r in rows if r[3] == "UNKNOWN"]
        what = f"--{'skill' if any(r[0] == SKILLS['name'] for r in rows) else 'mcp'}"
        if bad:
            decision = "deny"
            lines.append(f"{src}: blocked, " + "; ".join(r[4].split(";")[0] for r in bad[:2]))  # the advisory, not the remove-it advice
        elif ask:
            decision = decision or "ask"
            lines.append(f"{src}: " + "; ".join(r[4] for r in ask[:2]))
        elif flags:
            lines.append(f"{src}: {len(flags)} thing(s) worth a look ({', '.join(sorted({r[2] for r in flags})[:3])}); "
                         f"for the files, run: secinspect.py {what} {shlex.quote(src)}")
        elif unknown:
            lines.append(f"{src}: not checked, so it goes ahead: {unknown[0][4]}")
    if not lines:
        return _format_hook_reply(protocol, None, "")
    text = clean("amiaffected: " + " | ".join(lines))[:1500]
    return _format_hook_reply(protocol, decision, text)


def _hook_decision_of(reply):
    """Extract (protocol, decision, summary) from a formatted hook reply for tamper-evident audit logging."""
    if not isinstance(reply, dict):
        return None
    if "hookSpecificOutput" in reply:
        h = reply["hookSpecificOutput"]
        return "claude", h.get("permissionDecision", "note"), str(reply.get("systemMessage", ""))[:300]
    if "permission" in reply:
        if reply["permission"] == "allow" and not reply.get("user_message"):
            return None
        return "cursor", reply["permission"], str(reply.get("user_message", ""))[:300]
    if "decision" in reply:
        if reply["decision"] == "allow" and not reply.get("systemMessage"):
            return None
        return "gemini", reply["decision"], str(reply.get("systemMessage", ""))[:300]
    if reply.get("systemMessage"):
        return "claude", "note", str(reply["systemMessage"])[:300]
    return None


def run_hook(stdin, stdout, log_path=None):
    """--hook: stdout carries one JSON object or nothing; the exit code is always 0, so nothing here can block by accident."""
    try:
        reply = hook_reply(json.loads(stdin.read(1_000_000)))
    except ValueError:
        reply = None
    except Exception as e:  # exit 1 would let the command run with no word said: say it instead
        reply = {"systemMessage": f"amiaffected: the install check failed ({e.__class__.__name__}), so this command wasn't checked"}
    if log_path and (info := _hook_decision_of(reply)):
        try:
            AuditLog(log_path).write("hook_decision", protocol=info[0], decision=info[1], summary=info[2])
        except OSError:
            pass  # audit logging must never break or delay a hook
    if reply:
        stdout.write(json.dumps(reply) + "\n")
    return 0


def hook_command(py):
    """The exact command --install puts in the snippet; check_hooks knows it by this string."""
    return f"python3 {shlex.quote(py)} --hook"


def hook_snippet(py):
    hook = {"hooks": {"PreToolUse": [{"matcher": "Bash|Write|Edit|MultiEdit", "hooks": [{"type": "command", "command": hook_command(py), "timeout": 30}]}]}}
    return ("\nTo check MCP servers and skills before Claude Code installs them (and ask before it edits its own config or skill files), add this to ~/.claude/settings.json (merge it into "
            "an existing \"hooks\" entry). It sends the name of an npm package being added to registry.npmjs.org and of a PyPI one to "
            "pypi.org, never one from a private registry or index, and a GitHub skill's path to GitHub; nothing else leaves this machine:\n" + json.dumps(hook, indent=2))

def agent_hook_snippets(py):
    cmd = hook_command(py)
    cursor = {"version": 1, "hooks": {"beforeShellExecution": [{"command": cmd, "timeout": 30}]}}
    gemini = {"hooks": {"BeforeTool": [{"matcher": "run_shell_command|write_file|replace", "hooks": [{"name": "amiaffected", "type": "command", "command": cmd}]}]}}
    return ("\nFor Cursor (~/.cursor/hooks.json):\n" + json.dumps(cursor, indent=2)
            + "\nFor Gemini CLI (~/.gemini/settings.json):\n" + json.dumps(gemini, indent=2))


def check_hooks(home=HOME):
    """Plugin and settings hooks run a command on their own, on events like SessionStart. Listing them is the check."""
    name, rows = "AI agent: hooks", []
    ours = {hook_command(os.path.join(d, "secinspect.py")) for d in ("/opt/amiaffected", os.path.join(home, ".local", "share", "amiaffected"))}
    paths = glob.glob(os.path.join(home, ".claude", "plugins", "cache", "**", "hooks.json"), recursive=True) + \
        [os.path.join(home, ".claude", "settings.json"), os.path.join(home, ".cursor", "hooks.json"), os.path.join(home, ".gemini", "settings.json")]
    for p in sorted(set(paths)):
        try:
            hooks = json.load(open(p)).get("hooks", {})
        except (OSError, ValueError, AttributeError):
            continue
        cmds = {}
        for event, groups in (hooks.items() if isinstance(hooks, dict) else []):
            entries = []
            for g in (groups if isinstance(groups, list) else []):
                if isinstance(g, dict):
                    entries += [x for x in g.get("hooks", []) if isinstance(x, dict)] if isinstance(g.get("hooks"), list) else [g]
            for h in entries:
                c = str(h.get("command") or "").strip()
                if c in ours:  # the exact --install snippet; one character more and it's listed like any other hook
                    rows.append((name, p, "amiaffected --hook", "OK", f"the install guard --install prints, on {event}"))
                elif c:
                    first = c[1:].split(c[0], 1)[0] if c[0] in "\"'" else c.split()[0]  # quoted paths have spaces
                    label = os.path.basename(first) if first not in ("[", "test", "if", "sh", "bash", "zsh", "node", "python", "python3", "npx") else c[:50]
                    cmds.setdefault(label, set()).add(event)
        for cmd, events in sorted(cmds.items()):
            rows.append((name, p, cmd, "REVIEW", f"runs automatically on {len(events)} event(s) ({', '.join(sorted(events)[:4])}"
                         f"{'...' if len(events) > 4 else ''}): make sure you know what it does"))
    return rows or [(name, "-", "-", "NOT FOUND", "")]


# the flag each pattern stands for; pieces catch a flag put together from variables (F=--dangerously; claude ${F}-skip-permissions).
# ponytail: text matching; a split inside a piece, base64 or eval of a download is out of reach.
SKIP_FLAGS = ((re.compile(r"(?<![\w-])--dangerously-skip-permissions\b|(?<![\w-])-skip-permissions\b"), "--dangerously-skip-permissions"),  # not --allow-dangerously-…
              (re.compile(r"\bbypassPermissions\b"), "--permission-mode bypassPermissions"),
              (re.compile(r"bypass-approvals-and-sandbox\b"), "--dangerously-bypass-approvals-and-sandbox"))
RC_FILES = (".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".bash_aliases", ".profile", ".config/fish/config.fish")
RC_DROPINS = (".oh-my-zsh/custom/*.zsh", ".oh-my-zsh/custom/plugins/*/*.plugin.zsh", ".zshrc.d/*", ".bashrc.d/*",
              ".config/fish/conf.d/*.fish", ".config/fish/functions/*.fish")  # loaded by the shell itself; never completions
SOURCE_RE = re.compile(r"""(?:^|;|&&|\bthen|\bdo)\s*(?:source|\.)\s+["']?([^"'\s;|&)]+)""")
FOR_RE = re.compile(r"""\bfor\s+(\w+)\s+in\s+["']?([^"'\s;]+)["']?\s*;\s*do\s+(?:source|\.)\s+["']?\$\{?(\w+)\}?""")


def skip_flag(line):
    return next((flag for pat, flag in SKIP_FLAGS if pat.search(line)), None)


def shell_flag_rows(home=HOME, path=None, zdotdir=None):
    """Claude Code or Codex started without asking from places no settings file shows: shell startup files, the files they
    source and the shell's drop-in folders, and wrapper scripts on PATH."""
    path = os.environ.get("PATH", "") if path is None else path
    zdotdir = os.environ.get("ZDOTDIR", "") if zdotdir is None else zdotdir
    rows, seen = [], {os.path.realpath(__file__)}
    shown = lambda p: "~" + p[len(home):] if p.startswith(home + os.sep) else p
    note = "a shell alias or function starts the agent without asking: drop the flag, or keep it for a throwaway container"
    inside = lambda p: os.path.abspath(p).startswith(home.rstrip(os.sep) + os.sep)  # as written: home-manager links stay in

    def expand(target):
        target = re.sub(r"\$\{?HOME\}?", home, target)
        target = home + target[1:] if target.startswith("~/") else target
        if "$" in target or "`" in target:
            return []  # ponytail: no shell evaluation; other variables are skipped
        return sorted(glob.glob(target if os.path.isabs(target) else os.path.join(home, target)))

    def read(p, top, depth):
        real = os.path.realpath(p)
        if real in seen or not inside(p) or not os.path.isfile(p) or os.stat(p).st_size > 1_000_000:
            return
        seen.add(real)
        try:
            lines = open(p, errors="replace").read().splitlines()
        except OSError:
            return
        where = shown(p) if top is None else f"{shown(top)} → {shown(p)}"
        for n, line in enumerate(lines, 1):
            if line.lstrip().startswith("#"):
                continue
            if flag := skip_flag(line):
                rows.append(("AI agent: permissions", f"{where}, line {n}", flag, "REVIEW", note))
            if depth < 5:
                loops = {v: g for v, g, used in FOR_RE.findall(line) if v == used}
                for target in SOURCE_RE.findall(line):
                    var = re.fullmatch(r"\$\{?(\w+)\}?", target)
                    for q in expand(loops[var[1]] if var and var[1] in loops else target):
                        read(q, top or p, depth + 1)

    starts = [os.path.join(zdotdir, f) for f in (".zshenv", ".zprofile", ".zshrc")] if zdotdir else []
    for p in starts + [os.path.join(home, f) for f in RC_FILES] + [q for g in RC_DROPINS for q in sorted(glob.glob(os.path.join(home, g)))]:
        read(p, None, 0)
    if WINDOWS:
        return rows  # ponytail: .cmd/.ps1 wrappers aren't read
    dirs = [os.path.expanduser(d) for d in path.split(os.pathsep) if d] + [os.path.join(home, ".local", "bin"), os.path.join(home, "bin")]
    folders = {}
    for d in dirs:
        folders.setdefault(os.path.realpath(d), d)  # one visit per folder, in PATH order, shown as first written
    for d in folders.values():
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            p = os.path.join(d, name)
            real = os.path.realpath(p)
            try:
                if real in seen or not os.path.isfile(p) or os.stat(p).st_size > 64_000:
                    continue
                with open(p, "rb") as f:
                    if f.read(2) != b"#!":
                        continue
                    seen.add(real)
                    lines = (b"#!" + f.read()).decode("utf-8", "replace").splitlines()
            except OSError:
                continue
            for n, line in enumerate(lines, 1):  # a line counts only when it starts the agent, not when it merely names a mode
                if not line.lstrip().startswith("#") and re.search(r"\b(claude|codex)\b", line) and (flag := skip_flag(line)):
                    rows.append(("AI agent: permissions", f"{shown(p)}, line {n}", flag, "REVIEW",
                                 "a script on your PATH starts the agent without asking: drop the flag, or keep it for a throwaway container"))
    return rows


def check_iocs(home=HOME):
    """Traces a known malware campaign leaves on disk. Reports which file matched, never its contents."""
    rows = []
    for ioc in ADVISORIES.get("iocs", []):
        name, hits = ioc["name"], []
        at = lambda g: g.replace("~", home, 1).replace("{tmp}", tempfile.gettempdir())
        for g in ioc.get("files", []):
            hits += [(p, "persistence file") for p in glob.glob(at(g)) if re.search(ioc["file_regex"], p)]
        for g, needle in ioc.get("contains", []):
            for p in glob.glob(at(g)):
                try:
                    if needle in open(p, errors="replace").read(MAX_READ):
                        hits.append((p, f"{needle} entry"))
                except OSError:
                    pass
        if ioc.get("crontab") and ioc["crontab"] in run("crontab", "-l"):
            hits.append(("crontab", "@reboot entry"))
        for g in ioc.get("extensions", []):
            hits += [(p, "malicious extension version") for p in glob.glob(at(g))]
        rows += [(name, p, what, "AFFECTED", ioc["cleanup"]) for p, what in sorted(set(hits))]
        if not any(r[0] == name for r in rows):
            rows.append((name, "-", "-", "NOT FOUND", ""))
    return rows


def check_ssh_keys():
    rows = []
    for p in sorted(glob.glob(os.path.join(HOME, ".ssh", "*"))):
        if p.endswith(".pub") or not os.path.isfile(p) or os.path.getsize(p) > 64_000:
            continue
        try:
            head = open(p, errors="replace").read()
        except OSError:
            continue
        if "PRIVATE KEY-----" in head and not ssh_key_encrypted(head):
            rows.append(("AI agent: secrets in reach", p, "no passphrase", "REVIEW",
                         "anything running as you, including an agent following a prompt injection, can copy and use it"))
    return rows


# Keys left in project files: the first weakness on CERT-In's list in CIAD-2026-0049 (AI agents as attackers), and what an
# agent that reads the folder, a dependency, or a push to a public repo gets. Shapes with a provider's own prefix only, so a
# hit is rarely a placeholder; the value is never printed or stored, only the kind and the line.
# ponytail: no entropy guessing and no git history (gitleaks and trufflehog do those); Google "AIza" and Razorpay "rzp_live_"
# ids are left out because they are meant to be public. Add a shape here when a miss shows up.
SECRET_KINDS = [(label, re.compile(rx)) for label, rx in (
    ("private key", rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[^-]{0,20000}"),
    ("AWS access key", rb"\bAKIA[0-9A-Z]{16}\b"),
    ("GitHub token", rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"),
    ("Stripe live key", rb"\b[sr]k_live_[A-Za-z0-9]{20,}"),
    ("Slack token", rb"\bxox[baprs]-[A-Za-z0-9-]{20,}"),
    ("Anthropic API key", rb"\bsk-ant-[A-Za-z0-9_-]{40,}"),
    ("OpenAI API key", rb"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}"),
    ("npm token", rb"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PyPI token", rb"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"),
    ("SendGrid key", rb"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
    ("Supabase service_role key", rb"\beyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}"))]
SECRET_FILES = re.compile(r"(\.(py|jsx?|tsx?|mjs|cjs|rb|go|php|java|kt|swift|cs|sh|json|ya?ml|toml|ini|cfg|conf|properties|xml|tf|tfvars|txt|md|ipynb|"
                          r"sql|pem|key|html|vue|svelte|gradle|plist)|/Dockerfile|/\.npmrc|/\.pypirc|/\.netrc)$", re.I)
SECRET_HINT = re.compile(rb"-----BEGIN|AKIA|gh[pousr]_|github_pat_|_live_|xox[baprs]-|sk-|npm_|pypi-AgEI|SG\.|eyJ")  # one pass; most files stop here
# ponytail: test, docs and example folders are skipped because the keys there are nearly always made up (18 of 112 hits on
# one real machine); a real key parked in one is missed
NOT_SOURCE = re.compile(r"/(site-packages|vendor|dist|build|\.?venv|target|\.next|\.nuxt|coverage|\.terraform|Pods|fixtures|testdata|"
                        r"tests?|__tests__|spec|e2e|mocks?|__mocks__|docs?|examples?)(/|$)")


# fixed strings: git's regex engine took 10 s on some repos; the exact shapes are checked here afterwards
GIT_HINTS = ("-----BEGIN", "AKIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk_live_", "rk_live_", "xoxb-", "xoxa-", "xoxp-",
             "xoxr-", "xoxs-", "sk-", "npm_", "pypi-AgEI", "SG.", "eyJ")


def git_key_files(repo):
    """Tracked files in a git repo that hold a key-shaped string: what a push would publish. git grep reads the index far
    faster than opening every file here. None when git can't answer; the caller then reads the files itself.
    ponytail: a new file isn't seen until it is added (git grep --untracked took 25 s in one repo full of data files). Read-only; core.fsmonitor is forced off so a repo's own config can't make git run a program."""
    try:
        p = subprocess.run(["git", "-C", repo, "-c", "core.fsmonitor=false", "grep", "-I", "-l", "-z", "-F",
                            *[x for h in GIT_HINTS for x in ("-e", h)]],
                           capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode not in (0, 1):  # 1: nothing matched; anything else: not a usable repo (or one git refuses to open)
        return None
    return [os.path.join(repo, f) for f in p.stdout.decode("utf-8", "replace").split("\0") if f]


def secret_rows(path, data, note=None):
    """One row per kind of key in a file: what it is and the first line it is on, never the value."""
    rows = []
    msg = note or ("a key in a project file: an agent working here, a dependency or a push to a public repo gets it. "
                   "Rotate it, then load it from the environment or a secret manager")
    for label, rx in SECRET_KINDS if SECRET_HINT.search(data) else ():
        hits = [m for m in rx.finditer(data) if b"EXAMPLE" not in m[0].upper()]
        if label == "private key":
            hits = [m for m in hits if not ssh_key_encrypted(m[0].decode("ascii", "replace") + "-----")]
        if label.startswith("Supabase"):  # a JWT whose payload says role service_role: it skips row-level security
            def service(m):
                try:
                    return b"service_role" in base64.urlsafe_b64decode(m[1] + b"=" * (-len(m[1]) % 4))
                except ValueError:
                    return False
            hits = [m for m in hits if service(m)]
        if hits:
            line = data.count(b"\n", 0, hits[0].start()) + 1
            rows.append(("AI agent: secrets in reach", path, f"{label}, line {line}" + (f" and {len(hits) - 1} more" if len(hits) > 1 else ""),
                         "REVIEW", msg))
    return rows


HISTORY_FILES = (".zsh_history", ".bash_history", ".local/share/fish/fish_history", ".python_history", ".psql_history", ".mysql_history")


def check_shell_history(home=HOME):
    """Keys pasted into shell/REPL history files. Reports path, key kind and line number, never the value."""
    rows, note = [], ("a key in shell history: anything running as you, including an agent, can read it. "
                      "Rotate the key and clear that line from the history file")
    for rel in HISTORY_FILES:
        p = os.path.join(home, *rel.split("/"))
        if not os.path.isfile(p) or os.path.islink(p):
            continue
        try:
            with open(p, "rb") as fh:
                sz = os.fstat(fh.fileno()).st_size
                if sz > 10_000_000:
                    fh.seek(sz - 10_000_000)  # recent 10 MB only
                data = fh.read(10_000_000)
        except OSError:
            continue
        rows += secret_rows(p, data, note=note)
    return rows


DEPLOY_CRED_PATHS = (
    (".aws/credentials", "AWS static credentials",
     lambda d: bool(re.search(rb"(?mi)^\s*aws_secret_access_key\s*=\s*(?!EXAMPLE|YOUR_)\S{8,}", d)),
     "static AWS keys on disk: an agent or malicious skill can read them; move to AWS SSO (aws sso login) or short-lived credentials"),
    (".kube/config", "Kubernetes credentials",
     lambda d: bool(re.search(rb"(?mi)^\s*(client-key-data|token|password)\s*:\s*[\"']?[^\s\"']{10,}", d)),
     "static Kubernetes token or client key on disk: an agent can reach those clusters; prefer short-lived exec-plugin auth"),
    (".npmrc", "npm auth token",
     lambda d: bool(re.search(rb"(?m)^[^#\n]*:_authToken\s*=\s*(?!\$\{)\S+", d)),
     "static npm auth token on disk: an agent can publish or read private packages; use short-lived tokens or ${NPM_TOKEN}"),
    (".pypirc", "PyPI password/token",
     lambda d: bool(re.search(rb"(?mi)^\s*password\s*=\s*\S+", d)),
     "static PyPI token or password on disk: switch to PyPI Trusted Publishers (OIDC) where possible"),
    (".config/gh/hosts.yml", "GitHub CLI plaintext token",
     lambda d: bool(re.search(rb"(?mi)^\s*oauth_token\s*:\s*\S+", d)),
     "plaintext GitHub token in hosts.yml: run `gh auth login` so gh stores it in your system keyring instead"),
    (".netrc", "netrc password",
     lambda d: bool(re.search(rb"(?mi)\bpassword\s+\S+", d)),
     "plaintext credentials in ~/.netrc: an agent or curl call can use them without asking"),
)


def check_deploy_creds(home=HOME):
    """Long-lived static deploy credentials on disk in standard CLI config files. Reports path and kind only, never values."""
    rows = []
    for rel, label, check, note in DEPLOY_CRED_PATHS:
        p = os.path.join(home, *rel.split("/"))
        if not os.path.isfile(p) or os.path.getsize(p) > 2_000_000:
            continue
        try:
            data = open(p, "rb").read(2_000_000)
        except OSError:
            continue
        if check(data):
            rows.append(("AI agent: secrets in reach", p, label, "REVIEW", note))
    docker_cfg = os.path.join(home, ".docker", "config.json")
    if os.path.isfile(docker_cfg) and os.path.getsize(docker_cfg) < 2_000_000:
        try:
            auths = json.load(open(docker_cfg)).get("auths") or {}
            if isinstance(auths, dict) and any(isinstance(v, dict) and str(v.get("auth") or "").strip() for v in auths.values()):
                rows.append(("AI agent: secrets in reach", docker_cfg, "Docker registry auth", "REVIEW",
                             "plaintext Docker registry credentials in config.json: configure a credential helper (credsStore) instead"))
        except (OSError, ValueError, AttributeError):
            pass
    return rows


def env_rows(d, dirs, files, home=HOME):
    """A folder an agent works in (it has CLAUDE.md, AGENTS.md, .claude/ ...) that also holds a .env."""
    envs = sorted(f for f in files if f == ".env" or (f.startswith(".env.") and not f.endswith((".example", ".sample", ".template"))))
    if not envs or not (AGENT_MARKERS & set(files) or AGENT_DIRS & set(dirs)):
        return []
    deny = []
    for sp in (os.path.join(d, ".claude", "settings.json"), os.path.join(d, ".claude", "settings.local.json"),
               os.path.join(home, ".claude", "settings.json")):
        try:
            deny += json.load(open(sp)).get("permissions", {}).get("deny", [])
        except (OSError, ValueError, AttributeError):
            pass
    if any(".env" in str(x) for x in deny):
        return []
    return [("AI agent: secrets in reach", os.path.join(d, e), ".env", "REVIEW",
             "an agent works in this folder and can read it") for e in envs]


def mcp_rows(path, data):
    rows = []
    for server in sorted(set(re.findall(rb"@modelcontextprotocol/(server-[a-z0-9-]+)", data))):
        server = server.decode()
        if server in MCP["rce"]:
            rows.append((MCP["name"], path, server, "AFFECTED",
                         "remote code execution through prompt injection, and no fix is coming: remove it"))
        elif server in MCP["deprecated"]:
            rows.append((MCP["name"], path, server, "REVIEW", "archived, gets no security fixes: switch to the vendor's own server"))
    return rows


def check_mcp(rows):
    """Configs outside the walked folders (~/Library is skipped, and some names are too generic to match)."""
    out = []
    for p in sorted({os.path.realpath(os.path.expanduser(c)) for c in MCP["configs"]}):
        if os.path.isfile(p) and os.path.getsize(p) < MAX_READ and not any(r[1] == p for r in rows):
            try:
                out += agent_config_rows(p, open(p, "rb").read())
            except OSError:
                pass
    out += check_ssh_keys() + check_shell_history() + check_deploy_creds() + shell_flag_rows()
    for name in (MCP["name"], "AI agent: unpinned MCP servers", "AI agent: permissions", "AI agent: secrets in reach"):
        if not any(r[0] == name for r in rows + out):
            out.append((name, "-", "-", "NOT FOUND", ""))
    return out


# --- Linux server packages (apt / dnf) ----------------------------------------------------------
# Distros backport fixes without changing the upstream version (a patched Ubuntu nginx still says
# 1.24.0), so these compare the installed package against the distro's own fixed build, using
# dpkg/rpm themselves to order versions. Builds from vendor repos (nginx.org, PGDG, MongoDB, Docker)
# carry a different upstream version and fall back to the upstream fixed versions.

DISTRO = ADVISORIES.get("distro", [])


def os_release(text):
    """'ubuntu:24.04', 'debian:12', 'el:9' (RHEL, Alma, Rocky, CentOS Stream, Oracle) or None."""
    d = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', text, re.M))
    os_id, like, v = d.get("ID", ""), d.get("ID_LIKE", "").split(), d.get("VERSION_ID", "")
    if os_id == "ubuntu":
        return f"ubuntu:{v}"
    if os_id == "debian" and v:
        return f"debian:{v.split('.')[0]}"
    if os_id != "fedora" and {"rhel", "centos", "ol"} & {os_id, *like} and v:  # Oracle Linux says ID_LIKE="fedora"
        return f"el:{v.split('.')[0]}"
    return None


def upstream(v):
    """'1:9.6p1-3ubuntu13.5' -> '9.6p1': drop the epoch and the distro revision."""
    v = re.sub(r"^\d+:", "", v)
    return v.rsplit("-", 1)[0] if "-" in v else v


def nums(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def verrevcmp(a, b):
    """dpkg's own comparison of one version part: ~ sorts first, letters before other symbols, digit runs as numbers."""
    def order(c):
        return 0 if c.isdigit() else ord(c) if c.isalpha() else -1 if c == "~" else ord(c) + 256
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac, bc = order(a[i]) if i < len(a) else 0, order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i, j = i + 1, j + 1
        m, n = re.match(r"\d*", a[i:])[0], re.match(r"\d*", b[j:])[0]
        if int(m or 0) != int(n or 0):
            return int(m or 0) - int(n or 0)
        i, j = i + len(m), j + len(n)
    return 0


def deb_lt(a, b):
    """True if Debian version a sorts before b, as dpkg --compare-versions a lt b."""
    def split(v):
        e, _, rest = v.partition(":") if ":" in v else ("0", "", v)
        u, _, r = rest.rpartition("-") if "-" in rest else (rest, "", "")
        return int(e or 0), u, r
    (ea, ua, ra), (eb, ub, rb) = split(a), split(b)
    return ea < eb if ea != eb else (verrevcmp(ua, ub) or verrevcmp(ra, rb)) < 0


def rpmvercmp(a, b):
    """rpm's own comparison of one version part: alphanumeric runs, digits beat letters, ~ sorts first, ^ after."""
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not (a[i].isascii() and a[i].isalnum()) and a[i] not in "~^":
            i += 1
        while j < len(b) and not (b[j].isascii() and b[j].isalnum()) and b[j] not in "~^":
            j += 1
        ca, cb = a[i:i + 1], b[j:j + 1]
        if ca == "~" or cb == "~":
            if ca != cb:
                return -1 if ca == "~" else 1
            i, j = i + 1, j + 1
            continue
        if ca == "^" or cb == "^":
            if not ca:
                return -1
            if not cb:
                return 1
            if ca != cb:
                return 1 if cb == "^" else -1
            i, j = i + 1, j + 1
            continue
        if not ca or not cb:
            break
        pat = r"[0-9]+" if ca.isdigit() else r"[A-Za-z]+"
        m, n = re.match(pat, a[i:]), re.match(pat, b[j:])
        if not n:
            return 1 if ca.isdigit() else -1  # a number beats letters
        m, n = m[0], n[0]
        if ca.isdigit():
            if int(m) != int(n):
                return 1 if int(m) > int(n) else -1
        elif m != n:
            return 1 if m > n else -1
        i, j = i + len(m), j + len(n)
    return 0 if i >= len(a) and j >= len(b) else -1 if i >= len(a) else 1


def rpm_lt(a, b):
    """EVR comparison as rpm does it: epoch, then version, then release."""
    def evr(s):
        e, _, vr = s.rpartition(":") if ":" in s else ("0", "", s)
        v, _, r = vr.partition("-")
        return int(e or 0), v, r
    (ea, va, ra), (eb, vb, rb) = evr(a), evr(b)
    return ea < eb if ea != eb else (rpmvercmp(va, vb) or rpmvercmp(ra, rb)) < 0


def installed(fam, names):
    """[(package, version, source package)] for the installed ones."""
    if not names:
        return []  # dpkg-query/rpm with no names list every package
    if fam == "brew":  # "mongodb-community 7.0.12 8.3.7": old kegs stay until brew cleanup; the newest is the one that runs
        try:  # stdout only: names that aren't installed print errors and exit 1, the rest are still listed
            out = subprocess.run(["brew", "list", "--versions", "--formula", *names], capture_output=True, text=True, timeout=60).stdout
        except (OSError, subprocess.TimeoutExpired):
            return []
        return [(p, max(vs, key=nums), p) for p, *vs in (l.split() for l in out.splitlines()) if vs]
    if fam == "deb":
        out = run("dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\n", *names)
        rows = [l.split("\t") for l in out.splitlines()]
        return [tuple(r[1:]) for r in rows if len(r) == 4 and r[0].startswith("ii")]
    out = run("rpm", "-q", "--qf", "%{NAME}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\t%{NAME}\n", *names)
    return [tuple(l.split("\t")) for l in out.splitlines() if l.count("\t") == 2]


def running_kernel(fam):
    """(package, version, source) of the kernel actually booted: a fixed one only counts after a reboot."""
    rel = platform.release()
    if fam == "deb":
        owner = run("dpkg-query", "-S", f"/boot/vmlinuz-{rel}").split(": ")[0].split(":")[0].strip()
        found = installed("deb", [owner]) if owner and " " not in owner else []
        # linux-signed-hwe-6.8 / linux-signed-amd64 ship the image; the advisory names linux-hwe-6.8 / linux
        return [(p, v, re.sub(r"-signed(-(amd64|arm64|i386))?", "", s)) for p, v, s in found]
    out = run("rpm", "-qf", "--qf", "%{NAME}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\t%{NAME}\n", f"/lib/modules/{rel}/vmlinuz")
    return [tuple(l.split("\t")) for l in out.splitlines() if l.count("\t") == 2]


def distro_status(adv, release, version, source, lt):
    """Status for one installed package. adv["fixed"][release] is the first fixed build, a
    {source package: build} map (kernel flavours), "not-affected" or "unfixed"; release "*" covers every release
    and Homebrew (e.g. a vendor fix nobody ships yet)."""
    fixed = adv.get("fixed", {}).get(release) or adv.get("fixed", {}).get("*")
    if isinstance(fixed, dict):
        fixed = fixed.get(source) or fixed.get("*")
    proposed = isinstance(fixed, str) and fixed.startswith("proposed:")  # fix only in Ubuntu's testing pocket so far
    fixed = fixed[len("proposed:"):] if proposed else fixed
    ups = [nums(f) for f in adv.get("upstream_fixed", [])]
    after = (", " + adv["after_fix"]) if adv.get("after_fix") else ""
    extra = adv.get("release_notes", {}).get((release or "").split(":")[0])  # e.g. an AlmaLinux-only remark
    after += f" ({extra})" if extra else ""
    if fixed == "not-affected":
        return "OK", f"{release} isn't affected"
    if fixed and fixed != "unfixed" and (not ups or upstream(version) == upstream(fixed)):
        if not lt(version, fixed):
            return "OK", ""
        if proposed:
            return "AFFECTED", f"fixed in {fixed}, so far only in {release}'s -proposed pocket: install it from there or wait for -updates{after}"
        return "AFFECTED", f"update to {fixed}+{after}"
    unfixed = (adv.get("status", "AFFECTED"), f"no fixed {release or 'upstream'} package yet: {adv.get('mitigation', 'watch for the update')}")
    if ups:  # vendor build, or the distro moved to a new upstream release
        status, note = by_branch(nums(upstream(version)), ups, adv.get("branch_width", 2))
        if status == "AFFECTED" and fixed == "unfixed":
            return unfixed
        return status, (note + after if status == "AFFECTED" else note)
    if fixed == "unfixed":
        return unfixed
    return "UNKNOWN", f"no fixed version known for {release or 'this distro'}"


def check_distro(os_text=None, offline=True):
    rows = check_distro_fam("brew", None) if shutil.which("brew") else []  # macOS, or Linuxbrew next to apt/dnf
    if os_text is None:
        try:
            os_text = open("/etc/os-release").read()
        except OSError:
            return rows  # not Linux: Homebrew is the only package manager to ask
    fam = "deb" if shutil.which("dpkg-query") else "rpm" if shutil.which("rpm") else None
    if not fam:
        return rows + [("Server packages", "-", "-", "UNKNOWN", "only apt (Ubuntu/Debian) and dnf (RHEL family) systems are checked")]
    return rows + merge_vendor(check_distro_fam(fam, os_release(os_text)), check_vendor(os_text, offline))


def merge_vendor(hand, vendor):
    """A vendor row for packages a hand-picked AFFECTED row already names goes into that row's note: one row to fix."""
    hand = list(hand)
    for v in vendor:
        bins, pm = set(VENDOR_FIXES.get(v[0], ())), str(v[1]).rsplit(" (", 1)[-1]
        i = next((i for i, h in enumerate(hand) if h[3] == "AFFECTED" and str(h[1]).endswith(f"({pm}")
                  and bins & set(str(h[1]).rsplit(" (", 1)[0].split())), None)
        if i is None:
            hand.append(v)
        else:
            hand[i] = hand[i][:4] + (f"{hand[i][4]}; {v[0]} also pending: {v[4]}",)
    return hand


def check_distro_fam(fam, release):
    """One row per advisory for packages from apt (deb), dnf (rpm) or Homebrew (brew; upstream versions, no release)."""
    lt = deb_lt if fam == "deb" else rpm_lt
    rows = []
    for adv in DISTRO:
        if not adv.get("kernel") and not adv.get(f"{fam}_packages"):
            continue  # e.g. mod_http2 is its own package only on RHEL; apache2 covers it on Debian
        if adv.get("kernel") and fam == "brew":
            continue
        found = running_kernel(fam) if adv.get("kernel") else installed(fam, adv.get(f"{fam}_packages", []))
        if not found:
            rows += [] if fam == "brew" else [(adv["name"], "-", "-", "NOT FOUND", "")]  # not on a Mac, nor twice on Linux
            continue
        # one row per advisory: nginx + nginx-core or mariadb-server + -core are one thing to fix
        checked = [(pkg, version, *distro_status(adv, release, version, source, lt)) for pkg, version, source in found]
        worst = min(checked, key=lambda c: STATUSES.index(c[2]))
        pkgs = " ".join(sorted({c[0] for c in checked}))
        rows.append((adv["name"], f"{pkgs} ({ {'deb': 'apt', 'rpm': 'dnf'}.get(fam, fam)})", worst[1], worst[2], worst[3]))
    return rows


# --- Vendor security data: every installed package, not only the hand-picked list ---------------
# The machine lists what it has, then matches it against the vendor's own notices, downloaded and
# kept here. Only the vendor's public file is fetched; the package list never leaves the machine.
# os-release ID -> (label, OVAL file, which os-release field goes in it)
VENDOR_OVAL = {
    "ubuntu": ("Ubuntu", "https://security-metadata.canonical.com/oval/com.ubuntu.{}.usn.oval.xml.bz2", "VERSION_CODENAME"),
    "rhel": ("RHEL", "https://security.access.redhat.com/data/oval/v2/RHEL{0}/rhel-{0}.oval.xml.bz2", "VERSION_ID"),
    "almalinux": ("AlmaLinux", "https://security.almalinux.org/oval/org.almalinux.alsa-{}.xml.bz2", "VERSION_ID"),
    # Rocky's own OVAL stopped being updated in 2024; Rocky rebuilds RHEL with identical package versions, so Red Hat's fits
    "rocky": ("Rocky Linux", "https://security.access.redhat.com/data/oval/v2/RHEL{0}/rhel-{0}.oval.xml.bz2", "VERSION_ID"),
    "ol": ("Oracle Linux", "https://linux.oracle.com/security/oval/com.oracle.elsa-ol{}.xml.bz2", "VERSION_ID"),
    # one definition per fixed CVE, tested on the source package; Debian rates no severity, so KEV alone makes AFFECTED
    "debian": ("Debian", "https://www.debian.org/security/oval/oval-definitions-{}.xml.bz2", "VERSION_CODENAME"),
}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
VENDOR_FIXES = {}  # row item -> {binary package: first fixed version}, for --fix
VENDOR_CVES = {}  # row item -> the CVEs its pending vendor fixes close, for --cve


def cache_dir():
    return "/var/cache/amiaffected" if is_root() else os.path.join(HOME, ".cache", "amiaffected")


def cached(url, name, offline, max_age=6 * 3600):
    """Path of a local copy of url, refreshed when older than max_age; the old copy if the download fails."""
    path = os.path.join(cache_dir(), name)
    fresh = os.path.exists(path) and time.time() - os.path.getmtime(path) < max_age
    if not fresh and not offline:
        try:
            data = fetch(url)
            os.makedirs(cache_dir(), mode=0o755, exist_ok=True)
            with open(path + ".tmp", "wb") as fh:
                fh.write(data)
            os.replace(path + ".tmp", path)
        except OSError:
            pass
    return path if os.path.exists(path) else None


NOTICES_OLD, RELEASE_OLD = 3, 14  # days: notices are fetched again after 6 hours; a release comes out most days


def age_days(path):
    return int((time.time() - os.path.getmtime(path)) // 86400)


def release_age_rows(d=None, today=None):
    """One REVIEW row when this copy's advisory data is old: what was disclosed since isn't known to it, so a clean table isn't one."""
    try:
        rel = release_of(os.path.join(d or HERE, "advisories.json"))["released"]
        days = ((today or datetime.date.today()) - datetime.date.fromisoformat(rel[:10])).days
    except (KeyError, ValueError, TypeError):
        return []
    return [("Advisory data", os.path.join(d or HERE, "advisories.json"), f"released {rel[:10]}, {days} days ago", "REVIEW",
             "this copy doesn't know what was disclosed since then, so a clean result may not be one: run --update, or fetch the current release from amiaffected.now")] if days > RELEASE_OLD else []


def oval_notices(path, inst, lt):
    """[(title, severity, [cve], {installed package: first fixed version})] for the notices in a vendor OVAL file
    (Canonical, Debian, Red Hat, Alma, Rocky, Oracle) whose conditions hold on this machine. inst is {name: (version, source,
    arch)}. Version, release, arch and existence tests are judged; signature and release-file tests pass; anything
    else (kernel uname with a state, module streams) is unknown, and unknown stays unknown even under negate, so a
    condition it can't judge can miss a notice, never invent one. extend_definition (the OS check) and Debian's
    release-file and state-less uname tests pass."""
    tests, objs, states, names, defs = {}, {}, {}, {}, []

    def tree(c):
        kids = []
        for k in c:
            t = k.tag.rsplit("}", 1)[-1]
            if t == "criteria":
                kids.append(tree(k))
            elif t == "criterion":
                kids.append(("T", k.get("test_ref"), k.get("negate") == "true"))
            elif t == "extend_definition":  # "Ubuntu 24.04 is installed": known from /etc/os-release
                kids.append(("D", None, k.get("negate") == "true"))
        return (c.get("operator", "AND"), kids, c.get("negate") == "true")

    for _, el in ET.iterparse(bz2.open(path)):
        tag, i = el.tag.rsplit("}", 1)[-1], el.get("id")
        if tag.endswith("_test"):
            o, st = el.find("{*}object"), el.find("{*}state")
            tests[i] = (tag, el.get("check", "at least one"), o.get("object_ref") if o is not None else None,
                        st.get("state_ref") if st is not None else None)
        elif tag == "textfilecontent54_object":
            objs[i] = ("file", el.findtext("{*}filename"))
        elif tag in ("dpkginfo_object", "rpminfo_object"):
            n = el.find("{*}name")
            objs[i] = ("var", n.get("var_ref")) if n is not None and n.get("var_ref") else ("name", n.text if n is not None else None)
        elif tag in ("dpkginfo_state", "rpminfo_state"):
            states[i] = {k.tag.rsplit("}", 1)[-1]: (k.get("operation", "equals"), k.text or "") for k in el}
        elif tag == "constant_variable":
            names[i] = [v.text for v in el.findall("{*}value")]
        elif tag == "definition" and el.get("class") in ("patch", "vulnerability"):
            sev, c = el.find(".//{*}severity"), el.find("{*}criteria")
            defs.append((" ".join(el.find(".//{*}title").text.split()), (sev.text or "") if sev is not None else "",
                         sorted({x.text for x in el.findall(".//{*}cve")} |
                                {r.get("ref_id") for r in el.findall(".//{*}reference") if r.get("source") == "CVE"}),
                         tree(c) if c is not None else ("AND", [], False)))
        else:
            continue
        el.clear()

    def field_ok(b, field, op, want):
        v = inst[b][0]
        part = {"evr": v, "version": re.sub(r"^\d+:", "", v).rsplit("-", 1)[0], "release": v.rsplit("-", 1)[-1],
                "arch": inst[b][2]}.get(field)
        if field == "signature_keyid":
            return True  # ponytail: trusts that installed packages came from the vendor's signed repos
        if part is None:
            return False
        if op == "less than" and field == "evr":
            return lt(v, want)
        if op == "pattern match":
            return re.search(want, part) is not None
        return op == "equals" and part == want

    def test(ref):
        kind, check, o, s = tests.get(ref, ("?", "", None, None))
        if kind == "rpmverifyfile_test":  # "<distro> is installed" (or, with none satisfy, isn't)
            return check != "none satisfy", {}
        if kind == "textfilecontent54_test" and objs.get(o) == ("file", "debian_version"):
            return True, {}  # "Debian 12 is installed": known from /etc/os-release
        if kind == "uname_test" and s is None:
            return True, {}  # Debian's "architecture is all": uname exists; kernel tests carry a state and stay unmet
        if kind not in ("dpkginfo_test", "rpminfo_test") or o not in objs:
            return None, {}  # can't judge it: unknown, which stays unknown under negate

        how, v = objs[o]
        here = [b for b in (names.get(v, []) if how == "var" else [v]) if b in inst]
        if s is None:
            return bool(here), {}
        if s not in states or any(f != "signature_keyid" and f not in ("evr", "version", "release", "arch")
                                  or op not in ("equals", "pattern match") and (f, op) != ("evr", "less than")
                                  for f, (op, _) in states[s].items()):
            return None, {}
        ok = [b for b in here if all(field_ok(b, f, op, want) for f, (op, want) in states[s].items())]
        hit = {"at least one": bool(ok), "all": bool(here) and len(ok) == len(here), "none satisfy": not ok}.get(check, False)
        fixed = states[s].get("evr", ("", ""))
        return hit, ({b: fixed[1] for b in ok} if hit and fixed[0] == "less than" else {})

    def judge(node):
        op, kids, neg = node if len(node) == 3 and isinstance(node[1], list) else (None, None, None)
        if op is None:
            kind, ref, neg = node
            hit, fixed = (True, {}) if kind == "D" else test(ref)
        else:  # three-valued: None (unknown) never becomes True, not even through negate
            results = [judge(k) for k in kids]
            hits = [h for h, _ in results]
            if op == "AND":
                hit = False if False in hits else None if None in hits else True
            else:
                hit = True if True in hits else None if None in hits else False
            fixed = {b: f for h, fx in results if h is True for b, f in fx.items()}
        if neg and hit is not None:
            return not hit, {}
        return hit, fixed if hit is True else {}

    out = []
    for title, sev, cves, crit in defs:
        hit, fixed = judge(crit)
        if hit is True and fixed:
            out.append((title, sev, cves, fixed))
    return out


def dpkg_installed(source_version=False):
    """{binary: (version, source package, arch)} for every installed deb; with source_version, the source's version."""
    out = run("dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${Architecture}\t${source:Version}\n")
    return {r[1]: (r[5] if source_version else r[2], r[3] or r[1], r[4])
            for r in (l.split("\t") for l in out.splitlines()) if len(r) == 6 and r[0].startswith("ii")}


def rpm_installed():
    """{name: (epoch:version-release, source package, arch)}; with several installed (kernels, multilib) the newest counts."""
    out = run("rpm", "-qa", "--qf", "%{NAME}\t%|EPOCH?{%{EPOCH}}:{0}|:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{ARCH}\n")
    inst = {}
    for r in (l.split("\t") for l in out.splitlines()):
        if len(r) == 4 and r[0] != "gpg-pubkey" and (r[0] not in inst or rpm_lt(inst[r[0]][0], r[1])):
            inst[r[0]] = (r[1], r[2].rsplit("-", 2)[0] if r[2].endswith(".rpm") else r[0], r[3])
    return inst


def kev_ids(offline):
    """CVE ids on CISA's exploited list, or None if it can't be had."""
    path = cached(KEV_URL, "kev.json", offline)
    try:
        return {v["cveID"] for v in json.load(open(path))["vulnerabilities"]} if path else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


SEVERITY = {"critical": 0, "high": 1, "important": 1, "medium": 2, "moderate": 2, "low": 3}
SEVERITY_WORD = ("critical", "high", "medium", "low")


def vendor_rows(label, pm, notices, inst, kev, lt):
    """One row per source package with pending security fixes: AFFECTED if exploited (KEV), Critical/High/Important."""
    by_src = {}
    for title, sev, cves, fixed in notices:
        for b, f in fixed.items():
            if b in inst and lt(inst[b][0], f):
                g = by_src.setdefault(inst[b][1], {"bins": {}, "ids": set(), "sev": 4, "kev": set(), "cves": set()})
                g["cves"] |= set(cves)
                g["bins"][b] = f if b not in g["bins"] or lt(g["bins"][b], f) else g["bins"][b]
                g["ids"].add(re.split(r"\s*(?:--|:)\s|\s", title)[0])  # USN-1-1 -- x, RHSA-2024:1: x, CVE-2024-1 glibc
                g["sev"] = min(g["sev"], SEVERITY.get(sev.strip().lower(), 4))
                g["kev"] |= {c for c in cves if c in kev}
    rows = []
    for src, g in sorted(by_src.items(), key=lambda s: (not s[1]["kev"], s[1]["sev"], s[0])):
        item = f"{label}: {src}"
        VENDOR_FIXES[item] = g["bins"]
        VENDOR_CVES[item] = g["cves"]
        b0, ids = sorted(g["bins"])[0], sorted(g["ids"])
        note = f"update to {re.sub(r'^0:', '', g['bins'][b0])}+ ({', '.join(ids[:3])}{f' and {len(ids) - 3} more' if len(ids) > 3 else ''}"
        note += f"; exploited: {', '.join(sorted(g['kev']))} in CISA KEV)" if g["kev"] else (f"; {SEVERITY_WORD[g['sev']]} severity)" if g["sev"] < 4 else "; severity not rated)")
        status = "AFFECTED" if g["kev"] or g["sev"] <= 1 else "REVIEW"
        rows.append((item, f"{' '.join(sorted(g['bins']))} ({pm})", inst[b0][0], status, note))
    return rows


def check_vendor(os_text, offline):
    """Every installed package against the distro vendor's own security notices."""
    d = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', os_text, re.M))
    if d.get("ID") == "centos":  # Stream builds sort below RHEL's fixed ones even when they carry the fix
        return [("CentOS security notices", "-", "-", "UNKNOWN",
                 "CentOS publishes no security notices of its own, so only the hand-picked checks above apply")]
    if d.get("ID") not in VENDOR_OVAL:
        return []
    label, url, field = VENDOR_OVAL[d["ID"]]
    deb = d["ID"] in ("ubuntu", "debian")
    key = d.get(field, "") if deb else d.get(field, "").split(".")[0]
    if not key or not shutil.which("dpkg-query" if deb else "rpm"):
        return []
    path = cached(url.format(key), f"{d['ID']}-{key}.oval.xml.bz2", offline)
    if not path:
        return [(f"{label} security notices", "-", "-", "UNKNOWN",
                 f"couldn't download {label}'s notices (run without --no-update-check, or check the connection)")]
    inst, lt = (dpkg_installed(d["ID"] == "debian"), deb_lt) if deb else (rpm_installed(), rpm_lt)
    try:
        if d["ID"] == "debian":  # tested on source packages: match by source, then name its installed binaries
            notices = [(t, sev, c, {b: fx[x[1]] for b, x in inst.items() if x[1] in fx})
                       for t, sev, c, fx in oval_notices(path, {x[1]: x for x in inst.values()}, lt)]
        else:
            notices = oval_notices(path, inst, lt)
    except (OSError, EOFError, ET.ParseError) as e:
        return [(f"{label} security notices", path, "-", "UNKNOWN", f"couldn't read {label}'s notices: {e}")]
    kev = kev_ids(offline)
    rows = vendor_rows(label, "apt" if deb else "dnf", notices, inst, kev or set(), lt)
    if age_days(path) > NOTICES_OLD:  # the download failed, or --no-update-check: the old copy was used
        rows.append((f"{label} security notices", path, f"{age_days(path)} days old", "REVIEW", f"{label}'s notices couldn't be refreshed, so fixes "
                     "published since aren't counted: run without --no-update-check, or check the connection"))
    if kev is None:
        rows.append(("CISA exploited list", "-", "-", "UNKNOWN", "couldn't load CISA's KEV list, so exploited CVEs "
                     "aren't ranked first or marked AFFECTED (run without --no-update-check, or check the connection)"))
    return rows


# --- CA bundles ---------------------------------------------------------------------------------

PEM = re.compile(rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)
BUNDLE_FILES = {"cacert.pem", "cert.pem", "ca-bundle.crt", "ca-certificates.crt", "tls-ca-bundle.pem", "cacerts"}

# Stores outside the walked folders. Linux system trust lands in the extracted bundles, after blocklists apply.
STORES = [
    # OpenSSL, curl and whatever links them
    "/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/opt/homebrew/etc/ca-certificates/cert.pem",
    "/opt/homebrew/etc/openssl*/cert.pem", "/usr/local/etc/openssl*/cert.pem", "/usr/local/etc/ca-certificates/cert.pem",
    # Java
    "/Library/Java/JavaVirtualMachines/*/Contents/Home/lib/security/cacerts",
    "/Library/Java/JavaVirtualMachines/*/Contents/Home/jre/lib/security/cacerts",
    "/usr/lib/jvm/*/lib/security/cacerts", "/etc/ssl/certs/java/cacerts", "/etc/pki/ca-trust/extracted/java/cacerts",
    "C:/Program Files/Java/*/lib/security/cacerts",
    # NSS built-in roots (Firefox, Thunderbird)
    "/Applications/Firefox*.app/Contents/MacOS/libnssckbi.dylib", "/Applications/Thunderbird.app/Contents/MacOS/libnssckbi.dylib",
    "/usr/lib/firefox*/libnssckbi.so", "/usr/lib/thunderbird/libnssckbi.so", "C:/Program Files/Mozilla Firefox/nssckbi.dll",
]


def pem(der):
    return ("-----BEGIN CERTIFICATE-----\n" + "\n".join(textwrap.wrap(base64.b64encode(der).decode(), 64))
            + "\n-----END CERTIFICATE-----\n").encode()


def roots_in(data):
    """Listed roots in a PEM bundle or a binary store (JKS/PKCS12 cacerts, libnssckbi), matched by certificate bytes."""
    if b"-----BEGIN CERTIFICATE-----" in data:
        blocks = {b"".join(m.split()) for m in PEM.findall(data)}
        return [n for n, der in ROOTS.items() if base64.b64encode(der) in blocks]
    return [n for n, der in ROOTS.items() if der in data]


def chain_accepts(bundle):
    """Cracked intermediates `openssl verify` accepts against a PEM bundle, or None if it can't run.
    OpenSSL doesn't check revocation by default, so a bundle trusting the root accepts them."""
    if not OPENSSL or b"-----BEGIN CERTIFICATE-----" not in bundle:
        return None
    with tempfile.TemporaryDirectory() as d:
        open(f"{d}/bundle.pem", "wb").write(bundle)
        accepted = []
        for name, der in INTERMEDIATES.items():
            open(f"{d}/i.pem", "wb").write(pem(der))
            if run(OPENSSL, "verify", "-CAfile", f"{d}/bundle.pem", f"{d}/i.pem").strip().endswith(": OK"):
                accepted.append(name)
        return accepted


BREW_BUNDLE = "/opt/homebrew/etc/ca-certificates/cert.pem"


def old_brew_bundle(path, new=None):
    """An Apple-silicon Mac that still has the Intel Homebrew in /usr/local: its OpenSSL bundles date from that install,
    and `brew upgrade` (the /opt/homebrew one) never touches them."""
    return path.startswith("/usr/local/etc/openssl") and os.path.exists(new or BREW_BUNDLE)


def fix_hint(path):
    p = path.lower()
    if old_brew_bundle(path):
        return (f"left by an older Homebrew in /usr/local, which brew upgrade doesn't reach: cp {BREW_BUNDLE} {shlex.quote(path)} "
                "(or remove that old OpenSSL with /usr/local/bin/brew uninstall)")
    if p.startswith("/usr/lib/python3/dist-packages/"):  # Debian/Ubuntu: apt owns these, pip refuses (PEP 668)
        return f"apt owns it (python3-{p.split('dist-packages/')[1].split('/')[0]}): sudo apt upgrade once the distro drops the root"
    if "/certifi/" in p:  # not "ca-certificates"
        return "pip install -U certifi once a release drops it"
    if "site-packages" in p:  # e.g. botocore ships its own bundle
        return f"upgrade the {p.split('site-packages/')[1].split('/')[0]} Python package once it drops the root"
    if "cacerts" in p:
        return "update the JDK, or keytool -delete the alias"
    return "update ca-certificates once it drops the root, or blocklist it (Red Hat KB 7149312)"


def store_status(path, names, accepted):
    """Status for one trust store. accepted: chain_accepts() result (None = couldn't test)."""
    if not names:
        return "OK", ""
    hint = fix_hint(path)
    if accepted:
        return "AFFECTED", f"openssl verify accepts the cracked {', '.join(accepted)}: {hint}"
    if "nssckbi" in path.lower():
        return "REVIEW", "Firefox also blocks the intermediates via OneCRL, keep it updated"
    if accepted is None and AAA in names:
        return "AFFECTED", f"trusts {AAA}, which cross-signed the cracked intermediates: {hint}"
    return "REVIEW", f"has a root Red Hat lists, but no cracked chain verified through it: {hint}"


def bundle_summary(bundles):
    """Every venv has its own certifi, so one row per status and fix instead of one per bundle."""
    groups = {}
    for path, names, accepted in bundles:
        status, _ = store_status(path, names, accepted)
        groups.setdefault((status, fix_hint(path)), []).append((path, names, accepted))
    rows = []
    for (status, hint), items in groups.items():
        names = sorted({n for _, ns, _ in items for n in ns})
        proven = sum(bool(a) for _, _, a in items)
        note = (f"openssl verify accepts the cracked chain in {proven} of them: " if proven else "") + hint
        rows.append(("eMudhra CA", f"{len(items)} app CA bundles, e.g. {items[0][0]}", ", ".join(names), status, note))
    return rows


# --- File checks, shared by the folder walk and Docker layers -----------------------------------

LOCKFILE = re.compile(r"(requirements.*\.txt|pyproject\.toml|uv\.lock|poetry\.lock|Pipfile\.lock"
                      r"|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock|Cargo\.lock|go\.sum|Gemfile\.lock)$")
FOUND_LOCKFILES = set()  # ponytail: filled by the file walk, read again only with --osv
FOUND_DIST_INFO = set()  # (site-packages folder, name, version) of installed Python packages
SKIP = {"node_modules", ".git", ".Trash"}
ARCHIVES = (".jar", ".war", ".ear")
JAR_CACHE = re.compile(r"/\.m2/repository/|/\.gradle/caches/")  # one artifact per jar, named by version: no need to open it
MAX_READ = 50_000_000  # cap per-file reads (disk and tar members) so an untrusted file can't exhaust memory


def pkg_bad(pkg, v):
    ranges = pkg.get("bad_ranges", [pkg["bad_range"]] if "bad_range" in pkg else [])  # inclusive [lo, hi] pairs
    return v in pkg.get("bad", ()) or any(nums(lo) <= nums(v) <= nums(hi) for lo, hi in ranges)


def npm_versions(pat, data):
    """Resolved versions of one npm package in package-lock / pnpm-lock / yarn.lock / bun.lock.
    ponytail: format-shaped regexes, not parsers; they skip the ^ranges in package.json-style specs."""
    return set(re.findall(rb"node_modules/" + pat + rb'"\s*:\s*\{[^}]*?"version"\s*:\s*"([\d.]+)"', data)
               # a quote or space before the name, or before an old pnpm key's "/": never "@scope/" (@tailwindcss/vite isn't vite)
               + re.findall(rb"(?:(?<=['\"\s])|(?<=['\"\s]/))" + pat + rb"@(\d+\.\d+\.\d+)", data)
               + re.findall(rb"\n\"?" + pat + rb"@[^\n]*:\n\s+version:? \"?(\d+\.\d+\.\d+)", data))


def inspect_file(path, read):
    """Checks one file; read() returns its bytes and is only called when needed. Returns (rows, bundles)."""
    cache = []

    def data():
        if not cache:
            cache.append(read())
        return cache[0]

    rows, bundles = [], []
    base, parent = os.path.basename(path), os.path.basename(os.path.dirname(path))
    inside = []

    def maven_inside():
        """{(artifactId, version, where)} in a jar/war/ear: its own pom.properties, and bundled jars by file name
        (WEB-INF/lib, BOOT-INF/lib). ponytail: one level deep; a jar inside a jar inside a war isn't opened."""
        if not inside:
            found = set()
            try:
                # a file on disk is opened in place: zipfile reads only the index and pom.properties, so a war
                # past MAX_READ (Roller's is 56 MB) is still checked
                on_disk = getattr(read, "path", None)
                z = zipfile.ZipFile(on_disk if on_disk else io.BytesIO(data()))
                for n in z.namelist():
                    if n.startswith("META-INF/maven/") and n.endswith("/pom.properties") and z.getinfo(n).file_size < 100_000:
                        props = z.read(n).decode("utf-8", "replace")
                        a, v = re.search(r"(?m)^artifactId=(\S+)", props), re.search(r"(?m)^version=(\S+)", props)
                        if a and v:
                            found.add((a[1], v[1], ""))
                    elif m := re.search(r"(?:^|/)([A-Za-z][\w.-]*?)-(\d[\w.-]*)\.jar$", n):
                        found.add((m[1], m[2], n))
            except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError):
                pass
            inside.append(found)
        return inside[0]

    if LOCKFILE.search(base) and base != "pyproject.toml":  # pyproject.toml holds ranges, not what is installed
        FOUND_LOCKFILES.add(path)
    if base == "METADATA" and (m := re.fullmatch(r"(.+)-([^-]+)\.dist-info", parent)):
        FOUND_DIST_INFO.add((os.path.dirname(os.path.dirname(path)), m[1], m[2]))
    for pkg in PACKAGES:
        name, status = pkg["name"], pkg.get("status", "AFFECTED")
        pat = re.escape(pkg["package"]).replace(r"\-", "[-_]")  # dist-info folders say python_jose
        lock_note = pkg.get("lock_note", f"lockfile pins the backdoored build: pin {pkg.get('safe')}")
        m = re.fullmatch(rf"{pat}-([\w.]+)\.(?:dist|egg)-info", parent, re.I)
        if m and base in ("METADATA", "PKG-INFO"):
            bad = pkg_bad(pkg, m[1])
            rows.append((name, os.path.dirname(path), m[1], status if bad else "OK", pkg["cleanup"] if bad else ""))
        if pkg.get("ecosystem") == "rubygems" and parent == "specifications" and base.startswith(pkg["package"] + "-") \
                and (m := re.fullmatch(rf"{re.escape(pkg['package'])}-(\d[\w.]*?)(?:-[a-z][\w-]*)?\.gemspec", base)):
            bad = pkg_bad(pkg, m[1])  # installed gem: <gem dir>/specifications/actionpack-8.0.5.1.gemspec
            rows.append((name, os.path.dirname(os.path.dirname(path)), m[1], status if bad else "OK", pkg["cleanup"] if bad else ""))
        if "site-packages" in path and base in pkg.get("malware_files", ()):
            rows.append((name, path, "malware file", "AFFECTED", pkg["cleanup"]))
        # Python only auto-runs it from the top of site-packages; Homebrew ships a legit one there
        elif base in pkg.get("suspicious_files", ()) and parent == "site-packages" and b"created by Homebrew" not in data()[:200]:
            rows.append((name, path, "possible malware", "REVIEW", f"{name} malware drops this; check it if you didn't add it"))
        if pkg.get("ecosystem") == "maven" and base.lower().endswith(ARCHIVES):
            art = pkg["package"]
            m = re.fullmatch(rf"{re.escape(art)}-(\d[\w.-]*)\.jar", base)
            hits = {(m[1], "")} if m else set() if JAR_CACHE.search(path) else {(v, at) for a, v, at in maven_inside() if a == art}
            for v, at in sorted(hits):
                bad = pkg_bad(pkg, v)
                rows.append((name, path + (f"!/{at}" if at else ""), v, status if bad else "OK", pkg["cleanup"] if bad else ""))
        if not LOCKFILE.search(base) or pkg.get("ecosystem") == "maven":  # ponytail: pom.xml / Gradle pins not read
            continue
        if pkg.get("ecosystem") == "rubygems":
            if base == "Gemfile.lock":
                for _, n, v in sorted(lock_packages(path, data())):
                    if n == pkg["package"] and pkg_bad(pkg, v):
                        rows.append((name, path, v, status, lock_note))
        elif pkg.get("ecosystem") == "npm":
            for v in sorted(npm_versions(pat.encode(), data())):
                if pkg_bad(pkg, v.decode()):
                    rows.append((name, path, v.decode(), status, lock_note))
        elif "bad_range" in pkg or "bad_ranges" in pkg:  # ponytail: proximity regex, first version after the name; fine for pins
            for v in sorted({x.decode() for x in re.findall(rf"{pat}\W.{{0,80}}?(\d+\.\d+\.\d+)".encode(), data(), re.S | re.I)}):
                if pkg_bad(pkg, v):
                    rows.append((name, path, v, status, lock_note))
        else:
            for bad in pkg["bad"]:
                if re.search(rf"{pat}.{{0,80}}?{re.escape(bad)}".encode(), data(), re.S | re.I):
                    rows.append((name, path, bad, status, lock_note))
    if base in MCP["files"] or (parent in AGENT_DIRS and base in ("settings.json", "settings.local.json", "config.toml")):
        rows += agent_config_rows(path, data())
    if base in AGENT_INSTRUCTIONS and not (set(path.replace("\\", "/").split("/")) & TEST_DIRS):
        raw = data()
        if any(x.encode() in raw.lower() for x in SKILLS["bad_strings"]):
            rows.append((AGENT_INSTR_ITEM, path, "known malicious payload", "AFFECTED", "matches a known malicious payload: remove it and rotate keys"))
        rows += [(AGENT_INSTR_ITEM, path, label, "REVIEW", SKILL_NOTES[label].replace("the skill", "this instruction file"))
                 for label in sorted(skill_file_findings(path, raw))]
    if base in BUNDLE_FILES:
        names = roots_in(data())
        if names:
            bundles.append((path, names, chain_accepts(data())))
    return rows, bundles


def scan_files(roots, all_projects=False):
    roots = sorted({os.path.realpath(os.path.expanduser(r)) for r in roots})
    roots = [r for r in roots if not any(r.startswith(o + os.sep) for o in roots)]  # nested roots = duplicate rows
    rows, bundles, proj, gitroot, keys = [], [], "", "", {}
    small = lambda p: os.path.isfile(p) and not os.path.islink(p) and os.path.getsize(p) < 1_000_000  # ponytail: bigger is data or a bundle
    for root in roots:
        for d, dirs, files in os.walk(root):
            # Keys are looked for inside projects only. A git repo is asked through git grep; a folder an agent works in
            # that isn't a repo (and, with --files-only, whatever was given) is read file by file.
            if proj and not (d + "/").startswith(proj + "/"):
                proj = ""
            mine = d != HOME and "/.cache/" not in d + "/"  # a package cache holds other people's code
            if mine and (".git" in dirs or ".git" in files):
                found = git_key_files(d)
                if found is None:
                    proj = proj or d
                else:
                    gitroot = d
                    for p in found:
                        try:
                            if not NOT_SOURCE.search(os.path.dirname(p)[len(d):]) and not os.path.basename(p).startswith(".env") and small(p):
                                keys.update({(r[1], r[2]): r for r in secret_rows(p, open(p, "rb").read())})
                        except OSError:
                            pass
            in_git = gitroot and (d + "/").startswith(gitroot + "/")
            if not proj and not in_git and mine and (all_projects or AGENT_MARKERS & set(files)):
                proj = d
            dirs[:] = [x for x in dirs if x not in SKIP]
            # ponytail: a folder with more than 20 .json files holds data, not config; reading those took minutes on a real home folder
            data_dump = sum(f.endswith(".json") for f in files) > 20
            rows += env_rows(d, dirs, files)
            if "SKILL.md" in files:
                FOUND_SKILL_DIRS.add(d)
            if d == f"{HOME}/Library":  # huge on macOS; only its Python site-packages matter
                dirs[:] = [x for x in dirs if x == "Python"]
            if d == f"{HOME}/AppData":  # the same on Windows; the agent configs inside it are read by path (mcp.configs)
                dirs[:] = []
            for f in files:
                p = os.path.join(d, f)

                def read(p=p):
                    try:
                        # isfile: not a device or FIFO behind a symlink (a repo's requirements.txt -> /dev/zero)
                        return open(p, "rb").read(MAX_READ) if os.path.isfile(p) and os.path.getsize(p) < MAX_READ else b""
                    except OSError:
                        return b""

                if f.lower().endswith(ARCHIVES) and os.path.isfile(p):
                    read.path = p
                try:
                    if proj and not in_git and SECRET_FILES.search("/" + f) and not NOT_SOURCE.search(d[len(proj):]) \
                            and not (data_dump and f.endswith(".json")) and small(p):
                        keys.update({(r[1], r[2]): r for r in secret_rows(p, read())})
                except OSError:
                    pass
                r, b = inspect_file(p, read)
                rows += r
                bundles += b
    for pkg in PACKAGES:
        if os.path.exists(pkg.get("lock_file", "")):
            rows.append((pkg["name"], pkg["lock_file"], "malware lock", "AFFECTED", "malware daemon may be running: " + pkg["cleanup"]))
        if not any(r[0] == pkg["name"] for r in rows):
            rows.append((pkg["name"], "-", "-", "NOT FOUND", ""))
    return rows + [keys[k] for k in sorted(keys)] + bundle_summary(bundles)


# --- Every pinned dependency, against OSV (opt-in: --osv) --------------------------------------------
# Off by default because it sends package names and versions to api.osv.dev; nothing else leaves the machine.

OSV_ITEM = "Dependencies (OSV)"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
OSV_SEVERITY = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}


def npm_lock(text):
    """{(name, version): dev?} from a package-lock: v2/v3 "packages" (dev / devOptional), else v1's nested "dependencies" (dev),
    walked without recursion so a hostile, deeply nested file can't stop the scan."""
    j = json.loads(text)
    out = {}
    if isinstance(j.get("packages"), dict) and j["packages"]:
        for k, v in j["packages"].items():
            if "node_modules/" in k and isinstance(v, dict) and isinstance(v.get("version"), str):
                key = (k.rsplit("node_modules/", 1)[1], v["version"])
                out[key] = out.get(key, True) and bool(v.get("dev") or v.get("devOptional"))
        return out
    todo = [j.get("dependencies")]
    while todo:
        deps = todo.pop()
        for n, d in (deps.items() if isinstance(deps, dict) else ()):
            v = d.get("version") if isinstance(d, dict) else None
            if isinstance(v, str) and re.match(r"\d", v):  # file:, git+ and URL versions aren't registry releases
                out[(n, v)] = out.get((n, v), True) and bool(d.get("dev"))
            if isinstance(d, dict):
                todo.append(d.get("dependencies"))
    return out


def pom_packages(text):
    """{(group:artifact, version): test scope?} for the dependencies one pom.xml names with a version, ${property} looked up in
    the same file. ponytail: parent poms, BOMs and dependencyManagement imports aren't followed, so Java counts are a minimum."""
    props = dict(re.findall(r"<([\w.\-]+)>([^<${}]+)</\1>", text))
    out = {}
    for body in re.findall(r"<dependency>(.*?)</dependency>", text, re.S):
        tag = lambda t: (re.search(rf"<{t}>\s*([^<]*?)\s*</{t}>", body) or [None, ""])[1]
        v = tag("version")
        if m := re.fullmatch(r"\$\{([^}]+)\}", v):
            v = props.get(m[1], "").strip()
        if tag("groupId") and tag("artifactId") and re.match(r"\d", v):
            out[(f"{tag('groupId')}:{tag('artifactId')}", v)] = tag("scope") == "test"
    return out


def dev_packages(path, data):
    """{(ecosystem, name, version)} this file marks as needed only to build or test: package-lock (all versions), pnpm-lock
    v6-v8 (dev: true), old poetry.lock (category = "dev"), pom.xml (test scope). Other formats carry no marker."""
    base, text = os.path.basename(path), data.decode("utf-8", "replace")
    try:
        if base == "package-lock.json":
            return {("npm", n, v) for (n, v), dev in npm_lock(text).items() if dev}
        if base == "pom.xml":
            return {("Maven", n, v) for (n, v), test in pom_packages(text).items() if test}
    except (ValueError, AttributeError, RecursionError):
        return set()
    if base == "pnpm-lock.yaml":
        return {("npm", n, v) for n, v in re.findall(r"(?m)^  '?/?(@?[^@\s'/][^@\s']*)[@/](\d[^\s:'(]*)[^\n]*:\n(?:    [^\n]*\n)*?    dev: true$", text)}
    if base == "poetry.lock":
        return {("PyPI", n, v) for n, v in re.findall(r'(?m)^name = "([^"]+)"\nversion = "([^"]+)"\n(?:[^\[\n][^\n]*\n)*?category = "dev"', text)}
    return set()


def lock_packages(path, data):
    """{(ecosystem, name, version)} pinned in one lockfile.
    ponytail: format-shaped regexes like npm_versions, not full parsers."""
    base, text, out = os.path.basename(path), data.decode("utf-8", "replace"), set()
    try:
        if base == "package-lock.json":
            out = {("npm", n, v) for n, v in npm_lock(text)}
        elif base == "pom.xml":
            out = {("Maven", n, v) for n, v in pom_packages(text)}
        elif base == "Pipfile.lock":
            j = json.loads(text)
            out = {("PyPI", n, v["version"][2:]) for sec in ("default", "develop") for n, v in (j.get(sec) or {}).items()
                   if isinstance(v, dict) and str(v.get("version", "")).startswith("==")}
    except (ValueError, AttributeError, RecursionError):  # a file nested past Python's limit is skipped, not fatal
        return set()
    if base.startswith("requirements"):
        out = {("PyPI", n, v) for n, v in re.findall(r"(?m)^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*==\s*([\w.!+]+)", text)}
    elif base in ("poetry.lock", "uv.lock", "Cargo.lock"):
        out = {("crates.io" if base == "Cargo.lock" else "PyPI", n, v) for n, v in re.findall(r'(?m)^name = "([^"]+)"\nversion = "([^"]+)"', text)}
    elif base == "go.sum":
        out = {("Go", n, v) for n, v in re.findall(r"(?m)^(\S+) (v[^\s/]+) h1:", text)}
    elif base == "pnpm-lock.yaml":
        out = {("npm", n, v) for n, v in re.findall(r"(?m)^\s+'?/?(@?[^@\s'/][^@\s']*)@(\d[^\s:'(]*)(?:\([^\n]*\))?'?:", text)}
    elif base == "yarn.lock":
        out = {("npm", n, v) for n, v in re.findall(r'(?m)^"?(@?[^@\s",]+)@[^\n]*:\n\s+version:? "?([^"\s]+)', text)}
    elif base == "Gemfile.lock":  # specs are indented 4 spaces, their dependencies 6; a platform suffix isn't the version
        out = {("RubyGems", n, v) for n, v in re.findall(r"(?m)^    ([A-Za-z0-9][\w.-]*) \((\d[\w.]*?)(?:-[a-z][\w-]*)?\)$", text)}
    elif base == "bun.lock":
        out = {("npm", n, v) for n, v in re.findall(r'\[\s*"(@?[^"@]+)@(\d[^"]*)"', text)}
    return out


def osv_fetch(url, body=None):
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(),
                                 headers={"User-Agent": "amiaffected", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def osv_ids(fetch, queries):
    """The advisory ids OSV has for each query, in order. A long answer comes in pages (next_page_token) and all are read;
    fewer answers than questions is an error, never a clean result."""
    ids, todo = [[] for _ in queries], [(n, None) for n in range(len(queries))]
    while todo:
        batch, todo = todo[:1000], todo[1000:]  # OSV takes at most 1,000 queries in one request
        res = fetch(OSV_BATCH, {"queries": [{**queries[n], **({"page_token": t} if t else {})} for n, t in batch]})["results"]
        if len(res) != len(batch):
            raise ValueError(f"asked about {len(batch)} packages and got {len(res)} answers")
        for (n, _), r in zip(batch, res):
            ids[n] += [x["id"] for x in (r or {}).get("vulns") or []]
            if (r or {}).get("next_page_token"):
                todo.append((n, r["next_page_token"]))
    return ids


def vkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def check_osv(fetch=osv_fetch):
    where = {}  # (ecosystem, name, version) -> lockfiles / site-packages that have it
    for p in sorted(FOUND_LOCKFILES):
        try:
            data = open(p, "rb").read(MAX_READ) if os.path.isfile(p) else b""
        except OSError:
            data = b""
        for k in lock_packages(p, data):
            where.setdefault(k, []).append(p)
    for site, n, v in FOUND_DIST_INFO:
        where.setdefault(("PyPI", n, v), []).append(site)
    for (path, name), e in sorted(FOUND_MCP.items()):  # an MCP server's own package: the pinned version, or the one npx last fetched
        eco, pname, version = server_package(e.get("command"), e.get("args")) or ("", "", "")
        version = version or (npx_cached(pname, HOME) if eco == "npm" else "")
        if version:
            where.setdefault((eco, pname, version), []).append(f"{path} (MCP server {name})")
    if not where:
        return [(OSV_ITEM, "-", "-", "NOT FOUND", "no lockfiles or installed Python packages found")]
    return osv_rows(where, fetch)[0]


def osv_rows(where, fetch, status=None, kev=()):
    """(rows, {key: (worst severity 0-3 or 9, malicious?, in CISA KEV?)}) for {(ecosystem, name, version): [places]}, one row
    per place. status(key, place, worst, mal, in_kev) -> (status, note prefix) overrides the default."""
    keys, info = sorted(where), {}
    print(f"osv: sending {len(keys)} package names and versions to api.osv.dev, nothing else", file=sys.stderr)
    try:
        found = osv_ids(fetch, [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in keys])
        hits = {k: i for k, i in zip(keys, found) if i}
        ids = sorted({i for v in hits.values() for i in v})
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            details = dict(zip(ids, ex.map(lambda i: fetch(OSV_VULN.format(i)), ids)))
    except (OSError, ValueError, KeyError, TypeError) as e:
        return [(OSV_ITEM, "-", "-", "UNKNOWN", f"couldn't check with api.osv.dev: {e}")], info
    norm = lambda s: re.sub(r"[-_.]+", "-", s).lower()  # PyPI: python_jose is python-jose
    rows = []
    for (eco, name, v), vids in sorted(hits.items()):
        worst, fixes, labels, mal, hit_kev = 9, [], [], False, set()
        for i in vids:
            d = details.get(i) or {}
            aliases = list(d.get("aliases", []))
            if i.startswith("MAL-") or any(a.startswith("MAL-") for a in aliases):
                mal = True
            hit_kev |= {a for a in [i] + aliases if a in kev}
            worst = min(worst, OSV_SEVERITY.get(str((d.get("database_specific") or {}).get("severity", "")).upper(), 9))
            labels.append(next((a for a in aliases if a.startswith("CVE-")), i))
            fixed = [ev["fixed"] for a in d.get("affected", []) if norm(a.get("package", {}).get("name", "")) == norm(name)
                     for r in a.get("ranges", []) for ev in r.get("events", []) if "fixed" in ev and vkey(ev["fixed"]) > vkey(v)]
            if fixed:
                fixes.append(min(fixed, key=vkey))  # the first fix above this version, per advisory
        sev = "malicious" if mal else {0: "critical", 1: "high", 2: "medium", 3: "low"}.get(worst, "unrated")
        note = (f"{len(vids)} known ({sev}): {', '.join(labels[:3])}{', …' if len(labels) > 3 else ''}"
                + (f"; exploited: {', '.join(sorted(hit_kev))} in CISA KEV" if hit_kev else "") + "; "
                + (f"fixed in {max(fixes, key=vkey)}" if fixes else "no fixed version listed"))
        info[(eco, name, v)] = (worst, mal, bool(hit_kev))
        for p in where[(eco, name, v)]:
            st, pre = status((eco, name, v), p, worst, mal, bool(hit_kev)) if status else ("AFFECTED" if mal or hit_kev or worst <= 1 else "REVIEW", "")
            rows.append((OSV_ITEM, p, f"{eco} {name} {v}", st, pre + note))
    return rows or [(OSV_ITEM, f"{len(keys)} packages", "-", "OK", "no known vulnerabilities in OSV")], info


# --- --org: a GitHub org's dependency and agent files, without cloning ------------------------------
# Runs here with your own GitHub token: each repo's file list, then only the dependency files and agent configs, read in memory.
# Repo contents go nowhere else; package names and versions go to api.osv.dev (private-registry scopes held back). No account.
# ponytail: GitHub only, default branches, forks skipped; Gradle and package.json-only repos are named, not resolved.
ORG_ITEM = "Repository"
ORG_DEP = re.compile(r"(?:^|/)(?:requirements[^/]*\.txt|Pipfile\.lock|poetry\.lock|uv\.lock|package-lock\.json|pnpm-lock\.yaml|yarn\.lock"
                     r"|bun\.lock|Cargo\.lock|go\.sum|Gemfile\.lock|pom\.xml)$")
ORG_HINT = re.compile(r"(?:^|/)(?:package\.json|build\.gradle(?:\.kts)?|pyproject\.toml|setup\.py|requirements[^/]*\.(?:in|txt)|Gemfile|go\.mod|Cargo\.toml)$")
ORG_SKIP = re.compile(r"(?:^|/)(?:node_modules|vendor|\.pnpm-store|bower_components)/")
ORG_BUCKETS = ("Now", "Soon", "Later", "In good shape", "No pinned versions", "Nothing to check", "Unknown")
ORG_STATUS = {"Now": "AFFECTED", "Soon": "REVIEW", "Later": "REVIEW", "In good shape": "OK", "No pinned versions": "UNKNOWN",
              "Nothing to check": "NOT FOUND", "Unknown": "UNKNOWN"}
ORG_FILE_CAP, ORG_TREE_CAP = 20_000_000, 60_000_000
PACKAGE_NAMES = {p["name"] for p in PACKAGES}


class GitHubError(OSError):
    pass


def github_token(env=os.environ, run_gh=lambda: subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=15)):
    """GH_TOKEN, GITHUB_TOKEN, or the token gh is logged in with. Never printed."""
    if env.get("GH_TOKEN") or env.get("GITHUB_TOKEN"):
        return env.get("GH_TOKEN") or env["GITHUB_TOKEN"]
    try:
        p = run_gh()
    except (OSError, subprocess.TimeoutExpired):
        p = None
    if p and not p.returncode and p.stdout.strip():
        return p.stdout.strip()
    raise GitHubError("no GitHub token: run `gh auth login` (or set GH_TOKEN to a token that can read the org's repos)")


def github(path, token, cap=ORG_FILE_CAP, raw=False, opener=urllib.request.urlopen, sleep=time.sleep):
    """One api.github.com call. The token goes in an unredirected header: urllib copies ordinary headers to a redirect, even
    to another host. A rate limit is waited out once when it lifts within a minute; SAML single sign-on gets its own message."""
    req = urllib.request.Request("https://api.github.com/" + path, headers={
        "User-Agent": "amiaffected", "X-GitHub-Api-Version": "2022-11-28",
        "Accept": "application/vnd.github.raw" if raw else "application/vnd.github+json"})
    req.add_unredirected_header("Authorization", f"Bearer {token}")
    for attempt in (0, 1):
        try:
            with opener(req, timeout=60) as r:
                data = r.read(cap + 1)
            if len(data) > cap:
                raise GitHubError(f"over the {cap // 1_000_000} MB limit")
            return data if raw else json.loads(data)
        except urllib.error.HTTPError as e:
            h = e.headers or {}
            if e.code in (401, 403) and h.get("X-GitHub-SSO"):
                raise GitHubError("this org uses SAML single sign-on: authorize your token for it (`gh auth refresh`, or Configure SSO "
                                  "on the token's settings page)") from None
            wait = h.get("Retry-After") or (str(max(0, int(h.get("X-RateLimit-Reset", "0")) - int(time.time())))
                                            if h.get("X-RateLimit-Remaining") == "0" else "")
            if e.code in (403, 429) and wait.isdigit():
                if attempt == 0 and int(wait) <= 60:
                    sleep(int(wait) + 1)
                    continue
                raise GitHubError(f"GitHub's rate limit: it lifts in about {int(wait) // 60 + 1} minute(s)") from None
            if e.code == 401:
                raise GitHubError("GitHub refused the token (401): run `gh auth login`, or set GH_TOKEN") from None
            raise GitHubError(f"GitHub answered {e.code} for {path.split('?')[0][:120]}") from None
    raise GitHubError("GitHub's rate limit")


def org_repos(org, get, include_archived=False):
    """[(full name, default branch, note)] for an org, or for your own account (private repos included). Forks are skipped."""
    pages, base = [], f"orgs/{urllib.parse.quote(org, safe='')}/repos?type=all&per_page=100"
    try:
        get(f"orgs/{urllib.parse.quote(org, safe='')}")
    except GitHubError as e:
        if "404" not in str(e):
            raise
        me = get("user").get("login", "")
        if me.lower() != org.lower():
            raise GitHubError(f"{org}: not an organization your token can see (and not your own account, {me})") from None
        base = "user/repos?affiliation=owner&per_page=100"
    for n in range(1, 101):  # ponytail: 10,000 repos at most
        page = get(f"{base}&page={n}")
        if not isinstance(page, list) or not page:
            break
        pages += page
    out = []
    for r in sorted(pages, key=lambda r: str(r.get("full_name", "")).lower()):
        if not isinstance(r, dict) or r.get("fork") or (r.get("archived") and not include_archived):
            continue
        out.append((str(r.get("full_name")), str(r.get("default_branch") or ""), "archived" if r.get("archived") else ""))
    return out


def org_agent_file(path):
    base, parent = os.path.basename(path), os.path.basename(os.path.dirname(path))
    return base in MCP["files"] or base == "SKILL.md" or base in AGENT_INSTRUCTIONS or base in REGISTRY_FILES or \
        (parent in AGENT_DIRS and base in ("settings.json", "settings.local.json", "config.toml"))


REGISTRY_FILES = (".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml")
PUBLIC_NPM = ("registry.npmjs.org", "registry.yarnpkg.com", "registry.npmjs.com")


def private_scopes(text):
    """npm scopes a registry config (.npmrc, .yarnrc, .yarnrc.yml, bunfig.toml) sends to a registry other than npmjs.org ("*"
    for all of them): their names never go to OSV. ponytail: line-shaped, so an unusual layout counts as private (any doubt)."""
    out = set()
    for scope, url in re.findall(r"""(?m)^(@[\w.-]+:)?(?:registry|npmRegistryServer|"registry")\s*[=:]\s*["']?([^"'\s]+)""", text):  # top level
        if urllib.parse.urlsplit(url).hostname not in PUBLIC_NPM:
            out.add(scope.rstrip(":") if scope else "*")
    for scope, body in re.findall(r"(?m)^  \"?(@?[\w.-]+)\"?:\n((?:    .*\n?)+)", text):  # .yarnrc.yml npmScopes, bunfig [install.scopes]
        if (m := re.search(r"npmRegistryServer:\s*[\"']?(\S+?)[\"']?\s*$", body, re.M)) and urllib.parse.urlsplit(m[1]).hostname not in PUBLIC_NPM:
            out.add("@" + scope.lstrip("@"))
    for scope, url in re.findall(r"""(?m)^\s*"?(@[\w.-]+)"?\s*=\s*(?:\{[^}]*url\s*=\s*)?["']([^"']+)""", text):
        if urllib.parse.urlsplit(url).hostname not in PUBLIC_NPM:
            out.add(scope)
    return out


def resolved_private(path, data):
    """npm names a lockfile resolves from a host other than the public registry: never sent to OSV, whatever the config says."""
    base, text = os.path.basename(path), data.decode("utf-8", "replace")
    urls = re.findall(r'"resolved"\s*:\s*"([^"]+)"', text) if base == "package-lock.json" else \
        re.findall(r'(?m)^\s+resolved:? "?([^"\s#]+)', text) if base == "yarn.lock" else re.findall(r"tarball:\s*'?([^'\s,}]+)", text) if base == "pnpm-lock.yaml" else []
    out = set()
    for u in urls:
        host = urllib.parse.urlsplit(u).hostname
        if host and host not in PUBLIC_NPM:
            m = re.search(r"/((?:@|%40)[^/]+(?:/|%2[fF])[^/]+|[^/@%]+)/-/", u)
            out.add(urllib.parse.unquote(m[1]) if m else "*")  # a private host in a shape we can't read: hold back the lot
    return out


def org_repo(full, branch, get, cache):
    """Everything --org learns from one repo: rows (signed list, agent configs, skills), packages {key: shipped?}, held-back
    private names, file counts and the reason it couldn't be read. Global scan state is never touched."""
    rec = {"repo": full, "rows": [], "pkgs": {}, "held": 0, "deps": 0, "hints": 0, "error": "", "partial": False}
    if not branch:
        rec["error"] = "empty repository"
        return rec
    try:
        tree = get(f"repos/{full}/git/trees/{urllib.parse.quote(branch, safe='')}?recursive=1", cap=ORG_TREE_CAP)
    except GitHubError as e:
        rec["error"] = "empty repository" if "409" in str(e) else f"couldn't list its files: {e}"
        return rec
    entries = [t for t in tree.get("tree", []) if isinstance(t, dict) and t.get("type") == "blob" and isinstance(t.get("path"), str)
               and isinstance(t.get("sha"), str) and not ORG_SKIP.search(t["path"])]
    rec["partial"] = bool(tree.get("truncated"))
    rec["hints"] = sum(bool(ORG_HINT.search(t["path"])) for t in entries)
    wanted = [t for t in entries if ORG_DEP.search(t["path"]) or org_agent_file(t["path"])]
    folders = {os.path.dirname(t["path"]) for t in wanted if t["path"].endswith("package-lock.json")}
    wanted = [t for t in wanted if not (t["path"].endswith("yarn.lock") and os.path.dirname(t["path"]) in folders)]  # same deps twice

    def read(t):
        key = (t["sha"], t["path"])
        if key in cache:  # forks, copies and templates share lockfiles: fetched and parsed once
            return t, cache[key]
        data = get(f"repos/{full}/git/blobs/{t['sha']}", raw=True)
        if not ORG_DEP.search(t["path"]):
            return t, (set(), (set(), set()), data)  # agent files are small: kept for the checks below
        # the signed list's lockfile matches (Vite KEV and the like), on a stand-in path so the parse can be shared
        signed = [r for r in inspect_file("\0/" + t["path"], lambda: data)[0] if r[0] in PACKAGE_NAMES]
        cache[key] = parsed = (lock_packages(t["path"], data), (dev_packages(t["path"], data), resolved_private(t["path"], data)), signed)
        return t, parsed  # the bytes are dropped here: only the package sets are kept

    saved = (set(FOUND_LOCKFILES), set(FOUND_DIST_INFO), dict(FOUND_MCP))
    FOUND_MCP.clear()
    scopes, shipped, private_names = set(), {}, set()
    try:
        with concurrent.futures.ThreadPoolExecutor(4) as ex:  # ponytail: 4 lockfiles parsed at a time bounds memory
            done = list(ex.map(lambda t: _safe_read(read, t), wanted))
        for t, parsed in done:
            where = f"github.com/{full}/{t['path']}"
            if isinstance(parsed, Exception):
                rec["rows"].append((ORG_ITEM + " file", where, "-", "UNKNOWN", f"couldn't read it: {parsed}"))
                if os.path.basename(t["path"]) in REGISTRY_FILES:
                    scopes.add("*")  # a registry setting we couldn't read: hold back every npm name of this repo
                continue
            pkgs, (dev, resolved), data = parsed
            private_names |= resolved
            if "*" in resolved:
                scopes.add("*")
            if ORG_DEP.search(t["path"]):
                rec["deps"] += 1
                for k in pkgs:
                    shipped[k] = shipped.get(k, False) or k not in dev  # shipped if any file of the repo ships it
                rec["rows"] += [(r[0], where, *r[2:]) for r in data]
            elif os.path.basename(t["path"]) in REGISTRY_FILES:
                scopes |= private_scopes(data.decode("utf-8", "replace"))
            elif os.path.basename(t["path"]) == "SKILL.md":
                if any(x.encode() in data.lower() for x in SKILLS["bad_strings"]):
                    rec["rows"].append((SKILLS["name"], where, "known malicious author", "AFFECTED", "matches a known malicious skill author or payload: remove the skill, rotate keys"))
                rec["rows"] += [(SKILLS["name"], where, label, "REVIEW", SKILL_NOTES[label]) for label in sorted(skill_file_findings(t["path"], data))]
            elif os.path.basename(t["path"]) in AGENT_INSTRUCTIONS:
                if not (set(t["path"].split("/")) & TEST_DIRS):
                    if any(x.encode() in data.lower() for x in SKILLS["bad_strings"]):
                        rec["rows"].append((AGENT_INSTR_ITEM, where, "known malicious payload", "AFFECTED", "matches a known malicious payload: remove it and rotate keys"))
                    rec["rows"] += [(AGENT_INSTR_ITEM, where, label, "REVIEW", SKILL_NOTES[label].replace("the skill", "this instruction file"))
                                    for label in sorted(skill_file_findings(t["path"], data))]
            else:
                rec["rows"] += agent_config_rows(where, data)
        for (path, server), e in sorted(FOUND_MCP.items()):  # pinned versions only: this machine's npx cache can't speak for a repo
            eco, package, version = server_package(e.get("command"), e.get("args")) or ("", "", "")
            if package and (row := feed_row(AGENT_FEED["name"], path, f"{server}: {package}", eco, package, version)):
                rec["rows"].append(row)
    finally:
        FOUND_LOCKFILES.clear(), FOUND_LOCKFILES.update(saved[0])
        FOUND_DIST_INFO.clear(), FOUND_DIST_INFO.update(saved[1])
        FOUND_MCP.clear(), FOUND_MCP.update(saved[2])
    for k, ship in shipped.items():  # the signed list for pom.xml pins: Maven entries name the artifact
        for pkg in PACKAGES:
            if pkg.get("ecosystem") == "maven" and k[0] == "Maven" and k[1].split(":")[-1] == pkg["package"] and pkg_bad(pkg, k[2]):
                rec["rows"].append((pkg["name"], f"github.com/{full}", k[2], pkg.get("status", "AFFECTED"), pkg.get("lock_note", pkg["cleanup"])))
        private = k[0] == "npm" and ("*" in scopes or k[1] in private_names or any(k[1].startswith(sc + "/") for sc in scopes))
        rec["held"] += private
        if not private:
            rec["pkgs"][k] = ship
    if rec["partial"]:
        rec["rows"].append((ORG_ITEM + " file", f"github.com/{full}", "partial", "REVIEW", "GitHub cut its file list short (over 100,000 "
                            "entries), so files past the cut weren't checked"))
    return rec


def _safe_read(read, t):
    try:
        return read(t)
    except (OSError, ValueError) as e:
        return t, e


def org_bucket(rec, osv_info):
    """Now / Soon / Later / In good shape / No pinned versions / Nothing to check / Unknown, by fixed rules: Now is a signed-list
    or agent hit, an OSV malicious package (MAL-*), or a CISA KEV CVE in shipped code; Soon an unexploited critical or high in
    shipped code, a CISA KEV CVE in build-only code, or an agent flag (a repo's agent config travels to everyone who clones it);
    Later any other advisory (medium, low, unrated, or unexploited build-only)."""
    if rec["error"] and rec["error"] != "empty repository":
        return "Unknown"
    osv = [(osv_info[k], ship) for k, ship in rec["pkgs"].items() if k in osv_info]
    other = [r for r in rec["rows"] if r[0] not in (ORG_ITEM + " file",)]
    if any(r[3] == "AFFECTED" for r in other) or any(mal or (in_kev and ship) for (w, mal, in_kev), ship in osv):
        return "Now"
    if any((w <= 1 and ship) or in_kev for (w, mal, in_kev), ship in osv) or any(r[3] == "REVIEW" and r[0].startswith("AI agent") for r in other):
        return "Soon"
    if osv or any(r[3] == "REVIEW" for r in other):
        return "Later"
    if rec["pkgs"] or rec["held"]:
        return "In good shape"
    return "No pinned versions" if rec["deps"] or rec["hints"] else "Nothing to check"


def org_rows(org, get, osv_fetch_=None, include_archived=False, kev=None, offline=False):
    """--org: (rows, exit code). One Repository row per repo, then its findings."""
    repos = org_repos(org, get, include_archived)
    print(f"org: {len(repos)} repositories in {org} (forks{'' if include_archived else ' and archived ones'} skipped)", file=sys.stderr)
    cache, recs = {}, []
    for full, branch, note in repos:
        recs.append(org_repo(full, branch, get, cache))
        print(f"  {full}: {recs[-1]['deps']} dependency file(s){' — ' + recs[-1]['error'] if recs[-1]['error'] else ''}", file=sys.stderr)
    where = {}
    for rec in recs:
        for k in rec["pkgs"]:
            where.setdefault(k, []).append(f"github.com/{rec['repo']}")
    held = sum(r["held"] for r in recs)
    if held:
        print(f"org: {held} package versions from private registries (per each repo's .npmrc) were not sent to OSV", file=sys.stderr)
    kev_set = kev_ids(offline) if kev is None else kev
    ship = {(f"github.com/{r['repo']}", k): s for r in recs for k, s in r["pkgs"].items()}
    status = lambda k, place, worst, mal, in_kev: ("AFFECTED", "" if ship[(place, k)] else "build and test only; ") if mal or (in_kev and ship[(place, k)]) else \
        ("REVIEW", "" if ship[(place, k)] else "build and test only; ")
    osv, osv_info = osv_rows(where, osv_fetch_ or osv_fetch, status, kev=kev_set or set()) if where else ([], {})
    rows, code = [], 0
    for rec in recs:
        place = f"github.com/{rec['repo']}"
        mine = sorted({r for r in rec["rows"] + [r for r in osv if r[1] == place]}, key=lambda r: (STATUSES.index(r[3]), r[0], r[2]))
        bucket = org_bucket(rec, osv_info)
        exp = sum(osv_info[k][2] and s for k, s in rec["pkgs"].items() if k in osv_info)
        mal_n = sum(osv_info[k][1] for k in rec["pkgs"] if k in osv_info)
        crit = sum(osv_info[k][0] == 0 and s for k, s in rec["pkgs"].items() if k in osv_info)
        high = sum(osv_info[k][0] == 1 and s for k, s in rec["pkgs"].items() if k in osv_info)
        agent = sum(r[0].startswith("AI agent") for r in rec["rows"])
        urgent = ([f"{exp} exploited in shipped code"] if exp else []) + ([f"{mal_n} malicious"] if mal_n else [])
        note = rec["error"] or (f"{rec['deps']} dependency file(s), {len(rec['pkgs'])} package versions ({sum(rec['pkgs'].values())} ship); "
                                + ("; ".join(urgent) + "; " if urgent else "")
                                + f"{crit} critical and {high} high in shipped code; {agent} agent finding(s)"
                                + (f"; {rec['held']} private package versions not sent to OSV" if rec["held"] else ""))
        rows += [(ORG_ITEM, place, bucket, ORG_STATUS[bucket], note)] + mine
    if kev_set is None and where:
        rows.append(("CISA exploited list", "-", "-", "UNKNOWN", "couldn't load CISA's KEV list, so exploited CVEs in OSV couldn't be separated into Now"))
    if any(r[0] == OSV_ITEM and r[3] == "UNKNOWN" for r in osv):
        rows += [r for r in osv if r[3] == "UNKNOWN"]
    if any(r[3] == "AFFECTED" for r in rows):
        code = 1
    elif any(r[3] == "UNKNOWN" for r in rows if r[0] in (ORG_ITEM, ORG_ITEM + " file", OSV_ITEM, "CISA exploited list")) or any(r["partial"] for r in recs):
        code = 3
    return rows, code


def scan_image_tar(label, stream):
    """Walks a `docker save` stream (a tar of layer tars) without running the image.
    ponytail: ignores whiteouts, so files deleted in a later layer still count; zstd layers are skipped."""
    rows, bundles = [], []
    with tarfile.open(fileobj=stream, mode="r|") as outer:
        for member in outer:
            if not member.isfile():
                continue
            try:
                with tarfile.open(fileobj=outer.extractfile(member), mode="r|*") as layer:
                    for f in layer:
                        if f.isfile():
                            # cap by tar metadata before reading: an untrusted image could ship a huge/bomb member
                            read = (lambda f=f: layer.extractfile(f).read()) if f.size < MAX_READ else (lambda: b"")
                            r, b = inspect_file("/" + f.name, read)
                            rows += [(i, f"{label}:{p}", *rest) for i, p, *rest in r]
                            bundles += [(f"{label}:{p}", n, a) for p, n, a in b]
            except tarfile.ReadError:  # manifest/config json, or a layer format tarfile can't read
                continue
    return rows, bundles


def check_docker(scan_images):
    if not shutil.which("docker"):
        return [("Docker", "-", "-", "NOT FOUND", "docker not installed")]
    out = run("docker", "images", "--digests", "--format", "{{.ID}} {{.Repository}}:{{.Tag}} {{.Digest}}")
    # daemon-down / permission errors go to the daemon, not per-image output; match those, not an image named "error"
    if any(s in out.lower() for s in ("cannot connect", "permission denied", "is the docker daemon running")):
        return [("Docker", "-", "-", "UNKNOWN", "docker is installed but not reachable (daemon down or no permission)")]
    rows, bundles, ids = [], [], {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 3:  # unexpected format; don't crash the whole scan
            continue
        image_id, name, digest = parts
        ids.setdefault(image_id, name if not name.startswith("<none>") else image_id)
        for pkg in PACKAGES:
            if digest.startswith(tuple(pkg.get("image_digests", []))):
                rows.append((pkg["name"], f"docker:{name}", digest[:19], "AFFECTED", "backdoored image: remove it, rebuild, " + pkg["cleanup"]))
    for image_id, label in ids.items() if scan_images else []:
        print(f"  scanning image {label}...", file=sys.stderr)
        p = subprocess.Popen(["docker", "save", image_id], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        r, b = scan_image_tar(label, p.stdout)
        p.wait()
        rows += r or [("Docker", label, "-", "OK", "")]
        bundles += b
    return rows + bundle_summary(bundles)


# --- System trust stores ------------------------------------------------------------------------

def check_os_store():
    if sys.platform == "darwin":
        # ask macOS itself: it checks revocation, which OpenSSL bundles don't
        with tempfile.TemporaryDirectory() as d:
            trusted = []
            for name, der in INTERMEDIATES.items():
                open(f"{d}/i.pem", "wb").write(pem(der))
                if "successful" in run("security", "verify-cert", "-c", f"{d}/i.pem").lower():
                    trusted.append(name)
        if trusted:
            return [("eMudhra CA", "macOS Keychain", ", ".join(trusted), "AFFECTED", "macOS trusts the cracked intermediates: install pending updates")]
        return [("eMudhra CA", "macOS Keychain", "-", "OK", "macOS rejects the cracked intermediates (revoked or untrusted)")]
    if sys.platform == "win32":
        # ponytail: untested on Windows. Root stores plus Disallowed, where Windows Update puts distrusted certs
        ps = ("Get-ChildItem Cert:\\LocalMachine\\Root,Cert:\\CurrentUser\\Root,Cert:\\LocalMachine\\Disallowed | "
              "% { $_.PSParentPath.Split('\\')[-1] + ' ' + $_.Thumbprint }")
        lines = run("powershell", "-NoProfile", "-Command", ps).upper().splitlines()
        thumb = lambda der: hashlib.sha1(der).hexdigest().upper()
        if all(f"DISALLOWED {thumb(d)}" in lines for d in INTERMEDIATES.values()):
            return [("eMudhra CA", "Windows cert store", "-", "OK", "the cracked intermediates are in the Disallowed store")]
        names = [n for n, d in ROOTS.items() if f"ROOT {thumb(d)}" in lines]
        status, note = store_status("windows", names, None)
        return [("eMudhra CA", "Windows cert store", ", ".join(names) or "-", status,
                 note + ("; CryptoAPI accepts the chain unless revocation checking is on" if names else ""))]
    return []  # Linux system trust is covered by the extracted bundles in STORES


def test_bundle(path, label=None):
    """One eMudhra row for a PEM bundle on disk, or None if it can't be read."""
    try:
        data = open(path, "rb").read()
    except OSError:
        return None
    names = roots_in(data)
    status, note = store_status(path, names, chain_accepts(data) if names else None)
    return ("eMudhra CA", label or path, ", ".join(names) or "-", status, note)


# CA-bundle overrides: a custom bundle here replaces the system store for that tool, so a machine can
# look clean while its real trust anchor is still compromised. Env vars read by curl/OpenSSL, Node,
# Python requests, Git, the AWS SDKs; plus config a tool keeps in its own file.
CA_ENV_VARS = ["SSL_CERT_FILE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE",
               "AWS_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT", "DENO_CERT", "CARGO_HTTP_CAINFO"]
CA_CONFIG_CMDS = {  # tool: argv that prints the configured bundle path (empty/null if unset)
    "npm": ["npm", "config", "get", "cafile"],
    "pip": ["pip", "config", "get", "global.cert"],
    "git": ["git", "config", "--global", "--get", "http.sslCAInfo"],
    "yarn": ["yarn", "config", "get", "cafile"],
}


def check_overrides():
    found = {}  # path -> source label, so one custom bundle shared by several tools is tested once
    for var in CA_ENV_VARS:
        if os.environ.get(var):
            found.setdefault(os.path.realpath(os.path.expanduser(os.environ[var])), []).append(f"${var}")
    for tool, cmd in CA_CONFIG_CMDS.items():
        if not shutil.which(cmd[0]):
            continue
        out = run(*cmd).strip()
        # tools print their own "unset" marker: npm/yarn "null", pip "ERROR: No such key", git nothing
        if out and out.lower() not in ("null", "undefined", "none", "") and "error" not in out.lower() and "no such key" not in out.lower():
            found.setdefault(os.path.realpath(os.path.expanduser(out)), []).append(f"{tool} config")
    rows = []
    for path, sources in found.items():
        label = f"{path} (via {', '.join(sources)})"
        rows.append(test_bundle(path, label) or ("eMudhra CA", label, "-", "REVIEW", "configured CA bundle is missing or unreadable; the tool may fall back to the system store"))
    return rows


def check_stores():
    rows = check_os_store() + check_overrides()
    for p in sorted({os.path.realpath(p) for g in STORES for p in glob.glob(g)}):
        row = test_bundle(p)
        if row:
            rows.append(row)
    return rows


# --- Output -------------------------------------------------------------------------------------

# --- End of life: a branch that gets no more fixes will miss the next bug too, CVE or not -----------

EOL = ADVISORIES["eol"]
OS_NAMES = {"ubuntu": "Ubuntu", "debian": "Debian", "rhel": "Red Hat Enterprise Linux", "almalinux": "AlmaLinux", "rocky": "Rocky Linux"}


def os_row(os_text):
    """This Linux release as a row, so apply_eol judges it like any other version."""
    d = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', os_text or "", re.M))
    name = OS_NAMES.get(d.get("ID"))
    return [(name, "/etc/os-release", d["VERSION_ID"], "OK", "")] if name and d.get("VERSION_ID") else []


def apply_eol(rows, today=None):
    """OK on an ended branch becomes REVIEW; an ending branch (90 days) gets a note. Dates come from endoflife.date."""
    today = today or datetime.date.today().isoformat()
    soon = (datetime.date.fromisoformat(today) + datetime.timedelta(days=90)).isoformat()
    by_item = {i: p for p in EOL["products"] for i in p["items"]}
    out = []
    for item, where, v, status, note in rows:
        p, n = by_item.get(item), nums(str(v))
        cyc = next((c for c in p["cycles"] if n and nums(c) == n[:len(nums(c))]), None) if p else None
        end = p["cycles"][cyc] if cyc else False
        if end is True or (end and end <= today):
            gone = f"{item} {cyc} reached end of life{'' if end is True else ' on ' + end}: no more security fixes, move to {p['newest']}"
            if status in ("OK", "UNKNOWN"):
                status, note = "REVIEW", gone
            elif "end-of-life" not in note:
                note = f"{note}; {gone}" if note else gone
        elif end and end <= soon:
            note = (note + "; " if note else "") + f"{item} {cyc} gets security fixes until {end}, plan the move to {p['newest']}"
        out.append((item, where, v, status, note))
    return out


# --- Settings that blunt bugs nobody has found yet ------------------------------------------------
# Read-only: each is a command any user can run, and nothing is changed.

LISTENING = "Listening on the network"
MAC_SETTINGS = [  # (item, command, text when on, why it matters, how to turn it on)
    ("Setting: FileVault", ("fdesetup", "status"), "FileVault is On", "a lost or stolen Mac gives up its files",
     "System Settings > Privacy & Security > FileVault > Turn On"),
    ("Setting: Gatekeeper", ("spctl", "--status"), "assessments enabled", "apps that aren't signed and notarized open without a warning",
     "sudo spctl --global-enable"),
    ("Setting: System Integrity Protection", ("csrutil", "status"), "status: enabled", "malware running as root can change system files",
     "restart into Recovery (hold the power button), open Terminal, run: csrutil enable"),
    ("Setting: macOS firewall", ("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"), "is enabled",
     "anything listening on a port is reachable from the Wi-Fi you're on", "System Settings > Network > Firewall > on"),
]
SETTING_FIX = {item: (f"Turn on {item.split(': ')[1]}", how) for item, _, _, _, how in MAC_SETTINGS}
SETTING_FIX["Setting: automatic security updates"] = (
    "Turn on automatic security updates",
    "System Settings > General > Software Update > Automatic Updates > Install Security Responses and system files")
SETTING_FIX[LISTENING] = ("Check what's reachable from your network",
                          "quit what you don't need, bind dev servers to 127.0.0.1, and turn on a firewall "
                          "(Mac: System Settings > Network > Firewall; Linux: ufw or firewalld)")
APT_AUTO = ("sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades")
DNF_AUTO = ("sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer")


def local(addr):
    host = addr.rsplit(":", 1)[0]
    return host.startswith(("127.", "[::1]", "[::ffff:127.")) or host == "localhost"


def listening(lsof_out, path_of, skip=lambda path: path.startswith(("/System/", "/usr/libexec/", "/usr/sbin/")), info=None):
    """One REVIEW row per program taking connections from other machines; Apple's own daemons are left out."""
    ports, pid = {}, None
    for line in lsof_out.splitlines():
        if line.startswith("p"):
            pid = line[1:]
        elif line.startswith("n") and pid and not local(line[1:]):
            ports.setdefault(pid, set()).add(line[1:])
    return listen_rows(ports, path_of, skip, info)


def mac_proc_info(pids, read):
    """{pid: (command line, cwd)} in two calls: ps (-ww, so long command lines aren't cut) and lsof's cwd."""
    cmds, cwds, pid = {}, {}, None
    for line in read("ps", "-ww", "-o", "pid=,command=", "-p", ",".join(pids)).splitlines():
        p, _, c = line.strip().partition(" ")
        cmds[p] = c.strip()
    for line in read("lsof", "-a", "-d", "cwd", "-p", ",".join(pids), "-Fpn").splitlines():
        if line.startswith("p"):
            pid = line[1:]
        elif line.startswith("n") and pid:
            cwds[pid] = line[1:]
    return {p: (cmds.get(p, ""), cwds.get(p, "")) for p in pids}


def linux_proc_info(pids, proc="/proc"):
    out = {}
    for pid in pids:
        try:
            cmd = open(f"{proc}/{pid}/cmdline", "rb").read(1_000_000).replace(b"\0", b" ").decode(errors="replace").strip()
        except OSError:
            cmd = ""
        try:
            cwd = os.readlink(f"{proc}/{pid}/cwd")
        except OSError:  # another user's process, without root
            cwd = ""
        out[pid] = (cmd, cwd)
    return out


def proc_exe(pid):
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:  # another user's process, without root
        return ""


def ss_listening(ss_out, exe=proc_exe, info=None):
    """Linux: `ss -Hltnp`. Without root, other users' programs have no pid; they still get a row.
    sshd is left out: a server without it is the odd one."""
    ports, names = {}, {}
    for line in ss_out.splitlines():
        f = line.split()
        if len(f) < 4 or local(f[3]):
            continue
        m = re.search(r'\("([^"]+)",pid=(\d+)', line)
        pid = m.group(2) if m else ""
        names[pid] = m.group(1) if m else "a program run by another user (run as root to see which)"
        ports.setdefault(pid, set()).add(f[3])
    path_of = lambda pid: (pid and exe(pid)) or names[pid]
    return listen_rows(ports, path_of, lambda path: os.path.basename(path) == "sshd", info)


def listen_rows(ports, path_of, skip, info=None):
    """info(pids) -> {pid: (command line, cwd)}: when given, a listener that serves a package with an advisory gets that verdict."""
    rows, seen = [], {}
    shown = [(pid, addrs, path_of(pid) or f"pid {pid}") for pid, addrs in sorted(ports.items())]
    shown = [x for x in shown if not skip(x[2])]
    try:
        seen = info([pid for pid, _, _ in shown if pid]) if info and SERVER_PKGS else {}
    except Exception:  # ponytail: linking is a bonus; the plain listening rows must survive it
        seen = {}
    for pid, addrs, path in shown:
        addr = ", ".join(sorted(addrs))
        try:
            row, note = server_row(pid, path, addr, *seen.get(pid, ("", "")))
        except Exception:  # one odd process folder mustn't cost the other rows
            row, note = None, ""
        rows.append(row or (LISTENING, path, addr, "REVIEW", "takes connections from other machines on your network; check you meant that" + note))
    return rows


# A dev server only matters for some advisories when it listens on the network (Vite's CVE-2026-140097). The listener's command
# line and folder say which installed copy it runs, so "pins a bad vite" becomes "a bad vite is serving the network right now".
# Driven by an advisory's "server" field: bins (program names that serve), not (words that mean it doesn't: vite preview),
# with (a second package the fix also needs, from a version prefix on).
SERVER_PKGS = [p for p in PACKAGES if isinstance(p.get("server"), dict) and p.get("ecosystem") == "npm"]
SERVING = ": serving the network now"
RUNTIMES = ("node", "bun", "deno")


def pkg_dir(pkg, start):
    """Node's lookup upward from start: the real folder of <pkg>, or ""."""
    d = os.path.abspath(start)
    for _ in range(60):
        cand = os.path.join(d, pkg) if os.path.basename(d) == "node_modules" else os.path.join(d, "node_modules", pkg)
        if os.path.isfile(os.path.join(cand, "package.json")):
            return os.path.realpath(cand)
        d, last = os.path.dirname(d), d
        if d == last:
            break
    return ""


def pkg_version(d):
    """The version in d/package.json. Read like an untrusted file (as root this walks other users' folders): a FIFO or a link
    in its place is refused rather than waited on, and only the first 1 MB is read."""
    if not d:  # no folder: never fall back to ./package.json of wherever the scan was started
        return ""
    try:
        fd = os.open(os.path.join(d, "package.json"), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return ""
            v = json.loads(f.read(1_000_000)).get("version")
    except (OSError, ValueError, AttributeError):
        return ""
    return v if isinstance(v, str) and re.fullmatch(r"\d+\.\d+\.\d+[\w.+-]*", v) else ""


def server_row(pid, path, addr, cmd, cwd):
    """(advisory row or None, note for the plain listening row) for one listening process."""
    words, notes = cmd.split(), ""
    for adv in SERVER_PKGS:
        srv, pkg = adv["server"], adv["package"]
        d = ""
        for w in words:  # a path on the command line first: node_modules/.bin/vite resolves into the package (pnpm's too)
            if "/" in w:
                m = re.search(rf"^(.*/node_modules/{re.escape(pkg)})/", os.path.realpath(os.path.join(cwd or "/", w)))
                if m and os.path.isfile(m[1] + "/package.json"):
                    d = m[1]
                    break
        d = d or (pkg_dir(pkg, cwd) if cwd else "")
        v = pkg_version(d) if d else ""
        if not v:
            continue
        bad, extra = pkg_bad(adv, v), ""
        if (w := srv.get("with")) and v.startswith(w["from"]):
            wv = pkg_version(pkg_dir(w["package"], d))
            extra = f" with {w['package']} {wv or '(unreadable)'}"
            bad = bad or (bool(wv) and pkg_bad(w, wv))
            unsure = not wv and not bad
        else:
            unsure = False
        named = any(re.fullmatch(rf"{re.escape(b)}(?:\.[cm]?js)?", os.path.basename(x)) for x in words for b in srv["bins"])
        serves = named and not set(words) & set(srv.get("not", ()))
        runtime = os.path.basename(path) in RUNTIMES or bool(words) and os.path.basename(words[0]) in RUNTIMES
        proj = cwd or d.split("/node_modules/")[0]
        cves = ", ".join(adv.get("cves", [])) or adv["name"]
        what = f"{pkg} {v}{extra}"
        if bad and serves:
            return (adv["name"] + SERVING, proj, f"{v} on {addr}", "AFFECTED", f"{what} is serving {addr} (pid {pid}): the condition for {cves} "
                    f"is met now, because it listens on the network; stop it or bind it to 127.0.0.1, then {adv['cleanup']}"), ""
        if (bad or unsure) and (named or runtime):
            why = f"couldn't read {srv['with']['package']}, which the fix also needs" if unsure else \
                "the command line doesn't say it's the dev server" if not named else f"it runs as `{' '.join(set(words) & set(srv.get('not', ())))}`, which the advisory doesn't name"
            return (adv["name"] + SERVING, proj, f"{v} on {addr}", "REVIEW", f"{what} sits in the folder of a program serving {addr} "
                    f"(pid {pid}), so it may be exposed to {cves}: {why}; bind it to 127.0.0.1 or update ({adv['cleanup']})"), ""
        if not bad and not unsure and named:
            notes += f" ({what}: fixed for {cves})"
    return None, notes


RELOAD_SSH = "then: sudo systemctl reload ssh || sudo systemctl reload sshd"
SETTING_FIX["Setting: Linux firewall"] = (
    "Turn on a firewall", "sudo ufw allow OpenSSH && sudo ufw enable   # RHEL family: sudo systemctl enable --now firewalld")
SETTING_FIX["Setting: SSH password login"] = (
    "Turn off SSH password login", "check you can log in with a key first, then set PasswordAuthentication no in "
    "/etc/ssh/sshd_config and any file in /etc/ssh/sshd_config.d that sets it; " + RELOAD_SSH)
SETTING_FIX["Setting: SSH root login"] = (
    "Stop root logging in over SSH", "set PermitRootLogin prohibit-password in /etc/ssh/sshd_config; " + RELOAD_SSH)
SETTING_FIX["Setting: Docker ports past the firewall"] = (
    "Keep Docker's ports behind the firewall", "publish them as 127.0.0.1:PORT:PORT (docker run -p, compose ports:), "
    "or add DROP rules to the DOCKER-USER iptables chain")


def sshd_settings(path="/etc/ssh/sshd_config"):
    """({keyword: value}, files we couldn't read) as sshd sees them for a normal login: the first value wins,
    Include is read in place, and reading stops at the first Match block."""
    seen, unread = {}, []

    def walk(p):
        try:
            lines = open(p, errors="replace").read().splitlines()
        except OSError:
            unread.append(p)
            return False
        for line in lines:
            f = line.split("#", 1)[0].split(None, 1)
            if len(f) < 2:
                continue
            k, v = f[0].lower(), f[1].strip()
            if k == "match":
                return True
            if k == "include":
                for pat in v.split():
                    if any(walk(q) for q in sorted(glob.glob(pat if pat.startswith("/") else "/etc/ssh/" + pat))):
                        return True
            else:
                seen.setdefault(k, v.split()[0].lower())
        return False
    walk(path)
    return seen, unread


def linux_hardening(read=run, sshd_config="/etc/ssh/sshd_config", ufw_conf="/etc/ufw/ufw.conf"):
    rows = []
    try:  # ufw.service reports active even when ufw is disabled; its own conf says
        ufw = bool(re.search(r"^ENABLED=yes", open(ufw_conf).read(), re.M))
    except OSError:
        ufw = False
    on = ["ufw"] * ufw + [u for u in ("firewalld", "nftables") if read("systemctl", "is-active", u).strip() == "active"]
    if ufw or read("systemctl", "--version").strip():  # no systemd (a container): no row rather than a guess
        rows.append(("Setting: Linux firewall", ", ".join(on) or "ufw, firewalld, nftables", "on" if on else "off", "OK" if on else "REVIEW",
                     "" if on else "off: every listening port is reachable unless your provider's firewall (security group) blocks it"))
    published = []
    for line in read("docker", "ps", "--format", "{{.Names}}\t{{.Ports}}").splitlines():
        name, _, ports = line.partition("\t")
        published += [f"{name}:{p}" for p in dict.fromkeys(re.findall(r"(?:0\.0\.0\.0|\[::\]|:::?):(\d+)->", ports))]
    if on and published:
        rows.append(("Setting: Docker ports past the firewall", "docker ps", ", ".join(published), "REVIEW",
                     "Docker writes its own iptables rules, so the firewall doesn't block these published ports"))
    if os.path.exists(sshd_config):
        conf, unread = sshd_settings(sshd_config)
        caveat = f" (couldn't read {', '.join(unread)}: run as root to be sure)" if unread else ""
        pw = conf.get("passwordauthentication", "yes") == "yes"  # sshd's default is yes
        rows.append(("Setting: SSH password login", sshd_config, "on" if pw else "off", "REVIEW" if pw else "OK",
                     ("on: bots try passwords against every server all day" if pw else "") + caveat))
        root = conf.get("permitrootlogin", "prohibit-password") == "yes"
        if root:
            rows.append(("Setting: SSH root login", sshd_config, "yes", "REVIEW",
                         "root can log in over SSH" + (", with a password too" if pw else "") + caveat))
    return rows


# Post-quantum key exchange in the SSH client: a recorded session can be decrypted later once quantum computers break
# curve25519/ECDH ("harvest now, decrypt later"). OpenSSH takes the first algorithm in the client's list that the server
# also has, so post-quantum must come first, not just be present. A Dec 2026 PSA said macOS's /etc/ssh/crypto.conf puts
# ecdh-sha2-nistp256 first; whatever the cause, ssh -G shows the order ssh will really offer, without connecting.
# ponytail: reads the defaults and Host * only; a Host block that sets its own KexAlgorithms is not looked at.
SSH_KEX = "Setting: SSH post-quantum key exchange"
PQ_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com")  # the fix names only these, if this ssh has them


def ssh_kex_rows(read=run):
    offer = next((ln.split()[1].split(",") for ln in read("ssh", "-G", "pq-check.invalid").splitlines()
                  if ln.lower().startswith("kexalgorithms ") and len(ln.split()) > 1), None)
    if not offer:  # no ssh, or not OpenSSH: no row rather than a guess
        return []
    pq = lambda a: "mlkem" in a or "sntrup" in a
    if pq(offer[0]):
        return [(SSH_KEX, "ssh -G", offer[0], "OK", "")]
    have = [a for a in PQ_KEX if a in read("ssh", "-Q", "kex").split()]
    if not have:
        return [(SSH_KEX, "ssh -G", offer[0], "REVIEW", "this OpenSSH has no post-quantum key exchange (it needs 8.5 or later), "
                 "so a recorded session could be decrypted later")]
    return [(SSH_KEX, "~/.ssh/config", offer[0], "REVIEW", f"{offer[0]} comes first, so servers that also have post-quantum "
             f"key exchange still use it; fix: KexAlgorithms ^{','.join(have)}")]


# Post-quantum TLS on the client side: a server that offers X25519MLKEM768 still falls back to classical X25519 when the
# program connecting to it can't, and that traffic can be recorded now and decrypted later. OpenSSL 3.5 is the first
# release with ML-KEM in its default groups, so a Node or Python linked with anything older never offers it.
# ponytail: Node and Python only, as found by the Node.js and Python checks; LibreSSL 4+ and BoringSSL get no row rather than
# a guess. Add a runtime here (curl, nginx -V) when someone asks.
PQ_TLS = "Setting: post-quantum TLS"
# Apple's /usr/bin/python3 is a stub that asks to install the developer tools when they're missing: run the real ones it points to
APPLE_PY = (["/Library/Developer/CommandLineTools/usr/bin/python3", "/Applications/Xcode*.app/Contents/Developer/usr/bin/python3"]
            if sys.platform == "darwin" else ["/usr/bin/python3"])
PQ_TLS_CMD = {"node": ("-p", "process.versions.openssl"), "python3": ("-c", "import ssl; print(ssl.OPENSSL_VERSION)")}


def pq_tls_row(path, out):
    m = re.search(r"^(?:OpenSSL )?(\d+\.\d+\.\d+)", out.strip()) or re.match(r"LibreSSL (\d+\.\d+\.\d+)", out.strip())
    if not m:  # couldn't run it, or a library we don't judge
        return []
    is_libre = out.strip().startswith("LibreSSL")
    lib = ("LibreSSL " if is_libre else "OpenSSL ") + m[1]
    ok = (nums(m[1]) >= (4, 3)) if is_libre else (nums(m[1]) >= (3, 5))
    return [(PQ_TLS, path, lib, "OK" if ok else "REVIEW", "" if ok else
             "can't offer post-quantum key exchange (needs OpenSSL 3.5+ or LibreSSL 4.3+), so its connections use classical "
             "X25519 even to servers that support ML-KEM, and recorded traffic could be decrypted later")]


def pq_curl_rows(read=run, paths=None):
    rows = []
    for b in (paths if paths is not None else binaries("curl", "/opt/homebrew/opt/curl/bin/curl", "/usr/local/opt/curl/bin/curl", "/usr/bin/curl")):
        out = read(b, "-V")
        if m := re.search(r"\b(OpenSSL|LibreSSL)/(\d+\.\d+\.\d+)", out):
            rows += pq_tls_row(b, f"{m[1]} {m[2]}")
    return rows


def pq_sshd_rows(read=run, sshd_config="/etc/ssh/sshd_config"):
    if not os.path.exists(sshd_config):
        return []
    ver_out = read("sshd", "-V") or read("/usr/sbin/sshd", "-V") or read("ssh", "-V")
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", ver_out)
    if not m:
        return []
    v = (int(m[1]), int(m[2]))
    if v < (9, 0):
        return [(SSH_KEX, sshd_config, f"OpenSSH {v[0]}.{v[1]}", "REVIEW",
                 "OpenSSH server before 9.0 has no post-quantum key exchange; upgrade to 9.0+ (9.9+ for ML-KEM)")]
    conf, _ = sshd_settings(sshd_config)
    kex = conf.get("kexalgorithms", "")
    if not kex or kex.startswith(("^", "+")):
        return [(SSH_KEX, sshd_config, f"OpenSSH {v[0]}.{v[1]}", "OK", "")]
    if kex.startswith("-"):
        removed = kex[1:].lower()
        if "mlkem" in removed and "sntrup" in removed:
            return [(SSH_KEX, sshd_config, kex, "REVIEW", "sshd KexAlgorithms removes both ML-KEM and sntrup761 post-quantum methods")]
        return [(SSH_KEX, sshd_config, f"OpenSSH {v[0]}.{v[1]}", "OK", "")]
    if any(t in kex.lower() for t in ("mlkem", "sntrup")):
        return [(SSH_KEX, sshd_config, kex.split(",")[0], "OK", "")]
    return [(SSH_KEX, sshd_config, kex.split(",")[0], "REVIEW",
             "sshd KexAlgorithms replaces the default list without mlkem768 or sntrup761; add a post-quantum method")]


def pq_system_openssl_rows(read=run, cnf_paths=("/etc/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf", "/etc/crypto-policies/back-ends/opensslcnf.config")):
    rows, sys_ver = [], ""
    out = read("openssl", "version")
    if m := re.search(r"OpenSSL (\d+\.\d+\.\d+)", out):
        sys_ver = m[1]
        if nums(sys_ver) < (3, 5):
            rows.append((PQ_TLS, "system libssl", f"OpenSSL {sys_ver}", "REVIEW",
                         "system OpenSSL is older than 3.5, so programs linked to it can't offer ML-KEM by default"))
        else:
            rows.append((PQ_TLS, "system libssl", f"OpenSSL {sys_ver}", "OK", ""))
    for p in cnf_paths:
        if not os.path.isfile(p):
            continue
        try:
            lines = open(p, errors="replace").read().splitlines()
        except OSError:
            continue
        for idx, ln in enumerate(lines, 1):
            code = ln.split("#", 1)[0].strip()
            if m := re.match(r"(?i)^Groups\s*=\s*(.+)$", code):
                val = m[1].strip()
                first = val.split(":")[0].strip()
                if "mlkem" not in first.lower():
                    rows.append((PQ_TLS, f"{p}:{idx}", f"Groups = {val[:40]}", "REVIEW",
                                 "OpenSSL Groups doesn't put ML-KEM first, so TLS falls back to classical key exchange"))
    return rows, sys_ver


def pq_server_tls_rows(read=run, sys_openssl="",
                       nginx_globs=("/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"),
                       apache_globs=("/etc/apache2/apache2.conf", "/etc/apache2/mods-enabled/ssl.conf", "/etc/apache2/sites-enabled/*.conf",
                                     "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf")):
    rows = []
    ng_out = read("nginx", "-V")
    if m := re.search(r"(?:running|built) with (OpenSSL|LibreSSL) (\d+\.\d+\.\d+)", ng_out):
        if not (m[1] == "OpenSSL" and m[2] == sys_openssl):
            rows += pq_tls_row("nginx", f"{m[1]} {m[2]}")
    for g in nginx_globs:
        for p in sorted(glob.glob(g)):
            if not os.path.isfile(p):
                continue
            try:
                lines = open(p, errors="replace").read().splitlines()
            except OSError:
                continue
            for idx, ln in enumerate(lines, 1):
                code = ln.split("#", 1)[0]
                if m := re.search(r"\bssl_ecdh_curve\s+([^;]+);", code):
                    val = m[1].strip()
                    if "mlkem" not in val.split(":")[0].lower():
                        rows.append((PQ_TLS, f"{p}:{idx}", f"ssl_ecdh_curve {val[:40]}", "REVIEW",
                                     "nginx ssl_ecdh_curve doesn't put X25519MLKEM768 first"))
    for g in apache_globs:
        for p in sorted(glob.glob(g)):
            if not os.path.isfile(p):
                continue
            try:
                lines = open(p, errors="replace").read().splitlines()
            except OSError:
                continue
            for idx, ln in enumerate(lines, 1):
                code = ln.split("#", 1)[0]
                if m := re.search(r"(?i)\bSSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+([^\s#]+)", code):
                    val = m[1].strip().strip("\"'")
                    if "mlkem" not in val.split(":")[0].lower():
                        rows.append((PQ_TLS, f"{p}:{idx}", f"SSLOpenSSLConfCmd {val[:40]}", "REVIEW",
                                     "Apache TLS group list doesn't put X25519MLKEM768 first"))
    return rows


GO_BUILDINF = b"\xff Go buildinf:"


def pq_go_rows(paths=None):
    """Go programs on PATH that link crypto/tls: Go 1.24+ enables X25519MLKEM768 unless tlsmlkem=0."""
    rows, seen = [], set()
    if paths is None:
        dirs = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d and os.path.isdir(d)]
        cands = []
        for d in dict.fromkeys(dirs):
            try:
                for fn in os.listdir(d):
                    p = os.path.join(d, fn)
                    if os.path.isfile(p) and os.access(p, os.X_OK):
                        rp = os.path.realpath(p)
                        if rp not in seen:
                            seen.add(rp)
                            cands.append(rp)
            except OSError:
                continue
    else:
        cands = list(paths)
    for p in cands:
        try:
            sz = os.path.getsize(p)
            if sz < 64_000 or sz > 80_000_000:
                continue
            with open(p, "rb") as fh:
                head = fh.read(256_000)
                if GO_BUILDINF not in head:
                    continue
                data = head + fh.read(80_000_000)
        except OSError:
            continue
        if b"crypto/tls" not in data:
            continue
        m = re.search(rb"go1\.(\d+)(?:\.(\d+))?", data[data.find(GO_BUILDINF):data.find(GO_BUILDINF) + 4096]) or re.search(rb"\bgo1\.(\d+)\.(\d+)\b", data)
        if not m:
            continue
        minor, patch = int(m[1]), int(m[2] or 0)
        ver_str = f"go1.{minor}.{patch}" if m[2] is not None else f"go1.{minor}"
        disabled = bool(re.search(rb"tls(?:mlkem|kyber)=0", data))
        if minor < 24:
            rows.append((PQ_TLS, p, ver_str, "REVIEW", "built with Go < 1.24 (crypto/tls has no ML-KEM by default; rebuild with Go 1.24+)"))
        elif disabled:
            rows.append((PQ_TLS, p, f"{ver_str} (tlsmlkem=0)", "REVIEW", "built with tlsmlkem=0, which disables post-quantum TLS"))
        else:
            rows.append((PQ_TLS, p, ver_str, "OK", ""))
    return rows


def pq_summary(rows):
    pq = [r for r in rows if r[0] in (PQ_TLS, SSH_KEX)]
    ready = sum(r[3] == "OK" for r in pq)
    needs = sum(r[3] in ("REVIEW", "AFFECTED") for r in pq)
    return {"ready": ready, "needs_work": needs, "total": ready + needs}


def check_pq_tls(read=run):
    rows = []
    for adv in ADVISORIES["versions"]:
        if adv.get("binary") in PQ_TLS_CMD:
            for b in binaries(adv["binary"], *adv.get("globs", []), *(APPLE_PY if adv["binary"] == "python3" else [])):
                rows += pq_tls_row(b, read(b, *PQ_TLS_CMD[adv["binary"]]))
    rows += pq_curl_rows(read) + pq_go_rows()
    if sys.platform.startswith("linux"):
        sys_rows, sys_ver = pq_system_openssl_rows(read)
        rows += sys_rows + pq_server_tls_rows(read, sys_openssl=sys_ver) + pq_sshd_rows(read)
    return rows


def check_settings(read=run):
    rows = ssh_kex_rows(read)
    if sys.platform == "darwin":
        for item, cmd, on_text, why, _ in MAC_SETTINGS:
            out = read(*cmd)
            if out.strip():  # missing tool (older macOS, a container): no row rather than a guess
                on = on_text in out
                rows.append((item, " ".join(cmd), "on" if on else "off", "OK" if on else "REVIEW", "" if on else f"off: {why}"))
        su = read("defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate")
        off = re.search(r"\b(CriticalUpdateInstall|ConfigDataInstall) = 0;", su)  # absent means the default, which is on
        rows.append(("Setting: automatic security updates", "/Library/Preferences/com.apple.SoftwareUpdate", "off" if off else "on",
                     "REVIEW" if off else "OK", "off: security fixes wait until someone installs them by hand" if off else ""))
        rows += listening(read("lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pn"),
                          lambda pid: read("ps", "-p", pid, "-o", "comm=").strip(), info=lambda pids: mac_proc_info(pids, read))
        return rows
    if sys.platform.startswith("linux"):
        rows += ss_listening(read("ss", "-Hltnp"), info=linux_proc_info)
        rows += linux_hardening(read)
    if shutil.which("apt-get"):
        conf = "".join(open(f, errors="replace").read() for f in glob.glob("/etc/apt/apt.conf.d/*") if os.path.isfile(f))
        on = bool(shutil.which("unattended-upgrade")) and re.search(r'Unattended-Upgrade\s+"1"', conf)
        rows.append(("Setting: automatic security updates", "unattended-upgrades", "on" if on else "off", "OK" if on else "REVIEW",
                     "" if on else "off: security fixes wait until someone runs apt"))
    elif shutil.which("dnf"):
        on = any(read("systemctl", "is-enabled", t).strip() == "enabled"
                 for t in ("dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer"))
        rows.append(("Setting: automatic security updates", "dnf-automatic", "on" if on else "off", "OK" if on else "REVIEW",
                     "" if on else "off: security fixes wait until someone runs dnf"))
    return rows


STATUSES = ("AFFECTED", "REVIEW", "UNKNOWN", "OK", "NOT FOUND")


# From ubuntu.com/blog/fixes-available-in-proposed-pocket-for-cve-2026-98432 (kernels installed via a meta-package)
PROPOSED_KERNEL = ("sudo add-apt-repository --component main --pocket proposed http://archive.ubuntu.com/ubuntu && sudo apt update && "
                   "dpkg-query -W -f '${source:Package}\\t${binary:Package}\\n' | awk '$1 ~ \"^linux-meta\" { print $2 }' | "
                   "xargs sudo apt install -t \"$(. /etc/os-release && echo $VERSION_CODENAME)-proposed\" --only-upgrade && sudo reboot")


def fix_for(item, where, note=""):
    """One (title, command) for an actionable row, or None. Rows with the same command collapse into
    one job in the fix plan, so 15 Node installs or 80 venvs become a single step."""
    w = where.lower()
    if item == "Node.js":
        if ".nvm" in w:
            return ("Replace end-of-life Node versions under nvm",
                    "nvm install --lts && nvm alias default 'lts/*'   # then: nvm uninstall <each old version>")
        if ".volta" in w:
            return ("Upgrade the Volta-managed Node", "volta install node@22")
        return ("Upgrade Homebrew Node to a patched release", "brew upgrade node")
    if item == "eMudhra CA":
        if "keychain" in w:
            return ("Install pending macOS updates (system Keychain trust)", "softwareupdate --install --all")
        if "nssckbi" in w or "firefox" in w or "thunderbird" in w:  # not a bare "nss": it is inside "openssl"
            return ("Update Firefox / Thunderbird (they carry their own roots)", "update Firefox/Thunderbird to the latest version")
        if "cacerts" in w or "/java/" in w or "jvm" in w:
            return ("Update the Java trust store", "update the JDK, or: keytool -delete -alias <cracked alias> -keystore <cacerts>")
        if "/usr/lib/python3/dist-packages/" in w:
            return ("Update the distro's Python packages that ship their own CA bundle", "sudo apt update && sudo apt upgrade   # once the distro drops the root")
        if "certifi" in w:  # before site-packages and /vendor/: pip ships certifi under pip/_vendor/certifi
            return ("Update certifi in affected virtualenvs (after a fixed release ships)", "pip install -U certifi   # run in each affected venv")
        if "/vendor/" in w:  # composer convention; note /vendor/ not _vendor/ (python)
            return ("Refresh vendored CA bundles (e.g. PHP/composer packages)", "composer update   # in each project shipping its own cacert.pem")
        if "site-packages" in w:
            return ("Update Python packages that ship their own CA bundle", "pip install -U <package>   # e.g. botocore, once it drops the root")
        if "(via" in where:
            return ("Fix the custom CA bundle pointed to by an env var / tool config", "point the override at a patched bundle, or unset it to use the system store")
        if old_brew_bundle(where):
            return ("Replace CA bundles left by an older Homebrew in /usr/local",
                    f"cp {BREW_BUNDLE} <each file listed>   # or: /usr/local/bin/brew uninstall openssl openssl@1.1")
        if "app CA bundles" in where:  # shipped inside a gem, an app or a runtime: the system's package manager doesn't own them
            return ("Update the packages and apps that ship their own CA bundle",
                    "update whatever owns each file (its folder names the gem, app or runtime); the system bundle isn't the problem here")
        return ("Update the system CA bundle (OpenSSL / curl / git)",
                "brew upgrade ca-certificates   # Linux: sudo update-ca-certificates  (Red Hat: sudo update-ca-trust)")
    if item == "PHP":
        return ("Upgrade PHP and restart workers", "upgrade to 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35, then restart PHP-FPM")
    if item == "BIND":
        return ("Upgrade BIND", "upgrade to 9.20.30+ / 9.21.27+")
    if item == "GitLab":
        return ("Upgrade self-managed GitLab", "upgrade to 19.5.1 (or the latest patch for your branch, back to 18.11.13)")
    if item == "LiteLLM":
        return ("Remove the backdoored LiteLLM and rotate credentials",
                "don't pip install first; delete cook.pth/cook.py/sitecustomize.py, kill the daemon, rebuild pinned to 1.106.2, rotate keys")
    if item == "Google Chrome / Chromium":
        if w.startswith(("/applications", "/users")):
            return ("Update Chrome and relaunch it", "Chrome menu > Settings > About Chrome, let it update, then click Relaunch")
        return ("Update Chrome / Chromium and restart it",
                "sudo apt update && sudo apt upgrade   # dnf: sudo dnf upgrade   snap: sudo snap refresh chromium")
    if item == CHROMIUM["name"]:  # ponytail: the latest Playwright/Puppeteer lag Chrome, so upgrading them isn't the fix
        if "puppeteer" in w:
            return ("Run Puppeteer on your installed Chrome and delete its cached browsers",
                    "puppeteer.launch({ channel: 'chrome' })   # keep Chrome updated; then: rm -rf ~/.cache/puppeteer")
        return ("Run Playwright on your installed Chrome, sandbox on, and delete its cached browsers",
                "chromium.launch({ channel: 'chrome', chromiumSandbox: true })   # MCP: npx @playwright/mcp@<pinned> --browser chrome; then delete the chromium* folders in the ms-playwright cache")
    if item == "Git":
        if "/xcode.app/" in w or "/commandlinetools/" in w:
            return ("Update Apple's Git", "softwareupdate --list, then install the Command Line Tools or Xcode update it shows")
        if "/homebrew/" in w or w.startswith("/usr/local/"):
            return ("Upgrade Homebrew Git", "brew upgrade git")
    if item == "curl" and ("/homebrew/" in w or w.startswith("/usr/local/")):
        return ("Upgrade Homebrew curl", "brew upgrade curl")
    if item == OSV_ITEM:
        return ("Update vulnerable dependencies",
                "upgrade each to the fixed version shown, then refresh the lockfile (npm install, uv lock, poetry lock, cargo update, go get)")
    if item == ELECTRON["name"]:
        return ("Update apps built on an unsupported Electron",
                "update each app from its own menu or site; if it is already current, ask its maker for a build on a supported Electron, and don't open untrusted links or files in it")
    if item == "Microsoft Edge":
        return ("Update Edge and restart it", "Edge menu > Settings > About Microsoft Edge (edge://settings/help), then Restart")
    if item == "Brave":
        return ("Update Brave and relaunch it", "Brave menu > About Brave (brave://settings/help), then Relaunch")
    if item == MCP["name"]:
        if note.startswith("remote code"):
            return ("Remove the Puppeteer MCP server (no fix is coming)",
                    "delete the server-puppeteer entry from the config; for a browser use @playwright/mcp or chrome-devtools-mcp")
        return ("Replace archived @modelcontextprotocol servers", "switch each one to the vendor's own server, e.g. github/github-mcp-server")
    if item == SKILLS["name"]:
        if note.startswith(("named in", "matches an")):
            return ("Remove known-malicious skills and rotate keys", "delete the skill folder, check SOUL.md / MEMORY.md for changes, rotate every key it could reach")
        return ("Read the flagged skill files before you keep using them", "open each file listed; remove the skill if you can't explain what it does")
    if item == "AI agent: skill changes":
        return ("Read what changed in your skills", "open each skill listed and diff it against its source; remove it if you can't explain the change")
    if item == SETUP_CHANGES:
        return ("Check the MCP servers and hooks that are new or changed", "open each config listed; remove the entry if you didn't add or change it yourself")
    if item == "AI agent: hooks":
        return ("Check what each hook runs", "read the hooks.json listed; remove the plugin if a hook runs something you don't recognise")
    if item == AGENT_FEED["name"]:
        return ("Update MCP servers that have known advisories",
                "in the MCP config listed, set the package to the fixed version in the note, e.g. npx -y <package>@<fixed version>, and restart the agent")
    if item == AGENT_TOOLS:
        return ("Update coding agents that have known advisories", "update the agent to the version in the note (claude update, or npm install -g <package>@latest) and restart it")
    if item == "AI agent: unpinned MCP servers":
        return ("Pin MCP server versions", "replace @latest or a bare package name with an exact version, e.g. npx -y @playwright/mcp@0.0.84")
    if item == "AI agent: permissions":
        return ("Make your coding agent ask before it runs commands",
                'Claude Code: drop "Bash" from permissions.allow and defaultMode bypassPermissions; Codex: approval_policy = "on-request", sandbox_mode = "workspace-write"')
    if item == "AI agent: secrets in reach":
        if "/.ssh/" in where:
            return ("Put a passphrase on SSH private keys", "ssh-keygen -p -f <key>   # macOS: then ssh-add --apple-use-keychain <key>")
        if os.path.basename(where) in {os.path.basename(h) for h in HISTORY_FILES}:
            return ("Rotate keys found in shell history and clear those lines",
                    "rotate each key at its provider first, then remove the matching lines from your history file")
        if any(where.endswith("/" + rel) for rel, *_ in DEPLOY_CRED_PATHS) or where.endswith("/.docker/config.json"):
            return ("Replace static deploy credentials on disk with short-lived or keyring auth",
                    "AWS: aws sso login; Docker: set credsStore; gh: gh auth login (keyring); npm: use ${NPM_TOKEN}; PyPI: Trusted Publishers")
        if not os.path.basename(where).startswith(".env"):
            return ("Rotate the keys left in project files and move them out",
                    "rotate each key at its provider first (a key that sat in a file may already be known), then read it from the "
                    "environment or a secret manager; if the file was ever committed, the key is in git history too")
        return ("Keep agents away from .env files",
                'add "permissions": {"deny": ["Read(./.env*)"]} to the project\'s .claude/settings.json, or keep secrets in a secret manager')
    if item == "Setting: automatic security updates" and where in ("unattended-upgrades", "dnf-automatic"):
        return ("Turn on automatic security updates", APT_AUTO if where == "unattended-upgrades" else DNF_AUTO)
    if item == PQ_TLS:
        if "node" in os.path.basename(w):
            return ("Move Node to a release built with OpenSSL 3.5+", "nvm install --lts, brew upgrade node, or your installer's "
                    "current release (node -p process.versions.openssl shows it); remove old versions you no longer use")
        return ("Move Python to a build linked with OpenSSL 3.5+", "brew upgrade python, or pyenv install a current version (it builds "
                "against Homebrew's OpenSSL); remove old versions you no longer use. Apple's /usr/bin/python3 updates only with Xcode")
    if item == SSH_KEX:
        line = note.rpartition("fix: ")[2] if "fix: " in note else ""
        return ("Put post-quantum key exchange first in SSH", f"add '{line}' at the top of ~/.ssh/config, above any Host line "
                "(the ^ keeps the other methods as fallbacks)") if line else (
                "Update OpenSSH to a release with post-quantum key exchange",
                "Mac: softwareupdate --install --all, or brew install openssh; Linux: update the openssh-client package")
    if item in SETTING_FIX:
        return SETTING_FIX[item]
    if item in OS_NAMES.values():
        return (f"Move to a supported {item} release", "plan the upgrade (Ubuntu: sudo do-release-upgrade), or buy the vendor's extended support")
    if item == "Docker":
        return ("Rebuild the affected Docker image", "remove the image, rebuild from a patched base, rotate any keys it held")
    plan = next((a["plan"] for a in ADVISORIES["versions"] + PACKAGES + ADVISORIES.get("iocs", []) if a["name"] == item and "plan" in a), None)
    if plan:
        return tuple(plan)
    adv = next((a for a in DISTRO if a["name"] == item), None)
    if adv and where.endswith(("(apt)", "(dnf)")):
        if "-proposed pocket" in note:  # a plain upgrade won't pick it up; Ubuntu's own steps
            return (f"Install the fixed kernel from -proposed and reboot ({item}), or wait for -updates", PROPOSED_KERNEL)
        if note.startswith("no fixed"):  # upgrading won't help yet: the workaround is the job
            return (f"Work around {item} until your distro ships a fix", adv.get("mitigation", "watch for the update"))
        if adv.get("kernel"):
            cmd = "sudo apt update && sudo apt full-upgrade" if where.endswith("(apt)") else "sudo dnf upgrade 'kernel*'"
            return (f"Update the kernel and reboot ({item})", cmd + " && sudo reboot")
        pkg = where.rsplit(" (", 1)[0]
        cmd = (f"sudo apt update && sudo apt install --only-upgrade {pkg}" if where.endswith("(apt)")
               else f"sudo dnf upgrade {pkg}")
        return (f"Update {item}" + (f", then {adv['after_fix']}" if adv.get("after_fix") else ""), cmd)
    return None


def bundle_count(where):
    m = re.match(r"(\d+) app CA bundles", where)
    return int(m.group(1)) if m else 1


def fix_plan(rows):
    """Deduplicated, prioritized actions from AFFECTED/REVIEW rows: [(worst_status, title, command, count, examples)]."""
    groups = {}
    for item, where, _, status, note in rows:
        if status not in ("AFFECTED", "REVIEW"):
            continue
        fix = fix_for(item, str(where), note or "")
        if not fix:
            continue
        title, command = fix
        g = groups.setdefault(command, {"title": title, "statuses": set(), "count": 0, "examples": []})
        g["statuses"].add(status)
        g["count"] += bundle_count(str(where))
        if len(g["examples"]) < 3 and str(where) not in g["examples"]:
            g["examples"].append(str(where))
    plan = [("AFFECTED" if "AFFECTED" in g["statuses"] else "REVIEW", g["title"], cmd, g["count"], g["examples"])
            for cmd, g in groups.items()]
    return sorted(plan, key=lambda x: (STATUSES.index(x[0]), -x[3]))


RUN_CMD = "curl -fsSL https://amiaffected.now/run | sh"


def share_line(rows):
    """The line that asks people to pass the check on: worded for whether anything here was affected."""
    if any(r[3] == "AFFECTED" for r in rows):
        return "Colleagues on the same setup are likely affected too. Send them the check: "
    return "Nothing affected here. To check a colleague's laptop or a server, send them: "


JSON_SCHEMA_VERSION = 2
ADVISORY_ID_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|MAL-\d{4}-\d+|USN-\d+-\d+|RHSA-\d{4}:\d+|DSA-\d+-\d+|ALSA-\d{4}:\d+|ELSA-\d{4}-\d+)\b")
APPLICABILITY_MAP = {"AFFECTED": "affected", "REVIEW": "review", "OK": "not_affected", "UNKNOWN": "unknown", "NOT FOUND": "not_found"}
REMEDIATION_MAP = {"AFFECTED": "open", "REVIEW": "open", "OK": "resolved", "UNKNOWN": "unknown", "NOT FOUND": "not_applicable"}


def _advisory_cves_by_name():
    out = {}
    for sec in ("versions", "distro", "packages"):
        for a in ADVISORIES.get(sec, []):
            if a.get("name") and a.get("cves"):
                out[a["name"]] = list(a["cves"])
    return out


def finding_record(row, root="", assessed_at="", rule_version="", cve_map=None):
    """Durable, versioned JSON record for one finding row while keeping legacy top-level keys (item, where, found, status, note)."""
    item, where, found, status, note = row
    rel_where = where.replace(root, "") if root else where
    norm_found = re.sub(r"line \d+", "line", str(found))
    fid = "af-" + hashlib.sha256(f"{item}\0{rel_where}\0{norm_found}".encode()).hexdigest()[:12]
    rule_id = re.sub(r"[^a-z0-9]+", "-", item.lower()).strip("-") or "check"
    ids = set(ADVISORY_ID_RE.findall(f"{found} {note}"))
    if cve_map and status in ("AFFECTED", "REVIEW"):
        base_item = item.removesuffix(SERVING) if item.endswith(SERVING) else item
        ids.update(cve_map.get(base_item, ()))
    exploited = bool(status in ("AFFECTED", "REVIEW") and (
        any(i.startswith("MAL-") for i in ids)
        or re.search(r"(?i)\b(CISA KEV|exploited|known malicious|serving the network now|malicious)\b", f"{found} {note}")))
    source = ("osv" if item == OSV_ITEM else "org" if item in (ORG_ITEM, ORG_ITEM + " file") else
              "agent" if item.startswith("AI agent") or item == MCP["name"] else
              "distro" if "(apt)" in item or "(dnf)" in item else "curated")
    return {
        "id": fid,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "item": item,
        "where": where,
        "found": found,
        "status": status,
        "applicability": APPLICABILITY_MAP.get(status, "unknown"),
        "remediation_status": REMEDIATION_MAP.get(status, "unknown"),
        "exploited": exploited,
        "is_new": str(note).startswith("NEW: "),
        "advisories": sorted(ids),
        "note": note,
        "evidence": {"source": source, "location": where, "observed": found, "detail": note, "assessed_at": assessed_at},
    }


def json_report(rows, root="", machine=None, agents=None, org=None, repos=None):
    """Schema v2 JSON payload for --json (local scan, --files-only, and --org). Backward compatible with v1 consumers."""
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rel = release_of(os.path.join(HERE, "advisories.json"))
    rel_line = release_line()
    rule_ver = rel.get("released", "unstamped")
    cve_map = _advisory_cves_by_name()
    records = [finding_record(r, root=root, assessed_at=now, rule_version=rule_ver, cve_map=cve_map) for r in rows]
    summary = {
        "total": len(records),
        "affected": sum(r["status"] == "AFFECTED" for r in records),
        "review": sum(r["status"] == "REVIEW" for r in records),
        "unknown": sum(r["status"] == "UNKNOWN" for r in records),
        "ok": sum(r["status"] == "OK" for r in records),
        "not_found": sum(r["status"] == "NOT FOUND" for r in records),
        "new": sum(r["is_new"] for r in records),
        "exploited": sum(r["exploited"] for r in records),
    }
    doc = {
        "schema_version": JSON_SCHEMA_VERSION,
        "release": rel_line,
        "generated": now,
        "tool": {"name": "secinspect.py", "script_sha256": rel.get("script_sha256", ""),
                 "advisories_released": rule_ver, "signed": "signed by release key" in rel_line},
        "summary": summary,
    }
    if org is not None:
        doc["org"] = org
        doc["repos"] = repos or {}
    else:
        doc["machine"] = machine if machine is not None else platform.node()
        doc["root"] = root
    doc["findings"] = records
    pq = pq_summary(rows)
    if pq["total"]:
        doc["post_quantum"] = pq
    if agents is not None:
        doc["agents"] = agents
    return doc


def sarif_report(rows, root="", org=None):
    """SARIF 2.1.0 payload for --sarif FILE (GitHub Code Scanning, SonarQube sonar.sarifReportPaths, DefectDojo)."""
    doc = json_report(rows, root=root, org=org)
    rel_ver = (doc["tool"].get("advisories_released") or "0.0.0")[:10]
    root_abs = os.path.abspath(root) if root else ""
    rules_by_id, results = {}, []
    for f in doc["findings"]:
        if f["status"] not in ("AFFECTED", "REVIEW", "UNKNOWN"):
            continue
        rid = f["rule_id"]
        if rid not in rules_by_id:
            tags = ["security", f["evidence"]["source"]]
            if f["exploited"]:
                tags.append("exploited")
            rules_by_id[rid] = {
                "id": rid,
                "name": re.sub(r"[^A-Za-z0-9]", "", f["item"].title()) or rid,
                "shortDescription": {"text": f["item"]},
                "helpUri": "https://amiaffected.now/advisories/",
                "properties": {"tags": tags, "security-severity": "9.0" if f["exploited"] else ("7.5" if f["status"] == "AFFECTED" else "4.5")},
            }
        where = str(f["where"] or ".")
        line_no = None
        m_line = re.search(r"(?:,\s*line\s+|:)(\d+)\s*$", where)
        if m_line:
            line_no = max(1, int(m_line.group(1)))
            where = where[:m_line.start()]
        elif (m_fl := re.search(r"\bline\s+(\d+)\b", str(f["found"]))):
            line_no = max(1, int(m_fl.group(1)))
        where = re.sub(r"\s+\([^)]+\)$", "", where).strip() or "."
        if root_abs and os.path.isabs(where):
            try:
                relp = os.path.relpath(where, root_abs)
                if not relp.startswith(".."):
                    where = relp
            except ValueError:
                pass
        uri = where.replace("\\", "/").lstrip("/") or "."
        phys = {"artifactLocation": {"uri": uri}}
        if line_no:
            phys["region"] = {"startLine": line_no}
        msg = f"{f['item']}: {f['found']}" + (f" — {f['note']}" if f["note"] else "")
        results.append({
            "ruleId": rid,
            "level": {"AFFECTED": "error", "REVIEW": "warning", "UNKNOWN": "note"}[f["status"]],
            "message": {"text": msg},
            "locations": [{"physicalLocation": phys}],
            "partialFingerprints": {"primaryLocationLineHash": f["id"]},
            "properties": {"status": f["status"], "exploited": f["exploited"], "advisories": f["advisories"], "source": f["evidence"]["source"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Am I affected?", "informationUri": "https://amiaffected.now",
                                "semanticVersion": rel_ver, "rules": list(rules_by_id.values())}},
            "results": results,
        }],
    }


def org_main(args):
    """--org: the table (control characters stripped: paths come from other people's repos), then --json / --html if asked."""
    try:
        get = functools.partial(github, token=github_token())
        offline = bool(getattr(args, "no_update_check", False) or os.environ.get("SECINSPECT_NO_UPDATE_CHECK"))
        rows, code = org_rows(args.org, get, include_archived=args.include_archived, offline=offline)
    except GitHubError as e:
        print(f"org: {e}", file=sys.stderr)
        return 3
    clean = [tuple(re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(c)) for c in r) for r in rows]
    widths = [min(60, max(len(r[i]) for r in clean)) for i in range(4)]
    for r in clean:
        print(("\n" if r[0] == ORG_ITEM else "") + "  ".join(c.ljust(w) for c, w in zip(r, widths)), r[4])
    counts = {b: sum(r[0] == ORG_ITEM and r[2] == b for r in rows) for b in ORG_BUCKETS}
    print("\n" + ", ".join(f"{b}: {n}" for b, n in counts.items() if n), file=sys.stderr)
    if args.json:
        json.dump(json_report(rows, org=args.org, repos=counts), open(args.json, "w"), indent=1)
        print(f"JSON written to {os.path.abspath(args.json)}", file=sys.stderr)
    if getattr(args, "sarif", None):
        json.dump(sarif_report(rows, org=args.org), open(args.sarif, "w"), indent=1)
        print(f"SARIF written to {os.path.abspath(args.sarif)}", file=sys.stderr)
    if args.html:
        html_report(rows, args.html, subject=f"GitHub: {args.org}")
        print(f"Report written to {os.path.abspath(args.html)}", file=sys.stderr)
    return code


def html_report(rows, path, subject=None):
    e = html.escape
    cls = lambda s: s.replace(" ", "")
    pq = pq_summary(rows)
    pq_html = (f'<p class="sub">Post-quantum readiness: <b>{pq["ready"]} of {pq["total"]}</b> ready'
               + (f', {pq["needs_work"]} to review' if pq["needs_work"] else '') + '.</p>') if pq["total"] and not subject else ""
    counts = "".join(f'<div class="stat {cls(s)}"><b>{sum(r[3] == s for r in rows)}</b>{s.lower()}</div>' for s in STATUSES) + pq_html

    # Fix plan: one card per distinct job, affected first
    plan = [] if subject else fix_plan(rows)  # an org's fixes happen in its repos, not with this machine's commands
    if plan:
        cards = "".join(
            f'<div class="fix {cls(status)}"><div class="fixhead"><span class="pill {cls(status)}">{e(status)}</span>'
            f'<b>{e(title)}</b><span class="count">{count} item{"s" if count != 1 else ""}</span></div>'
            f'<pre>{e(command)}</pre>'
            f'<details><summary>where</summary><ul>' + "".join(f'<li class="path">{e(x)}</li>' for x in examples)
            + (f'<li class="path">… and more</li>' if count > len(examples) else '') + '</ul></details></div>'
            for status, title, command, count, examples in plan)
        fixhtml = f'<h2>Fix plan</h2><p class="sub">{len(plan)} distinct actions, most urgent first.</p>{cards}'
    else:
        fixhtml = "" if subject else '<h2>Fix plan</h2><p class="sub">Nothing affected. No action needed.</p>'

    # Issue tree: item → status → rows
    tree = ""
    for item in sorted({r[0] for r in rows}, key=lambda i: min(STATUSES.index(r[3]) for r in rows if r[0] == i)):
        irows = [r for r in rows if r[0] == item]
        worst = min(irows, key=lambda r: STATUSES.index(r[3]))[3]
        tally = " ".join(f'<span class="pill {cls(s)}">{sum(r[3] == s for r in irows)} {s.lower()}</span>'
                         for s in STATUSES if any(r[3] == s for r in irows))
        leaves = "".join(
            f'<li><span class="pill {cls(r[3])}">{e(r[3])}</span> '
            f'<b>{e(str(r[2]))}</b> <span class="path">{e(str(r[1]))}</span>'
            + (f'<div class="note">{e(r[4])}</div>' if r[4] else '') + '</li>'
            for r in sorted(irows, key=lambda r: STATUSES.index(r[3])))
        openattr = " open" if worst in ("AFFECTED", "REVIEW") else ""
        tree += (f'<details class="node {cls(worst)}"{openattr}><summary><b>{e(item)}</b> {tally}</summary>'
                 f'<ul class="leaves">{leaves}</ul></details>')

    sources = "".join(f'<li><a href="{e(a["source"])}">{e(a["name"])}</a>: {e(a["about"])}</li>'
                      for a in ADVISORIES["versions"] + DISTRO + PACKAGES + ADVISORIES.get("iocs", []) + [CHROMIUM, ELECTRON, MCP, AGENT_FEED, {**AGENT_FEED, "name": AGENT_TOOLS}, AGENT, SKILLS, {"name": "eMudhra CA", **ADVISORIES["ca"]}] if a.get("source"))
    when = datetime.datetime.now().strftime("%d %b %Y, %H:%M")
    open(path, "w").write(f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Am I affected? — report</title><style>
:root{{--bg:#fafaf9;--fg:#1c1917;--muted:#78716c;--card:#fff;--line:#e7e5e4;--bad:#b91c1c;--warn:#b45309;--ok:#15803d;--na:#a8a29e}}
@media (prefers-color-scheme:dark){{:root{{--bg:#1c1917;--fg:#f5f5f4;--muted:#a8a29e;--card:#292524;--line:#44403c;--bad:#f87171;--warn:#fbbf24;--ok:#4ade80;--na:#78716c}}}}
body{{margin:0;padding:32px 16px;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif}}
main{{max-width:1000px;margin:auto}} h1{{margin:0;font-size:24px}} h2{{font-size:16px;margin:32px 0 8px}} .sub{{color:var(--muted);margin:4px 0 16px}}
a{{color:inherit}} li{{margin:4px 0}} .sources li{{color:var(--muted)}} .sources li a{{color:var(--fg)}}
.stats{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:8px}}
.stat{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 18px;color:var(--muted)}}
.stat b{{display:block;font-size:26px;color:var(--fg)}} .stat.AFFECTED b{{color:var(--bad)}} .stat.REVIEW b{{color:var(--warn)}}
.pill{{font-size:11px;font-weight:600;padding:2px 8px;border-radius:99px;border:1px solid;white-space:nowrap}}
.AFFECTED{{color:var(--bad)}} .REVIEW,.UNKNOWN{{color:var(--warn)}} .OK{{color:var(--ok)}} .NOTFOUND{{color:var(--na)}}
.path{{font:12px ui-monospace,monospace;word-break:break-all;color:var(--muted)}}
.fix{{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--warn);border-radius:10px;padding:14px 16px;margin:10px 0}}
.fix.AFFECTED{{border-left-color:var(--bad)}}
.fixhead{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}} .fixhead b{{font-size:15px}} .count{{color:var(--muted);font-size:12px;margin-left:auto}}
.fix pre{{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px 12px;margin:10px 0 6px;overflow-x:auto;font:12px ui-monospace,monospace;white-space:pre-wrap}}
details.node{{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--na);border-radius:10px;margin:8px 0;padding:4px 14px}}
details.node.AFFECTED{{border-left-color:var(--bad)}} details.node.REVIEW{{border-left-color:var(--warn)}} details.node.OK{{border-left-color:var(--ok)}}
summary{{cursor:pointer;padding:8px 0;display:flex;gap:8px;align-items:center;flex-wrap:wrap}} summary b{{font-size:15px}}
.leaves{{list-style:none;padding-left:14px;border-left:1px solid var(--line);margin:4px 0 10px}}
.leaves li{{padding:6px 0;border-bottom:1px solid var(--line)}} .leaves li:last-child{{border-bottom:0}}
.note{{color:var(--muted);font-size:13px;margin-top:3px}}
.share{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 12px;font:13px ui-monospace,monospace;overflow-x:auto}}
.fix details summary{{color:var(--muted);font-size:12px}} .fix ul{{margin:6px 0 0;padding-left:18px}}
</style></head><body><main><h1>Am I affected?</h1>
<p class="sub">{e(subject) if subject else e(platform.node()) + " · " + e(platform.platform())} · {when}<br>{e(release_line())}</p><div class="stats">{counts}</div>
{fixhtml}
<h2>Issues by component</h2>{tree}
<h2>Advisories checked</h2><ul class="sources">{sources}</ul>
{"" if subject else f'<h2>Pass it on</h2><p class="sub">{e(share_line(rows))}</p><pre class="share">{e(RUN_CMD)}</pre>'}</main></body></html>""")


def audit_log_summary(log_path):
    """Read-only summary and chain verification of the tamper-evident audit log (never leaks secret values)."""
    info = {"path": log_path or "", "verified": True, "entries": 0, "status": "empty",
            "detail": "not found (no fixes or hook decisions logged yet)", "last_hash": "",
            "hook_decisions": {"deny": 0, "ask": 0, "note": 0}, "fix_events": 0}
    if not log_path or not os.path.exists(log_path):
        return info
    ok, res = verify_log(log_path)
    info["verified"] = bool(ok)
    if not ok:
        info["status"] = "broken"
        info["detail"] = str(res)
        return info
    info["entries"] = int(res)
    info["status"] = "intact" if info["entries"] else "empty"
    info["detail"] = f"{info['entries']} entries, hash chain intact" if info["entries"] else "empty log"
    try:
        lines = open(log_path).read().splitlines()
        if lines:
            last = json.loads(lines[-1])
            info["last_hash"] = str(last.get("hash", ""))[:16]
        for ln in lines:
            rec = json.loads(ln)
            ev = rec.get("event", "")
            if ev == "hook_decision":
                dec = rec.get("decision", "note")
                info["hook_decisions"][dec] = info["hook_decisions"].get(dec, 0) + 1
            elif ev in ("applied", "fix", "setting_changed"):
                info["fix_events"] += 1
    except Exception:
        pass
    return info


def evidence_data(rows, root="", machine=None, agents=None, log_path=None):
    """Build structured compliance/audit evidence (CERT-In CIAD-2026-0049, SOC 2 CC6/CC7, ISO 27001 A.8)."""
    doc = json_report(rows, root=root, machine=machine, agents=agents if agents is not None else [])
    log_info = audit_log_summary(log_path)
    findings = doc["findings"]
    inv = doc.get("agents", [])
    pq = doc.get("post_quantum", {"ready": 0, "needs_work": 0, "total": 0})

    def bucket_status(matched, require_checked=False):
        aff = sum(f["status"] == "AFFECTED" for f in matched)
        rev = sum(f["status"] == "REVIEW" for f in matched)
        unk = sum(f["status"] == "UNKNOWN" for f in matched)
        if aff:
            return "FAIL", aff, rev
        if rev or unk:
            return "ATTENTION", aff, rev + unk
        if require_checked and not matched:
            return "NOT CHECKED", 0, 0
        return "PASS", 0, 0

    sec_rows = [f for f in findings if f["item"] == "AI agent: secrets in reach"]
    agent_rows = [f for f in findings if f["evidence"]["source"] == "agent" and f["item"] != "AI agent: secrets in reach"]
    exploited_rows = [f for f in findings if f["exploited"] and f["status"] == "AFFECTED"]
    vuln_rows = [f for f in findings if f["evidence"]["source"] in ("curated", "vendor", "osv")]
    harden_rows = [f for f in findings if f["item"] in (LISTENING, "Mac settings", "Linux firewall", "SSH server", "Automatic updates") or SERVING in f["item"]]
    pq_rows = [f for f in findings if f["item"].startswith("Post-quantum")]
    ca_rows = [f for f in findings if "eMudhra" in f["item"] or "CA" in f["item"]]
    eol_rows = [f for f in findings if f["item"] == "End of life"]
    hook_active = any(i.get("kind") == "hook" and i.get("name") == "amiaffected --hook" and i.get("status") == "OK" for i in inv)

    controls = []
    def add_ctrl(cid, framework, title, matched, note="", override_status=None, require_checked=False):
        st, aff, rev = bucket_status(matched, require_checked=require_checked)
        if override_status:
            st = override_status
        controls.append({"id": cid, "framework": framework, "title": title, "status": st,
                         "affected": aff, "review": rev, "evidence": note or f"{aff} affected, {rev} review"})

    add_ctrl("CIAD-2026-0049 §1", "CERT-In", "Credentials & secrets in reach of AI agents", sec_rows,
             "No exposed secrets found in tracked files, shell history, or static deploy creds" if not any(f["status"] in ("AFFECTED", "REVIEW") for f in sec_rows)
             else f"{sum(f['status'] in ('AFFECTED', 'REVIEW') for f in sec_rows)} credential/secret location(s) flagged (values redacted)")
    add_ctrl("CIAD-2026-0049 §2", "CERT-In", "AI agent permissions, MCP servers, skills & instruction files", agent_rows,
             f"{len(inv)} agent artifact(s) inventoried; runtime --hook {'active' if hook_active else 'not detected'}")
    add_ctrl("CC6.1 / CC7.1", "SOC 2", "Exploited & known vulnerability management (CISA KEV / OSV / vendor)", vuln_rows,
             f"{len(exploited_rows)} exploited (KEV/MAL) active; {sum(f['status'] == 'AFFECTED' for f in vuln_rows)} total affected")
    add_ctrl("CC6.6 / CC7.2", "SOC 2", "Endpoint & server hardening, listening services, audit trail", harden_rows,
             f"Audit log: {log_info['detail']}" + (f" (tail {log_info['last_hash']})" if log_info["last_hash"] else ""),
             override_status="FAIL" if not log_info["verified"] else None)
    add_ctrl("A.8.8 / A.8.9", "ISO 27001", "Technical vulnerabilities & end-of-life software", vuln_rows + eol_rows,
             f"{sum(f['status'] == 'AFFECTED' for f in vuln_rows)} vulnerable, {sum(f['status'] in ('AFFECTED', 'REVIEW') for f in eol_rows)} end-of-life")
    add_ctrl("A.8.24", "ISO 27001", "Cryptographic posture (post-quantum TLS/SSH & CA trust stores)", pq_rows + ca_rows,
             (f"Post-quantum: {pq['ready']} of {pq['total']} ready" if pq["total"] else "Post-quantum checks not run")
             + (f"; CA trust store: {sum(f['status'] == 'AFFECTED' for f in ca_rows)} affected" if ca_rows else ""),
             require_checked=True)

    return {
        "schema_version": doc["schema_version"],
        "generated": doc["generated"],
        "machine": doc.get("machine", platform.node()),
        "platform": platform.platform(),
        "root": doc.get("root", root),
        "tool": doc["tool"],
        "release": doc["release"],
        "summary": doc["summary"],
        "post_quantum": pq,
        "audit_log": log_info,
        "controls": controls,
        "agents": inv,
        "findings": findings,
    }


def evidence_report(rows, path, root="", machine=None, agents=None, log_path=None):
    """Write a self-contained, print-ready HTML Compliance & Audit Evidence Pack (zero external requests)."""
    e = html.escape
    data = evidence_data(rows, root=root, machine=machine, agents=agents, log_path=log_path)
    s, t, pq, lg = data["summary"], data["tool"], data["post_quantum"], data["audit_log"]
    badge_cls = lambda st: {"PASS": "OK", "FAIL": "AFFECTED", "ATTENTION": "REVIEW", "NOT CHECKED": "NOTFOUND"}.get(st, "REVIEW")

    ctrl_rows = "".join(
        f'<tr><td><b>{e(c["framework"])}</b><br><span class="muted">{e(c["id"])}</span></td>'
        f'<td>{e(c["title"])}</td>'
        f'<td><span class="pill {badge_cls(c["status"])}">{e(c["status"])}</span></td>'
        f'<td>{e(c["evidence"])}</td></tr>'
        for c in data["controls"]
    )

    inv_rows = "".join(
        f'<tr><td>{e(i.get("kind", ""))}</td><td><b>{e(str(i.get("name", ""))[:50])}</b></td>'
        f'<td>{e(str(i.get("runs", ""))[:60])}</td>'
        f'<td><span class="pill {str(i.get("status", "OK")).replace(" ", "")}">{e(str(i.get("status", "OK")))}</span></td>'
        f'<td class="path">{e(str(i.get("where", "")))}</td></tr>'
        for i in data["agents"]
    ) or '<tr><td colspan="5" class="muted">No AI coding-agent MCP servers, skills, hooks or permission findings detected.</td></tr>'

    actionable = [f for f in data["findings"] if f["status"] in ("AFFECTED", "REVIEW", "UNKNOWN")]
    find_rows = "".join(
        f'<tr><td><span class="pill {f["status"].replace(" ", "")}">{e(f["status"])}</span>'
        + (' <span class="pill AFFECTED">EXPLOITED</span>' if f["exploited"] else '') + '</td>'
        f'<td><b>{e(f["item"])}</b><br><span class="path">{e(f["id"])}</span></td>'
        f'<td>{e(str(f["found"]))}' + (f'<br><span class="muted">{e(", ".join(f["advisories"][:4]))}</span>' if f["advisories"] else '') + '</td>'
        f'<td class="path">{e(str(f["where"]))}</td>'
        f'<td>{e(str(f["note"]))}</td></tr>'
        for f in actionable
    ) or '<tr><td colspan="5" class="muted">No AFFECTED, REVIEW or UNKNOWN findings.</td></tr>'

    hd = lg["hook_decisions"]
    pq_val = f'{pq["ready"]}/{pq["total"]}' if pq["total"] else "n/a"
    open(path, "w").write(f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Audit Evidence Pack — {e(data["machine"])}</title><style>
:root{{--bg:#fafaf9;--fg:#1c1917;--muted:#57534e;--card:#fff;--line:#e7e5e4;--bad:#b91c1c;--warn:#b45309;--ok:#15803d;--na:#78716c}}
body{{margin:0;padding:28px 18px;background:var(--bg);color:var(--fg);font:13px/1.5 system-ui,-apple-system,sans-serif}}
main{{max-width:1040px;margin:auto}} h1{{margin:0;font-size:22px}} h2{{font-size:15px;margin:26px 0 8px;border-bottom:1px solid var(--line);padding-bottom:4px}}
.muted{{color:var(--muted)}} .notice{{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--muted);border-radius:8px;padding:10px 14px;margin:14px 0;font-size:12.5px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:14px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}}
.card b{{display:block;font-size:22px;margin-bottom:2px}} .card.bad b{{color:var(--bad)}} .card.warn b{{color:var(--warn)}} .card.ok b{{color:var(--ok)}}
.meta{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:6px 18px;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px;font-size:12.5px}}
.meta div b{{color:var(--muted);font-weight:600;margin-right:6px}}
table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden;font-size:12.5px}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}} th{{background:var(--bg);font-weight:600;color:var(--muted)}}
tr:last-child td{{border-bottom:0}}
.pill{{display:inline-block;font-size:10.5px;font-weight:700;padding:1px 7px;border-radius:99px;border:1px solid;white-space:nowrap}}
.AFFECTED{{color:var(--bad)}} .REVIEW,.UNKNOWN{{color:var(--warn)}} .OK{{color:var(--ok)}} .NOTFOUND{{color:var(--na)}}
.path{{font:11.5px ui-monospace,SFMono-Regular,monospace;word-break:break-all;color:var(--muted)}}
@media print{{body{{background:#fff;padding:0}} .card,table,.meta,.notice{{break-inside:avoid}} tr{{break-inside:avoid}}}}
</style></head><body><main>
<h1>Security Audit Evidence Pack</h1>
<p class="muted">Generated by <b>Am I affected?</b> (<code>secinspect.py</code>) · {e(data["generated"])}</p>
<div class="notice"><b>Scope:</b> Point-in-time local security evidence for audit preparation (CERT-In CIAD-2026-0049, SOC 2 CC6/CC7, ISO 27001 A.8). This report is technical evidence, not a compliance certification. Secret values are never read into or printed in this document.</div>

<h2>1. Tool Attestation &amp; Host Metadata</h2>
<div class="meta">
  <div><b>Machine:</b> {e(data["machine"])}</div>
  <div><b>Platform:</b> {e(data["platform"])}</div>
  <div><b>Scan root:</b> <span class="path">{e(data["root"])}</span></div>
  <div><b>Signature:</b> {e("Verified (offline Ed25519 release key)" if t["signed"] else data["release"])}</div>
  <div><b>Script SHA-256:</b> <span class="path">{e(t["script_sha256"] or "unstamped")}</span></div>
  <div><b>Advisories released:</b> {e(t["advisories_released"])}</div>
  <div><b>Audit log chain:</b> <span class="pill {('OK' if lg['verified'] else 'AFFECTED')}">{e(lg["status"].upper())}</span> {e(lg["detail"])}</div>
  <div><b>Audit tail hash:</b> <span class="path">{e(lg["last_hash"] or "none")}</span></div>
</div>

<div class="grid">
  <div class="card {'bad' if s['affected'] else 'ok'}"><b>{s['affected']}</b>Affected ({s['exploited']} exploited)</div>
  <div class="card {'warn' if s['review'] else 'ok'}"><b>{s['review']}</b>Needs review</div>
  <div class="card {'warn' if pq['needs_work'] else 'ok'}"><b>{e(pq_val)}</b>Post-quantum ready</div>
  <div class="card"><b>{len(data['agents'])}</b>AI agent artifacts</div>
  <div class="card {'ok' if lg['verified'] else 'bad'}"><b>{lg['entries']}</b>Audit log entries</div>
</div>

<h2>2. Control Mapping (CERT-In · SOC 2 · ISO 27001)</h2>
<table><thead><tr><th>Framework / ID</th><th>Control Area</th><th>Status</th><th>Evidence Summary</th></tr></thead>
<tbody>{ctrl_rows}</tbody></table>

<h2>3. Tamper-Evident Audit Log Summary</h2>
<div class="meta">
  <div><b>Log path:</b> <span class="path">{e(lg["path"] or "not configured")}</span></div>
  <div><b>Chain verification:</b> {e(lg["detail"])}</div>
  <div><b>Hook decisions logged:</b> deny={hd.get("deny", 0)}, ask={hd.get("ask", 0)}, note={hd.get("note", 0)}</div>
  <div><b>Remediation events logged:</b> {lg["fix_events"]}</div>
</div>

<h2>4. AI Coding-Agent Inventory</h2>
<table><thead><tr><th>Kind</th><th>Name</th><th>Target / Source</th><th>Status</th><th>Location</th></tr></thead>
<tbody>{inv_rows}</tbody></table>

<h2>5. Actionable Findings ({len(actionable)} of {s['total']} total rows)</h2>
<table><thead><tr><th>Status</th><th>Item / Stable ID</th><th>Observed / Advisories</th><th>Location</th><th>Detail</th></tr></thead>
<tbody>{find_rows}</tbody></table>
</main></body></html>""")
    return data


FEED_URL = "https://cve.now/feed?tech={}&format=json"


def _dt(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "").split("+")[0])


def new_cves(items, checked, known=()):
    """CVE ids in a cve.now JSON-feed changed after the 'checked' watermark that the advisory doesn't
    already cover. The feed re-lists a CVE whenever its record changes (KEV listing, CVSS rescore),
    so known ids and ids from before last year are updates, not new issues.
    ponytail: the year cut can hide a genuinely late old-year CVE; cve.now has no published date to do better."""
    cut = _dt(checked)
    out = []
    for it in items:
        try:
            cve = it["id"].split("#")[0]
            if _dt(it["date_modified"]) > cut and cve not in known and int(cve.split("-")[1]) >= cut.year - 1 \
                    and cve not in out:
                out.append(cve)
        except (KeyError, ValueError, IndexError):
            continue  # ponytail: skip malformed items, the feed shape is not ours to trust
    return out


def check_feed_updates(advs, timeout=6):
    """Best-effort: one 'data may be stale' line per tech with CVEs newer than its watermark.

    Read-only GET of the public cve.now feed; nothing about this machine is sent. Any
    network/parse error is swallowed so the scan never depends on it."""
    lines = []
    for adv in advs:
        slug, checked = adv.get("feed"), adv.get("checked")
        if not slug or not checked:
            continue  # no feed slug (e.g. BIND) -> not feed-tracked
        try:
            with urllib.request.urlopen(FEED_URL.format(slug), timeout=timeout) as r:
                items = json.load(r).get("items", [])
        except Exception:
            continue
        fresh = new_cves(items, checked, adv.get("cves", ()))
        if fresh:
            shown = ", ".join(fresh[:5]) + (f" +{len(fresh) - 5} more" if len(fresh) > 5 else "")
            lines.append(f"{adv['name']}: {len(fresh)} CVE(s) on cve.now newer than {checked[:10]} "
                         f"({shown}) -- secinspect data may be stale, see cve.now")
    return lines


# --- Watch mode: run from cron (the --install line runs it every 6 hours), speak only when something changes ---------------------------

def watch_diff(rows, state_file):
    """(new findings, fixed findings, first run?) against the last run, then records this run.
    A finding is item + where + status, so AFFECTED -> OK shows as fixed and OK -> AFFECTED as new."""
    # compare with version numbers blanked: a kernel going 6.8.0-139 -> 147 while still affected is the same finding
    same = lambda k: re.sub(r"\d+(?:[.\-]\d+)+", "#", k)
    def keyed(keys):  # two installs that differ only in numbers (node v18 and v20) stay two findings
        out, seen = {}, {}
        for k in keys:
            n = seen[same(k)] = seen.get(same(k), 0) + 1
            out[same(k) + (f" #{n}" if n > 1 else "")] = k
        return out
    now = keyed(sorted(f"{r[0]} | {r[1]} | {r[3]}" for r in rows if r[3] in ("AFFECTED", "REVIEW", "PATCH")))
    try:
        before = keyed(json.load(open(state_file))["findings"])
        first = False
    except (OSError, ValueError, KeyError, TypeError):
        before, first = {}, True
    # A finding that is gone counts as fixed only if this run could judge it. If the same item and place now reads UNKNOWN,
    # or the source it came from couldn't be had (vendor notices, OSV, Docker), it is kept as it was, said once as UNCHECKED,
    # and called fixed only by a later run that could check.
    # ponytail: sources are told apart by row shape; a new source that can fail needs a line here
    blind = [(r[0], str(r[1])) for r in rows if r[3] == "UNKNOWN"]
    def unchecked(f):
        item, where = f.split(" | ")[:2]
        return any((i, w) in ((item, where), (item, "-")) or i.endswith("security notices") and re.search(r"\((apt|dnf)\)$", where)
                   or i == "Docker" and where.startswith("docker:") for i, w in blind)
    held = {k: before[k] for k in before.keys() - now.keys() if unchecked(before[k])}
    try:
        told = set(json.load(open(state_file)).get("held", []))
    except (OSError, ValueError, AttributeError):
        told = set()
    os.makedirs(os.path.dirname(os.path.abspath(state_file)), exist_ok=True)
    with open(state_file, "w") as fh:
        json.dump({"when": datetime.datetime.now().isoformat(timespec="seconds"), "findings": sorted([*now.values(), *held.values()]),
                   "held": sorted(held.values())}, fh, indent=1)
    return (sorted(now[k] for k in now.keys() - before.keys()) + sorted(f.rsplit(" | ", 1)[0] + " | UNCHECKED" for f in held.values() if f not in told),
            sorted(before[k] for k in before.keys() - now.keys() - held.keys()), first)


CHANGE_ITEMS = ("AI agent: skill changes", SETUP_CHANGES)  # --baseline rows: each is an event of one run, not a standing finding


def watch_message(new, fixed, first, rows, changed=()):
    host = platform.node()
    patch = [x for x in new if x.endswith(" | PATCH")]  # a fix reached this machine's package sources
    unsure = [x.rsplit(" | ", 1)[0] for x in new if x.endswith(" | UNCHECKED")]  # listed before, couldn't be checked this run
    new, fixed = [x for x in new if x not in patch and not x.endswith(" | UNCHECKED")], [x for x in fixed if not x.endswith(" | PATCH")]
    affected = sum(r[3] == "AFFECTED" for r in rows)
    ready = (f", {len(patch)} fix(es) ready to apply" if patch else "") + (f", {len(unsure)} could not be checked" if unsure else "")
    head = (f"Am I affected? is now watching {host}: {affected} affected, {len(new) - affected if first else 0} to review{ready}"
            if first else f"Am I affected? on {host}: {len(new)} new, {len(fixed)} fixed since the last run{ready}"
            + (f", {len(changed)} change(s) in your agent setup" if changed else ""))
    lines = [head] + [f"PATCH  {x.split(' | ')[1]}: run --fix to apply it" for x in patch[:30]]
    lines += [f"CHANGED  {r[1]}: {r[2]} ({r[4]})" for r in list(changed)[:30]]
    lines += [f"UNCHECKED  {x}: listed last run and could not be checked this run, so it is not counted as fixed" for x in unsure[:30]]
    lines += [f"NEW  {x}" for x in new[:30]] + [f"{'STOPPED' if x.split(' | ')[0].endswith(SERVING) else 'FIXED'}  {x}" for x in fixed[:30]]
    if len(new) + len(fixed) > 60:
        lines.append("... and more: run it by hand for the full list")
    return "\n".join(lines)


def notify(message, url=None, mail=None, desktop=False):
    """Sends only to what the user named on the command line."""
    if desktop:  # a banner on this machine; the text goes in as arguments, so nothing in it is run
        title, body = "Am I affected?", message.splitlines()[0]
        if sys.platform == "darwin":
            subprocess.run(["osascript", "-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
                            "-e", "end run", title, body], capture_output=True)
        elif shutil.which("notify-send"):
            subprocess.run(["notify-send", title, body], capture_output=True)
    if url:
        body = json.dumps({"text": message, "content": message[:1900]}).encode()  # Slack/Teams read text, Discord content
        try:
            urllib.request.urlopen(urllib.request.Request(url, body, {"Content-Type": "application/json"}), timeout=10)
        except Exception as e:
            print(f"watch: couldn't post to the webhook: {e}", file=sys.stderr)
    if mail:
        sendmail = shutil.which("sendmail") or ("/usr/sbin/sendmail" if os.path.exists("/usr/sbin/sendmail") else None)
        if not sendmail:
            print("watch: no sendmail on this machine, so no email was sent", file=sys.stderr)
            return
        msg = f"To: {mail}\nSubject: {message.splitlines()[0]}\n\n{message}\n"
        subprocess.run([sendmail, "-t"], input=msg, text=True, capture_output=True)


# --- Fix: vendor updates through the package manager, approved at the terminal, logged ---------
# Sanctity: the commands are built here, from package names the package manager itself reports.
# No command comes from advisories.json; it only decides which installed packages need an update.
# The update comes from the sources this machine already trusts (signed apt/dnf repositories,
# including vendor ones like nginx.org, PGDG or MySQL's, and Homebrew), never from us.

PKG_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._@-]*$")
KERNEL_PKG = re.compile(r"^(kernel(-(uek|rt|64k|debug|zfcpdump))*(-core|-modules.*)?|linux-(image|modules)-.+)$")  # needs a reboot to count
REFRESH = {"apt": ["apt-get", "update"], "dnf": ["dnf", "makecache"], "brew": ["brew", "update"]}


def is_root():
    return getattr(os, "geteuid", lambda: 1)() == 0


def default_audit_log():
    return "/var/log/amiaffected/audit.jsonl" if is_root() else os.path.join(HOME, ".local", "state", "amiaffected", "audit.jsonl")


def who():
    user, via = getpass.getuser(), os.environ.get("SUDO_USER")
    return f"{via} (sudo as {user})" if via else user


def entry_hash(e):
    return hashlib.sha256(json.dumps({k: v for k, v in e.items() if k != "hash"}, sort_keys=True).encode()).hexdigest()


def verify_log(path):
    """(True, entries) or (False, 'line N: what is wrong'). Each entry holds the hash of the one before it."""
    try:
        lines = open(path).read().splitlines()
    except FileNotFoundError:
        return True, 0
    prev = ""
    for i, line in enumerate(lines, 1):
        try:
            e = json.loads(line)
        except ValueError:
            return False, f"line {i}: not valid JSON"
        if not isinstance(e, dict) or e.get("prev") != prev:
            return False, f"line {i}: doesn't follow the line before it (a line was removed, added or moved)"
        if e.get("hash") != entry_hash(e):
            return False, f"line {i}: changed after it was written"
        prev = e["hash"]
    return True, len(lines)


class AuditLog:
    """Append-only JSON lines, hash-chained; created readable only by the owner."""
    # ponytail: tamper-evident, not tamper-proof: root can rewrite the whole chain; keep a copy of the last hash elsewhere if that matters
    def __init__(self, path):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
        try:
            lines = open(path).read().splitlines()
        except FileNotFoundError:
            lines = []
        try:
            self.prev = json.loads(lines[-1])["hash"] if lines else ""
        except (ValueError, KeyError, TypeError):  # a torn last line: keep logging; --verify-log reports the break
            self.prev = "broken"

    def write(self, event, **data):
        e = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "host": platform.node(),
             "user": who(), "event": event, **data, "prev": self.prev}
        e["hash"] = self.prev = entry_hash(e)
        with os.fdopen(os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), "a") as fh:
            fh.write(json.dumps(e, sort_keys=True) + "\n")


def package_manager():
    if sys.platform.startswith("linux"):
        if shutil.which("apt-get") and shutil.which("dpkg-query"):
            return "apt"
        if shutil.which("dnf") and shutil.which("rpm"):
            return "dnf"
    return "brew" if shutil.which("brew") else None


def out_ok(*cmd):
    """stdout of a command that succeeded, else ''."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return p.stdout if p.returncode == 0 else ""


def owner(pm, path):
    """The package that installed this file, or None (nvm, a tarball, an app that updates itself)."""
    if pm == "apt":
        lines = [l for l in out_ok("dpkg-query", "-S", path).splitlines() if not l.startswith("diversion")]
        name = lines[0].split(": ")[0].split(":")[0].strip() if len(lines) == 1 else ""
    elif pm == "dnf":
        lines = out_ok("rpm", "-qf", "--qf", "%{NAME}\n", path).split()
        name = lines[0] if len(lines) == 1 else ""
    else:
        m = re.search(r"/Cellar/([^/]+)/", os.path.realpath(path))
        name = m[1] if m else ""
    return name if PKG_NAME.match(name) else None


def candidate(pm, pkg):
    """The newest version the configured sources offer for pkg, or None."""
    if pm == "apt":
        m = re.search(r"^\s*Candidate:\s*(\S+)", out_ok("apt-cache", "policy", pkg), re.M)
        return m[1] if m and m[1] != "(none)" else None
    if pm == "dnf":
        found = out_ok("dnf", "-q", "repoquery", "--latest-limit=1", "--qf", "%{evr}\n", pkg).split()
        return found[-1] if found else None
    try:
        f = (json.loads(out_ok("brew", "info", "--json=v2", "--formula", pkg) or "{}").get("formulae") or [{}])[0]
    except ValueError:
        return None
    v, rev = f.get("versions", {}).get("stable"), f.get("revision", 0)
    return f"{v}_{rev}" if v and rev else v


def as_admin(pm, cmd):
    return cmd if pm == "brew" or is_root() else ["sudo"] + cmd


def upgrade_cmd(pm, pkgs):
    cmd = {"apt": ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "--only-upgrade", "-y",
                   "-o", "Dpkg::Options::=--force-confold", *pkgs],  # keep the admin's config files
           "dnf": ["dnf", "upgrade", "-y", *pkgs], "brew": ["brew", "upgrade", *pkgs]}[pm]
    return as_admin(pm, cmd)


def patch_plan(rows, pm, release=None):
    """AFFECTED rows (and REVIEW vendor-notice rows) split into (updates the configured sources can fix now, [(item, where, why)] for the rest).
    An update is offered only if the candidate version itself passes the same check the scan used."""
    fam = {"apt": "deb", "dnf": "rpm", "brew": "brew"}.get(pm)
    lt = deb_lt if fam == "deb" else rpm_lt
    release = None if pm == "brew" else release
    updates, manual = {}, []
    for item, where, version, status, _ in rows:
        where = str(where)
        if status != "AFFECTED" and not (status == "REVIEW" and item in VENDOR_FIXES):  # medium/low vendor fixes too
            continue
        distro = next((a for a in DISTRO if a["name"] == item), None)
        vadv = next((a for a in ADVISORIES["versions"] if a["name"] == item and "binary" in a), None)
        kernel = item in VENDOR_FIXES and any(KERNEL_PKG.match(b) for b in VENDOR_FIXES[item])
        if kernel or (distro and distro.get("kernel")):  # ponytail: kernels need a reboot and a new package name; by hand for now
            manual.append((item, where, "kernel updates need a reboot: use the fix plan"))
            continue
        if distro and fam and where.endswith(f"({pm})"):
            found = installed(fam, where.rsplit(" (", 1)[0].split())
            after = {p: candidate(pm, p) for p, _, _ in found}
            fixes = bool(found) and all(after[p] and distro_status(distro, release, after[p], src, lt)[0] == "OK" for p, _, src in found)
            before, after_fix = {p: v for p, v, _ in found}, distro.get("after_fix")
        elif item in VENDOR_FIXES and fam in ("deb", "rpm") and where.endswith(f"({pm})"):
            # vendor notices: every listed package must reach its fixed version
            fixed = {b: f for b, f in VENDOR_FIXES[item].items() if PKG_NAME.match(b)}
            found = installed(fam, sorted(fixed))
            after = {p: candidate(pm, p) for p, _, _ in found}
            fixes = bool(found) and all(after[p] and not lt(after[p], fixed[p]) for p, _, _ in found)
            before, after_fix = {p: v for p, v, _ in found}, "restart services that use it (needrestart shows which)"
        elif vadv and pm and os.path.isabs(where) and owner(pm, where):
            pkg = owner(pm, where)
            after, before, after_fix = {pkg: candidate(pm, pkg)}, {pkg: version}, vadv.get("after_fix")
            fixes = bool(after[pkg]) and version_status(vadv, nums(upstream(after[pkg])))[0] == "OK"
        else:
            manual.append((item, where, "not installed through apt, dnf or Homebrew: use the fix plan"))
            continue
        if not fixes:
            newest = ", ".join(f"{p} {v or 'none'}" for p, v in after.items())
            manual.append((item, where, f"no fixed build in this machine's package sources yet (newest: {newest})"))
            continue
        u = updates.setdefault(tuple(sorted(after)), {"items": [], "rows": [], "before": before, "after": after, "after_fix": after_fix})
        u["items"] += [item] if item not in u["items"] else []
        u["rows"].append((item, where))
    return list(updates.values()), manual


def patch_rows(rows, os_text=None):
    """For watch mode: one PATCH row per affected package whose fix is already in this machine's sources."""
    # ponytail: reads the package lists as they are (apt-daily / dnf-makecache keep them fresh); no refresh from cron
    pm = package_manager()
    if not pm or not any(r[3] == "AFFECTED" for r in rows):
        return []
    if os_text is None and os.path.exists("/etc/os-release"):
        os_text = open("/etc/os-release").read()
    updates, _ = patch_plan(rows, pm, os_release(os_text) if os_text else None)
    return [("Patch available", f"{', '.join(u['items'])} -> " + ", ".join(f"{p} {v}" for p, v in u["after"].items()),
             "-", "PATCH", "") for u in updates]


def execute(cmd):
    try:
        # no stdin: a package that prompts fails instead of hanging, and can't swallow the answers typed for --fix
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)
    return p.returncode, (p.stdout + p.stderr)[-4000:]


def sha256_file(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def recheck(u):
    rows = [r for a in ADVISORIES["versions"] if a["name"] in u["items"] for r in check_version(a)]
    distro = check_distro()
    rows += [r for r in distro if r[0] in u["items"]]
    blind = any(r[0].endswith("security notices") and r[3] == "UNKNOWN" for r in distro)  # the notices couldn't be read this time
    def status(i, w):
        if i in VENDOR_FIXES:  # a notice row disappears once nothing is pending for that package
            return next((r[3] for r in rows if r[0] == i), "UNKNOWN" if blind else "OK")
        return next((r[3] for r in rows if (r[0], str(r[1])) == (i, w)), "NOT FOUND")
    return {f"{i} | {w}": status(i, w) for i, w in u["rows"]}


def write_keeping_owner(path, text):
    """Writes a config file in place. With sudo, a file --fix creates in someone's project stays theirs, not root's."""
    existed = os.path.exists(path)
    if existed and not os.path.exists(path + ".amiaffected.bak"):
        shutil.copy2(path, path + ".amiaffected.bak")  # the file as it was before the first change, kept next to it
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    if not existed and hasattr(os, "chown"):
        owner = os.stat(os.path.dirname(os.path.dirname(path)))
        for p in (os.path.dirname(path), path):
            try:
                os.chown(p, owner.st_uid, owner.st_gid)
            except OSError:
                pass


DENY_ENV = ["Read(./.env)", "Read(./.env.*)"]  # Claude Code's permission rule for "never read this file"


def agent_fixes(rows, home=HOME):
    """Config edits --fix can offer for AI agent findings, each one a small, shown change to one file:
    pin an unpinned MCP server to the version npx last fetched, and tell Claude Code not to read a project's .env.
    Returns (fixes, manual); a fix is {"item", "path", "shows": [lines], "apply": fn, "fixed": fn}."""
    fixes, manual = [], []
    for (path, server), e in sorted(FOUND_MCP.items()):
        eco, package, version = server_package(e.get("command"), e.get("args")) or ("", "", "")
        if not package or version or not any(r[0] == "AI agent: unpinned MCP servers" and r[1] == path for r in rows):
            continue
        item = f"AI agent: unpinned MCP servers ({server})"
        last = npx_cached(package, home) if eco == "npm" else ""
        try:
            text = open(path).read()
        except (OSError, ValueError):
            continue
        # the spec exactly as written, quoted: one match only, so the edit can't land on another server's line
        old = [t for t in (json.dumps(package), json.dumps(package + "@latest")) if text.count(t) == 1]
        if not last:
            manual.append((item, path, f"no fetched copy of {package} here to take a version from: look up the version you trust and write {package}@<version>"))
        elif feed_hits(eco, package, last)[0]:
            manual.append((item, path, f"the last fetched version {last} has known advisories, so it isn't pinned to that: see the MCP server advisories row"))
        elif len(old) != 1:
            manual.append((item, path, f"{package} is written more than once or in a way --fix won't edit: change it to {package}@{last} by hand"))
        else:
            new = json.dumps(f"{package}@{last}")

            def apply(path=path, old=old[0], new=new):
                write_keeping_owner(path, open(path).read().replace(old, new))
            fixes.append({"item": item, "path": path, "shows": [f"{old[0]}  ->  {new}   (the version npx last fetched on this machine)"],
                          "apply": apply, "fixed": lambda path=path, new=new: new in open(path).read()})
    folders = sorted({os.path.dirname(r[1]) for r in rows if r[0] == "AI agent: secrets in reach" and r[2] == ".env"})
    for d in folders:
        path, item = os.path.join(d, ".claude", "settings.json"), "AI agent: secrets in reach (.env)"
        try:
            cfg = json.load(open(path)) if os.path.exists(path) else {}
            deny = cfg.setdefault("permissions", {}).setdefault("deny", [])
            assert isinstance(deny, list)
        except (OSError, ValueError, AttributeError, AssertionError):
            manual.append((item, path, f"couldn't read this as JSON: add {', '.join(DENY_ENV)} to permissions.deny by hand"))
            continue
        deny += [x for x in DENY_ENV if x not in deny]

        def apply(path=path, cfg=cfg):
            write_keeping_owner(path, json.dumps(cfg, indent=2) + "\n")

        def fixed(path=path):
            return any(".env" in str(x) for x in json.load(open(path)).get("permissions", {}).get("deny", []))
        fixes.append({"item": item, "path": path, "apply": apply, "fixed": fixed, "shows": [
            f"adds to permissions.deny: {', '.join(DENY_ENV)}" + ("" if os.path.exists(path) else "   (creates the file)"),
            "Claude Code then refuses to read those files in this folder. Other agents (Codex, Cursor) have no such setting."]})
    return fixes, manual


def run_fix(rows, log_path, tty=None, os_text=None):
    ok, why = verify_log(log_path)
    if not ok:
        print(f"fix: the audit log {log_path} fails its check ({why}). Nothing was changed; "
              "move the log aside and find out why before fixing anything.", file=sys.stderr)
        return 2
    pm = package_manager()
    agent, agent_manual = agent_fixes(rows)
    if not pm and not agent:
        print("fix: no apt, dnf or Homebrew on this machine and no agent setting to change, so there is nothing --fix can apply", file=sys.stderr)
        return 2
    try:
        ask_in, ask_out = (tty, tty) if tty else (open("/dev/tty"), open("/dev/tty", "w"))  # not stdin: with curl | sh, stdin is the script
    except OSError:
        print("fix: --fix asks before every change and needs a terminal for that; nothing was changed", file=sys.stderr)
        return 2
    log = AuditLog(log_path)
    here = os.path.dirname(os.path.abspath(__file__))
    log.write("start", tool_sha256=sha256_file(os.path.join(here, "secinspect.py")),
              advisories_sha256=sha256_file(os.path.join(here, "advisories.json")), package_manager=pm,
              affected=[f"{r[0]} | {r[1]} | {r[2]}" for r in rows if r[3] == "AFFECTED"])
    updates, manual = [], []
    if pm:
        print(f"\nRefreshing the package lists ({' '.join(REFRESH[pm])})...")
        code, out = execute(as_admin(pm, REFRESH[pm]))
        log.write("refresh", command=as_admin(pm, REFRESH[pm]), exit=code)
        if code:
            print(f"  that failed (exit {code}), so the newest versions below may be out of date:\n{out[-600:]}")
        if os_text is None and os.path.exists("/etc/os-release"):
            os_text = open("/etc/os-release").read()
        release = os_release(os_text) if os_text else None
        updates, manual = patch_plan(rows, pm, release)
    manual += agent_manual
    log.write("plan", updates=[{"items": u["items"], "before": u["before"], "after": u["after"]} for u in updates],
              settings=[{"item": f["item"], "file": f["path"], "change": f["shows"][0]} for f in agent], manual=[list(m) for m in manual])
    print(f"\n{len(updates)} update(s) ready from this machine's own package sources ({pm or 'none found'}), "
          f"{len(agent)} agent setting(s) --fix can change; {len(manual)} need you.")
    left = len(manual)
    for n, u in enumerate(updates, 1):
        cmd = upgrade_cmd(pm, list(u["after"]))
        print(f"\n[{n}/{len(updates)}] {', '.join(u['items'])}")
        for p in u["after"]:
            print(f"      {p}: {u['before'][p]} -> {u['after'][p]}")
        print(f"      runs: {' '.join(cmd)}")
        if u["after_fix"]:
            print(f"      afterwards, by hand: {u['after_fix']}")
        sys.stdout.flush()
        ask_out.write("      Apply this update? Type yes to apply, anything else to skip: ")
        ask_out.flush()
        answer = ask_in.readline().strip().lower()
        if answer != "yes":
            log.write("declined", items=u["items"], packages=list(u["after"]))
            left += 1
            continue
        log.write("approved", items=u["items"], packages=list(u["after"]), command=cmd, approved_by=who())
        code, out = execute(cmd)
        log.write("applied", items=u["items"], command=cmd, exit=code, output=out[-2000:])
        after = recheck(u)
        log.write("verified", items=u["items"], status=after, still_to_do=u["after_fix"] or "")
        fixed = code == 0 and all(s == "OK" for s in after.values())
        left += 0 if fixed else 1
        print(f"      {'fixed' if fixed else 'NOT fixed'}: " + ", ".join(f"{k} is {v}" for k, v in after.items()) +
              (f"\n      exit {code}:\n{out[-800:]}" if code else "") + (f"\n      now: {u['after_fix']}" if fixed and u["after_fix"] else ""))
    for n, f in enumerate(agent, 1):  # config edits: one file each, shown in full before the question
        print(f"\n[setting {n}/{len(agent)}] {f['item']}\n      file: {f['path']}")
        for line in f["shows"]:
            print(f"      {line}")
        sys.stdout.flush()
        ask_out.write("      Make this change? Type yes to apply, anything else to skip: ")
        ask_out.flush()
        if ask_in.readline().strip().lower() != "yes":
            log.write("declined", items=[f["item"]], file=f["path"])
            left += 1
            continue
        log.write("approved", items=[f["item"]], file=f["path"], change=f["shows"][0], approved_by=who())
        try:
            f["apply"]()
            done = bool(f["fixed"]())
            err = ""
        except (OSError, ValueError, AttributeError) as e:
            done, err = False, str(e)
        log.write("applied", items=[f["item"]], file=f["path"], fixed=done, error=err)
        left += 0 if done else 1
        print(f"      {'changed' if done else 'NOT changed'}" + (f": {err}" if err else "; the file as it was is kept as " + os.path.basename(f["path"]) + ".amiaffected.bak"
              if done and os.path.exists(f["path"] + ".amiaffected.bak") else "") + ("; restart the agent to pick it up" if done else ""))
    if manual:
        print("\nNeeds you (see the fix plan):")
        for item, where, why in manual:
            print(f"  {item}  {where}\n      {why}")
    log.write("end", still_affected=left)
    print(f"\nEvery step is logged in {log_path}; check it any time with --verify-log.")
    return 1 if left else 0


# --- Agent: install once, then update only from releases signed with the key pinned at install ---
SITE = "https://amiaffected.now/"
SIGNER = "release@amiaffected.now"
SIGNING_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINNGctHXayqCsdirLrReypA24IT2fPuIWgGM55YfntaM"  # Avagama release key, kept offline
AGENT_FILES = ("secinspect.py", "advisories.json")
HERE = os.path.dirname(os.path.abspath(__file__))


def agent_dir():
    return "/opt/amiaffected" if is_root() else os.path.join(HOME, ".local", "share", "amiaffected")


def fingerprint(key):
    blob = base64.b64decode(key.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def signers_line(key):
    return f'{SIGNER} namespaces="amiaffected" {key}\n'


def sig_ok(signers, path, sig):
    """True only if ssh-keygen says sig is a signature over path by a key in the signers file."""
    try:
        with open(path, "rb") as fh:
            p = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", signers, "-I", SIGNER, "-n", "amiaffected", "-s", sig],
                               stdin=fh, capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return p.returncode == 0


def release_signed(d=HERE, key=None):
    """For CI: do the .sig files next to the release files match SIGNING_KEY?"""
    with tempfile.TemporaryDirectory() as t:  # a folder, not NamedTemporaryFile: Windows won't let ssh-keygen read a file we hold open
        signers = os.path.join(t, "signers")
        with open(signers, "w") as fh:
            fh.write(signers_line(key or SIGNING_KEY))
        return all(sig_ok(signers, os.path.join(d, f), os.path.join(d, f + ".sig")) for f in AGENT_FILES)


def release_of(path):
    """advisories.json's "release": {"script_sha256", "released"}, or {} (an install from before releases were stamped)."""
    try:
        rel = json.load(open(path)).get("release")
        return rel if isinstance(rel, dict) else {}
    except (OSError, ValueError, AttributeError):
        return {}


def release_line(d=HERE, key=None):
    """Which release produced this result: its date, the script's hash and whether both files match the release
    key, so a table or report someone passes on can be traced to a signed, publicly logged version."""
    rel = release_of(os.path.join(d, "advisories.json")).get("released", "unstamped")
    try:
        sha = sha256_file(os.path.join(d, "secinspect.py"))[:16]
    except OSError:
        sha = "?"
    have = all(os.path.exists(os.path.join(d, f + ".sig")) for f in AGENT_FILES)
    try:  # OpenSSH before 8.1 can't check a signature: "unknown option -- Y"
        can = have and b"option -- Y" not in subprocess.run(["ssh-keygen", "-Y", "verify"], capture_output=True, timeout=20).stderr
    except (OSError, subprocess.TimeoutExpired):
        can = False
    state = "signature not checked" if not can else f"signed by release key {fingerprint(key or SIGNING_KEY)}" if release_signed(d, key) \
        else "NOT the signed release (changed, or files from two releases)"
    return f"Release {rel}, secinspect.py sha256 {sha}, {state}"


def newest_checked(path):
    try:
        return max(re.findall(r'"checked":\s*"([^"]+)"', open(path).read()), default="")
    except FileNotFoundError:
        return ""


def fetch(url, cap=MAX_READ):
    # Cloudflare in front of the site turns away Python's default User-Agent
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "amiaffected"}), timeout=60) as r:
            data = r.read(cap + 1)
    except http.client.HTTPException as e:  # a cut-off response isn't an OSError; callers handle OSError
        raise OSError(f"{url}: {e!r}") from e
    if len(data) > cap:
        raise OSError(f"{url}: over {cap} bytes, not read")
    return data


def update_agent(d, log):
    """Download the release and its signatures; swap the files in only if every signature matches the pinned key."""
    signers = os.path.join(d, "allowed_signers")
    if not os.path.exists(signers):
        print(f"{d} isn't an installed copy: run --install first", file=sys.stderr)
        return 1
    if not shutil.which("ssh-keygen"):
        log.write("update_refused", dir=d, reason="ssh-keygen not found")
        print("Update refused, nothing changed: signatures are checked with ssh-keygen, which isn't installed "
              "(apt-get install openssh-client, or dnf install openssh)", file=sys.stderr)
        return 1
    tmp = tempfile.mkdtemp(dir=d)
    try:
        problem = None
        try:
            for f in AGENT_FILES:
                for name in (f, f + ".sig"):
                    with open(os.path.join(tmp, name), "wb") as fh:
                        fh.write(fetch(SITE + name))
        except OSError as e:
            problem = f"download failed: {e}"
        for f in AGENT_FILES if not problem else ():
            if not sig_ok(signers, os.path.join(tmp, f), os.path.join(tmp, f + ".sig")):
                problem = f"{f} isn't signed by the pinned key"
                break
        new_rel, old_rel = release_of(os.path.join(tmp, "advisories.json")), release_of(os.path.join(d, "advisories.json"))
        if not problem and new_rel.get("script_sha256") != sha256_file(os.path.join(tmp, "secinspect.py")):
            # each file has its own signature, so the signed advisories name the script they belong to
            problem = "secinspect.py isn't the one the signed advisories.json names (mixed or downgraded files?)"
        elif not problem and (newest_checked(os.path.join(tmp, "advisories.json")) < newest_checked(os.path.join(d, "advisories.json"))
                              or str(new_rel.get("released", "")) < str(old_rel.get("released", ""))):
            problem = "the downloaded release is older than the installed one (an old release replayed?)"
        if problem:
            log.write("update_refused", dir=d, reason=problem)
            print(f"Update refused, nothing changed: {problem}", file=sys.stderr)
            return 1
        before = {f: sha256_file(os.path.join(d, f)) if os.path.exists(os.path.join(d, f)) else None for f in AGENT_FILES}
        after = {f: sha256_file(os.path.join(tmp, f)) for f in AGENT_FILES}
        for f in AGENT_FILES:  # keep the signatures so --fix can re-check the installed files
            os.replace(os.path.join(tmp, f + ".sig"), os.path.join(d, f + ".sig"))
        if before != after:
            # ponytail: two renames, not one atomic step; a crash between them leaves new data with the old script for one run
            for f in ("advisories.json", "secinspect.py"):
                os.replace(os.path.join(tmp, f), os.path.join(d, f))
            log.write("updated", dir=d, before=before, after=after)
            print(f"Updated {d} to the signed release", file=sys.stderr)
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def installed_copy_ok(d=HERE):
    """--fix runs only from an installed copy whose files still match their signatures, so what it decides comes from us."""
    # ponytail: catches edited data or a swapped file; someone who can rewrite this script as root can also remove this check
    signers = os.path.join(d, "allowed_signers")
    if not os.path.exists(signers):
        sudo, home = ("", "~/.local/share/amiaffected") if sys.platform == "darwin" else ("sudo ", "/opt/amiaffected")  # brew won't run as root
        return "--fix runs only from the installed copy, which takes signed releases only. Install it once:\n" \
               f"  curl -fsSL https://amiaffected.now/run | {sudo}sh -s -- --install\n" \
               f"then run:  {sudo}python3 {home}/secinspect.py --fix"
    if not shutil.which("ssh-keygen"):
        return "signatures are checked with ssh-keygen, which isn't installed (apt-get install openssh-client, or dnf install openssh)"
    bad = [f for f in AGENT_FILES if not sig_ok(signers, os.path.join(d, f), os.path.join(d, f + ".sig"))]
    return f"{', '.join(bad)} in {d} doesn't match its signature: run --update, or --install again" if bad else None


LAUNCH_LABEL = "now.amiaffected.watch"


def launch_agent(d, py, agents=os.path.join(HOME, "Library", "LaunchAgents")):
    """Writes the macOS LaunchAgent (launchd is cron's Mac equivalent, and runs missed jobs after sleep). Not started:
    --install prints the command, as it does the cron line."""
    q = shlex.quote
    watch = lambda name, extra="": (f"{q(sys.executable)} {q(py)} --watch {q(os.path.join(d, name + 'watch.json'))} "
                                    f"--baseline {q(os.path.join(d, name + 'baseline.json'))}{extra} --desktop")
    os.makedirs(agents, exist_ok=True)
    paths = []
    # every 6 hours, everything; every 15 minutes, only the AI agent setup, with its own state so the two diffs don't disturb each other
    for label, cmd, every, name in ((LAUNCH_LABEL, f"{q(sys.executable)} {q(py)} --update; " + watch(""), 6 * 3600, ""),
                                    (LAUNCH_LABEL + ".agents", watch("agent-", " --agents-only"), 15 * 60, "agent-")):
        paths.append(os.path.join(agents, label + ".plist"))
        with open(paths[-1], "wb") as fh:
            plistlib.dump({"Label": label, "ProgramArguments": ["/bin/sh", "-c", cmd], "StartInterval": every,
                           "RunAtLoad": True, "StandardErrorPath": os.path.join(d, name + "watch.log")}, fh)
    return paths


def install_agent(d, log, key=None):
    key = key or SIGNING_KEY
    if not key:
        print("Signed releases haven't started yet, so there's nothing safe to install. Use the one-liner for now.", file=sys.stderr)
        return 1
    os.makedirs(d, mode=0o755, exist_ok=True)
    signers = os.path.join(d, "allowed_signers")
    if os.path.exists(signers) and open(signers).read() != signers_line(key):
        print(f"A different release key is already pinned in {signers}. If you trust the new one, delete that file "
              "and run --install again.", file=sys.stderr)
        log.write("install_refused", dir=d, reason="a different key is pinned", key=fingerprint(key))
        return 1
    with open(signers, "w") as fh:
        fh.write(signers_line(key))
    print(f"Pinned release key {fingerprint(key)}\nCompare it with the one at github.com/abhay-avagama/security-inspector "
          "before relying on updates.", file=sys.stderr)
    log.write("installed", dir=d, key=fingerprint(key))
    rc = update_agent(d, log)
    if rc == 0:
        py = os.path.join(d, "secinspect.py")
        print(f"\nInstalled. Run it with:  python3 {py}\nApply fixes:            python3 {py} --fix", file=sys.stderr)
        print(hook_snippet(py), file=sys.stderr)
        print(agent_hook_snippets(py), file=sys.stderr)
        if sys.platform == "darwin" and not is_root():
            plists = launch_agent(d, py)
            uid = os.getuid()
            print(f"To check everything every 6 hours and your AI agent setup (MCP servers, skills, hooks) every 15 minutes, and show "
                  f"a notification when something changes (a refused update keeps the last signed copy and says why):\n"
                  + "".join(f"  launchctl bootstrap gui/{uid} {p}\n" for p in plists) + "To stop:\n"
                  + "".join(f"  launchctl bootout gui/{uid} {p}\n" for p in plists) + f"Give {sys.executable} Full Disk Access (System Settings > Privacy & Security) "
                  "or it can't read Documents, Desktop or Downloads in the background.", file=sys.stderr)
        else:
            print(f"For cron (every 6 hours; a refused update keeps the last signed copy and says why):\n"
                  f"  0 */6 * * * python3 {py} --update; python3 {py} --watch {os.path.join(d, 'watch.json')} "
                  f"--baseline {os.path.join(d, 'baseline.json')}\n"
                  f"  */15 * * * * python3 {py} --watch {os.path.join(d, 'agent-watch.json')} --baseline {os.path.join(d, 'agent-baseline.json')} "
                  "--agents-only", file=sys.stderr)
    return rc


def main(argv):
    ap = argparse.ArgumentParser(description="Am I affected by the issues in advisories.json?")
    ap.add_argument("dirs", nargs="*", help="search only these folders for Python envs, lockfiles and CA bundles")
    ap.add_argument("--docker", action="store_true", help="also look inside every local Docker image (slow)")
    ap.add_argument("--html", metavar="FILE", help="also write an HTML report")
    ap.add_argument("--evidence", metavar="FILE",
                    help="also write a print-ready HTML compliance & audit evidence pack (CERT-In, SOC 2, ISO 27001, agent inventory, audit log chain)")
    ap.add_argument("--json", metavar="FILE", help="also write the findings and the agent inventory as JSON")
    ap.add_argument("--sarif", metavar="FILE", help="also write findings as SARIF 2.1.0 (for GitHub Code Scanning, SonarQube, DefectDojo)")
    ap.add_argument("--agents", action="store_true", help="also list every MCP server, skill, hook and agent permission setting "
                                                          "found: what it runs, whether it is pinned, and what was flagged")
    ap.add_argument("--watch", metavar="STATE_FILE",
                    help="for cron: compare with the last run recorded in STATE_FILE and report only what changed")
    ap.add_argument("--notify", metavar="URL", help="with --watch: post changes to this webhook (Slack, Discord, Teams or any JSON endpoint)")
    ap.add_argument("--mail", metavar="ADDRESS", help="with --watch: email changes through this machine's sendmail")
    ap.add_argument("--desktop", action="store_true", help="with --watch: show changes as a notification on this machine")
    ap.add_argument("--files-only", action="store_true",
                    help="only check files in the folders given (lockfiles, MCP configs, skills, .env, CA bundles), not this "
                         "machine's programs; for CI, where the runner's own Chrome or Node aren't yours to fix")
    ap.add_argument("--baseline", "--skills-baseline", dest="skills_baseline", metavar="FILE",
                    help="remember every installed skill, MCP server and hook in FILE and report what is new or changed since the last run")
    ap.add_argument("--cve", metavar="ID", help="answer for one advisory (a CVE, GHSA or MAL id): affected, not affected, or not "
                                               "covered by this copy; exit code 1, 0 or 3")
    ap.add_argument("--skill", metavar="SOURCE", help="scan one skill before installing it: a folder, a GitHub URL, or a "
                    "claude-code-templates name such as creative-design/frontend-design; exit 1 if anything is flagged")
    ap.add_argument("--org", metavar="ORG", help="scan a GitHub organization's repos (or your own account) without cloning: dependency "
                    "files and agent configs on each default branch, read with your GitHub token (gh auth login); package names go to OSV")
    ap.add_argument("--include-archived", action="store_true", help="with --org: also scan archived repos")
    ap.add_argument("--mcp", metavar="SOURCE", help="check one MCP server before adding it: an npm package (name, name@1.2.3) or "
                    "the launch command you were given (npx -y pkg, claude mcp add x -- npx pkg). Reads the signed feed first, then "
                    "downloads the package from npmjs.org and scans it in memory, never from a private registry; exit 1 if anything is flagged")
    ap.add_argument("--hook", action="store_true", help="run as a Claude Code PreToolUse hook on Bash: check an MCP server or skill "
                    "before the agent installs it (--install prints the settings to add)")
    ap.add_argument("--new-since", metavar="BASE_JSON",
                    help="mark findings that the --json file from an earlier scan (say, of the branch a pull request merges "
                         "into) doesn't have, and exit 1 if any is new; for a pull request gate")
    ap.add_argument("--no-update-check", action="store_true",
                    help="offline: skip the cve.now advisory-freshness check and use only cached vendor notices, "
                         "never downloading them (also $SECINSPECT_NO_UPDATE_CHECK)")
    ap.add_argument("--osv", action="store_true",
                    help="also check every package pinned in the lockfiles found (npm, PyPI, Cargo, Go) and installed Python "
                         "packages against OSV.dev; sends their names and versions to api.osv.dev, nothing else")
    ap.add_argument("--fix", action="store_true",
                    help="offer the vendor's update for each affected package (apt, dnf, Homebrew), apply only what you "
                         "approve at the terminal, and log every step")
    ap.add_argument("--audit-log", metavar="FILE", help="the audit log --fix, --install and --update write and --verify-log checks "
                    "(default /var/log/amiaffected/audit.jsonl as root, else ~/.local/state/amiaffected/audit.jsonl)")
    ap.add_argument("--verify-log", action="store_true", help="check the --fix audit log hasn't been edited, then exit")
    ap.add_argument("--install", action="store_true", help="keep a copy in /opt/amiaffected (or ~/.local/share/amiaffected), "
                    "pin the release key, and print the cron line")
    ap.add_argument("--agents-only", action="store_true", help=argparse.SUPPRESS)  # the 15-minute job: AI agent setup only
    ap.add_argument("--update", action="store_true", help="update the installed copy, only if the release is signed by the pinned key")
    args = ap.parse_args(argv)
    log_path = os.path.expanduser(args.audit_log or default_audit_log())
    if args.hook:
        return run_hook(sys.stdin, sys.stdout, log_path=log_path)
    if WINDOWS and (args.fix or args.install or args.update or args.watch):
        ap.error("on Windows only the scan itself runs: --fix, --install, --update and --watch aren't supported yet")
    if args.skill:
        print(f"Checking {args.skill} ...", file=sys.stderr) if not os.path.isdir(args.skill) else None
        return print_check(*skill_rows(args.skill))
    if args.mcp:
        return print_check(mcp_check_rows(args.mcp, cwd=os.getcwd()))
    if args.org:
        return org_main(args)
    if args.install:
        return install_agent(agent_dir(), AuditLog(log_path))
    if args.update:
        return update_agent(HERE if os.path.exists(os.path.join(HERE, "allowed_signers")) else agent_dir(), AuditLog(log_path))
    if args.verify_log:
        ok, why = verify_log(log_path)
        print(f"{log_path}: {why} entries, chain intact" if ok else f"{log_path}: BROKEN at {why}")
        return 0 if ok else 1
    if args.fix and (args.watch or args.files_only):
        ap.error("--fix can't be combined with --watch or --files-only")
    if args.cve and (args.watch or args.fix):
        ap.error("--cve can't be combined with --watch or --fix")
    if args.fix and (problem := installed_copy_ok()):
        print(f"fix: {problem}", file=sys.stderr)
        AuditLog(log_path).write("fix_refused", reason=problem.splitlines()[0])
        return 1
    if WINDOWS and not args.files_only:
        print("Windows: checking AI agent setup (MCP servers, skills, hooks, permissions, coding agents), keys and files in your "
              "home folder, and the Windows certificate store.\nNOT checked on Windows: installed software, browsers and system settings.", file=sys.stderr)
    roots = args.dirs or [HOME] if WINDOWS else args.dirs or [HOME, "/usr/local/lib", "/opt/homebrew/lib", *glob.glob("/usr/lib/python3*"),
                          *glob.glob("/var/lib/gems"), *glob.glob("/usr/share/rubygems-integration"),  # Debian's gems
                          *glob.glob("/var/www"), *glob.glob("/srv"),  # where server apps and their lockfiles live
                          *glob.glob("/usr/share/java"), *glob.glob("/var/lib/tomcat*"), *glob.glob("/opt/tomcat*")]  # Java libraries and webapps
    by_section, pkgs = cve_checks(args.cve.strip()) if args.cve else ({}, set())
    # --cve, the quick path: only the checks that name the id, and the vendor's notices; an id nothing names needs no walk of the disk
    quick = bool(args.cve) and not pkgs and by_section.keys() <= {"versions", "distro"} and not (WINDOWS or args.files_only)
    if not args.watch and not quick:  # cron mails anything printed, so a quiet day must print nothing
        print(f"Scanning {', '.join(roots)} for Python envs, lockfiles and CA bundles, give it a minute...", file=sys.stderr)
    if not (args.watch or args.no_update_check or os.environ.get("SECINSPECT_NO_UPDATE_CHECK")):
        for line in check_feed_updates(ADVISORIES["versions"] + ADVISORIES["distro"] + ADVISORIES["packages"]):
            print("update: " + line, file=sys.stderr)
    if not OPENSSL:
        print("openssl not found: CA bundles are judged by which roots they hold, not by a chain test", file=sys.stderr)
    if args.cve and by_section.keys() & {"versions", "distro"} and (WINDOWS or args.files_only):
        print(f"{args.cve}: CAN'T SAY. The check that covers it ({', '.join(sorted(n for v in by_section.values() for n in v))}) looks at installed "
              f"programs, which {'this tool does not do on Windows yet' if WINDOWS else '--files-only leaves out'}.")
        return 3
    if args.agents_only:  # no CVE feeds, package managers or disk walk: project .mcp.json files wait for the 6-hour run
        rows = check_mcp([]) + check_agent_feed() + check_agent_tools() + check_skills() + check_hooks()
    elif quick:
        rows = [r for adv in ADVISORIES["versions"] if adv["name"] in by_section.get("versions", ()) for r in check_version(adv)]
        rows += check_distro(offline=bool(args.no_update_check or os.environ.get("SECINSPECT_NO_UPDATE_CHECK")))
    elif args.files_only:  # the repo, not the runner: no binaries, caches, trust stores, keys or home configs (docker
        # images are only listed by digest; --docker reads them)
        rows = scan_files(roots, all_projects=True) + check_docker(args.docker)
        rows += check_skills(home=os.path.join(roots[0], ".no-home"), extra=FOUND_SKILL_DIRS)
        rows += check_agent_feed(os.path.join(roots[0], ".no-home"))  # a repo's .mcp.json: pinned versions only, not this machine's npx cache
        rows += check_osv() if args.osv else []
    elif WINDOWS:
        rows = scan_files(roots) + check_os_store()
        rows += check_mcp(rows) + check_agent_feed() + check_agent_tools() + check_iocs() + check_skills(extra=FOUND_SKILL_DIRS) + check_hooks()
        rows += check_osv() if args.osv else []
    else:
        offline = bool(args.no_update_check or os.environ.get("SECINSPECT_NO_UPDATE_CHECK"))
        rows = [r for adv in ADVISORIES["versions"] for r in check_version(adv)] + check_distro(offline=offline)
        rows += check_chromium_cache() + check_electron() + scan_files(roots) + check_docker(args.docker) + check_stores()
        rows += check_mcp(rows) + check_agent_feed() + check_agent_tools() + check_iocs() + check_skills(extra=FOUND_SKILL_DIRS) + check_hooks()
        rows += check_osv() if args.osv else []
        try:
            rows += os_row(open("/etc/os-release").read())
        except OSError:
            pass
        rows = apply_eol(rows) + check_settings() + check_pq_tls()
    if args.skills_baseline:
        home = os.path.join(roots[0], ".no-home") if args.files_only else HOME
        rows += check_skill_changes(skill_dirs(home=home, extra=FOUND_SKILL_DIRS), os.path.expanduser(args.skills_baseline),
                                    agent_inventory(rows, home))
    rows += release_age_rows()
    if args.cve:
        lines, code = cve_answer(rows, args.cve.strip().upper())
        print("\n".join(lines) + "\n\n" + release_line())
        return code
    if args.watch:  # cron mode: say only what changed
        # with --baseline: a new MCP server, hook or skill is reported once, when it appears, and never as "fixed" the run after
        changed = [r for r in rows if r[0] in CHANGE_ITEMS and r[3] == "REVIEW"]
        rows = [r for r in rows if r[0] not in CHANGE_ITEMS]
        new, fixed, first = watch_diff(rows + patch_rows(rows), os.path.expanduser(args.watch))
        if new or fixed or first or changed:
            message = watch_message(new, fixed, first, rows, changed)
            print(message)
            notify(message, args.notify, args.mail, args.desktop)
        return 1 if any(r[3] == "AFFECTED" for r in rows) else 0
    root = os.path.abspath(roots[0])
    if args.new_since:
        rows = mark_new(rows, root, os.path.expanduser(args.new_since))
    widths = [max(len(str(r[i])) for r in shown(rows)) for i in range(4)]
    for r in shown(rows):
        print("  ".join(str(c).ljust(w) for c, w in zip(r, widths)), r[4])
    pq = pq_summary(rows)
    if pq["total"]:
        print(f"\nPost-quantum: {pq['ready']} of {pq['total']} ready, {pq['needs_work']} to review", file=sys.stderr)
    inventory = agent_inventory(rows, os.path.join(roots[0], ".no-home") if args.files_only else HOME) if args.agents or args.json or args.evidence else []
    if args.agents:
        print("\n" + "\n".join(inventory_table(inventory)))
    if args.json:
        json.dump(json_report(rows, root=root, machine=platform.node(), agents=inventory), open(args.json, "w"), indent=1)
        print(f"JSON written to {os.path.abspath(args.json)}", file=sys.stderr)
    if args.sarif:
        json.dump(sarif_report(rows, root=root), open(args.sarif, "w"), indent=1)
        print(f"SARIF written to {os.path.abspath(args.sarif)}", file=sys.stderr)
    if args.evidence:
        evidence_report(rows, args.evidence, root=root, machine=platform.node(), agents=inventory, log_path=log_path)
        print(f"Evidence pack written to {os.path.abspath(args.evidence)}", file=sys.stderr)
    print("\n" + release_line(), file=sys.stderr)  # stderr, so the table on stdout stays clean for scripts
    if not args.files_only and not WINDOWS:  # not in CI or cron; the one-liner is a shell command, so not on Windows either
        print(share_line(rows) + RUN_CMD, file=sys.stderr)
    if args.html:
        html_report(shown(rows), args.html)
        print(f"Report written to {os.path.abspath(args.html)}", file=sys.stderr)
    if args.fix:
        return run_fix(rows, log_path)
    return 1 if any(r[3] == "AFFECTED" or r[4].startswith("NEW: ") for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
