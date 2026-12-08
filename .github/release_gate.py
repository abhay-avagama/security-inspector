#!/usr/bin/env python3
"""May this change ship as an unattended data release? Exit 0 only if every rule holds; else print why and exit 1.

Usage: python3 -I release_gate.py OLD_TREE NEW_TREE
OLD_TREE is a checkout of origin/main, NEW_TREE the same after `watch.py --refresh-agent-feed` and `changelog.py`.
Run a copy taken from origin/main, from outside NEW_TREE, so the tree under test can't change its own judge.

advisories.json is not inert: versions[*].binary/flag/globs name programs every installed copy runs, feed goes into a
URL, and update_agent refuses any release whose newest "checked" is older than the installed one's. So nothing is
allowed by default: only the agent feed may change, and only by adding (new packages, advisories, ranges).
"""
import datetime
import json
import os
import re
import sys

ADV = "advisories.json"
GENERATED = ("watchlist/index.html", "sitemap.xml")  # what changelog.py rewrites from agent_feed; nothing else may move
MAX_CHANGED = 25
MAX_SUMMARY = 300
PRINTABLE = re.compile(r"[^\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩﻿]*")
ISO = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
SKIP = {".git", "__pycache__"}


def files(root):
    out = {}
    for d, dirs, names in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP]
        for n in names:
            p = os.path.join(d, n)
            rel = os.path.relpath(p, root)
            out[rel] = ("link:" + os.readlink(p)).encode() if os.path.islink(p) else open(p, "rb").read()
    return out


def strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for k, v in x.items():
            yield k
            yield from strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from strings(v)


def feed_problems(old, new, now):
    why = []
    if set(old) != set(new):
        return [f"agent_feed keys changed: {sorted(set(old) ^ set(new))}"]
    for k in old:
        if k not in ("packages", "checked") and old[k] != new[k]:
            why.append(f"agent_feed.{k} changed")
    c = new.get("checked", "")
    if not ISO.fullmatch(c) or c < old.get("checked", "") or \
            datetime.datetime.strptime(c, "%Y-%m-%dT%H:%M:%SZ") > now + datetime.timedelta(hours=1):
        why.append(f"agent_feed.checked {c!r} is malformed, older than before, or in the future")
    key = lambda p: (p.get("ecosystem"), p.get("package"))
    olds, news = {key(p): p for p in old["packages"]}, {key(p): p for p in new["packages"]}
    # secinspect takes the first entry whose package matches and whose ecosystem matches ignoring case, so "NPM" before
    # "npm" would hide the real entry: exact ecosystems only, and no two entries the scanner could confuse
    if any(p.get("ecosystem") not in ("npm", "PyPI") for p in new["packages"]):
        why.append("an ecosystem other than npm or PyPI")
    if len({(str(e).lower(), n) for e, n in news}) != len(new["packages"]):
        why.append("a package is listed twice")
    gone = [f"{e} {n}" for e, n in olds if (e, n) not in news]
    if gone:
        why.append(f"packages removed or renamed: {', '.join(gone[:5])}")
    watched = {(e, n) for e, names in old["watch"].items() for n in names}
    changed = 0
    for k, p in news.items():
        if set(p) != {"ecosystem", "package", "advisories"} or not isinstance(p["advisories"], list):
            why.append(f"{k[1]}: unexpected shape")
            continue
        before = {a["id"]: a for a in olds.get(k, {"advisories": []})["advisories"]}
        after = {a.get("id"): a for a in p["advisories"]}
        if len(after) != len(p["advisories"]):
            why.append(f"{k[1]}: an advisory id is listed twice")
        if not all(isinstance(v, str) for v in (p["ecosystem"], p["package"])):
            why.append(f"{k[1]}: a name that isn't text")
        if k not in olds or before != after:
            changed += 1
        for i, a in before.items():
            b = after.get(i)
            if b is None:
                why.append(f"{k[1]}: advisory {i} removed")
            elif b.get("osv") != a["osv"] or b.get("severity") != a["severity"]:
                why.append(f"{k[1]}: advisory {i} changed its id or severity")
            elif any(r not in b.get("ranges", []) for r in a["ranges"]):
                why.append(f"{k[1]}: advisory {i} lost a range")  # narrowing could hide a real hit
        for i, a in after.items():
            if set(a) != {"id", "osv", "severity", "ranges", "summary"} or not isinstance(a.get("ranges"), list) \
                    or not all(isinstance(a[f], str) for f in ("id", "osv", "severity", "summary")) \
                    or a["severity"] not in ("MALICIOUS", "CRITICAL", "HIGH", "MODERATE", "LOW", "") \
                    or not all(isinstance(r, list) and 2 <= len(r) <= 3 and all(isinstance(v, str) for v in r) for r in a["ranges"]):
                why.append(f"{k[1]}: advisory {i} has an unexpected shape")
            elif len(a["summary"]) > MAX_SUMMARY:
                why.append(f"{k[1]}: advisory {i} summary is too long")
            elif k in watched and a["severity"] in ("MALICIOUS", "CRITICAL", "HIGH") and (i not in before or a != before[i]):
                why.append(f"{k[1]} is a watched (real) package with a new or wider {a['severity']} advisory, which makes it "
                           "AFFECTED for everyone who runs it: check it by hand")
    if changed > MAX_CHANGED:
        why.append(f"{changed} packages added or changed, more than {MAX_CHANGED}")
    return why


def problems(old_root, new_root, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    a, b = files(old_root), files(new_root)
    why = [f"file added or removed: {p}" for p in sorted(set(a) ^ set(b))]
    why += [f"{p} changed" for p in sorted(set(a) & set(b)) if a[p] != b[p] and p != ADV and p not in GENERATED]
    if ADV not in a or ADV not in b:
        return why or [f"{ADV} missing"]
    try:
        old, new = json.loads(a[ADV]), json.loads(b[ADV])
    except ValueError as e:
        return why + [f"{ADV} doesn't parse: {e}"]
    for k in sorted(set(old) | set(new)):
        if k != "agent_feed" and old.get(k) != new.get(k):
            why.append(f"{ADV}: {k} changed (only agent_feed may change unattended)")
    for s in strings(new.get("agent_feed", {})):
        if not PRINTABLE.fullmatch(s):
            why.append(f"control or invisible character in {s[:40]!r}")
            break
        if "://" in s and not s.startswith("https://"):
            why.append(f"non-https URL: {s[:60]}")
            break
    if isinstance(old.get("agent_feed"), dict) and isinstance(new.get("agent_feed"), dict):
        try:
            why += feed_problems(old["agent_feed"], new["agent_feed"], now)
        except (KeyError, TypeError, AttributeError) as e:
            why.append(f"agent_feed has an unexpected shape ({e.__class__.__name__})")
    return why


def summary(old_root, new_root):
    """What a passing change adds, for the commit message and the notification: "2 new packages, 1 updated"."""
    load = lambda r: {(p["ecosystem"], p["package"]): p for p in json.load(open(os.path.join(r, ADV)))["agent_feed"]["packages"]}
    old, new = load(old_root), load(new_root)
    added, updated = sum(k not in old for k in new), sum(k in old and new[k] != old[k] for k in new)
    return f"{added} new package(s), {updated} updated: " + ", ".join(k[1] for k in new if k not in old or new[k] != old[k])[:200]


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    found = problems(sys.argv[1], sys.argv[2])
    print("\n".join(found) if found else "ok: " + summary(sys.argv[1], sys.argv[2]))
    sys.exit(1 if found else 0)
