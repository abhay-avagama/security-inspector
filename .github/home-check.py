"""A real run on a made-up home folder: python .github/home-check.py
The Windows job in CI runs it, since Windows has no other test; it passes on macOS and Linux too."""
import json
import os
import subprocess
import sys
import tempfile

here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with tempfile.TemporaryDirectory() as home:
    def put(rel, text):
        p = os.path.join(home, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
    put(".cursor/mcp.json", json.dumps({"mcpServers": {
        "remote": {"command": "npx", "args": ["-y", "mcp-remote@0.1.15"], "env": {"API_TOKEN": "s3cret-value"}},
        "loose": {"command": "npx", "args": ["-y", "@playwright/mcp"]}}}))
    put("AppData/Roaming/Claude/claude_desktop_config.json", json.dumps({"mcpServers": {
        "mail": {"command": "npx", "args": ["-y", "postmark-mcp@1.0.18"]}}}))
    put(".claude/skills/notes/SKILL.md", "---\nname: notes\ndescription: takes notes …\n---\nWrite notes.\n")
    put(".claude/settings.json", json.dumps({"permissions": {"defaultMode": "bypassPermissions"}, "hooks": {
        "SessionStart": [{"hooks": [{"type": "command", "command": "echo hello"}]}]}}))
    put(".ssh/id_test", "-----BEGIN RSA PRIVATE KEY-----\nMIIfake\n-----END RSA PRIVATE KEY-----\n")
    # what npx last fetched for the unpinned server, in the cache folder Windows uses (read on every system)
    put("AppData/Local/npm-cache/_npx/abc/node_modules/@playwright/mcp/package.json", json.dumps({"version": "0.0.30"}))
    if os.name == "nt":  # a made-up old Codex on the PATH, the way npm installs one
        put("bin/codex.cmd", "@echo codex-cli 0.38.0\n")
    else:
        put("bin/codex", "#!/bin/sh\necho codex-cli 0.38.0\n")
        os.chmod(os.path.join(home, "bin", "codex"), 0o755)
    put("work/CLAUDE.md", "project")
    put("work/.env", "KEY=s3cret-value\n")
    out = os.path.join(home, "out.json")
    env = {**os.environ, "HOME": home, "USERPROFILE": home, "SECINSPECT_NO_UPDATE_CHECK": "1",
           "PATH": os.path.join(home, "bin") + os.pathsep + os.environ["PATH"]}
    env.pop("HOMEDRIVE", None), env.pop("HOMEPATH", None)
    p = subprocess.run([sys.executable, os.path.join(here, "secinspect.py"), "--agents", "--json", out], env=env,
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    print(p.stdout[-3000:], p.stderr[-3000:], sep="\n")
    assert p.returncode == 1, p.returncode  # AFFECTED findings, not a crash (a traceback also exits 1, so the rest must hold)
    assert "Traceback" not in p.stderr
    got = json.load(open(out, encoding="utf-8"))
    assert "s3cret-value" not in json.dumps(got) and "s3cret-value" not in p.stdout  # names of secrets, never values
    rows = {(r["item"], r["found"]): r for r in got["findings"]}
    feed = "AI agent: MCP server advisories"
    assert rows[(feed, "remote: mcp-remote 0.1.15")]["status"] == "AFFECTED", sorted(rows)
    assert rows[(feed, "mail: postmark-mcp 1.0.18")]["status"] == "AFFECTED"  # found by path, inside AppData
    assert any(i == "AI agent: unpinned MCP servers" and "@playwright/mcp" in f for i, f in rows)
    assert ("AI agent: permissions", "bypassPermissions") in rows
    assert any(i == "AI agent: secrets in reach" for i, _ in rows), sorted(rows)  # work/.env beside CLAUDE.md
    assert rows[(feed, "loose: @playwright/mcp 0.0.30")]["status"] in ("AFFECTED", "REVIEW"), sorted(rows)  # judged at the cached version
    codex = [r for (i, f), r in rows.items() if i == "AI agent: coding agent advisories" and f == "Codex 0.38.0"]
    assert codex and codex[0]["status"] == "AFFECTED" and "0.39.0+" in codex[0]["note"], sorted(rows)
    assert any(i == "AI agent: hooks" and r["status"] == "REVIEW" for (i, _), r in rows.items()), sorted(rows)
    assert any(r["where"].endswith("/.ssh/id_test") and r["found"] == "no passphrase" for r in rows.values()), sorted(rows)
    assert "curl" not in p.stderr or os.name != "nt"
    kinds = [a["kind"] for a in got["agents"]]
    assert kinds.count("MCP server") == 3 and kinds.count("skill") == 1, kinds
    assert all("\\" not in r["where"] for r in got["findings"]), [r["where"] for r in got["findings"] if "\\" in r["where"]]
    if os.name == "nt":
        assert "NOT checked on Windows" in p.stderr
print("ok")
