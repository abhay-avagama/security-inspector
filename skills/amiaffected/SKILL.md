---
name: amiaffected
description: Use when the user asks "am I affected by CVE-...", wants to vet an MCP server or agent skill before installing it, wants to audit their laptop, repository, or GitHub organisation for exploited CVEs and coding-agent risks, or wants to check post-quantum TLS/SSH readiness using Am I affected? (secinspect.py).
---

# Am I affected? — Coding-Agent & Security Inspector Skill

Use the local signed copy of `secinspect.py` from [amiaffected.now](https://amiaffected.now) (`abhay-avagama/security-inspector`) to answer security questions deterministically instead of guessing from memory.

## 1. Locate `secinspect.py`

Check for an existing local copy first (in this order):
1. `/opt/amiaffected/secinspect.py`
2. `~/.local/share/amiaffected/secinspect.py`
3. `./secinspect.py` (if inside a clone of `security-inspector`)

If none is installed yet, do **not** download and execute scripts automatically. Tell the user to install or clone it from `https://github.com/abhay-avagama/security-inspector` (or follow the verified download instructions in `SECURITY.md` at `https://amiaffected.now`).

## 2. Choose the right mode

| User request | Command |
|---|---|
| Vet a skill before installing (`skills.sh`, GitHub URL, folder, or `claude-code-templates` name) | `python3 <secinspect> --skill <SOURCE>` |
| Vet an MCP server package or launch command before adding it | `python3 <secinspect> --mcp "<PACKAGE_OR_COMMAND>"` |
| Ask about a single CVE, GHSA, or MAL advisory | `python3 <secinspect> --cve <ID>` |
| Audit the current repository offline (lockfiles, MCP configs, skills, `CLAUDE.md`/`AGENTS.md`, `.env`, tracked secrets) | `python3 <secinspect> --files-only --no-update-check --json <OUT.json> .` |
| Audit this machine's AI agent setup & blast radius (MCP servers, skills, hooks, permissions, SSH keys, shell history, deploy creds) | `python3 <secinspect> --agents --json <OUT.json>` |
| Full local scan (browsers, runtimes, KEVs, post-quantum TLS/SSH, AI agent setup) | `python3 <secinspect> --json <OUT.json>` |
| Scan a GitHub organisation without cloning | `python3 <secinspect> --org <ORG> --json <OUT.json>` |

## 3. Interpret exit codes and Schema v2 JSON

- **Exit codes:** `0` = clean / not affected, `1` = at least one `AFFECTED` finding (or flagged pre-install check), `3` = `NOT COVERED` / `CAN'T SAY` / incomplete scan.
- **Schema v2 `--json` fields:** Read `summary` (`affected`, `review`, `unknown`, `exploited`), `post_quantum` (when present), and each item in `findings[]` (`id`, `rule_id`, `status`, `applicability`, `remediation_status`, `exploited`, `advisories`, `where`, `found`, `note`).
- Never report an advisory that returned `NOT COVERED` (exit `3`) as "not affected".

## 4. Safety rules

- **Read-only by default:** Never run `--fix` autonomously; `--fix` requires the user to review and type `yes` at the terminal for every change.
- **Never expose secrets:** Report only file paths, key kinds, and line numbers from `secinspect.py` output — never read or print secret values.
- **Respect privacy boundaries:** Only pass `--osv` or `--org` when the user asks for OSV or GitHub org scanning, since those send public package names/versions to `api.osv.dev` (private-registry npm packages are held back automatically).
