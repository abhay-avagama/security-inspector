#!/bin/sh
# Unattended data release, run on the maintainer's Mac by a LaunchAgent every 6 hours:
#   refresh the agent feed from OSV in a clean clone of origin/main, judge the change with release_gate.py (taken from
#   origin/main, run from outside the tree), regenerate the pages, run the tests, sign advisories.json ONLY with the
#   offline key loaded from the macOS Keychain into a private ssh-agent that dies with this script, then push.
#   Anything the gate refuses, and every change to the script itself, waits for a person: sh .github/sign-release.sh
#
# One-time setup (the maintainer, never an agent):
#   ssh-add --apple-use-keychain ~/.ssh/amiaffected_signing     # stores the key's passphrase in the Keychain
#   sh .github/auto-release.sh --install                         # clone, LaunchAgent; prints the line that starts it
# Run once by hand:  launchctl kickstart gui/$(id -u)/now.amiaffected.release   Log: ~/.local/share/amiaffected-release/release.log
set -eu
export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin  # your shell's order: the tests expect real OpenSSL; git and ssh-* are called by absolute path
BASE="${AMIAFFECTED_RELEASE_DIR:-$HOME/.local/share/amiaffected-release}"
REPO="$BASE/repo"
KEY="${AMIAFFECTED_KEY:-$HOME/.ssh/amiaffected_signing}"
PY="${AMIAFFECTED_PY:-/opt/homebrew/bin/python3}"
LABEL=now.amiaffected.release
GIT=/usr/bin/git

say() {  # the log line, and a notification on the Mac (none in tests)
  echo "$(date -u +%FT%TZ) $1"
  [ -n "${AMIAFFECTED_QUIET:-}" ] || /usr/bin/osascript -e 'on run argv' -e 'display notification (item 2 of argv) with title (item 1 of argv)' \
    -e 'end run' "Am I affected? release" "$1" >/dev/null 2>&1 || true
}

if [ "${1:-}" = "--install" ]; then
  src="$(cd "$(dirname "$0")/.." && pwd)"
  py="$(command -v python3 2>/dev/null || true)"
  case "$py" in /opt/homebrew/bin/python3|/usr/local/bin/python3) ;; *) py=/opt/homebrew/bin/python3 ;; esac
  [ -x "$py" ] || { echo "No python3 at $py"; exit 1; }
  [ -f "$KEY.pub" ] || { echo "No $KEY.pub"; exit 1; }
  mkdir -p "$BASE"
  [ -d "$REPO/.git" ] || $GIT clone -q "$($GIT -C "$src" remote get-url origin)" "$REPO"
  cp "$src/.github/pre-push" "$REPO/.git/hooks/pre-push" && chmod +x "$REPO/.git/hooks/pre-push"
  cp "$src/.github/auto-release.sh" "$BASE/auto-release.sh"  # run from a copy: the clone is reset under it every run
  plist="$HOME/Library/LaunchAgents/$LABEL.plist"
  mkdir -p "$(dirname "$plist")"
  "$py" -I - "$plist" "$BASE" "$py" <<'EOF'
import plistlib, sys
plist, base, py = sys.argv[1:]
plistlib.dump({"Label": "now.amiaffected.release", "ProgramArguments": ["/bin/sh", base + "/auto-release.sh"],
               "EnvironmentVariables": {"AMIAFFECTED_PY": py}, "StartInterval": 6 * 3600, "RunAtLoad": False,
               "StandardOutPath": base + "/release.log", "StandardErrorPath": base + "/release.log"}, open(plist, "wb"))
EOF
  echo "Installed. Python: $py. Clone: $REPO"
  echo "Start it:  launchctl bootstrap gui/$(id -u) $plist"
  echo "Run once:  launchctl kickstart gui/$(id -u)/$LABEL     Stop: launchctl bootout gui/$(id -u) $plist"
  echo "Re-run --install after changing this script: the LaunchAgent runs the copy in $BASE"
  exit 0
fi

STEP=start
TMP="$(mktemp -d)"
AGENT_PID=""
SAID=""
finish() {
  rc=$?
  [ -z "$AGENT_PID" ] || kill "$AGENT_PID" 2>/dev/null || true
  rm -rf "$TMP"
  [ "$rc" -eq 0 ] || [ -n "$SAID" ] || say "Needs you: $STEP failed (see $BASE/release.log)"
  exit "$rc"
}
trap finish EXIT

STEP="fetching origin"
cd "$REPO"
$GIT fetch -q origin
$GIT checkout -q -B main origin/main
$GIT reset -q --hard origin/main
$GIT clean -qfdx
$GIT archive origin/main | (cd "$TMP" && mkdir old && tar -x -C old)
cp "$TMP/old/.github/release_gate.py" "$TMP/gate.py"  # the judge comes from origin/main, never from the tree it judges

STEP="refreshing the agent feed from OSV"
# shellcheck disable=SC2086  # the test harness swaps in a fake refresh; the LaunchAgent never sets it
"$PY" -E -s -B ${AMIAFFECTED_TEST_REFRESH:-.github/watch.py --refresh-agent-feed} >/dev/null
if $GIT diff --quiet; then
  echo "$(date -u +%FT%TZ) nothing new"
  exit 0
fi

gate() {
  if ! out="$("$PY" -I -B "$TMP/gate.py" "$TMP/old" "$REPO")"; then
    STEP="the gate"
    say "Needs you: the gate held a data release back: $(echo "$out" | head -1)"
    echo "$out"
    SAID=1
    exit 1
  fi
}
STEP="the gate"; gate
STEP="changelog.py"; "$PY" -E -s -B changelog.py >/dev/null
STEP="the tests"; "$PY" -E -s -B test_secinspect.py >/dev/null 2>&1
STEP="changelog.py --check"; "$PY" -E -s -B changelog.py --check >/dev/null
STEP="the gate"; gate  # again, on exactly what gets signed
what="$(echo "$out" | sed 's/^ok: //')"

STEP="signing"
$GIT diff --quiet origin/main -- secinspect.py secinspect.py.sig run  # the script is never signed unattended
agent="$(/usr/bin/ssh-agent -s -a "$TMP/agent.sock")"  # a private agent: the shared one (and any ssh -A session) never holds the key
eval "$agent" >/dev/null
AGENT_PID="$SSH_AGENT_PID"
if [ -n "${AMIAFFECTED_TEST_KEY_LOAD:-}" ]; then /usr/bin/ssh-add -q "$KEY" 2>/dev/null || true; else /usr/bin/ssh-add -q --apple-load-keychain 2>/dev/null || true; fi
/usr/bin/ssh-add -L 2>/dev/null | grep -qF "$(cut -d' ' -f2 "$KEY.pub")" || { STEP="loading the key (run: ssh-add --apple-use-keychain $KEY)"; exit 1; }
rm -f advisories.json.sig
/usr/bin/ssh-keygen -q -Y sign -n amiaffected -f "$KEY.pub" advisories.json
kill "$AGENT_PID"; AGENT_PID=""
STEP="verifying the signatures"
"$PY" -E -s -B -c "import sys, secinspect as s; sys.exit(0 if s.release_signed('.') else 1)"
$GIT diff --quiet origin/main -- secinspect.py secinspect.py.sig run

STEP="committing"
$GIT add -A
$GIT commit -q -m "Data release (auto): $what"
STEP="pushing (someone else may have pushed first; the next run tries again)"
$GIT push -q origin main
say "Shipped: $what"
