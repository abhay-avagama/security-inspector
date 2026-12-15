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

# The code this job runs (watch.py, changelog.py, the tests, the gate) comes from origin/main, on the Mac where the key
# can be loaded. So it runs only a tree a person pinned: --install pins the origin/main you last fetched, sign-release.sh
# pins each release it pushes. Every tracked file counts except formats Python and sh never load (a .pyc in
# __pycache__ or a .so beside secinspect.py would run), so any other change on main stops the job before it runs.
pinned_files() { $GIT -C "$REPO" ls-tree -r "$1" | awk -F'\t' '$2 !~ /\.(html|xml|md|txt|json|sig|css|svg|png|jpe?g|webp|gif|ico)$/ && $2 != "CNAME" && $2 != "LICENSE"'; }
code_id() { pinned_files "$1" | /usr/bin/shasum -a 256 | cut -d' ' -f1; }
# The data is pinned too. A file that was signed once stays signed forever, so an old advisories.json committed back to
# main would verify, get today's feed added and a fresh signature, and clients would take the stale entries as new.
# The job only builds on the advisories.json last pinned or last shipped by itself.
data_id() { $GIT -C "$REPO" show "$1:advisories.json" | /usr/bin/shasum -a 256 | cut -d' ' -f1; }
newest() { $GIT -C "$REPO" show "$1:advisories.json" | grep -o '"checked": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/' | sort | tail -1; }
pin() {  # pin exactly REV, and run REV's copy of this script from now on
  $GIT -C "$REPO" fetch -q origin
  rev="$($GIT -C "$REPO" rev-parse --verify "$1^{commit}")"
  if [ -f "$BASE/pinned_rev" ]; then
    old="$(cat "$BASE/pinned_rev")"
    echo "Pinned files changed since $(echo "$old" | cut -c1-7):"
    pinned_files "$old" > "$BASE/was"; pinned_files "$rev" | diff "$BASE/was" - | sed -n 's/^> [^\t]*\t/  /p'; rm -f "$BASE/was"
    echo "advisories.json newest check: $(newest "$old") -> $(newest "$rev")"
    if [ "$(newest "$rev")" \< "$(newest "$old")" ]; then
      echo "Refused: advisories.json at $(echo "$rev" | cut -c1-7) is older than the one pinned now. Nothing changed."
      exit 1
    fi
  fi
  code_id "$rev" > "$BASE/pinned"
  data_id "$rev" > "$BASE/data_sha"
  rm -f "$BASE/shipped_sha"  # a person's pin supersedes anything the job committed before it
  echo "$rev" > "$BASE/pinned_rev"
  $GIT -C "$REPO" show "$rev:.github/auto-release.sh" > "$BASE/auto-release.sh"
  echo "Pinned the code at $(echo "$rev" | cut -c1-7)"
}
if [ "${1:-}" = "--pin" ]; then
  [ -n "${2:-}" ] || { echo "Usage: sh .github/auto-release.sh --pin COMMIT   (the commit you checked, not a branch name)"; exit 1; }
  pin "$2"
  exit 0
fi

if [ "${1:-}" = "--install" ]; then
  src="$(cd "$(dirname "$0")/.." && pwd)"
  py="$(command -v python3 2>/dev/null || true)"
  case "$py" in /opt/homebrew/bin/python3|/usr/local/bin/python3) ;; *) py=/opt/homebrew/bin/python3 ;; esac
  [ -x "$py" ] || { echo "No python3 at $py"; exit 1; }
  [ -f "$KEY.pub" ] || { echo "No $KEY.pub"; exit 1; }
  mkdir -p "$BASE"
  [ -d "$REPO/.git" ] || $GIT clone -q "$($GIT -C "$src" remote get-url origin)" "$REPO"
  cp "$src/.github/pre-push" "$REPO/.git/hooks/pre-push" && chmod +x "$REPO/.git/hooks/pre-push"
  pin "$($GIT -C "$src" rev-parse origin/main)"  # what you last fetched, not whatever is on GitHub this second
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
  echo "Code changes on main stop the job until pinned: sign-release.sh pins what it pushes; by hand: sh .github/auto-release.sh --pin"
  exit 0
fi

mkdir "$BASE/lock" 2>/dev/null || { echo "$(date -u +%FT%TZ) another run is going (or $BASE/lock is stale)"; exit 0; }
STEP=start
TMP="$(mktemp -d)"
AGENT_PID=""
SAID=""
finish() {
  rc=$?
  [ -z "$AGENT_PID" ] || kill "$AGENT_PID" 2>/dev/null || true
  rm -rf "$TMP"
  rmdir "$BASE/lock" 2>/dev/null || true
  [ "$rc" -eq 0 ] || [ -n "$SAID" ] || say "Needs you: $STEP failed (see $BASE/release.log)"
  exit "$rc"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM  # so finish runs when launchd stops the job

STEP="fetching origin"
cd "$REPO"
$GIT fetch -q origin
if [ "$(code_id origin/main)" != "$(cat "$BASE/pinned" 2>/dev/null)" ]; then  # before any code from the repo runs
  say "Needs you: code on main changed since it was pinned. Check it, then: sh .github/auto-release.sh --pin <commit>"
  SAID=1
  exit 1
fi
STEP="checking advisories.json is the one last pinned or shipped"
[ -s "$BASE/data_sha" ] || { STEP="finding the pinned advisories.json (run: sh .github/auto-release.sh --pin <commit>)"; exit 1; }
if [ "$(data_id origin/main)" != "$(cat "$BASE/data_sha")" ] && [ "$(data_id origin/main)" != "$(cat "$BASE/shipped_sha" 2>/dev/null)" ]; then
  # shipped_sha is written right after this job's own commit: a push that landed but wasn't recorded still counts
  say "Needs you: advisories.json on main isn't the one last pinned or shipped by this job. Check it, then: sh .github/auto-release.sh --pin <commit>"
  SAID=1
  exit 1
fi
STEP="checking out origin/main"
$GIT checkout -q -f -B main origin/main  # -f: a run the gate held back leaves its feed change behind
$GIT reset -q --hard origin/main
$GIT clean -qfdx
$GIT archive origin/main | (cd "$TMP" && mkdir old && tar -x -C old)
cp "$TMP/old/.github/release_gate.py" "$TMP/gate.py"  # the judge comes from origin/main, never from the tree it judges
STEP="checking main is a signed release"  # an unsigned advisories.json on main would otherwise become the baseline we sign
"$PY" -I -B -c "import sys; sys.path.insert(0, sys.argv[1]); import secinspect as s; sys.exit(0 if s.release_signed(sys.argv[1]) else 1)" "$TMP/old"

STEP="refreshing the agent feed from OSV"
# shellcheck disable=SC2086  # the test harness swaps in a fake refresh; the LaunchAgent never sets it
"$PY" -E -s -B ${AMIAFFECTED_TEST_REFRESH:-.github/watch.py --refresh-agent-feed} >/dev/null
# the refresh always stamps a new "checked"; a release needs a package change (freshness is judged by release.released)
if $GIT diff --quiet || "$PY" -I -B -c "import json, sys
a, b = (json.load(open(p))['agent_feed'] for p in sys.argv[1:])
a.pop('checked', None), b.pop('checked', None)
sys.exit(0 if a == b else 1)" "$TMP/old/advisories.json" advisories.json; then
  $GIT checkout -q -- .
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
agent="$(/usr/bin/ssh-agent -s -t 120 -a "$TMP/agent.sock")"  # -t: even if this script is killed, the key goes in 2 minutes  # a private agent: the shared one (and any ssh -A session) never holds the key
eval "$agent" >/dev/null
AGENT_PID="$SSH_AGENT_PID"
if [ -n "${AMIAFFECTED_TEST_KEY_LOAD:-}" ]; then /usr/bin/ssh-add -q -t 120 "$KEY" 2>/dev/null || true; else /usr/bin/ssh-add -q -t 120 --apple-load-keychain 2>/dev/null || true; fi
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
data_id HEAD > "$BASE/shipped_sha"
STEP="pushing (someone else may have pushed first; the next run tries again)"
$GIT push -q origin main
data_id HEAD > "$BASE/data_sha"
rm -f "$BASE/shipped_sha"  # only ever covers the one push that may not have been recorded
say "Shipped: $what"
