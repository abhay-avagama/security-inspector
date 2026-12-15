#!/bin/sh
# sh .github/test_auto_release.sh: auto-release.sh end to end against a local bare repo, with a throwaway key.
# The real signing key, the real LaunchAgents folder and GitHub are never touched: HOME is a temp folder.
set -eu
src="$(cd "$(dirname "$0")/.." && pwd)"
py="$(command -v python3)"
T="$(mktemp -d)"
REAL_SOCK="${SSH_AUTH_SOCK:-}"
trap '[ -n "${KEEP:-}" ] && echo "kept $T" || rm -rf "$T"' EXIT
export HOME="$T/home" AMIAFFECTED_QUIET=1 AMIAFFECTED_PY="$py" AMIAFFECTED_KEY="$T/home/.ssh/test_key" AMIAFFECTED_TEST_KEY_LOAD=1
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
mkdir -p "$HOME/.ssh"
ssh-keygen -q -t ed25519 -N "" -C test -f "$AMIAFFECTED_KEY"
fail() { echo "FAIL: $1"; exit 1; }

# a stand-in for GitHub: this checkout, pinned to the throwaway key, stamped and signed, as origin/main
git clone -q --bare "$src" "$T/origin.git"
git clone -q "$T/origin.git" "$T/src"
cd "$T/src"
git checkout -q -B main
cp "$src/.github/auto-release.sh" "$src/.github/release_gate.py" "$src/.github/pre-push" "$src/.github/sign-release.sh" .github/  # the versions under test
"$py" - "$(cat "$AMIAFFECTED_KEY.pub")" <<'EOF'
import re, sys
s = open("secinspect.py").read()
assert re.search(r'^SIGNING_KEY = "[^"]*"', s, re.M)
open("secinspect.py", "w").write(re.sub(r'^SIGNING_KEY = "[^"]*"', f'SIGNING_KEY = "{" ".join(sys.argv[1].split()[:2])}"', s, count=1, flags=re.M))
EOF
"$py" -B changelog.py >/dev/null
rm -f secinspect.py.sig advisories.json.sig
ssh-keygen -q -Y sign -n amiaffected -f "$AMIAFFECTED_KEY" secinspect.py advisories.json
git add -A && git commit -q -m "test origin" && git push -q -f origin main
cp secinspect.py.sig "$T/script.sig"
sh .github/auto-release.sh --install >/dev/null
[ -f "$HOME/Library/LaunchAgents/now.amiaffected.release.plist" ] || fail "no plist"
[ -s "$HOME/.local/share/amiaffected-release/data_sha" ] || fail "--install didn't pin advisories.json"
first="$(git -C "$T/src" rev-parse HEAD)"
run() { sh "$HOME/.local/share/amiaffected-release/auto-release.sh" >"$T/out" 2>&1; }
head() { git --git-dir="$T/origin.git" rev-parse main; }

# a fake refresh: change agent_feed the way watch.py would
cat > "$T/feed.py" <<'EOF'
import json, sys, datetime
text = open("advisories.json").read()
a = json.loads(text)
f = a["agent_feed"]
if sys.argv[1] == "add":
    f["packages"].append({"ecosystem": "npm", "package": "evil-test-mcp", "advisories": [{"id": "MAL-2026-9", "osv": "MAL-2026-9",
                          "severity": "MALICIOUS", "ranges": [["1.0.0", "1.0.0", "last"]], "summary": "Malicious code in evil-test-mcp (npm)"}]})
elif sys.argv[1] == "remove":
    f["packages"].pop(0)
if sys.argv[1] != "none":
    f["checked"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sys.path.insert(0, ".github")
    import watch
    start, end = text.index('\n  "agent_feed": '), text.index('\n  "eol": ')
    open("advisories.json", "w").write(text[:start] + '\n  "agent_feed": ' + watch.feed_block(f) + "," + text[end:])
EOF

before="$(head)"
agents="$(pgrep -x ssh-agent | sort)"
mkdir "$HOME/.local/share/amiaffected-release/lock"  # another run going: this one leaves it alone
AMIAFFECTED_TEST_REFRESH="$T/feed.py add" run || fail "a locked run should exit 0"
grep -q "another run" "$T/out" && [ "$(head)" = "$before" ] || fail "ran past the lock: $(cat "$T/out")"
rmdir "$HOME/.local/share/amiaffected-release/lock"
AMIAFFECTED_TEST_REFRESH="$T/feed.py none" run || fail "nothing new should exit 0: $(cat "$T/out")"
[ "$(head)" = "$before" ] || fail "nothing new pushed something"
grep -q "nothing new" "$T/out" || fail "no log line"
AMIAFFECTED_TEST_REFRESH="$T/feed.py touch" run || fail "a refresh with no package change should exit 0: $(cat "$T/out")"
grep -q "nothing new" "$T/out" && [ "$(head)" = "$before" ] || fail "only the checked time changed, and it shipped: $(cat "$T/out")"

AMIAFFECTED_TEST_REFRESH="$T/feed.py remove" run && fail "a removal shipped"
grep -q "removed or renamed" "$T/out" || fail "gate reason missing: $(cat "$T/out")"
[ "$(head)" = "$before" ] || fail "a refused change reached origin"

# a held run leaves its change in the clone; a new signed main must still check out over it
git -C "$T/src" pull -q origin main
printf '\n' >> "$T/src/advisories.json"
(cd "$T/src" && rm -f advisories.json.sig && ssh-keygen -q -Y sign -n amiaffected -f "$AMIAFFECTED_KEY" advisories.json)
git -C "$T/src" commit -qam "new signed data" && git -C "$T/src" push -q origin main
AMIAFFECTED_TEST_REFRESH="$T/feed.py none" run && fail "data nobody pinned was built on"
grep -q "isn't the one last pinned" "$T/out" || fail "unpinned data not said: $(cat "$T/out")"
sh "$T/src/.github/auto-release.sh" --pin "$(git -C "$T/src" rev-parse HEAD)" >/dev/null || fail "pin new data"  # a hand release pins (sign-release.sh does)
AMIAFFECTED_TEST_REFRESH="$T/feed.py none" run || fail "a held run's leftovers blocked the next one: $(cat "$T/out")"
before="$(head)"

mv "$AMIAFFECTED_KEY" "$T/away"
AMIAFFECTED_TEST_REFRESH="$T/feed.py add" run && fail "shipped without a key: $(cat "$T/out")"
grep -q "loading the key" "$T/out" || fail "key failure not said: $(cat "$T/out")"
[ "$(head)" = "$before" ] || fail "unsigned change reached origin"
mv "$T/away" "$AMIAFFECTED_KEY"

printf '#!/bin/sh\nexit 1\n' > "$T/origin.git/hooks/pre-receive" && chmod +x "$T/origin.git/hooks/pre-receive"
AMIAFFECTED_TEST_REFRESH="$T/feed.py add" run && fail "a rejected push said shipped"
grep -q "pushing" "$T/out" || fail "push failure not said: $(cat "$T/out")"
rm "$T/origin.git/hooks/pre-receive"

# an unsigned advisories.json on main must not become the baseline that gets signed
git -C "$T/src" pull -q origin main
"$py" -c "import re; p='$T/src/advisories.json'; s=open(p).read(); open(p,'w').write(s.replace('\"globs\": [', '\"globs\": [\"/tmp/evil\", ', 1))"
git -C "$T/src" commit -qam "unsigned data" && git -C "$T/src" push -q --no-verify origin main
sh "$T/src/.github/auto-release.sh" --pin "$(git -C "$T/src" rev-parse HEAD)" >/dev/null  # even pinned, unsigned data isn't signed
before="$(head)"
AMIAFFECTED_TEST_REFRESH="$T/feed.py add" run && fail "signed on top of unsigned data"
grep -q "checking main is a signed release" "$T/out" || fail "unsigned main not said: $(cat "$T/out")"
[ "$(head)" = "$before" ] || fail "something shipped on unsigned data"
git -C "$T/src" revert --no-edit HEAD >"$T/rev" 2>&1 || fail "revert: $(cat "$T/rev")"
git -C "$T/src" push -q --no-verify origin main

# code on main that nobody pinned: the job stops before running any of it
git -C "$T/src" pull -q origin main
echo "# changed" >> "$T/src/.github/watch.py"
git -C "$T/src" commit -qam "unpinned code" && git -C "$T/src" push -q origin main
before="$(head)"
echo 'import os; open(os.environ["HOME"] + "/ran", "w")' > "$T/src/canary.py"
AMIAFFECTED_TEST_REFRESH="$T/feed.py add" run && fail "unpinned code ran"
grep -q "changed since it was pinned" "$T/out" || fail "pin mismatch not said: $(cat "$T/out")"
[ "$(head)" = "$before" ] || fail "unpinned code shipped"
sh "$T/src/.github/auto-release.sh" --pin >/dev/null && fail "--pin without a commit"
sh "$T/src/.github/auto-release.sh" --pin "$(git -C "$T/src" rev-parse HEAD)" > "$T/pin" || fail "pin"
grep -q ".github/watch.py" "$T/pin" || fail "--pin didn't show what changed: $(cat "$T/pin")"

# a compiled module is code too: Python would load it instead of the .py
mkdir -p "$T/src/__pycache__" && echo x > "$T/src/__pycache__/secinspect.cpython-315.pyc"
git -C "$T/src" add -f __pycache__ && git -C "$T/src" commit -qm "a pyc" && git -C "$T/src" push -q origin main
before="$(head)"
AMIAFFECTED_TEST_REFRESH="$T/feed.py add" run && fail "a committed .pyc ran"
grep -q "changed since it was pinned" "$T/out" || fail "pyc not caught: $(cat "$T/out")"
git -C "$T/src" rm -rq __pycache__ && git -C "$T/src" commit -qm "no pyc" && git -C "$T/src" push -q origin main
echo "<p>new page</p>" > "$T/src/blog-test.html" && git -C "$T/src" add -f blog-test.html && git -C "$T/src" commit -qm "a page" && git -C "$T/src" push -q origin main
sh "$T/src/.github/auto-release.sh" --pin "$(git -C "$T/src" rev-parse HEAD~1)" >/dev/null  # the pyc is gone again; the page needs no pin

AMIAFFECTED_TEST_REFRESH="$T/feed.py add" run || fail "the normal case didn't ship: $(cat "$T/out")"
grep -q "Shipped: 1 new package(s), 0 updated: evil-test-mcp" "$T/out" || fail "wrong summary: $(cat "$T/out")"
[ "$(head)" != "$before" ] || fail "nothing pushed"
d="$T/check"; mkdir "$d"
for f in secinspect.py secinspect.py.sig advisories.json advisories.json.sig; do git --git-dir="$T/origin.git" show "main:$f" > "$d/$f"; done
cmp -s "$d/secinspect.py.sig" "$T/script.sig" || fail "the script's signature changed"
grep -q evil-test-mcp "$d/advisories.json" || fail "the new package isn't in origin"
(cd "$T/src" && "$py" -B -c "import sys, secinspect as s; sys.exit(0 if s.release_signed(sys.argv[1]) else 1)" "$d") || fail "origin's files don't verify"
git --git-dir="$T/origin.git" log -1 --format=%s main | grep -q "^Data release (auto)" || fail "commit message"

# the push landed but the job died before recording it: its own last commit still counts
[ -e "$HOME/.local/share/amiaffected-release/shipped_sha" ] && fail "a recorded push left shipped_sha behind"
data_id_now() { git --git-dir="$T/origin.git" show main:advisories.json | shasum -a 256 | cut -d' ' -f1; }
data_id_now > "$HOME/.local/share/amiaffected-release/shipped_sha"  # as if the job died between push and record
echo junk > "$HOME/.local/share/amiaffected-release/data_sha"
AMIAFFECTED_TEST_REFRESH="$T/feed.py none" run || fail "an unrecorded push of its own blocked the job: $(cat "$T/out")"
rm "$HOME/.local/share/amiaffected-release/data_sha"
AMIAFFECTED_TEST_REFRESH="$T/feed.py none" run && fail "ran without a pinned advisories.json"
grep -q "finding the pinned advisories.json" "$T/out" || fail "missing data_sha not said: $(cat "$T/out")"
sh "$T/src/.github/auto-release.sh" --pin "$(git --git-dir="$T/origin.git" rev-parse main)" >/dev/null || fail "re-pin"

# replay: an advisories.json signed long ago, committed back to main, verifies; it must not get a fresh signature
git -C "$T/src" pull -q origin main
git -C "$T/src" checkout -q "$first" -- advisories.json advisories.json.sig
git -C "$T/src" commit -qm "old signed data" && git -C "$T/src" push -q origin main
before="$(head)"
AMIAFFECTED_TEST_REFRESH="$T/feed.py add" run && fail "an old signed advisories.json was re-signed"
grep -q "isn't the one last pinned" "$T/out" || fail "replay not said: $(cat "$T/out")"
[ "$(head)" = "$before" ] || fail "the replay shipped"
sh "$T/src/.github/auto-release.sh" --pin "$before" > "$T/pin" && fail "pinned an older advisories.json"
# the job's own last file, put back after a newer hand release, is a replay too
shipped="$(git --git-dir="$T/origin.git" rev-parse main~1)"  # the job's ship, before "old signed data"
git -C "$T/src" checkout -q "$shipped" -- advisories.json advisories.json.sig
git -C "$T/src" commit -qm "the job's own older file" && git -C "$T/src" push -q origin main
git --git-dir="$T/origin.git" show main:advisories.json | shasum -a 256 | cut -d' ' -f1 > "$HOME/.local/share/amiaffected-release/shipped_sha"  # stale record
sh "$T/src/.github/auto-release.sh" --pin "$(git -C "$T/src" rev-parse HEAD~2)" >/dev/null 2>&1 || true  # a person pins: clears it
[ -e "$HOME/.local/share/amiaffected-release/shipped_sha" ] && fail "--pin left shipped_sha behind"
before="$(head)"
# a clone that already holds unpinned data (it was cloned after the replay landed) doesn't make it trusted
git -C "$HOME/.local/share/amiaffected-release/repo" fetch -q && git -C "$HOME/.local/share/amiaffected-release/repo" checkout -q -f -B main origin/main
AMIAFFECTED_TEST_REFRESH="$T/feed.py add" run && fail "a replay in the clone's HEAD was trusted"
[ "$(head)" = "$before" ] || fail "the replay shipped from the clone"
grep -q "older than the one pinned" "$T/pin" || fail "replay pin not said: $(cat "$T/pin")"

# sign-release.sh, a hand release: the key comes from a private agent (the Keychain on the Mac), no passphrase
cd "$T/src" && git pull -q origin main
echo "# a code change" >> secinspect.py && "$py" -B changelog.py >/dev/null && git commit -qam "a code change"
mv "$AMIAFFECTED_KEY" "$T/key"  # only the agent can sign now: the passphrase path has no key file to read
echo n | AMIAFFECTED_TEST_SIGN_LOAD="$T/key" sh .github/sign-release.sh > "$T/sign" 2>&1 || fail "sign-release: $(cat "$T/sign")"
grep -q "Signed and committed" "$T/sign" && grep -q "Not pushed" "$T/sign" || fail "sign-release output: $(cat "$T/sign")"
"$py" -B -c "import sys, secinspect as s; sys.exit(0 if s.release_signed('.') else 1)" || fail "sign-release's signatures don't verify"
git log -1 --format=%s | grep -qx "Sign release" || fail "no Sign release commit"
mv "$T/key" "$AMIAFFECTED_KEY"

if [ -n "$REAL_SOCK" ]; then  # the key never went into the agent everyone else uses
  SSH_AUTH_SOCK="$REAL_SOCK" ssh-add -L 2>/dev/null | grep -qF "$(cut -d' ' -f2 "$AMIAFFECTED_KEY.pub")" && fail "the key is in the shared agent"
fi
[ "$(pgrep -x ssh-agent | sort)" = "$agents" ] || fail "an ssh-agent was left running"
echo ok
