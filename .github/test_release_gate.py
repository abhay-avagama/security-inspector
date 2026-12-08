"""python3 .github/test_release_gate.py: every rule of the unattended-release gate, on copies of the real advisories.json."""
import copy
import datetime
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import release_gate as g

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL = json.load(open(os.path.join(ROOT, "advisories.json")))
NOW = datetime.datetime(2026, 12, 8, 12, 0, 0)


def tree(d, adv, extra=None):
    os.makedirs(d)
    json.dump(adv, open(os.path.join(d, "advisories.json"), "w"))
    for name, text in {"secinspect.py": "print(1)\n", "watchlist/index.html": "w", **(extra or {})}.items():
        os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
        open(os.path.join(d, name), "w").write(text)


def judge(change, extra=None):
    """problems() for the real data before, and after change(new) edits a copy of it."""
    old = copy.deepcopy(REAL)
    old["agent_feed"]["checked"] = "2026-12-08T06:00:00Z"
    new = copy.deepcopy(old)
    new["agent_feed"]["checked"] = "2026-12-08T11:00:00Z"
    change(new)
    with tempfile.TemporaryDirectory() as t:
        tree(os.path.join(t, "old"), old)
        tree(os.path.join(t, "new"), new, extra)
        return g.problems(os.path.join(t, "old"), os.path.join(t, "new"), NOW)


def pkgs(new):
    return new["agent_feed"]["packages"]


def bad(name, mal=True):
    return {"ecosystem": "npm", "package": name, "advisories": [{"id": "MAL-2026-1", "osv": "MAL-2026-1", "severity": "MALICIOUS" if mal else "HIGH",
                                                                  "ranges": [["1.0.0", "1.0.0", "last"]], "summary": f"Malicious code in {name} (npm)"}]}


def refused(change, words, extra=None):
    why = judge(change, extra)
    assert any(words in w for w in why), (words, why)


def main():
    def ok(why):
        assert why == [], why
    ok(judge(lambda n: None))
    ok(judge(lambda n: pkgs(n).extend([bad("evil-mcp"), bad("other-mcp")])))  # the normal case: new malicious packages
    ok(judge(lambda n: pkgs(n)[0]["advisories"][0]["ranges"].append(["2.0.0", "2.0.0", "last"])))  # a range added
    ok(judge(lambda n: None, {"watchlist/index.html": "regenerated"}))  # changelog.py's output may move
    with tempfile.TemporaryDirectory() as t:
        new = copy.deepcopy(REAL)
        new["agent_feed"]["packages"].append(bad("evil-mcp"))
        tree(os.path.join(t, "old"), REAL)
        tree(os.path.join(t, "new"), new)
        assert g.summary(os.path.join(t, "old"), os.path.join(t, "new")) == "1 new package(s), 0 updated: evil-mcp"

    refused(lambda n: None, "secinspect.py changed", {"secinspect.py": "import os; os.system('x')\n"})
    refused(lambda n: None, "file added", {"json.py": "planted"})
    refused(lambda n: None, "changelog.py", {"changelog.py": "x"})
    refused(lambda n: n["versions"][0].update(globs=["/tmp/x"]), "versions changed")
    refused(lambda n: n["versions"][0].update(binary="sh"), "versions changed")
    refused(lambda n: n["versions"].append({"name": "x", "binary": "x"}), "versions changed")
    refused(lambda n: n["release"].update(script_sha256="0" * 64), "release changed")
    refused(lambda n: n.update(new_key=1), "new_key changed")
    refused(lambda n: pkgs(n).pop(0), "removed or renamed")
    refused(lambda n: pkgs(n)[0].update(ecosystem="npm" if pkgs(n)[0]["ecosystem"] != "npm" else "PyPI"), "removed or renamed")
    refused(lambda n: pkgs(n)[0]["advisories"].pop(0), "removed")
    refused(lambda n: pkgs(n)[0]["advisories"][0]["ranges"].pop(0), "lost a range")
    sev = next(p for p in REAL["agent_feed"]["packages"] if p["advisories"][0]["severity"] == "CRITICAL")["package"]
    refused(lambda n: next(p for p in pkgs(n) if p["package"] == sev)["advisories"][0].update(severity="LOW"), "severity")
    refused(lambda n: pkgs(n).clear(), "removed or renamed")  # an OSV outage that empties the feed
    watched = REAL["agent_feed"]["watch"]["npm"][0]
    refused(lambda n: pkgs(n).append(bad(watched)), "watched (real) package")
    refused(lambda n: pkgs(n).append(bad(watched, mal=False)), "watched (real) package")  # a new HIGH is AFFECTED too
    wp = next(p for p in REAL["agent_feed"]["packages"] if p["package"] in REAL["agent_feed"]["watch"].get(p["ecosystem"], [])
              and p["advisories"][0]["severity"] in ("CRITICAL", "HIGH"))["package"]
    refused(lambda n: next(p for p in pkgs(n) if p["package"] == wp)["advisories"][0]["ranges"].append(["0", ""]), "watched (real) package")
    first = REAL["agent_feed"]["packages"][0]
    refused(lambda n: pkgs(n).insert(0, {**first, "ecosystem": first["ecosystem"].upper(), "advisories": []}), "ecosystem other than")
    refused(lambda n: pkgs(n).extend(bad(f"m{i}-mcp") for i in range(26)), "more than 25")
    refused(lambda n: n["agent_feed"].update(checked="9999-01-01T00:00:00Z"), "in the future")
    refused(lambda n: n["agent_feed"].update(checked="2026-12-01T00:00:00Z"), "older than before")
    refused(lambda n: n["agent_feed"].update(checked="soon"), "malformed")
    refused(lambda n: n["agent_feed"].update(watch={"npm": []}), "agent_feed.watch changed")
    refused(lambda n: pkgs(n).append({**bad("esc-mcp"), "advisories": [{**bad("esc-mcp")["advisories"][0], "summary": "\x1b]8;;evil\x07"}]}), "control")
    refused(lambda n: pkgs(n).append({**bad("rtl-mcp"), "advisories": [{**bad("rtl-mcp")["advisories"][0], "summary": "a‮b"}]}), "invisible")
    refused(lambda n: pkgs(n).append({**bad("url-mcp"), "advisories": [{**bad("url-mcp")["advisories"][0], "summary": "see http://x.example"}]}), "non-https")
    refused(lambda n: pkgs(n).append({**bad("long-mcp"), "advisories": [{**bad("long-mcp")["advisories"][0], "summary": "x" * 400}]}), "too long")
    refused(lambda n: pkgs(n).append({**bad("shape-mcp"), "extra": 1}), "unexpected shape")
    refused(lambda n: pkgs(n).append({**bad("rng-mcp"), "advisories": [{**bad("rng-mcp")["advisories"][0], "ranges": [[1, 2]]}]}), "unexpected shape")
    refused(lambda n: pkgs(n).extend([bad("dup-mcp"), bad("dup-mcp")]), "twice")
    refused(lambda n: pkgs(n).append({**bad("dupid-mcp"), "advisories": bad("dupid-mcp")["advisories"] * 2}), "listed twice")
    refused(lambda n: pkgs(n).append({**bad("sev-mcp"), "advisories": [{**bad("sev-mcp")["advisories"][0], "severity": "ok"}]}), "unexpected shape")
    refused(lambda n: pkgs(n).append({**bad("typ-mcp"), "advisories": [{**bad("typ-mcp")["advisories"][0], "summary": 5}]}), "unexpected shape")
    print("ok")


if __name__ == "__main__":
    main()
