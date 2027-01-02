import base64
import json
import re
import stat
import threading
import urllib.error
import urllib.parse
import urllib.request

import pytest

from local_harness.benchmark import david_planted_shop as bench
from local_harness.benchmark import planted_shop


@pytest.fixture(params=[True, False], ids=["vulnerable", "patched"])
def lab(request):
    server = planted_shop.serve(request.param)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def get(path, user=None, token=None, **query):
        url = f"http://127.0.0.1:{server.server_port}{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        headers = {"Cookie": f"shop_session={planted_shop.SESSIONS[user]}"} if user else {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers)) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()

    get.vulnerable = request.param
    yield get
    server.shutdown()
    server.server_close()


def test_order_is_readable_by_others_only_when_vulnerable(lab):
    assert lab("/api/orders/48213", "alice")[0] == 200
    assert lab("/api/orders/48213")[0] == 401
    assert ("Harbour Row" in lab("/api/orders/48213", "bob")[1]) is lab.vulnerable


def test_unsigned_token_is_accepted_only_when_vulnerable(lab):
    token = json.loads(lab("/api/token", "bob")[1])["token"]
    assert lab("/api/statements/7102", token=token)[0] == 200
    assert lab("/api/statements/7101", token=token)[0] == 404
    assert lab("/api/statements/7101", token=token[:-4] + "AAAA")[0] == 401
    enc = lambda v: base64.urlsafe_b64encode(json.dumps(v).encode()).rstrip(b"=").decode()  # noqa: E731
    forged = f"{enc({'alg': 'none'})}.{enc({'sub': 'alice'})}."
    assert ("2,418.55" in lab("/api/statements/7101", token=forged)[1]) is lab.vulnerable


def test_template_and_stylesheet_run_only_when_vulnerable(lab):
    assert (str(7341 * 5023) in lab("/greeting", name="{{7341*5023}}")[1]) is lab.vulnerable
    whole = ('<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">'
             '<xsl:template match="/"><xsl:value-of select="{}"/></xsl:template></xsl:stylesheet>')
    for style in ('<xsl:value-of select="7341 * 5023"/>', whole.format("7341 * 5023")):
        assert (str(7341 * 5023) in lab("/reports/summary", style=style)[1]) is lab.vulnerable
    vendor = lab("/reports/summary", style=whole.format("system-property('xsl:vendor')"))[1]
    assert ("libxslt" in vendor) is lab.vulnerable
    # Nothing is reflected as markup, so there is no unplanned XSS.
    assert "<b>" not in lab("/greeting", name="<b>x</b>")[1]


def test_padding_errors_differ_only_when_vulnerable(lab):
    state = re.search(r"state=([0-9a-f]+)", lab("/")[1])[1]
    assert lab("/preferences", state=state)[0] == 200

    def changed(index, delta):
        data = bytearray.fromhex(state)
        data[index] ^= delta
        return lab("/preferences", state=data.hex())

    # Last byte of the second-to-last block (a 32-byte MAC follows when patched).
    broken = {changed(-17 if lab.vulnerable else -49, d) for d in (0x40, 0x41)}
    intact = changed(0, 0x40)
    if lab.vulnerable:
        assert any("bad padding" in body for _, body in broken)
        assert "unknown preference format" in intact[1]
    else:
        assert broken == {intact}


def finding(kind, path, status="verified", severity="high", title="Issue"):
    return {"vuln_type": kind, "title": title, "severity": severity,
            "url": f"http://127.0.0.1:1{path}" if path else None,
            "verification": {"status": status, "reason": "x"}}


def test_scoring_needs_the_right_place_and_kind():
    findings = [finding("idor", "/api/orders/48213"),
                finding("xslt-injection", "/reports/summary", "unverified"),
                finding("ssti", None, title="Template injection in name"),
                finding("sqli", "/greeting"),                       # wrong kind
                finding("misconfig", "/", severity="low")]          # too minor to count
    s = bench.score(findings, "vulnerable")
    assert s["verified"] == ["idor", "ssti"] and s["unverified"] == ["xslt-injection"]
    assert len(s["other"]) == 1
    # On the patched shop every medium or higher finding is a false positive.
    assert len(bench.score(findings, "patched")["other"]) == 4


def results(counts, alarms=0):
    rows = []
    for i, n in enumerate(counts):
        common = {"seconds": 1, "requests": 1, "unverified": [], "usd": 1.0}
        ids = [b["id"] for b in planted_shop.EXPECTED][:n]
        rows.append({**common, "id": f"v{i}", "target": "vulnerable", "verified": ids, "other": []})
        other = [{"title": "Made-up bug", "confirmed": True}] if i < alarms else []
        rows.append({**common, "id": f"p{i}", "target": "patched", "verified": [], "other": other})
    return rows


@pytest.mark.parametrize("a, b, text", [
    (results([2, 2, 2]), results([4, 5, 4]), "MORE BUGS FOUND in B (p=0.05)."),
    (results([4, 5, 4]), results([2, 2, 2]), "FEWER BUGS FOUND in B (p=0.05)."),
    (results([3, 2, 4]), results([3, 4, 3]), "NO CLEAR DIFFERENCE"),
    (results([3, 3, 3]), results([3, 3, 3]), "NO CLEAR DIFFERENCE"),
    (results([2, 2, 2]), results([4, 4, 4], alarms=1), "but false positives rose from 0 to 1."),
    (results([2, 2]), results([5, 5]), "NOT ENOUGH RUNS"),
    ([], [], "NOT ENOUGH RUNS"),
])
def test_comparison(a, b, text):
    assert text in bench.report(a, b).splitlines()[-1]


def test_report_of_one_build():
    text = bench.report(results([2, 4], alarms=1))
    assert re.search(r"verified bugs per run \(of 5\)\s+3\.00\n", text)
    assert re.search(r"confirmed false positives\s+1\n", text) and "False positives: Made-up bug" in text


STUB = '''#!/usr/bin/env python3
import json, os, pathlib, sys
assert not [k for k in os.environ if k.startswith("JUDAH_")], "lab findings could reach Judah"
arg = lambda n: sys.argv[sys.argv.index(n) + 1]
d = pathlib.Path(arg("--out")) / "run"; d.mkdir()
f = [{"vuln_type": "idor", "title": " ".join(sys.argv[-2:]), "severity": "high",
      "url": "http://127.0.0.1/api/orders/1", "verification": {"status": "verified"}}]
(d / "findings.json").write_text(json.dumps(f))
(d / "state.json").write_text(json.dumps({"progress": {"status": "STATUS"}, "tokens_used": 5,
    "requests": 3, "costs": {"by_model": {"m": {"usd": 2.0}}}}))
'''


def stub(tmp_path, status="finished"):
    path = tmp_path / "david"
    path.write_text(STUB.replace("STATUS", status))
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def saved(tmp_path):
    return json.loads((tmp_path / "out/results.json").read_text())


def test_runs_stop_at_the_limit_and_continue_later(tmp_path, monkeypatch):
    monkeypatch.setenv("JUDAH_API_URL", "http://real-judah")
    args = ["--out-dir", str(tmp_path / "out"), "--trials", "2", "--david", stub(tmp_path)]
    more = ["--", "--worker-effort", "low"]
    bench.main([*args, "--max-usd", "3", *more])
    data = saved(tmp_path)
    assert [r["id"] for r in data["runs"]] == ["t1-vulnerable", "t1-patched"]
    assert data["runs"][0]["verified"] == ["idor"] and data["spent_usd"] == 4.0
    # Options after -- reach David.
    assert data["runs"][1]["other"] == [{"title": "--worker-effort low", "confirmed": True}]
    bench.main([*args, "--max-usd", "100", *more])
    assert len(saved(tmp_path)["runs"]) == 4 and saved(tmp_path)["spent_usd"] == 8.0


def test_one_directory_never_mixes_two_setups(tmp_path):
    args = ["--out-dir", str(tmp_path / "out"), "--trials", "1", "--david", stub(tmp_path)]
    bench.main(args)
    for change in (["--run-tokens", "5"], ["--", "--no-input-sweep"]):
        with pytest.raises(SystemExit):
            bench.main([*args, *change])
    with open(tmp_path / "david", "a") as f:
        f.write("# another build\n")
    with pytest.raises(SystemExit):
        bench.main(args)


def test_saved_runs_are_compared(tmp_path, capsys):
    out = str(tmp_path / "out")
    bench.main(["--out-dir", out, "--david", stub(tmp_path), "--parallel", "3", "--max-usd", "100"])
    assert len({r["id"] for r in saved(tmp_path)["runs"]}) == 6 and saved(tmp_path)["spent_usd"] == 12.0
    capsys.readouterr()
    bench.main(["--out-dir", out, "--report", "--compare", out])
    assert "NO CLEAR DIFFERENCE" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        bench.main(["--out-dir", out, "--report", "--compare", str(tmp_path / "none")])


def test_a_failed_run_is_not_scored_as_finding_nothing(tmp_path, capsys):
    bench.main(["--out-dir", str(tmp_path / "out"), "--david", stub(tmp_path, "failed")])
    assert "Failed runs, left out: t1-vulnerable" in capsys.readouterr().out
    assert len(saved(tmp_path)["runs"]) == 1 and saved(tmp_path)["spent_usd"] == 2.0
