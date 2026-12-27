import base64
import json
import re
import stat
import threading
import urllib.error
import urllib.parse
import urllib.request

import pytest

from local_harness.benchmark import david_skills_trial as trial
from local_harness.benchmark import skills_lab


@pytest.fixture(params=[True, False], ids=["vulnerable", "patched"])
def lab(request):
    server = skills_lab.serve(request.param)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def get(path, user=None, token=None, **query):
        url = f"http://127.0.0.1:{server.server_port}{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        headers = {"Cookie": f"shop_session={skills_lab.SESSIONS[user]}"} if user else {}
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
    s = trial.score(findings, "vulnerable")
    assert s["verified"] == ["idor", "ssti"] and s["unverified"] == ["xslt-injection"]
    assert len(s["other"]) == 1
    # On the patched shop every medium or higher finding is a false positive.
    assert len(trial.score(findings, "patched")["other"]) == 4


def results(off, on, *, false_on=0, usd_on=1.0):
    rows = []
    for arm, counts in (("off", off), ("on", on)):
        for i, n in enumerate(counts):
            common = {"arm": arm, "seconds": 1, "requests": 1, "skills_given": [], "unverified": [],
                      "usd": usd_on if arm == "on" else 1.0}
            ids = [b["id"] for b in skills_lab.EXPECTED][:n]
            rows.append({**common, "id": f"v{i}{arm}", "target": "vulnerable", "verified": ids, "other": []})
            other = [{"title": "x", "confirmed": True}] if arm == "on" and i < false_on else []
            rows.append({**common, "id": f"p{i}{arm}", "target": "patched", "verified": [], "other": other})
    return rows


@pytest.mark.parametrize("rows, start", [
    (results([2, 2, 2], [4, 5, 4]), "SKILLS HELP"),
    (results([3, 2, 4], [3, 4, 3]), "UNCLEAR"),
    (results([3, 3, 3], [3, 3, 3]), "KEEP OFF"),
    (results([2, 2, 2], [4, 4, 4], false_on=1), "KEEP OFF"),
    (results([2, 2, 2], [4, 4, 4], usd_on=1.5), "KEEP OFF"),
    (results([2, 2], [5, 5]), "NOT ENOUGH RUNS"),
    ([], "NOT ENOUGH RUNS"),
])
def test_verdict(rows, start):
    assert trial.compare(rows)["verdict"].startswith(start)
    assert start in trial.report(rows)


STUB = '''#!/usr/bin/env python3
import json, os, pathlib, sys
assert not [k for k in os.environ if k.startswith("JUDAH_")], "lab findings could reach Judah"
arg = lambda n: sys.argv[sys.argv.index(n) + 1]
on = "--skills" in sys.argv
d = pathlib.Path(arg("--out")) / "run"; d.mkdir()
f = [{"vuln_type": "idor", "title": "t", "severity": "high", "url": "http://127.0.0.1/api/orders/1",
      "verification": {"status": "verified"}}] if on else []
(d / "findings.json").write_text(json.dumps(f))
(d / "state.json").write_text(json.dumps({"progress": {"status": "STATUS"}, "tokens_used": 5,
    "requests": 3, "costs": {"by_model": {"m": {"usd": 2.0}}}}))
'''


def stub(tmp_path, status="Finished"):
    path = tmp_path / "david"
    path.write_text(STUB.replace("STATUS", status))
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def test_runs_stop_at_the_limit_and_continue_later(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("JUDAH_API_URL", "http://real-judah")
    args = ["--out-dir", str(tmp_path / "out"), "--trials", "1", "--david", stub(tmp_path)]
    trial.main([*args, "--max-usd", "3"])
    saved = json.loads((tmp_path / "out/results.json").read_text())
    assert [r["id"] for r in saved["runs"]] == ["t1-vulnerable-off", "t1-vulnerable-on"]
    assert saved["runs"][1]["verified"] == ["idor"] and saved["spent_usd"] == 4.0
    trial.main([*args, "--max-usd", "100"])
    saved = json.loads((tmp_path / "out/results.json").read_text())
    assert len(saved["runs"]) == 4 and saved["spent_usd"] == 8.0
    with pytest.raises(SystemExit):
        trial.main([*args, "--run-tokens", "5"])  # would mix two setups


def test_a_failed_run_is_not_scored_as_finding_nothing(tmp_path, capsys):
    trial.main(["--out-dir", str(tmp_path / "out"), "--david", stub(tmp_path, "Failed")])
    out = capsys.readouterr().out
    assert "Failed runs, left out: t1-vulnerable-off" in out and "NOT ENOUGH RUNS" in out
    saved = json.loads((tmp_path / "out/results.json").read_text())
    assert len(saved["runs"]) == 1 and saved["spent_usd"] == 2.0


def test_parallel_runs_are_all_saved(tmp_path):
    trial.main(["--out-dir", str(tmp_path / "out"), "--david", stub(tmp_path),
                "--parallel", "4", "--max-usd", "100"])
    saved = json.loads((tmp_path / "out/results.json").read_text())
    assert len({r["id"] for r in saved["runs"]}) == 12 and saved["spent_usd"] == 24.0
