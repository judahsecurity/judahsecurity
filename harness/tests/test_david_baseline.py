import http.client
import json
import os
import shutil
import socket
import subprocess
import time

import pytest

from local_harness.benchmark import david_baseline as db

START = "2026-12-22T10:00:00+00:00"


def challenge(name, solved=False):
    return {"key": name, "name": name, "solved": solved, "difficulty": 1, "tags": None,
            "description": f'Do the "{name}" thing.', "updatedAt": "2026-12-22T10:05:00Z"}


def finding(title, status="verified"):
    return {"title": title, "vuln_type": "sqli", "description": "", "url": None,
            "verification": {"status": status}}


def make_run(root, index, *, solved=("Login Admin",), findings=None, status="finished",
             bodies=("ok",), outcome="done", exit_code=0):
    out = root / f"run-{index:02d}"
    david = out / "david" / "20261222T100000Z-t"
    david.mkdir(parents=True)
    names = ("Login Admin", "DOM XSS", "Score Board")
    findings = [finding("Login SQL injection gives admin")] if findings is None else findings
    graph = {"goal_proved": "done", "nodes": [{"outcome": outcome}]}
    files = {
        out / "before.json": [challenge(n) for n in names],
        out / "after.json": [challenge(n, n in solved) for n in names],
        out / "meta.json": {"started_at": START, "exit_code": exit_code, "minutes": 10.0},
        david / "findings.json": findings,
        david / "graph.json": graph,
        david / "state.json": {"progress": {"status": status}, "tokens_used": 1000, "costs": {
            "by_model": {"deepseek-v4-pro": {"usd": 0.5}, "deepseek-flash": {"usd": 0.01}}}},
    }
    for path, data in files.items():
        path.write_text(json.dumps(data))
    (david / "traffic.jsonl").write_text("".join(json.dumps(
        {"id": "r1", "method": "GET", "url": "http://t/", "response_body": b,
         "at": "2026-12-22T10:06:00.123456789Z"}) + "\n" for b in bodies))
    return out


def test_scores_a_run_from_its_files(tmp_path):
    row = db.score_run(make_run(tmp_path, 1, findings=[
        finding("Login SQL injection gives admin"), finding("DOM XSS in search", "unverified")]))
    assert row["valid"] and row["concluded"]
    assert (row["solved"], row["findings"], row["confirmed"]) == (1, 2, 1)
    # The unverified DOM XSS does not count as a confirmed challenge.
    assert row["confirmed_challenges"] == ["login admin"]
    assert (row["requests"], row["usd"], row["answer_leaks"]) == (1, 0.51, [])


def test_broken_runs_are_listed_but_not_averaged(tmp_path):
    make_run(tmp_path, 1)
    make_run(tmp_path, 2, solved=(), findings=[], status="failed", exit_code=1)
    make_run(tmp_path, 3, solved=(), findings=[], outcome="model call failed: 503")
    (tmp_path / "run-04").mkdir()  # died before David started
    s = db.summarize(tmp_path)
    assert s["valid_runs"] == 1 and len(s["runs"]) == 4
    assert s["metrics"]["solved"]["mean"] == 1
    assert "not counted" in db.format_summary(s)


def test_an_answer_list_in_a_response_is_flagged(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "LEAK_MIN", 3)
    dump = json.dumps([challenge(n) for n in ("Login Admin", "DOM XSS", "Score Board")])
    make_run(tmp_path, 1, bodies=("fine", dump))
    s = db.summarize(tmp_path)
    assert s["runs"][0]["answer_leaks"] == ["r1 GET http://t/"]
    assert s["runs"][0]["solved_before_leak"] == ["Login Admin"]
    assert "Contaminated" in db.format_summary(s)


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_filter_hides_answers_and_passes_the_rest(tmp_path):
    """The filter script itself, in front of a stand-in target."""
    ports = []
    for _ in range(2):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
    script = db.GATE.replace("port: 3000", f"port: {ports[0]}").replace(
        "listen(3000)", f"listen({ports[1]})")
    echo = ("require('http').createServer((q,r)=>{let b='';q.on('data',d=>b+=d);"
            f"q.on('end',()=>r.end(q.method+' '+q.url+' '+b))}}).listen({ports[0]})")
    env = {**os.environ, "TARGET": "127.0.0.1"}
    procs = [subprocess.Popen(["node", "-e", code], env=env) for code in (echo, script)]

    def ask(method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", ports[1], timeout=5)
        conn.request(method, path, body)
        r = conn.getresponse()
        return r.status, r.read().decode()

    try:
        for _ in range(100):
            try:
                if ask("GET", "/")[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        for path in ("/api/Challenges", "/API/challenges/?a=1", "/api/%43hallenges", "//api//Hints",
                     "/x/../api/Challenges", "/snippets/loginAdminChallenge",
                     "/rest/continue-code/apply/abc", "/rest/continue-code-fixIt"):
            assert ask("GET", path)[0] == 404, path
        for path in ("/api/Products?q=%2500", "/ftp/x.bak%2500.md", "/rest/basket/1", "/metrics"):
            assert ask("GET", path) == (200, f"GET {path} ")
        assert ask("POST", "/rest/user/login", "a=1") == (200, "POST /rest/user/login a=1")
    finally:
        for p in procs:
            p.kill()
            p.wait()


def test_compare_needs_separate_ranges_and_enough_runs(tmp_path):
    a, b, c = tmp_path / "a", tmp_path / "b", tmp_path / "c"
    for i in (1, 2, 3):
        make_run(a, i)
        make_run(b, i, solved=("Login Admin", "DOM XSS"))
    make_run(c, 1, solved=("Login Admin", "DOM XSS"))
    sa, sb, sc = (db.summarize(d) for d in (a, b, c))
    line = next(x for x in db.compare(sa, sb).splitlines() if x.startswith("| solved"))
    assert line.endswith("| higher |")
    assert "within run-to-run variation" in db.compare(sa, sa)
    assert "too few runs" in db.compare(sa, sc)
    sb["manifest"] = {"model": "other"}
    assert "Not a clean comparison" in db.compare(sa, sb)


def test_run_refuses_without_a_key_or_with_a_used_label(tmp_path, monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    argv = ["run", "--label", "x", "--out", str(tmp_path)]
    assert db.main(argv) == 2
    monkeypatch.setenv("DEEPSEEK_API_KEY", "k")
    (tmp_path / "x").mkdir()
    assert db.main(argv) == 2


def test_a_kept_summary_can_be_compared_without_its_runs(tmp_path, capsys):
    kept = tmp_path / "kept"
    kept.mkdir()
    for i in (1, 2, 3):
        make_run(tmp_path / "a", i)
    summary = db.write_summary(tmp_path / "a")
    (kept / "summary.json").write_text(json.dumps(summary))
    assert db.main(["report", str(kept), "--compare", str(tmp_path / "a")]) == 0
    assert "| solved | 1" in capsys.readouterr().out
    assert json.loads((kept / "summary.json").read_text()) == summary
