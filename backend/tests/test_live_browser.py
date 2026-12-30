"""The live browser a person drives for David: the real runner and relay, and
David's own script in Chromium."""

import base64
import json
import os
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from test_probe_sandbox import _load_runner, egress

LIVE = Path(__file__).parents[2] / "david" / "crates" / "david" / "src" / "live.py"
PAGE = b"""<!doctype html><title>Sign in</title>
<form method=post action=/login><input id=p name=p autofocus style="position:absolute;left:0;top:0;width:200px;height:40px">
<button style="position:absolute;left:0;top:60px;width:200px;height:40px">Go</button></form>
<img src="http://login.other.example/x.png">"""
HOME = b"""<!doctype html><title>Home</title><script>localStorage.setItem('jwt','stored-value');
fetch('/api/me',{headers:{Authorization:'Bearer from-the-page'}})</script>hello"""


def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture()
def sandbox(monkeypatch, tmp_path):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    monkeypatch.setattr(egress, "RELAY_TOKEN", "relay-" + "r" * 24)
    monkeypatch.setattr(egress, "RUNNER_TOKEN", "runner-" + "r" * 24)
    runner = _load_runner(monkeypatch, tmp_path)
    monkeypatch.setattr(runner, "RUNNER_TOKEN", "runner-" + "r" * 24)
    servers = [_serve(runner.Handler), _serve(egress.ProxyHandler), _serve(egress.RelayHandler)]
    monkeypatch.setattr(egress, "RUNNER_URL", f"http://127.0.0.1:{servers[0].server_port}")
    monkeypatch.setattr(egress, "PROXY_HOST", "127.0.0.1")
    monkeypatch.setattr(egress, "PROXY_PORT", servers[1].server_port)

    def call(path, body, token="relay-" + "r" * 24):
        request = urllib.request.Request(
            f"http://127.0.0.1:{servers[2].server_port}{path}", data=json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {token}"}, method="POST")
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=90) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    call.runner = runner
    yield call
    for live in list(runner._live.values()):
        live.close()
    for server in servers:
        server.shutdown()


ECHO = "import sys\nfor line in sys.stdin:\n    print(line.strip(), flush=True)\n"
JOB = {"script": ECHO, "allowed_hosts": ["127.0.0.1"], "timeout_sec": 60,
       "scope_rules": {"exact": ["127.0.0.1"], "subdomains": [], "exclude_exact": [], "exclude_subdomains": []}}


def _slots_free(runner):
    free = runner._browser_slots.acquire(timeout=5)
    if free:
        runner._browser_slots.release()
    return free


def test_a_live_script_answers_until_it_is_ended(sandbox):
    code, opened = sandbox("/live", JOB)
    assert code == 200, opened
    path = f"/live/{opened['id']}"
    assert sandbox(path, {"n": 1}) == (200, {"n": 1, "blocked": []})
    assert sandbox(path, {"n": 2})[1]["n"] == 2
    assert sandbox(path + "/other", {})[0] == 404
    assert egress._live and egress._jobs
    assert sandbox(path + "/end", {"n": 3})[1]["n"] == 3
    assert sandbox(path, {})[0] == 404
    assert not egress._live and not sandbox.runner._live
    assert _slots_free(sandbox.runner)
    # The credential of the proxy died with it.
    assert not egress._jobs


def test_live_needs_the_token_and_scope_rules(sandbox):
    assert sandbox("/live", JOB, token="wrong")[0] == 401
    assert sandbox("/live", {**JOB, "scope_rules": None})[0] == 400
    assert sandbox("/live/unknown", {})[0] == 404
    assert not egress._jobs


def test_a_live_browser_nobody_looks_at_ends(sandbox, monkeypatch):
    monkeypatch.setattr(sandbox.runner, "LIVE_IDLE", 1.0)
    _, opened = sandbox("/live", JOB)
    for _ in range(50):
        if not sandbox.runner._live:
            break
        time.sleep(0.2)
    assert not sandbox.runner._live and _slots_free(sandbox.runner)
    assert sandbox(f"/live/{opened['id']}", {})[0] == 404


@pytest.mark.skipif(not os.path.exists("/opt/pw-browsers/chromium"), reason="needs a local Chromium")
def test_a_person_signs_in_and_the_session_is_handed_over(sandbox, monkeypatch):
    pytest.importorskip("playwright")
    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", "/opt/pw-browsers")
    monkeypatch.setenv("PROWL_CHROMIUM_PATH", "/opt/pw-browsers/chromium")
    seen = []

    class Site(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def answer(self, body, code=200, **headers):
            self.send_response(code)
            for k, v in {"Content-Type": "text/html; charset=utf-8",
                         "Content-Length": str(len(body)), **headers}.items():
                self.send_header(k.replace("_", "-"), v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            seen.append((self.path, self.headers.get("Authorization")))
            self.answer(HOME if self.path == "/home" else PAGE)

        def do_POST(self):  # noqa: N802
            seen.append((self.path, self.rfile.read(int(self.headers["Content-Length"]))))
            self.answer(b"", 303, Location="/home", Set_Cookie="sid=signed-in; HttpOnly")

    site = _serve(Site)
    url = f"http://127.0.0.1:{site.server_port}/"
    helper = str((Path(__file__).parents[1] / "probe_sandbox").resolve())
    script = f"import sys\nsys.path.insert(0, {helper!r})\n" + LIVE.read_text().replace(
        "@JOB@", base64.b64encode(json.dumps({"url": url}).encode()).decode())
    try:
        code, opened = sandbox("/live", {**JOB, "script": script, "method_policy": {"allow_writes": True}})
        assert code == 200, opened
        path = f"/live/{opened['id']}"

        def until(want, events=()):
            events = list(events)
            for _ in range(40):
                code, frame = sandbox(path, {"do": "input", "events": events})
                assert code == 200, frame
                events = []
                if want(frame):
                    return frame
                time.sleep(0.25)
            raise AssertionError({k: v for k, v in frame.items() if k != "image"})

        first = until(lambda f: f.get("title") == "Sign in" and f["blocked"])
        assert first["blocked"] == ["login.other.example"]
        assert base64.b64decode(first["image"])[:2] == b"\xff\xd8"
        until(lambda f: f.get("title") == "Home", [
            {"type": "down", "x": 50, "y": 20}, {"type": "up", "x": 50, "y": 20},
            {"type": "text", "text": "hunter2 é"},
            {"type": "down", "x": 50, "y": 80}, {"type": "up", "x": 50, "y": 80}])
        until(lambda f: any(p == "/api/me" for p, _ in seen))
        job = next(iter(egress._jobs.values()))
        code, session = sandbox(path + "/end", {"do": "end", "save": True})
    finally:
        site.shutdown()
    assert ("/login", b"p=hunter2+%C3%A9") in seen
    assert code == 200, session
    home = url.rstrip("/")
    assert session["sites"] == [{"origin": home, "cookies": [["sid", "signed-in"]],
                                 "storage": [["jwt", "stored-value"]]}]
    assert session["tokens"] == [[home, "Bearer from-the-page"]]
    # Nothing of the traffic was kept: it held the password.
    assert job["exchanges"] == [] and "hunter2" not in json.dumps(job["log"])
