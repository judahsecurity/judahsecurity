"""probe-egress answers repeat requests from the backend's copy.

A request that already got the same answer twice in an assessment is served
from the replay cache without contacting the target. Requests carrying a
Cookie or Authorization header are always sent, so different identities never
share an answer.
"""
import asyncio
import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from probe_sandbox import egress


def test_fingerprint_ignores_order_and_csrf_tokens():
    a = egress.request_fingerprint("POST", "https://t.example/login?b=2&a=1",
                                   {"Content-Type": "application/x-www-form-urlencoded"},
                                   "csrf=abc&username=admin&password=x")
    b = egress.request_fingerprint("POST", "https://t.example/login?a=1&b=2",
                                   {"content-type": "application/x-www-form-urlencoded"},
                                   "password=x&username=admin&csrf=zzz")
    c = egress.request_fingerprint("POST", "https://t.example/login?a=1&b=2",
                                   {"content-type": "application/x-www-form-urlencoded"},
                                   "password=y&username=admin&csrf=zzz")
    assert a and a == b and a != c


def test_identity_bearing_requests_are_never_fingerprinted():
    assert egress.request_fingerprint("GET", "https://t.example/", {"Cookie": "s=1"}, "") is None
    assert egress.request_fingerprint("GET", "https://t.example/", {"Authorization": "Bearer x"}, "") is None
    assert egress.request_fingerprint("DELETE", "https://t.example/", {}, "") is None


def test_response_digest_ignores_csrf_value():
    one = b'<input name="csrf" value="aaaa1111"><p>Invalid username</p>'
    two = b'<input name="csrf" value="bbbb2222"><p>Invalid username</p>'
    three = b'<input name="csrf" value="bbbb2222"><p>Welcome</p>'
    assert egress.response_digest(200, one) == egress.response_digest(200, two)
    assert egress.response_digest(200, one) != egress.response_digest(200, three)


def test_parse_replay_cache_enforces_limits():
    fp = "a" * 64
    entries = [{"fingerprint": fp, "status": 200, "headers": [["X-A", "1"], ["Set-Cookie", "s=1"]],
                "body_b64": base64.b64encode(b"hi").decode()},
               {"fingerprint": "bad", "status": 200, "body_b64": ""},
               {"fingerprint": "b" * 64, "status": 200,
                "body_b64": base64.b64encode(b"x" * (egress.MAX_REPLAY_BODY + 1)).decode()}]
    cache = egress.parse_replay_cache(entries)
    assert list(cache) == [fp]
    assert cache[fp]["headers"] == [("X-A", "1")]


@pytest.fixture
def proxy(monkeypatch):
    hits = []

    class Target(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            hits.append(self.path)
            body = b"stock: 3"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    proxy_server = ThreadingHTTPServer(("127.0.0.1", 0), egress.ProxyHandler)
    for server in (target, proxy_server):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(egress, "resolve_checked_all", lambda host, port, allowed: (["127.0.0.1"], ""))
    yield target.server_address[1], proxy_server.server_address[1], hits
    for server in (target, proxy_server):
        server.shutdown()


def _job(token, replay):
    job = {"allowed": ["127.0.0.1"], "oob": [], "log": [], "exchanges": [], "recorded_bytes": 0,
           "dropped": 0, "tcp": {}, "tcp_count": 0, "policy": None,
           "max_requests": 10, "sent": 0, "pacer": None, "replay": replay, "replayed": 0}
    with egress._jobs_lock:
        egress._jobs[token] = job
    return job


def _fetch(proxy_port, url, token):
    """GET through the proxy on a raw socket (urllib would honour NO_PROXY)."""
    import socket

    auth = base64.b64encode(f"job:{token}".encode()).decode()
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=10) as sock:
        sock.sendall((f"GET {url} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      f"Proxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n").encode())
        data = b""
        while chunk := sock.recv(65536):
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    replayed = None
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.decode().partition(":")
        if name.strip().lower() == "x-prowl-replayed":
            replayed = value.strip()
    return body, replayed


def test_proxy_serves_cached_answer_without_contacting_target(proxy):
    target_port, proxy_port, hits = proxy
    url = f"http://127.0.0.1:{target_port}/stock?productId=1"
    fp = egress.request_fingerprint("GET", url, {}, b"")
    cache = egress.parse_replay_cache([{"fingerprint": fp, "status": 200, "reason": "OK",
                                        "headers": [], "body_b64": base64.b64encode(b"stock: 3").decode()}])
    job = _job("tok-replay", cache)
    body, replayed = _fetch(proxy_port, url, "tok-replay")
    assert body == b"stock: 3" and replayed == "1"
    assert hits == [] and job["replayed"] == 1 and job["sent"] == 0

    other, replayed = _fetch(proxy_port, url.replace("productId=1", "productId=2"), "tok-replay")
    assert replayed is None and hits == ["/stock?productId=2"]


def test_backend_replays_only_after_two_identical_answers(monkeypatch):
    from app.core.config import settings
    from app.services.agent import custom_probe
    from app.services.agent.tools import ASMToolsManager

    monkeypatch.setattr(settings, "AGENT_CUSTOM_PROBE_MODE", "isolated")
    monkeypatch.setattr(settings, "AGENT_SANDBOX_SHELL", True)
    sent = []

    async def relay(job, hosts, timeout, **_policy):
        sent.append(custom_probe.current_replay_cache.get())
        return {"ok": True, "exit_code": 0, "stdout": "", "exchanges": [{
            "request": {"method": "GET", "url": "https://app.example.com/stock?id=1", "headers": {}},
            "response": {"status": 200, "headers": {}, "body": "3", "length": 1},
        }]}

    monkeypatch.setattr(custom_probe, "_post_to_relay", relay)
    manager = ASMToolsManager.__new__(ASMToolsManager)
    manager._scoped_policy_applied = False
    manager._fallback_target = "https://app.example.com"
    manager._capability_map = {}
    for i in range(3):  # different scripts, same request: exact-script reuse cannot help
        asyncio.run(manager.sandbox_shell(f"curl -s 'https://app.example.com/stock?id=1' # {i}"))
    assert sent[0] == [] and sent[1] == []
    assert len(sent[2]) == 1
    fp = egress.request_fingerprint("GET", "https://app.example.com/stock?id=1", {}, "")
    assert sent[2][0]["fingerprint"] == fp

    asyncio.run(manager.sandbox_shell("curl -s 'https://app.example.com/stock?id=1' # 4",
                                      rerun_reason="cart changed"))
    assert sent[3] == []


# ── runner crashes ──────────────────────────────────────────────────────────

def test_runner_disconnect_is_reported_as_a_crash(monkeypatch):
    import http.client

    class Opener:
        def open(self, *_a, **_k):
            raise http.client.RemoteDisconnected("gone")

    monkeypatch.setattr(egress.urllib.request, "build_opener", lambda *_a: Opener())
    out = egress._run_on_runner("print(1)", 5, "http://p", "")
    assert out["runner_crashed"] is True and "out of memory" in out["error"]


def test_crash_before_any_request_is_retried_once(monkeypatch):
    monkeypatch.setattr(egress, "RUNNER_RETRY_DELAY", 0)
    calls = []

    def run():
        calls.append(1)
        return {"ok": False, "runner_crashed": True} if len(calls) == 1 else {"ok": True}

    out = egress.run_with_crash_retry(run, {"log": [], "tcp_count": 0})
    assert out["ok"] is True and len(calls) == 2 and "retried" in out["note"]


def test_crash_after_traffic_is_not_retried(monkeypatch):
    monkeypatch.setattr(egress, "RUNNER_RETRY_DELAY", 0)
    calls = []

    def run():
        calls.append(1)
        return {"ok": False, "runner_crashed": True}

    out = egress.run_with_crash_retry(run, {"log": [{"method": "GET"}], "tcp_count": 0})
    assert out["runner_crashed"] and len(calls) == 1


def test_crash_retried_at_most_once(monkeypatch):
    monkeypatch.setattr(egress, "RUNNER_RETRY_DELAY", 0)
    calls = []

    def run():
        calls.append(1)
        return {"ok": False, "runner_crashed": True}

    egress.run_with_crash_retry(run, {"log": [], "tcp_count": 0})
    assert len(calls) == 2


def test_runner_allows_one_browser_job_at_a_time(monkeypatch):
    monkeypatch.setenv("PROBE_RUNNER_TOKEN", "x" * 30)
    from probe_sandbox import runner

    assert runner.MAX_BROWSER_JOBS == 1
    assert runner._browser_slots.acquire(timeout=0.1)
    try:
        assert not runner._browser_slots.acquire(timeout=0.1)
    finally:
        runner._browser_slots.release()
