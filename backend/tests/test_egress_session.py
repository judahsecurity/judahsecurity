"""The sandbox proxy puts a test account's session on every request a job sends."""

import base64
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "probe_sandbox"))
import egress  # noqa: E402

SESSION = {"headers": [["Authorization", "Bearer alice-token-0001"]],
           "cookies": [["sid", "alice-sess-0001"]]}


def test_session_is_validated():
    s = egress.parse_session(SESSION)
    assert s == {"headers": [("Authorization", "Bearer alice-token-0001")],
                 "cookies": [("sid", "alice-sess-0001")]}
    assert egress.parse_session(None) is None
    for bad in (
        {"headers": [["Host", "evil.example.net"]]},
        {"headers": [["Content-Length", "0"]]},
        {"headers": [["Cookie", "a=b"]]},
        {"headers": [["X-A", "v\r\nX-Injected: 1"]]},
        {"headers": [["Bad Name", "v"]]},
        {"cookies": [["sid", "a; admin=1"]]},
        {"headers": []},
        {"headers": [["X-A", "v"]], "other": 1},
        {"headers": [["X-A", "v"]] * 21},
        "Authorization: x",
    ):
        with pytest.raises(ValueError):
            egress.parse_session(bad)


def test_session_replaces_headers_and_merges_cookies():
    s = egress.parse_session(SESSION)
    out = egress.apply_session(
        [("Host", "a"), ("authorization", "Bearer tool-guess"), ("Cookie", "sid=old; csrftoken=t1"),
         ("User-Agent", "sqlmap")], s)
    assert ("Authorization", "Bearer alice-token-0001") in out
    assert not any(v == "Bearer tool-guess" for _, v in out)
    cookie = [v for k, v in out if k == "Cookie"]
    assert cookie == ["sid=alice-sess-0001; csrftoken=t1"], "the tool keeps cookies it got"
    assert ("User-Agent", "sqlmap") in out and ("Host", "a") in out
    assert egress.apply_session([("A", "b")], None) == [("A", "b")]


@pytest.fixture
def session_proxy(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    seen = []

    class Target(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):  # noqa: N802
            seen.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), egress.ProxyHandler)
    for server in (target, proxy):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    job = {"allowed": ["127.0.0.1"], "oob": [], "log": [], "exchanges": [],
           "recorded_bytes": 0, "dropped": 0, "tcp": {}, "tcp_count": 0, "policy": None,
           "max_requests": 10, "sent": 0, "session": egress.parse_session(SESSION)}
    egress._jobs["session-token"] = job
    yield proxy.server_address[1], target.server_address[1], job, seen
    egress._jobs.pop("session-token", None)
    target.shutdown()
    proxy.shutdown()


def test_every_request_of_the_job_carries_the_session(session_proxy):
    proxy_port, target_port, job, seen = session_proxy
    auth = base64.b64encode(b"job:session-token").decode()
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    sock.sendall((f"GET http://127.0.0.1:{target_port}/orders/1001 HTTP/1.1\r\n"
                  f"Host: 127.0.0.1:{target_port}\r\nProxy-Authorization: Basic {auth}\r\n"
                  "Authorization: Bearer from-the-tool\r\nCookie: tracking=1\r\n"
                  "Connection: close\r\n\r\n").encode())
    data = b""
    while chunk := sock.recv(4096):
        data += chunk
    sock.close()
    assert data.split(b" ", 2)[1] == b"200"
    assert seen[0]["authorization"] == "Bearer alice-token-0001"
    assert seen[0]["cookie"] == "tracking=1; sid=alice-sess-0001"
    # The recorded exchange shows what was really sent (David scrubs it).
    recorded = job["exchanges"][0]["request"]["headers"]
    assert recorded.get("Authorization") == "Bearer alice-token-0001"
    assert job["log"][0].get("session") is True
