"""s2 (T14): streaming responses (SSE, chunked, length-less) through probe-egress.

A small upstream on 127.0.0.1 sends a response head and then body pieces
only when the test lets it, so a relay that buffered the whole body would
never hand the client the first piece.
"""

import base64
import gzip
import importlib.util
import os
import socket
import ssl
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[1] / "probe_sandbox" / "egress.py"
_spec = importlib.util.spec_from_file_location("probe_egress_stream_t", _PATH)
egress = importlib.util.module_from_spec(_spec)
sys.modules["probe_egress_stream_t"] = egress
_spec.loader.exec_module(egress)


class GatedServer:
    """Sends ``head``, then each piece after the matching gate is set."""

    def __init__(self, head: bytes, pieces, tls_context=None, hold_open=False):
        self.head, self.pieces, self.tls, self.hold = head, list(pieces), tls_context, hold_open
        self.gates = [threading.Event() for _ in self.pieces]
        self.closed = threading.Event()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        try:
            if self.tls is not None:
                conn = self.tls.wrap_socket(conn, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            conn.sendall(self.head)
            for gate, piece in zip(self.gates, self.pieces):
                if not gate.wait(10):
                    return
                conn.sendall(piece)
            if self.hold:
                self.closed.wait(10)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.closed.set()
        self.sock.close()


def _job(**over):
    job = {"allowed": ["127.0.0.1"], "oob": [], "log": [], "exchanges": [],
           "recorded_bytes": 0, "dropped": 0, "tcp": {}, "tcp_count": 0, "policy": None,
           "max_requests": 50, "sent": 0, "job_id": "job-st-00001", "session_key": "s-st-0001",
           "streams": [], "checkpoints": [], "websockets": []}
    job.update(over)
    return job


@pytest.fixture
def proxy(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    monkeypatch.setattr(egress, "ALLOW_LOOPBACK_FOR_TESTS", True)
    monkeypatch.setattr(egress, "UPSTREAM_VERIFY", False)
    monkeypatch.setattr(egress, "SOCKET_TIMEOUT", 2)  # a buffering relay would give up
    server = ThreadingHTTPServer(("127.0.0.1", 0), egress.ProxyHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tokens = []

    def register(job):
        token = "st-token-" + os.urandom(6).hex()
        with egress._jobs_lock:
            egress._jobs[token] = job
        tokens.append(token)
        return token

    yield server.server_address[1], register
    with egress._jobs_lock:
        for token in tokens:
            egress._jobs.pop(token, None)
    server.shutdown()


def _auth(token):
    return base64.b64encode(f"job:{token}".encode()).decode()


def _get(port, url, host, token):
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    sock.sendall((f"GET {url} HTTP/1.1\r\nHost: {host}\r\nAccept: text/event-stream\r\n"
                  f"Proxy-Authorization: Basic {_auth(token)}\r\n\r\n").encode())
    return sock


def _read_until(sock, marker: bytes, buf: bytes = b"") -> bytes:
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def _read_all(sock, buf=b""):
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            return buf
        buf += chunk


def _chunk(data: bytes) -> bytes:
    return b"%x\r\n" % len(data) + data + b"\r\n"


def _wait(predicate, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end and not predicate():
        time.sleep(0.02)
    return predicate()


SSE_HEAD = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
            b"Transfer-Encoding: chunked\r\nCache-Control: no-cache\r\n\r\n")


def test_sse_events_reach_the_client_as_they_arrive_and_are_recorded(proxy):
    port, register = proxy
    first = b"event: tick\nid: 1\ndata: one\n\n"
    second = b"data: login password=hunter2\ndata: second line\n\n"
    server = GatedServer(SSE_HEAD, [_chunk(first), _chunk(second), b"0\r\n\r\n"])
    job = _job()
    sock = _get(port, f"http://127.0.0.1:{server.port}/events", f"127.0.0.1:{server.port}",
                register(job))
    server.gates[0].set()
    got = _read_until(sock, b"data: one")
    assert got.startswith(b"HTTP/1.1 200") and b"data: one" in got
    # Quiet longer than the relay's socket timeout: a stream is not cut by it.
    time.sleep(2.5)
    server.gates[1].set()
    got = _read_until(sock, b"second line", got)
    server.gates[2].set()
    got = _read_all(sock, got)
    assert got.endswith(b"0\r\n\r\n")  # upstream chunk framing passed through
    sock.close()
    assert _wait(lambda: job["exchanges"])
    response = job["exchanges"][0]["response"]
    stream = response["stream"]
    assert stream["mode"] == "sse-chunked" and stream["end_reason"] == "complete"
    events = stream["events"]
    assert [e.get("event") for e in events] == ["tick", None]
    assert events[0]["id"] == "1" and events[0]["data"] == "one"
    assert "hunter2" not in events[1]["data"] and "second line" in events[1]["data"]
    assert events[1]["t_ms"] >= 2000 > events[0]["t_ms"]
    assert response["length"] == len(first) + len(second) and response["status"] == 200
    assert "data: one" in response["body"]
    entry = [e for e in job["log"] if e.get("allowed")][0]
    assert entry["stream"] == "sse-chunked" and entry["status"] == 200
    assert job["sent"] == 1
    server.close()


def test_length_less_body_streams_until_the_server_closes(proxy):
    port, register = proxy
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
    server = GatedServer(head, [b"part one;", b"part two"])
    job = _job()
    sock = _get(port, f"http://127.0.0.1:{server.port}/log", f"127.0.0.1:{server.port}", register(job))
    server.gates[0].set()
    got = _read_until(sock, b"part one;")
    assert b"part two" not in got
    server.gates[1].set()
    got = _read_all(sock, got)
    assert got.endswith(b"part one;part two")
    assert _wait(lambda: job["exchanges"])
    response = job["exchanges"][0]["response"]
    assert response["stream"]["mode"] == "close" and response["stream"]["end_reason"] == "complete"
    assert response["body"] == "part one;part two" and "events" not in response["stream"]
    server.close()


def test_idle_stream_is_closed_by_the_relay(proxy, monkeypatch):
    monkeypatch.setattr(egress, "STREAM_IDLE_SECONDS", 1.0)
    port, register = proxy
    server = GatedServer(SSE_HEAD, [_chunk(b"data: only\n\n")], hold_open=True)
    job = _job()
    sock = _get(port, f"http://127.0.0.1:{server.port}/e", f"127.0.0.1:{server.port}", register(job))
    server.gates[0].set()
    started = time.monotonic()
    got = _read_all(sock)  # the relay ends the response after the idle limit
    assert b"data: only" in got and time.monotonic() - started < 6
    assert _wait(lambda: job["exchanges"])
    stream = job["exchanges"][0]["response"]["stream"]
    assert stream["end_reason"] == "idle timeout" and len(stream["events"]) == 1
    server.close()


def test_stream_ends_when_the_job_ends(proxy, monkeypatch):
    port, register = proxy
    server = GatedServer(SSE_HEAD, [_chunk(b"data: a\n\n")], hold_open=True)
    job = _job()
    sock = _get(port, f"http://127.0.0.1:{server.port}/e", f"127.0.0.1:{server.port}", register(job))
    server.gates[0].set()
    _read_until(sock, b"data: a")
    job["revoked"] = True
    _read_all(sock)
    assert _wait(lambda: job["exchanges"])
    assert job["exchanges"][0]["response"]["stream"]["end_reason"] == "job ended"
    server.close()


def test_sized_responses_are_buffered_as_before(proxy):
    port, register = proxy
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\n"
    server = GatedServer(head, [b"hello"])
    server.gates[0].set()
    job = _job()
    sock = _get(port, f"http://127.0.0.1:{server.port}/", f"127.0.0.1:{server.port}", register(job))
    got = _read_all(sock)
    assert got.endswith(b"hello")
    assert _wait(lambda: job["exchanges"])
    response = job["exchanges"][0]["response"]
    assert "stream" not in response and response["body"] == "hello"
    server.close()


def test_streaming_can_be_switched_off_per_job(proxy):
    port, register = proxy
    server = GatedServer(SSE_HEAD, [_chunk(b"data: x\n\n") + b"0\r\n\r\n"])
    server.gates[0].set()
    job = _job(http_streaming=False)
    sock = _get(port, f"http://127.0.0.1:{server.port}/e", f"127.0.0.1:{server.port}", register(job))
    got = _read_all(sock)
    assert b"data: x" in got
    assert _wait(lambda: job["exchanges"])
    assert "stream" not in job["exchanges"][0]["response"]
    server.close()


def test_connect_tls_sse_streams_and_gzip_is_decoded_for_the_record(proxy):
    port, register = proxy
    upstream_ca = egress.CertificateAuthority()
    body = gzip.compress(b"data: zipped one\n\ndata: zipped two\n\n")
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\n\r\n")
    server = GatedServer(head, [body], tls_context=upstream_ca.context_for("127.0.0.1"))
    server.gates[0].set()
    job = _job()
    token = register(job)
    proxy_ca_pem = egress.certificate_authority().cert_pem
    raw = socket.create_connection(("127.0.0.1", port), timeout=10)
    raw.sendall((f"CONNECT 127.0.0.1:{server.port} HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n"
                 f"Proxy-Authorization: Basic {_auth(token)}\r\n\r\n").encode())
    reply = b""
    while b"\r\n\r\n" not in reply:
        reply += raw.recv(1)
    tls = ssl.create_default_context(cadata=proxy_ca_pem).wrap_socket(raw, server_hostname="127.0.0.1")
    tls.sendall(f"GET /s HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n\r\n".encode())
    got = _read_all(tls)
    assert got.endswith(body)  # the client gets the upstream bytes unchanged
    assert _wait(lambda: job["exchanges"])
    response = job["exchanges"][0]["response"]
    assert response["stream"]["mode"] == "sse"
    assert [e["data"] for e in response["stream"]["events"]] == ["zipped one", "zipped two"]
    assert response["url"].startswith("https://127.0.0.1")
    server.close()


class _Rule:
    def __init__(self, phase, needs_body):
        self.phase, self.needs_body = phase, needs_body

    def matches(self, message, body_pending=False):
        return True


def test_stream_mode_choices():
    head = "HTTP/1.1 200 OK"
    sse = [("Content-Type", "text/event-stream")]
    chunked = [("Transfer-Encoding", "chunked")]
    job = {}
    assert egress.stream_mode(job, "http", "h", 80, "GET", "/", head, sse) == "sse"
    assert egress.stream_mode(job, "http", "h", 80, "GET", "/", head, sse + chunked) == "sse-chunked"
    assert egress.stream_mode(job, "http", "h", 80, "GET", "/", head,
                              sse + [("Content-Length", "10")]) == "length"
    assert egress.stream_mode(job, "http", "h", 80, "GET", "/", head, chunked) == "chunked"
    assert egress.stream_mode(job, "http", "h", 80, "GET", "/", head, []) == "close"
    assert egress.stream_mode(job, "http", "h", 80, "GET", "/", head, [("Content-Length", "3")]) == ""
    assert egress.stream_mode(job, "http", "h", 80, "HEAD", "/", head, sse) == ""
    assert egress.stream_mode(job, "http", "h", 80, "GET", "/", "HTTP/1.1 204 No Content", []) == ""
    assert egress.stream_mode(job, "http", "h", 80, "GET", "/", head, [("Transfer-Encoding", "gzip")]) == ""
    # f8: a response-body rule that would apply keeps a chunked body buffered...
    wire = type("Wire", (), {"rules": [_Rule("response", True)]})()
    ruled = {"shaping": {"wire": wire}}
    assert egress.stream_mode(ruled, "http", "h", 80, "GET", "/", head, chunked) == ""
    # ... but never an event stream (body rewriting is skipped for streams).
    assert egress.stream_mode(ruled, "http", "h", 80, "GET", "/", head, sse + chunked) == "sse-chunked"
    header_only = {"shaping": {"wire": type("Wire", (), {"rules": [_Rule("response", False)]})()}}
    assert egress.stream_mode(header_only, "http", "h", 80, "GET", "/", head, chunked) == "chunked"


def test_tee_caps_the_body_and_events():
    tee = egress.StreamTee("sse", "text/event-stream", "")
    for i in range(egress.MAX_SSE_EVENTS + 10):
        tee.feed(f"data: {i}\n\n".encode())
    tee.feed(b"data: " + b"x" * (egress.MAX_SSE_EVENT_DATA + 10) + b"\n\n")
    info = tee.summary("complete", 1.0)
    assert len(info["events"]) == egress.MAX_SSE_EVENTS and info["events_dropped"] == 11
    big = egress.StreamTee("close", "text/plain", "")
    big.feed(b"a" * (egress.MAX_RECORDED_BODY + 5))
    assert len(big.body_bytes()) == egress.MAX_RECORDED_BODY and big.summary("x", 0)["body_truncated"]
    chunks = egress._ChunkDecoder()
    assert chunks.feed(b"3\r\nab") == b"ab" and chunks.feed(b"c\r\n0\r\n") == b"c"
    assert not chunks.done and chunks.feed(b"\r\n") == b"" and chunks.done
    bad = egress._ChunkDecoder()
    assert bad.feed(b"zz\r\n") == b"" and bad.broken
