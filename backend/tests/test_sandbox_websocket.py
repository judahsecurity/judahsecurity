"""f7 (T14): WebSocket upgrades through probe-egress, plain and CONNECT/TLS.

A small RFC 6455 echo server runs on 127.0.0.1; the relay's HTTP proxy
tunnels the upgrade and records every frame into the job.
"""

import base64
import hashlib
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
_spec = importlib.util.spec_from_file_location("probe_egress_ws_t", _PATH)
egress = importlib.util.module_from_spec(_spec)
sys.modules["probe_egress_ws_t"] = egress
_spec.loader.exec_module(egress)

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _frame(opcode: int, payload: bytes, mask: bool) -> bytes:
    head = bytes([0x80 | opcode])
    n = len(payload)
    flag = 0x80 if mask else 0
    if n < 126:
        head += bytes([flag | n])
    elif n < 65536:
        head += bytes([flag | 126]) + n.to_bytes(2, "big")
    else:
        head += bytes([flag | 127]) + n.to_bytes(8, "big")
    if not mask:
        return head + payload
    key = os.urandom(4)
    return head + key + bytes(b ^ key[i % 4] for i, b in enumerate(payload))


def _read_frame(sock) -> tuple:
    def exact(n):
        data = b""
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                raise OSError("closed")
            data += chunk
        return data

    b0, b1 = exact(2)
    n = b1 & 0x7F
    if n == 126:
        n = int.from_bytes(exact(2), "big")
    elif n == 127:
        n = int.from_bytes(exact(8), "big")
    key = exact(4) if b1 & 0x80 else b""
    payload = exact(n)
    if key:
        payload = bytes(b ^ key[i % 4] for i, b in enumerate(payload))
    return b0 & 0x0F, payload


class EchoServer:
    """Accepts one upgrade per connection, greets, then echoes until close."""

    def __init__(self, tls_context=None, reject=False):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.tls, self.reject, self.requests = tls_context, reject, []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        try:
            if self.tls is not None:
                conn = self.tls.wrap_socket(conn, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            head = data.split(b"\r\n\r\n", 1)[0].decode()
            self.requests.append(head)
            headers = {k.strip().lower(): v.strip() for k, _, v in
                       (line.partition(":") for line in head.split("\r\n")[1:])}
            if self.reject or "websocket" not in headers.get("upgrade", "").lower():
                conn.sendall(b"HTTP/1.1 426 Upgrade Required\r\nContent-Length: 4\r\n"
                             b"Connection: close\r\n\r\nnope")
                return
            # RFC 6455 handshake digest, not a security use.
            accept = base64.b64encode(hashlib.sha1(
                (headers["sec-websocket-key"] + _GUID).encode(),
                usedforsecurity=False).digest()).decode()
            # The greeting rides in the same write as the 101 head.
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                          f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").encode()
                         + _frame(1, b"hello", mask=False))
            while True:
                opcode, payload = _read_frame(conn)
                if opcode == 8:
                    conn.sendall(_frame(8, payload, mask=False))
                    return
                conn.sendall(_frame(opcode, payload, mask=False))
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.sock.close()


def _job(**over):
    job = {"allowed": ["127.0.0.1"], "oob": [], "log": [], "exchanges": [],
           "recorded_bytes": 0, "dropped": 0, "tcp": {}, "tcp_count": 0, "policy": None,
           "max_requests": 50, "sent": 0, "job_id": "job-ws-00001", "session_key": "s-ws-0001",
           "streams": [], "checkpoints": [], "websockets": []}
    job.update(over)
    return job


@pytest.fixture
def proxy(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    monkeypatch.setattr(egress, "ALLOW_LOOPBACK_FOR_TESTS", True)
    monkeypatch.setattr(egress, "UPSTREAM_VERIFY", False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), egress.ProxyHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tokens = []

    def register(job):
        token = "ws-token-" + os.urandom(6).hex()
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


def _upgrade(sock, target, host, token=None):
    key = base64.b64encode(os.urandom(16)).decode()
    lines = [f"GET {target} HTTP/1.1", f"Host: {host}", "Upgrade: websocket",
             "Connection: Upgrade", f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13",
             "Sec-WebSocket-Extensions: permessage-deflate",
             "Authorization: Bearer abcdefghijklmnop"]
    if token:
        lines.append(f"Proxy-Authorization: Basic {_auth(token)}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(1)
        if not chunk:
            break
        data += chunk
    return data.decode("latin-1")


def _wait_closed(job, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        sockets = job.get("websockets") or []
        if sockets and all(w.get("closed") for w in sockets):
            return sockets
        time.sleep(0.05)
    return job.get("websockets") or []


def _wait_for(predicate, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end and not predicate():
        time.sleep(0.02)
    return predicate()


def _converse(sock):
    assert _read_frame(sock) == (1, b"hello")
    sock.sendall(_frame(1, b"login password=hunter2 ok", mask=True))
    assert _read_frame(sock) == (1, b"login password=hunter2 ok")
    sock.sendall(_frame(2, bytes(range(10)), mask=True))
    assert _read_frame(sock) == (2, bytes(range(10)))
    sock.sendall(_frame(8, (1000).to_bytes(2, "big") + b"bye", mask=True))
    assert _read_frame(sock)[0] == 8


def _check_record(job, url_prefix):
    sockets = _wait_closed(job)
    assert len(sockets) == 1
    record = sockets[0]
    assert record["url"].startswith(url_prefix)
    assert record["status"] == 101 and record["closed"] and record["close_code"] == 1000
    frames = record["frames"]
    sent = [f for f in frames if f["direction"] == "sent"]
    received = [f for f in frames if f["direction"] == "received"]
    assert [f["type"] for f in sent] == ["text", "binary", "close"]
    assert received[0]["payload"] == "hello"
    # Client frames are masked on the wire; the record holds them unmasked and redacted.
    assert "hunter2" not in sent[0]["payload"] and "[redacted]" in sent[0]["payload"]
    assert base64.b64decode(sent[1]["payload_b64"]) == bytes(range(10))
    assert all("at" in f and "t_ms" in f and "size" in f and "opcode" in f for f in frames)
    assert record["bytes_up"] > 0 and record["bytes_down"] > 0
    return record


def test_plain_ws_upgrade_is_tunnelled_and_recorded(proxy):
    port, register = proxy
    server = EchoServer()
    job = _job()
    token = register(job)
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    head = _upgrade(sock, f"http://127.0.0.1:{server.port}/chat", f"127.0.0.1:{server.port}", token)
    assert head.startswith("HTTP/1.1 101"), head
    _converse(sock)
    sock.close()
    record = _check_record(job, f"ws://127.0.0.1:{server.port}/chat")
    # Compression is never offered upstream, the proxy credential never forwarded.
    upstream_head = server.requests[0].lower()
    assert "permessage-deflate" not in upstream_head and "proxy-authorization" not in upstream_head
    assert "upgrade: websocket" in upstream_head
    assert job["sent"] == 1
    entry = [e for e in job["log"] if e.get("allowed")][0]
    assert entry["websocket"] is True and entry["status"] == 101
    assert record["request_headers"]
    server.close()


def test_connect_tls_ws_upgrade_is_intercepted_and_recorded(proxy):
    port, register = proxy
    upstream_ca = egress.CertificateAuthority()
    server = EchoServer(tls_context=upstream_ca.context_for("127.0.0.1"))
    job = _job()
    token = register(job)
    proxy_ca_pem = egress.certificate_authority().cert_pem  # created once, before any thread races
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    raw.sendall((f"CONNECT 127.0.0.1:{server.port} HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n"
                 f"Proxy-Authorization: Basic {_auth(token)}\r\n\r\n").encode())
    reply = b""
    while b"\r\n\r\n" not in reply:
        reply += raw.recv(1)
    assert b" 200 " in reply
    client_ctx = ssl.create_default_context(cadata=proxy_ca_pem)
    tls = client_ctx.wrap_socket(raw, server_hostname="127.0.0.1")
    head = _upgrade(tls, "/live", f"127.0.0.1:{server.port}")
    assert head.startswith("HTTP/1.1 101"), head
    _converse(tls)
    tls.close()
    _check_record(job, f"wss://127.0.0.1:{server.port}/live")
    server.close()


def test_out_of_scope_and_never_list_hosts_are_refused_before_upgrade(proxy):
    port, register = proxy
    server = EchoServer()
    job = _job(allowed=["in-scope.example"])
    token = register(job)
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    head = _upgrade(sock, f"http://127.0.0.1:{server.port}/x", "127.0.0.1", token)
    assert head.startswith("HTTP/1.1 403")
    sock.close()
    # Metadata stays unreachable even with an exact scope entry.
    job2 = _job(allowed=["169.254.169.254"])
    token2 = register(job2)
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    head = _upgrade(sock, "http://169.254.169.254/latest", "169.254.169.254", token2)
    assert head.startswith("HTTP/1.1 403")
    sock.close()
    assert not server.requests and not job["websockets"] and not job2["websockets"]
    server.close()


def test_method_policy_closes_websocket(proxy):
    port, register = proxy
    server = EchoServer()
    job = _job(policy=egress.parse_method_policy({}))
    token = register(job)
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    head = _upgrade(sock, f"http://127.0.0.1:{server.port}/x", "127.0.0.1", token)
    assert head.startswith("HTTP/1.1 403")
    assert any("method policy" in (e.get("reason") or "") for e in job["log"])
    assert not server.requests
    sock.close()
    server.close()


def test_websocket_off_keeps_the_old_behaviour(proxy):
    port, register = proxy
    server = EchoServer()
    job = _job(websocket=False)
    token = register(job)
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    head = _upgrade(sock, f"http://127.0.0.1:{server.port}/x", "127.0.0.1", token)
    assert head.startswith("HTTP/1.1 426")
    assert "upgrade:" not in server.requests[0].lower()
    assert _wait_for(lambda: job["exchanges"]) and not job["websockets"]
    sock.close()
    server.close()


def test_refused_upgrade_is_recorded_as_an_exchange(proxy):
    port, register = proxy
    server = EchoServer(reject=True)
    job = _job()
    token = register(job)
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    head = _upgrade(sock, f"http://127.0.0.1:{server.port}/x", "127.0.0.1", token)
    assert head.startswith("HTTP/1.1 426")
    assert _wait_for(lambda: job["exchanges"])
    assert job["exchanges"][0]["response"]["status"] == 426 and not job["websockets"]
    sock.close()
    server.close()


def test_frame_parser_caps_frames_and_bytes():
    job = _job()
    record = egress.ws_new_record("ws://h/x", [], 101, [])
    parser = egress.WsFrameParser(record, job, "received", time.monotonic())
    big = b"A" * 70000
    data = _frame(2, big, mask=False)
    for i in range(0, len(data), 999):  # arrives in pieces
        parser.feed(data[i:i + 999])
    frame = record["frames"][0]
    assert frame["size"] == 70000 and frame["truncated"]
    assert len(base64.b64decode(frame["payload_b64"])) == egress.MAX_WS_FRAME_PAYLOAD
    for _ in range(egress.MAX_WS_FRAMES + 5):
        parser.feed(_frame(1, b"x", mask=False))
    assert len(record["frames"]) == egress.MAX_WS_FRAMES
    assert record["frames_dropped"] == 6
    assert record["frames_down"] == egress.MAX_WS_FRAMES + 6


def test_per_job_socket_cap():
    job = _job()
    for _ in range(egress.MAX_WS_PER_JOB):
        assert egress.ws_register(job, egress.ws_new_record("ws://h/", [], 101, []))
    assert not egress.ws_register(job, egress.ws_new_record("ws://h/", [], 101, []))
    assert job["websockets_dropped"] == 1
