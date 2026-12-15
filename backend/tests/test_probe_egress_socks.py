"""probe-egress SOCKS5: TCP stream evidence, UDP ASSOCIATE, kill-switch revoke (P12: T11, T12, T40)."""

import importlib.util
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[1] / "probe_sandbox" / "egress.py"
_spec = importlib.util.spec_from_file_location("probe_egress_socks_t", _PATH)
egress = importlib.util.module_from_spec(_spec)
sys.modules["probe_egress_socks_t"] = egress
_spec.loader.exec_module(egress)


def _job(allowed):
    return {"allowed": allowed, "oob": [], "log": [], "exchanges": [], "recorded_bytes": 0,
            "dropped": 0, "tcp": {}, "tcp_count": 0, "policy": None, "max_requests": 100,
            "sent": 0, "job_id": "job-socks-0001", "session_key": "s-socks-0001", "streams": [],
            "udp": {}, "udp_log": [], "udp_count": 0}


@pytest.fixture
def socks(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    monkeypatch.setattr(egress, "ALLOW_LOOPBACK_FOR_TESTS", True)  # f1: lab servers on 127.0.0.1
    server = egress._SocksServer(("127.0.0.1", 0), egress.SocksHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    token = "tok-" + "s" * 20
    job = _job(["127.0.0.1"])
    with egress._jobs_lock:
        egress._jobs[token] = job
    yield server.server_address[1], token, job
    with egress._jobs_lock:
        egress._jobs.pop(token, None)
    server.shutdown()


def _socks_handshake(port, token, cmd, host, dport):
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    client.sendall(b"\x05\x01\x02")
    assert client.recv(2) == b"\x05\x02"
    client.sendall(b"\x01\x03job" + bytes([len(token)]) + token.encode())
    assert client.recv(2) == b"\x01\x00"
    client.sendall(b"\x05" + bytes([cmd]) + b"\x00\x01" + socket.inet_aton(host) + dport.to_bytes(2, "big"))
    reply = client.recv(10)
    return client, reply


def test_stream_preview_redacts_secrets_and_hides_binary():
    text = egress.stream_preview(
        b"GET / HTTP/1.1\r\nAuthorization: Bearer abc.def.ghi\r\nCookie: sid=1\r\n\r\n")["text"]
    assert "abc.def" not in text and "Authorization: [redacted]" in text and "sid=1" not in text
    assert egress.stream_preview(b"USER bob\r\nPASS hunter2\r\n")["text"].count("[redacted]") == 2
    assert "hunter2" not in egress.stream_preview(b"login?password=hunter2&x=1")["text"]
    assert "[redacted-long-token]" in egress.stream_preview(b"key " + b"A" * 60)["text"]
    binary = egress.stream_preview(bytes(range(256)))
    assert binary["binary"] is True and len(binary["hex"]) == 64 and "text" not in binary


def test_socks_connect_records_byte_counts_and_first_bytes(socks):
    port, token, job = socks
    upstream = socket.socket()
    upstream.bind(("127.0.0.1", 0))
    upstream.listen(1)

    def echo():
        conn, _ = upstream.accept()
        data = conn.recv(1024)
        conn.sendall(b"220 hello\r\n" + data)
        conn.close()

    threading.Thread(target=echo, daemon=True).start()
    client, reply = _socks_handshake(port, token, 1, "127.0.0.1", upstream.getsockname()[1])
    assert reply[1] == 0
    client.sendall(b"PASS hunter2\r\n")
    received = b""
    while True:
        chunk = client.recv(1024)
        if not chunk:
            break
        received += chunk
    client.close()
    for _ in range(50):
        if job["streams"]:
            break
        time.sleep(0.05)
    stream = job["streams"][0]
    assert stream["bytes_up"] == 14 and stream["bytes_down"] == len(received) == 25
    assert "hunter2" not in stream["first_up"]["text"] and "[redacted]" in stream["first_up"]["text"]
    assert stream["first_down"]["text"].startswith("220 hello")
    summary = egress._tcp_summary(job)
    assert summary["streams"][0]["port"] == upstream.getsockname()[1]
    upstream.close()


def test_udp_associate_is_refused_unless_enabled(socks, monkeypatch):
    port, token, _job = socks
    monkeypatch.setattr(egress, "SOCKS_UDP", False)
    client, reply = _socks_handshake(port, token, 3, "0.0.0.0", 0)
    assert reply[1] == 7
    client.close()


def _dns_query(name):
    header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return header + labels + b"\x00\x01\x00\x01"


def test_udp_associate_relays_in_scope_datagrams_and_logs_dns(socks, monkeypatch):
    port, token, job = socks
    monkeypatch.setattr(egress, "SOCKS_UDP", True)
    echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo.bind(("127.0.0.1", 0))

    def serve():
        data, addr = echo.recvfrom(4096)
        answer = bytearray(data)
        answer[2] |= 0x80  # response flag
        echo.sendto(bytes(answer), addr)

    threading.Thread(target=serve, daemon=True).start()
    control, reply = _socks_handshake(port, token, 3, "0.0.0.0", 0)
    assert reply[1] == 0
    relay_addr = (socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:10], "big"))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(5)
    udp.bind(("127.0.0.1", 0))
    query = _dns_query("www.example.com")
    # Out of scope first: dropped and logged.
    udp.sendto(b"\x00\x00\x00\x03" + bytes([8]) + b"evil.tst" + (53).to_bytes(2, "big") + query, relay_addr)
    echo_port = echo.getsockname()[1]
    udp.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + echo_port.to_bytes(2, "big") + query,
               relay_addr)
    data, _ = udp.recvfrom(4096)
    assert data[:4] == b"\x00\x00\x00\x01" and data[8:10] == echo_port.to_bytes(2, "big")
    assert data[10:12] == b"\x12\x34"
    control.close()
    summary = egress._udp_summary(job)
    hosts = {(d["host"], d["allowed"]) for d in summary["destinations"]}
    assert ("evil.tst", False) in hosts and ("127.0.0.1", True) in hosts
    outbound = [e for e in summary["log"] if e["dir"] == "out" and e["allowed"]]
    assert outbound[0]["port"] == echo_port
    assert job["sent"] == 1  # only the in-scope datagram counts against the ceiling
    udp.close()
    echo.close()


def test_dns_question_and_udp_header_parsing():
    q = egress.dns_question(_dns_query("a.example.com"))
    assert q == {"qname": "a.example.com", "qtype": 1, "response": False}
    host, port, payload = egress.parse_udp_request(b"\x00\x00\x00\x03\x07example\x00\x35hi")
    assert (host, port, payload) == ("example", 53, b"hi")
    with pytest.raises(ValueError):
        egress.parse_udp_request(b"\x00\x00\x01\x01" + b"\x00" * 8)  # fragmented
    assert egress.udp_reply_header("1.2.3.4", 53) == b"\x00\x00\x00\x01\x01\x02\x03\x04\x00\x35"


def test_udp_respects_the_method_policy():
    job = _job(["127.0.0.1"])
    job["policy"] = {"post_paths": set(), "delete_paths": set(), "allow_writes": False}
    addresses, reason = egress.udp_check(job, "127.0.0.1", 53)
    assert addresses == [] and "UDP" in reason


def test_revoke_drops_job_credentials_by_job_or_session():
    a, b = _job(["x"]), _job(["x"])
    b["job_id"], b["session_key"] = "job-other-0001", "s-other-0001"
    with egress._jobs_lock:
        egress._jobs.update({"tok-a": a, "tok-b": b})
    try:
        assert egress.revoke_jobs([], ["s-socks-0001"]) == 1
        assert a["revoked"] is True and "tok-a" not in egress._jobs and "tok-b" in egress._jobs
        assert egress.revoke_jobs(["job-other-0001"], []) == 1
    finally:
        with egress._jobs_lock:
            egress._jobs.pop("tok-a", None)
            egress._jobs.pop("tok-b", None)


# ------------------------------------------------- s2: UDP datagram previews


def test_datagram_preview_caps_and_redacts_text_and_binary():
    text = egress.datagram_preview(b"login?password=hunter2&x=1 tail", 64)
    assert "hunter2" not in text["text"] and text["truncated"] is False
    cut = egress.datagram_preview(b"A" * 10 + b"B" * 10, 10)
    assert cut == {"bytes": 20, "truncated": True, "text": "A" * 10}
    secret = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09" + b"token " + b"Z" * 30 + bytes(range(10, 40))
    binary = egress.datagram_preview(secret, 4096)
    assert "hex" in binary and binary.get("redacted") is True
    assert b"Z" * 30 not in bytes.fromhex(binary["hex"])
    assert egress.datagram_preview(b"", 10) == {"bytes": 0, "truncated": False}


def test_udp_capture_is_off_by_default_and_bounded(monkeypatch):
    job = _job(["127.0.0.1"])
    egress._udp_capture(job, "out", "h", 53, "127.0.0.1", b"x" * 10)
    assert "udp_flows" not in job  # no udp_capture asked for: counts only
    job["udp_capture"] = 4
    for i in range(egress.MAX_UDP_PREVIEWS_PER_FLOW + 5):
        egress._udp_capture(job, "out", "h", 53, "127.0.0.1", b"abcdefgh")
    flow = job["udp_flows"]["h:53"]
    assert flow["datagrams_up"] == egress.MAX_UDP_PREVIEWS_PER_FLOW + 5
    assert len(flow["datagrams"]) == egress.MAX_UDP_PREVIEWS_PER_FLOW
    assert flow["previews_dropped"] == 5 and flow["datagrams"][0]["text"] == "abcd"
    for i in range(egress.MAX_UDP_FLOWS + 2):
        egress._udp_capture(job, "out", f"x{i}", 1, "127.0.0.1", b"a")
    assert len(job["udp_flows"]) == egress.MAX_UDP_FLOWS
    assert job["udp_flows_dropped"] == 3
    summary = egress._udp_summary(job, drain=True)
    assert len(summary["flows"]) == egress.MAX_UDP_FLOWS and job["udp_flows"] == {}


def test_udp_associate_keeps_previews_of_relayed_datagrams(socks, monkeypatch):
    port, token, job = socks
    job["udp_capture"] = 512
    monkeypatch.setattr(egress, "SOCKS_UDP", True)
    echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo.bind(("127.0.0.1", 0))

    def serve():
        data, addr = echo.recvfrom(4096)
        echo.sendto(b"pong password=s3cret", addr)

    threading.Thread(target=serve, daemon=True).start()
    control, reply = _socks_handshake(port, token, 3, "0.0.0.0", 0)
    relay_addr = (socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:10], "big"))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(5)
    udp.bind(("127.0.0.1", 0))
    echo_port = echo.getsockname()[1]
    udp.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + echo_port.to_bytes(2, "big")
               + b"ping api_key=abcdef", relay_addr)
    udp.recvfrom(4096)
    # Out of scope: never relayed, never previewed.
    udp.sendto(b"\x00\x00\x00\x03" + bytes([8]) + b"evil.tst" + (9).to_bytes(2, "big") + b"x", relay_addr)
    time.sleep(0.2)
    control.close()
    flows = egress._udp_summary(job)["flows"]
    assert [f["host"] for f in flows] == ["127.0.0.1"]
    flow = flows[0]
    assert flow["datagrams_up"] == 1 and flow["datagrams_down"] == 1
    texts = [d["text"] for d in flow["datagrams"]]
    assert texts[0].startswith("ping api_key=[redacted]") and "s3cret" not in texts[1]
    assert [d["dir"] for d in flow["datagrams"]] == ["out", "in"]
    udp.close()
    echo.close()
