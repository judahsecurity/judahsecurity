"""probe-egress per-host pacing (sent by David): every port and raw TCP share one bucket."""

import base64
import importlib.util
import socket
import threading
import time
from pathlib import Path

import pytest

_EGRESS_PATH = Path(__file__).resolve().parents[1] / "probe_sandbox" / "egress.py"
_spec = importlib.util.spec_from_file_location("probe_egress_pacing", _EGRESS_PATH)
egress = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(egress)

SPEC = {"rate_per_second": 10, "burst": 1, "max_concurrent": 1, "max_wait_seconds": 30}


@pytest.fixture
def job(monkeypatch):
    """A registered job whose targets resolve and answer without a network."""
    connects = []

    class Upstream:
        def close(self):
            pass

    monkeypatch.setattr(egress, "resolve_checked_all", lambda h, p, a: (["192.0.2.1"], None))
    monkeypatch.setattr(egress, "connect_checked",
                        lambda a, p, t: (connects.append(time.monotonic()) or Upstream(), a[0]))
    monkeypatch.setattr(egress, "_relay_tcp", lambda c, u: None)

    def make(**kw):
        j = {"allowed": ["a.test"], "oob": [], "rules": None, "log": [], "exchanges": [],
             "recorded_bytes": 0, "dropped": 0, "tcp": {}, "tcp_count": 0, "policy": None,
             "max_requests": 100, "sent": 0, "pacer": None, "replay": {}, "replayed": 0, **kw}
        egress._jobs["tok"] = j
        j["connects"] = connects
        return j

    yield make
    egress._jobs.pop("tok", None)


def _serve(cls, handler):
    server = cls(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _socks_connect(address, port):
    with socket.create_connection(address, timeout=10) as s:
        s.sendall(b"\x05\x01\x02")
        assert s.recv(2) == b"\x05\x02"
        s.sendall(b"\x01\x03job\x03tok")
        assert s.recv(2) == b"\x01\x00"
        s.sendall(b"\x05\x01\x00\x03\x06a.test" + port.to_bytes(2, "big"))
        return s.recv(10)[1]


def _scan(ports):
    server = _serve(egress._SocksServer, egress.SocksHandler)
    try:
        return [_socks_connect(server.server_address, p) for p in ports]
    finally:
        server.shutdown()
        server.server_close()


def test_port_scan_is_paced_per_host(job):
    j = job(pacer=egress.parse_pacing({**SPEC, "per_host": True}))
    assert _scan([80, 81, 82, 83]) == [0, 0, 0, 0]
    assert j["connects"][-1] - j["connects"][0] >= 0.28
    assert j["sent"] == 4


def test_port_scan_stops_at_the_job_limit(job):
    j = job(pacer=egress.parse_pacing({**SPEC, "per_host": True}), max_requests=2)
    assert _scan([80, 81, 82]) == [0, 0, 2]
    assert len(j["connects"]) == 2


def test_without_per_host_raw_tcp_is_unpaced_as_before(job):
    j = job(pacer=egress.parse_pacing({**SPEC, "rate_per_second": 1}))
    assert _scan([80, 81, 82]) == [0, 0, 0]
    assert j["connects"][-1] - j["connects"][0] < 0.9


@pytest.mark.parametrize("per_host, slow", [(True, True), (False, False)])
def test_http_ports_share_a_bucket_only_with_per_host(job, monkeypatch, per_host, slow):
    j = job(pacer=egress.parse_pacing({**SPEC, "rate_per_second": 2, "per_host": per_host}))
    sent = []

    def send(self, _job, _entry, _scheme, _host, port, _a, _m, _t, _r, wfile):
        sent.append((port, time.monotonic()))
        wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        wfile.flush()
        return 200, ""

    monkeypatch.setattr(egress.ProxyHandler, "_send", send)
    server = _serve(egress.ThreadingHTTPServer, egress.ProxyHandler)
    auth = base64.b64encode(b"job:tok").decode()
    try:
        for port in (8001, 8002):
            with socket.create_connection(server.server_address, timeout=10) as s:
                s.sendall(f"GET http://a.test:{port}/ HTTP/1.1\r\nHost: a.test:{port}\r\n"
                          f"Proxy-Authorization: Basic {auth}\r\n\r\n".encode())
                assert b"200" in s.recv(100)
    finally:
        server.shutdown()
        server.server_close()
    assert [p for p, _ in sent] == [8001, 8002]
    assert (sent[1][1] - sent[0][1] >= 0.45) is slow
    assert j["sent"] == 2
