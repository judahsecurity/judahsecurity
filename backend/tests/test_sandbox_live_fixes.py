"""Fixes found running the sandbox against a live Docker daemon (P14a: T37, P22, T13).

Unit-level: the live end-to-end runs are in test_live_docker_sandbox.py
(skipped unless PROWL_LIVE_DOCKER=1).
"""

import importlib.util
import json
import socket
import struct
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"


def _load(name: str, alias: str):
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


backend = _load("container_backend", "probe_container_backend_lf")
transparent = _load("transparent", "probe_transparent_lf")
egress = _load("egress", "probe_egress_lf")


# --- docker backend ---------------------------------------------------------

class FakeEngine:
    def __init__(self):
        self.containers = {}
        self.counter = 0

    def request(self, method, path, body=None, timeout=30.0):
        if method == "GET" and path.startswith("/networks/"):
            return 200, {"Name": path.split("/")[2], "Internal": getattr(self, "internal", True)}
        if method == "POST" and path.startswith("/containers/create"):
            self.counter += 1
            cid = f"c{self.counter:063d}"
            self.containers[cid] = {"Id": cid, "Labels": body.get("Labels", {})}
            return 201, {"Id": cid}
        if method == "POST" and path.endswith("/start"):
            return 204, None
        if method == "GET" and path.startswith("/containers/json"):
            from urllib.parse import parse_qs, urlsplit

            wanted = json.loads(parse_qs(urlsplit(path).query)["filters"][0])["label"]

            def match(labels):
                for item in wanted:
                    key, _, value = item.partition("=")
                    if key not in labels or (value and labels[key] != value):
                        return False
                return True

            return 200, [{"Id": c["Id"], "Labels": c["Labels"]} for c in self.containers.values()
                         if match(c["Labels"])]
        if method == "DELETE":
            cid = path.split("/")[2].split("?")[0]
            return (204, None) if self.containers.pop(cid, None) else (404, {"message": "gone"})
        return 404, {"message": "unexpected"}

    def attach_socket(self, container_id):
        left, right = socket.socketpair()
        self._peer = right
        return left


def _settings(**over):
    s = backend.Settings()
    s.image = "asm-probe-runner:latest"
    s.idle_seconds = 100
    s.mcp_allowed_images = ["img", "img:1"]
    for k, v in over.items():
        setattr(s, k, v)
    return s


def test_mcp_containers_are_reaped_when_idle_and_as_orphans():
    engine = FakeEngine()
    clock = [1000.0]
    manager = backend.SessionContainers(engine, _settings(), http_post=lambda *a: {},
                                        http_ready=lambda base: True, clock=lambda: clock[0])
    cid, stream = manager.start_mcp("s-mcp-00001", {"name": "echo", "image": "img"})
    stream.close()
    assert manager.status()["mcp_containers"][0]["name"] == "echo"
    clock[0] += 60
    manager.touch_mcp("s-mcp-00001", "echo")
    clock[0] += 60
    assert manager.reap() == []  # used 60 s ago, idle limit 100 s
    clock[0] += 50
    assert manager.reap() == ["s-mcp-00001/echo"] and cid not in engine.containers
    # A labelled MCP container this dispatcher did not start (it restarted) goes.
    engine.containers["orphan"] = {"Id": "orphan", "Labels": {
        backend.LABEL: "mcp", backend.LABEL_OWNER: "prowl", backend.LABEL_SESSION: "s-old-00001"}}
    assert manager.reap() == ["s-old-00001"] and engine.containers == {}


def test_end_session_forgets_mcp_containers():
    engine = FakeEngine()
    manager = backend.SessionContainers(engine, _settings(), http_post=lambda *a: {},
                                        http_ready=lambda base: True)
    manager.start_mcp("s-mcp-00002", {"name": "echo", "image": "img"})[1].close()
    assert manager.end("s-mcp-00002") is True
    assert manager.status()["mcp_containers"] == [] and engine.containers == {}


def test_engine_api_version_follows_a_newer_daemon_minimum(monkeypatch):
    engine = backend.DockerEngine("/nonexistent.sock")
    monkeypatch.setattr(engine, "_raw", lambda *a: (200, b'{"ApiVersion": "1.56", "MinAPIVersion": "1.44"}'))
    assert engine.API == "/v1.44"
    old = backend.DockerEngine("/nonexistent.sock")
    monkeypatch.setattr(old, "_raw", lambda *a: (200, b'{"ApiVersion": "1.56", "MinAPIVersion": "1.24"}'))
    assert old.API == "/v1.41"
    broken = backend.DockerEngine("/nonexistent.sock")
    assert broken.API == "/v1.41"  # unreachable socket: keep the default


def test_settings_reap_interval(monkeypatch):
    monkeypatch.setenv("PROBE_WORKER_REAP_SECONDS", "5")
    assert backend.Settings().reap_seconds == 5


def test_sessionless_jobs_never_run_in_the_dispatcher(monkeypatch):
    monkeypatch.setenv("PROBE_RUNNER_TOKEN", "x" * 24)
    monkeypatch.setenv("PROBE_SANDBOX_BACKEND", "docker")
    runner = _load("runner", "probe_runner_lf")
    calls = []

    class FakeManager:
        def run(self, key, req, timeout):
            calls.append(key)
            return {"ok": True, "sandbox_backend": "docker"}

        def touch_mcp(self, key, name):
            calls.append(("touch", key, name))

        def end(self, key):
            calls.append(("end", key))
            return True

    monkeypatch.setattr(runner, "_containers", FakeManager())
    monkeypatch.setattr(runner, "run_script", lambda *a, **k: pytest.fail("ran in the dispatcher"))
    from http.server import ThreadingHTTPServer
    import urllib.request

    server = ThreadingHTTPServer(("127.0.0.1", 0), runner.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        body = json.dumps({"command": "id", "proxy_url": "http://p:1"}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{server.server_port}/run", data=body,
                                     headers={"Authorization": "Bearer " + "x" * 24,
                                              "Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        assert json.loads(opener.open(req, timeout=10).read())["ok"] is True
        assert json.loads(opener.open(req, timeout=10).read())["ok"] is True
        # Each sessionless job: its own one-shot worker, removed afterwards
        # (sessionless jobs of different organizations never share one).
        first, end1, second, end2 = calls
        assert first.startswith(runner.UNSCOPED_SESSION_KEY + "-") and end1 == ("end", first)
        assert second.startswith(runner.UNSCOPED_SESSION_KEY + "-") and end2 == ("end", second)
        assert first != second
    finally:
        server.shutdown()


# --- transparent capture ----------------------------------------------------

_ROUTES = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
           "eth0\t000015AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n")


def test_route_helpers_and_netlink_message():
    assert transparent.interface_for("172.21.0.2", _ROUTES) == "eth0"
    with pytest.raises(OSError):
        transparent.interface_for("10.1.2.3", _ROUTES)
    assert transparent.has_default_route(_ROUTES) is False
    assert transparent.has_default_route(_ROUTES + "eth0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n")
    msg = transparent.onlink_default_route_message(7)
    length, kind, flags = struct.unpack("=IHH", msg[:8])
    assert length == len(msg) == 36 and kind == 24 and flags & 0x400 and flags & 0x200
    family, dst_len, _s, _t, table, _p, scope, rtype = struct.unpack("=8B", msg[16:24])
    assert (family, dst_len, table, scope, rtype) == (socket.AF_INET, 0, 254, 253, 1)
    assert struct.unpack("=HHI", msg[28:36]) == (8, 4, 7)


def test_dns_rules_come_first_and_hook_is_inserted():
    flat = [" ".join(r) for r in transparent.iptables_rules("172.21.0.2", [(63000, 63999)], dns_port=15053)]
    udp = next(i for i, r in enumerate(flat) if "-p udp --dport 53" in r)
    loop = next(i for i, r in enumerate(flat) if "-d 127.0.0.0/8 -j RETURN" in r)
    assert udp < loop and "--to-ports 15053" in flat[udp]
    assert flat[0] == "iptables -t nat -D OUTPUT -j PROWL_TRANSPARENT"
    assert transparent.rule_may_fail(flat[0].split()) and not transparent.rule_may_fail(flat[udp].split())


def test_udp_uid_lookup_matches_wildcard_bound_sockets():
    proc = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
            "   1: 00000000:A1B2 00000000:0000 07 00000000:00000000 00:00000000 00000000 63005 0 1 2\n")
    assert transparent.uid_for_local_endpoint("127.0.0.1", 0xA1B2, proc, table="udp") == 63005
    assert transparent.uid_for_local_endpoint("127.0.0.1", 0xA1B2, proc, table="tcp") is None


def _query(name: str, qtype: int = 1, qid: bytes = b"\x12\x34") -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return (qid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01" + labels + b"\x00"
            + qtype.to_bytes(2, "big") + b"\x00\x01"
            + b"\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00")  # EDNS OPT record


def _job(allowed):
    return {"allowed": allowed, "oob": [], "log": [], "exchanges": [], "recorded_bytes": 0,
            "dropped": 0, "tcp": {}, "tcp_count": 0, "policy": None, "max_requests": 100,
            "sent": 0, "job_id": "job-dns-00001", "session_key": "s-dns-00001", "streams": [],
            "udp": {}, "udp_log": [], "udp_count": 0}


def test_scoped_dns_answer(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    monkeypatch.setattr(egress, "ALLOW_LOOPBACK_FOR_TESTS", True)  # f1: lab servers on 127.0.0.1
    job = _job(["localhost", "lab.test"])
    reply, qname, ok, why = egress.scoped_dns_answer(job, _query("localhost"))
    assert ok and qname == "localhost" and reply[:2] == b"\x12\x34"
    flags, qd, an = struct.unpack("!HHH", reply[2:8])
    assert flags & 0x8000 and flags & 0xF == 0 and qd == 1 and an >= 1
    name, addresses = transparent.dns_answer_addresses(reply)
    assert name == "localhost" and "127.0.0.1" in addresses
    refused, qname, ok, why = egress.scoped_dns_answer(job, _query("evil.example.com"))
    assert not ok and why == "host not in scope" and struct.unpack("!H", refused[2:4])[0] & 0xF == 5
    assert transparent.dns_answer_addresses(refused) == ("evil.example.com", [])
    real = socket.getaddrinfo

    def no_lab(host, *a, **k):
        if host.endswith(".lab.test"):
            raise socket.gaierror(-2, "Name or service not known")
        return real(host, *a, **k)

    monkeypatch.setattr(egress.socket, "getaddrinfo", no_lab)
    gone, _q, ok, why = egress.scoped_dns_answer(job, _query("nothing.lab.test"))
    assert ok and struct.unpack("!H", gone[2:4])[0] & 0xF == 3  # NXDOMAIN
    mx, _q, ok, why = egress.scoped_dns_answer(job, _query("localhost", qtype=15))
    assert ok and struct.unpack("!HHH", mx[2:8])[2] == 0
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", False)
    private, _q, ok, why = egress.scoped_dns_answer(job, _query("localhost"))
    assert not ok and "non-public" in why
    assert egress.scoped_dns_answer(job, b"\x00" * 5)[2] is False


def test_servfail_keeps_only_the_question():
    q = _query("a.lab.test")
    out = transparent.servfail(q)
    assert out[:2] == q[:2] and struct.unpack("!H", out[2:4])[0] & 0xF == 2
    assert struct.unpack("!HHHH", out[4:12]) == (1, 0, 0, 0)
    assert out[12:] == q[12:12 + len(b"\x01a\x03lab\x04test\x00") + 4]


def test_dns_stub_remembers_answers_per_job(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    monkeypatch.setattr(egress, "ALLOW_LOOPBACK_FOR_TESTS", True)  # f1: lab servers on 127.0.0.1
    job = {"socks_host": "127.0.0.1", "socks_port": 1080, "socks_token": "tok"}
    seen = {}

    def fake_query(proxy, user, password, host, port, payload):
        seen.update(proxy=proxy, user=user, password=password, host=host, port=port)
        return egress.scoped_dns_answer(_job(["localhost"]), payload)[0]

    stub = transparent.DnsStub(lambda uid: job if uid == 63001 else None, port=0, query=fake_query)
    try:
        reply = stub.answer(_query("localhost"), 63001)
        assert seen["host"] == transparent.RESOLVER_NAME and seen["password"] == "tok"
        assert transparent.dns_answer_addresses(reply)[1]
        assert job["resolved"]["127.0.0.1"] == "localhost"
        assert struct.unpack("!H", stub.answer(_query("x.test"), 99)[2:4])[0] & 0xF == 2
    finally:
        stub.sock.close()


@pytest.fixture
def socks_resolver(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    monkeypatch.setattr(egress, "ALLOW_LOOPBACK_FOR_TESTS", True)  # f1: lab servers on 127.0.0.1
    monkeypatch.setattr(egress, "DNS_RESOLVER", True)
    monkeypatch.setattr(egress, "SOCKS_UDP", False)
    server = egress._SocksServer(("127.0.0.1", 0), egress.SocksHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    token = "tok-" + "d" * 20
    job = _job(["localhost"])
    with egress._jobs_lock:
        egress._jobs[token] = job
    yield server.server_address, token, job
    with egress._jobs_lock:
        egress._jobs.pop(token, None)
    server.shutdown()


def test_resolver_over_the_socks_udp_lane(socks_resolver):
    address, token, job = socks_resolver
    reply = transparent.socks_udp_query(address, "job", token, transparent.RESOLVER_NAME, 53,
                                        _query("localhost"))
    assert "127.0.0.1" in transparent.dns_answer_addresses(reply)[1]
    refused = transparent.socks_udp_query(address, "job", token, transparent.RESOLVER_NAME, 53,
                                          _query("out.example.com"))
    assert struct.unpack("!H", refused[2:4])[0] & 0xF == 5
    rows = {r["host"]: r for r in egress._udp_summary(job)["destinations"]}
    assert rows["localhost"]["allowed"] is True
    assert rows["out.example.com"]["allowed"] is False and rows["out.example.com"]["reason"] == "host not in scope"
    # Without PROBE_SOCKS_UDP the association reaches only the resolver.
    with pytest.raises(OSError):
        transparent.socks_udp_query(address, "job", token, "localhost", 53, _query("localhost"),
                                    timeout=1.5)
    assert any("only the scope resolver" in (e.get("reason") or "") for e in job["udp_log"])


# --- MCP registry (P22) -----------------------------------------------------

def test_registry_rehandshakes_after_a_new_container_and_caches_tools(monkeypatch):
    from app.services import mcp_registry
    from app.services.agent import mcp_client, mcp_containers

    spec = {"name": "echo", "image": "img:1", "command": [], "memory_mb": 256}
    row = SimpleNamespace(id="ctr1-s-x", name="ctr-echo", url="http://127.0.0.1:9000/mcp/s-x/echo",
                          transport="http", enabled=True, allowed_specialists=["*"], tools_cache=[],
                          created_at=None, updated_at=None, headers_encrypted="",
                          _plain_headers={"Authorization": "Bearer t"}, _container_profile=spec,
                          _session_key="s-x")
    monkeypatch.setattr(mcp_registry, "servers_for", lambda org, specialist="": [row])
    started = [True]
    monkeypatch.setattr(mcp_containers, "ensure_started", lambda r: started.pop(0) if started else False)
    forgotten, calls = [], []
    monkeypatch.setattr(mcp_client, "forget_registered", lambda org, key: forgotten.append(key))
    monkeypatch.setattr(mcp_client, "call_registered", lambda *a: calls.append(a) or {"ok": 1})
    monkeypatch.setattr(mcp_client, "registered_tools",
                        lambda org, key: [{"name": "echo", "description": "d", "inputSchema": {}}])
    from datetime import datetime

    row.created_at = row.updated_at = datetime(2026, 1, 1)
    assert mcp_registry.call(5, "ctr-echo", "echo", {"text": "a"}) == {"ok": 1}
    assert len(forgotten) == 1  # first call after a (re)start drops the cached session
    mcp_registry.call(5, "ctr-echo", "echo", {"text": "b"})
    assert len(forgotten) == 1
    assert [t["name"] for t in mcp_containers.cached_tools(5, spec)] == ["echo"]
    assert mcp_containers.cached_tools(6, spec) == []


def test_ensure_started_reports_a_new_container():
    from app.services.agent import mcp_containers

    row = SimpleNamespace(_session_key="s-x", _container_profile={"name": "echo"})
    assert mcp_containers.ensure_started(row, post=lambda p: (200, {"ok": True, "started": True})) is True
    assert mcp_containers.ensure_started(row, post=lambda p: (200, {"ok": True, "started": False})) is False
