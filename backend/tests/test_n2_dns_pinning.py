"""n2: pinned, scope-checked DNS for sandbox tools and operator host mappings in the egress.

* probe-egress pins every address its resolver hands out to the name, and
  admits a connection to that address only as that name (scope re-checked,
  never-list re-checked, connection to exactly that address);
* the runner's stub answers job queries through the job's SOCKS UDP lane;
* host mappings (P77) replace DNS in that resolver and in admission.
"""

import importlib.util
import socket
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

_DIR = Path(__file__).resolve().parents[1] / "probe_sandbox"


def _load(name, alias):
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


egress = _load("egress", "probe_egress_n2")
dns_pin = _load("dns_pin", "probe_dns_pin_n2")
transparent = _load("transparent", "probe_transparent_n2")

PUBLIC = "93.184.216.34"
OTHER_PUBLIC = "93.184.216.99"


def _query(name, qtype=1, qid=0x1234):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def _rcode(reply):
    return reply[3] & 0x0F


def _job(allowed, session_key="", host_map=None):
    return {"allowed": list(allowed), "oob": [], "log": [], "exchanges": [], "recorded_bytes": 0,
            "dropped": 0, "tcp": {}, "tcp_count": 0, "udp": {}, "udp_log": [], "udp_count": 0,
            "session_key": session_key, "host_map": host_map or {}, "max_requests": 100, "sent": 0}


@pytest.fixture
def fake_dns(monkeypatch):
    answers = {"app.example.com": [PUBLIC], "meta.example.com": ["169.254.169.254"],
               "intra.example.com": ["10.0.0.5"]}

    def getaddrinfo(host, port, family=0, type=0, *a, **k):
        ips = answers.get(host)
        if ips is None:
            raise socket.gaierror("no such name")
        out = []
        for ip in ips:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            if family in (0, fam):
                out.append((fam, socket.SOCK_STREAM, 6, "", (ip, port or 0)))
        if not out:
            raise socket.gaierror("no data")
        return out

    monkeypatch.setattr(egress.socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(egress, "_session_pins", {})
    return answers


# -- egress pins ---------------------------------------------------------------

def test_resolver_pins_and_admission_accepts_only_that_name(fake_dns):
    job = _job(["example.com"])
    reply, qname, ok, _why = egress.scoped_dns_answer(job, _query("app.example.com"))
    assert ok and _rcode(reply) == 0 and socket.inet_aton(PUBLIC) in reply
    addresses, reason, name = egress.admit_destination(job, PUBLIC, 443)
    assert (addresses, reason, name) == ([PUBLIC], "", "app.example.com")


def test_unpinned_address_is_refused(fake_dns):
    job = _job(["example.com"])
    assert egress.admit_destination(job, PUBLIC, 443)[:2] == ([], "host not in scope")


def test_pin_of_another_job_in_the_session_is_rechecked_against_this_scope(fake_dns):
    resolver_job = _job(["example.com"], session_key="s-shared-1")
    egress.scoped_dns_answer(resolver_job, _query("app.example.com"))
    narrow = _job(["other.test"], session_key="s-shared-1")
    assert egress.admit_destination(narrow, PUBLIC, 443)[1] == "host not in scope"
    same_scope = _job(["example.com"], session_key="s-shared-1")
    assert egress.admit_destination(same_scope, PUBLIC, 443)[0] == [PUBLIC]
    other_session = _job(["example.com"], session_key="s-other-01")
    assert egress.admit_destination(other_session, PUBLIC, 443)[0] == []


def test_expired_pin_is_refused(fake_dns, monkeypatch):
    job = _job(["example.com"])
    egress.scoped_dns_answer(job, _query("app.example.com"))
    later = time.monotonic() + egress.DNS_PIN_TTL + 5
    monkeypatch.setattr(egress.time, "monotonic", lambda: later)
    assert egress.admit_destination(job, PUBLIC, 443)[0] == []


def test_connection_by_name_goes_to_the_pinned_address(fake_dns):
    job = _job(["example.com"])
    egress.scoped_dns_answer(job, _query("app.example.com"))
    fake_dns["app.example.com"] = [OTHER_PUBLIC]  # rebinding after the job resolved
    assert egress.admit_destination(job, "app.example.com", 443)[0] == [PUBLIC]
    fresh = _job(["example.com"])
    assert egress.admit_destination(fresh, "app.example.com", 443)[0] == [OTHER_PUBLIC]


def test_resolver_never_hands_out_never_list_or_private_addresses(fake_dns):
    job = _job(["example.com"])
    for name in ("meta.example.com", "intra.example.com"):
        reply, _q, ok, why = egress.scoped_dns_answer(job, _query(name))
        assert not ok and _rcode(reply) == 5
    assert egress.admit_destination(job, "169.254.169.254", 80)[0] == []
    assert egress.admit_destination(job, "10.0.0.5", 80)[0] == []
    # A planted pin to a never-listed address is still refused at admission.
    egress.record_pins(job, "app.example.com", ["169.254.169.254"])
    addresses, reason, _ = egress.admit_destination(job, "169.254.169.254", 80)
    assert addresses == [] and "never" in reason


def test_out_of_scope_names_are_refused_and_not_pinned(fake_dns):
    job = _job(["other.test"])
    reply, _q, ok, _why = egress.scoped_dns_answer(job, _query("app.example.com"))
    assert not ok and _rcode(reply) == 5 and not job.get("pins")


def test_cancel_forgets_session_pins(fake_dns):
    job = _job(["example.com"], session_key="s-cancel-01")
    egress.scoped_dns_answer(job, _query("app.example.com"))
    assert egress.pinned_name(job, PUBLIC) == "app.example.com"
    egress.forget_session_pins(["s-cancel-01"])
    assert egress.pinned_name(job, PUBLIC) == ""


# -- host mappings (P77) in the egress -----------------------------------------

def test_host_map_parsing_rules(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", False)
    ok = egress.parse_host_map({"Staging.Example.com.": {"addresses": ["203.0.113.7", "203.0.113.7"],
                                                        "private_ok": True}})
    assert ok == {"staging.example.com": {"addresses": ["203.0.113.7"], "private_ok": True}}
    assert egress.parse_host_map({"a.example.com": {"addresses": [PUBLIC]}})["a.example.com"]["private_ok"] is False
    for bad in ({"metadata.google.internal": {"addresses": [PUBLIC]}},
                {"x.example.com": {"addresses": ["169.254.169.254"], "private_ok": True}},
                {"x.example.com": {"addresses": ["127.0.0.1"], "private_ok": True}},
                {"x.example.com": {"addresses": ["10.0.0.5"]}},           # private without private_ok
                {"1.2.3.4": {"addresses": [PUBLIC]}},
                {"x.example.com": {"addresses": []}},
                {"x.example.com": {"addresses": ["not-an-ip"]}},
                {f"h{i}.example.com": {"addresses": [PUBLIC]} for i in range(65)}):
        with pytest.raises(ValueError):
            egress.parse_host_map(bad)


def test_mapped_name_is_answered_and_admitted_with_its_private_address(fake_dns, monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", False)
    host_map = egress.parse_host_map({"staging.example.com": {"addresses": ["10.1.2.3"], "private_ok": True}})
    job = _job(["example.com"], host_map=host_map)
    reply, _q, ok, why = egress.scoped_dns_answer(job, _query("staging.example.com"))
    assert ok and why == "mapped by the operator" and socket.inet_aton("10.1.2.3") in reply
    assert egress.admit_destination(job, "staging.example.com", 443)[0] == ["10.1.2.3"]
    assert egress.admit_destination(job, "10.1.2.3", 443)[:3] == (["10.1.2.3"], "", "staging.example.com")
    # The private address is reachable only as the mapped name.
    egress.record_pins(job, "app.example.com", ["10.1.2.4"])
    assert egress.admit_destination(job, "10.1.2.4", 443)[0] == []
    # Mapping a name does not widen the scope.
    outside = _job(["other.test"], host_map=host_map)
    assert egress.admit_destination(outside, "staging.example.com", 443)[1] == "host not in scope"


def test_relay_refuses_a_job_with_a_bad_host_map(monkeypatch):
    import io
    import json

    class Handler(egress.RelayHandler):
        def __init__(self):
            pass

    handler = Handler()
    body = json.dumps({"command": "true", "allowed_hosts": ["example.com"],
                       "host_map": {"x.example.com": {"addresses": ["169.254.169.254"]}}}).encode()
    handler.path = "/run"
    handler.headers = {"Content-Length": str(len(body)), "Authorization": "Bearer t"}
    handler.rfile = io.BytesIO(body)
    sent = {}
    monkeypatch.setattr(Handler, "_authorized", lambda self: True)
    monkeypatch.setattr(Handler, "_json", lambda self, code, payload: sent.update(code=code, payload=payload))
    monkeypatch.setattr(egress, "_run_on_runner", lambda *a, **k: pytest.fail("job must not run"))
    handler.do_POST()
    assert sent["code"] == 400 and "host_map" in sent["payload"]["error"]


# -- SOCKS end to end: a pinned address over the SOCKS lane --------------------

@pytest.fixture
def lab(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_LOOPBACK_FOR_TESTS", True)
    monkeypatch.setattr(egress, "DNS_RESOLVER", True)
    monkeypatch.setattr(egress, "_session_pins", {})
    server = egress._SocksServer(("127.0.0.1", 0), egress.SocksHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    target = socket.socket()
    target.bind(("127.0.0.1", 0))
    target.listen(8)

    def serve():
        while True:
            try:
                conn, _ = target.accept()
            except OSError:
                return
            conn.sendall(b"SSH-2.0-lab\r\n")
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    job = _job(["lab.test"], session_key="s-lab-0001",
               host_map=egress.parse_host_map({"lab.test": {"addresses": ["127.0.0.1"], "private_ok": True}}))
    egress._jobs["lab-token"] = job
    yield server.server_address[1], target.getsockname()[1], job
    egress._jobs.pop("lab-token", None)
    server.shutdown()
    target.close()


def _socks_ip(port, token, ip, dest_port):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(b"\x05\x01\x02")
    assert sock.recv(2) == b"\x05\x02"
    sock.sendall(b"\x01\x03job" + bytes([len(token)]) + token.encode())
    assert sock.recv(2) == b"\x01\x00"
    sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack(">H", dest_port))
    return sock, sock.recv(10)[1]


def test_stub_to_egress_resolver_then_socks_to_the_pinned_address(lab):
    socks_port, target_port, job = lab
    creds = {"socks_host": "127.0.0.1", "socks_port": socks_port, "socks_token": "lab-token"}
    # Before resolving: the bare address is not in scope.
    _sock, code = _socks_ip(socks_port, "lab-token", "127.0.0.1", target_port)
    assert code == 2
    stub = dns_pin.PinStub(lambda uid: creds, ["probe-egress"], ("127.0.0.1", 9),
                           query=transparent.socks_udp_query)
    reply = stub.answer(_query("lab.test"), uid=None)
    assert _rcode(reply) == 0 and socket.inet_aton("127.0.0.1") in reply
    sock, code = _socks_ip(socks_port, "lab-token", "127.0.0.1", target_port)
    assert code == 0 and sock.recv(64).startswith(b"SSH-2.0-lab")
    sock.close()
    assert job["tcp"][f"lab.test:{target_port}"]["allowed"] is True
    # A name outside the scope is refused by the egress resolver.
    assert _rcode(stub.answer(_query("evil.test"), uid=None)) == 5


# -- the stub -------------------------------------------------------------------

def test_stub_passthrough_refusal_and_errors():
    forwarded, asked = [], []

    def forward(upstream, data):
        forwarded.append(upstream)
        return b"PASS" + data

    def query(proxy, user, token, host, port, data):
        asked.append((proxy, token, host, port))
        if token == "down":
            raise OSError("egress unreachable")
        return b"EGRESS"

    creds = {7: {"socks_host": "10.0.0.2", "socks_port": 1080, "socks_token": "tok"},
             8: {"socks_host": "10.0.0.2", "socks_port": 1080, "socks_token": "down"}}
    stub = dns_pin.PinStub(lambda uid: creds.get(uid), ["Probe-Egress."], ("127.0.0.11", 53),
                           query=query, forward=forward)
    assert stub.answer(_query("probe-egress"), uid=None).startswith(b"PASS")
    assert forwarded == [("127.0.0.11", 53)]
    assert stub.answer(_query("app.example.com"), uid=7) == b"EGRESS"
    assert asked[-1] == (("10.0.0.2", 1080), "tok", dns_pin.RESOLVER_NAME, 53)
    assert _rcode(stub.answer(_query("app.example.com"), uid=99)) == 5   # no job: REFUSED
    assert _rcode(stub.answer(_query("app.example.com"), uid=8)) == 2    # egress down: SERVFAIL
    assert _rcode(stub.answer(b"\x00" * 12 + b"\xc0\x0c", uid=7)) == 1   # unparsable: FORMERR
    assert stub.stats == {"answered": 1, "refused": 3, "passthrough": 1}


def test_stub_serves_udp_and_tcp():
    stub = dns_pin.PinStub(lambda uid: {"socks_host": "x", "socks_port": 1, "socks_token": "t"} if uid == 5 else None,
                           [], ("127.0.0.1", 9), query=lambda *a: b"\x12\x34ANSWER",
                           uid_for=lambda ip, port, table: 5)
    udp, tcp = stub.serve(("127.0.0.1", 0))
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(5)
        client.sendto(_query("a.example.com"), udp.server_address)
        assert client.recvfrom(512)[0] == b"\x12\x34ANSWER"
        client.close()
        conn = socket.create_connection(tcp.server_address, timeout=5)
        data = _query("a.example.com")
        conn.sendall(struct.pack("!H", len(data)) + data)
        size = struct.unpack("!H", conn.recv(2))[0]
        assert conn.recv(size) == b"\x12\x34ANSWER"
        conn.close()
    finally:
        udp.shutdown()
        tcp.shutdown()
        udp.server_close()
        tcp.server_close()


def test_resolv_conf_check():
    assert dns_pin.resolv_conf_points_at("127.0.0.1", "# pinned\nnameserver 127.0.0.1\noptions ndots:0\n")
    assert not dns_pin.resolv_conf_points_at("127.0.0.1", "nameserver 127.0.0.11\nnameserver 127.0.0.1\n")
    assert not dns_pin.resolv_conf_points_at("127.0.0.1", "")


# -- the runner ------------------------------------------------------------------

def _runner(monkeypatch, alias, **env):
    monkeypatch.setenv("PROBE_RUNNER_TOKEN", "x" * 24)
    for key in ("PROBE_DNS_PIN", "PROBE_WORKER_MODE"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return _load("runner", alias)


def test_runner_job_lookup_is_unambiguous(monkeypatch):
    runner = _runner(monkeypatch, "probe_runner_n2_dns1", PROBE_DNS_PIN="1")
    a, b = {"socks_token": "a"}, {"socks_token": "b"}
    runner.dns_register(63001, "t1", a)
    assert runner.dns_creds_for(63001) is a
    assert runner.dns_creds_for(None) is None and runner.dns_creds_for(63002) is None
    runner.dns_register(63001, "t2", b)
    assert runner.dns_creds_for(63001) is None  # two jobs on one uid: refused
    monkeypatch.setattr(runner, "WORKER_MODE", True)
    assert runner.dns_creds_for(63001) is b      # a worker serves one session: latest job
    runner.dns_unregister(63001, "t2")
    runner.dns_unregister(63001, "t1")
    assert runner.dns_creds_for(63001) is None


def test_runner_refuses_jobs_while_pinning_is_not_serving(monkeypatch):
    runner = _runner(monkeypatch, "probe_runner_n2_dns2", PROBE_DNS_PIN="1")
    assert "not serving" in runner.dns_pin_refusal()
    result = runner.run_script("", 10, "http://127.0.0.1:9", command="echo should-not-run",
                               socks_url="socks5://job:t@127.0.0.1:1080", job_id="job-n2-dns-0001")
    assert result["ok"] is False and "PROBE_DNS_PIN" in result["error"]
    # resolv.conf that does not name the stub keeps refusing.
    assert runner.start_dns_pin("127.0.0.1:0", resolv_text="nameserver 127.0.0.11\n") is False
    assert "resolv.conf" in runner.dns_pin_refusal()
    assert runner.dns_pin_status()["active"] is True


def test_runner_registers_each_job_with_the_stub(monkeypatch):
    runner = _runner(monkeypatch, "probe_runner_n2_dns3", PROBE_DNS_PIN="1")
    assert runner.start_dns_pin("127.0.0.1:0", resolv_text="nameserver 127.0.0.1\n") is True
    assert runner.dns_pin_refusal() == ""
    seen = []
    monkeypatch.setattr(runner, "dns_register", lambda uid, tag, creds: seen.append(("reg", uid, creds)))
    monkeypatch.setattr(runner, "dns_unregister", lambda uid, tag: seen.append(("unreg", uid)))
    monkeypatch.setattr(runner, "_socks_parts", lambda url: {"socks_host": "127.0.0.1", "socks_port": 1080,
                                                             "socks_token": "t"} if url else {})
    no_socks = runner.run_script("", 10, "http://127.0.0.1:9", command="echo x", job_id="job-n2-dns-0002")
    assert no_socks["ok"] is False and "SOCKS credential" in no_socks["error"]
    result = runner.run_script("", 10, "http://127.0.0.1:9", command="echo ran",
                               socks_url="socks5://job:t@127.0.0.1:1080", job_id="job-n2-dns-0003")
    assert "ran" in str(result.get("stdout")), result
    assert [s[0] for s in seen] == ["reg", "unreg"] and seen[0][2]["socks_token"] == "t"


def test_pinning_off_changes_nothing(monkeypatch):
    runner = _runner(monkeypatch, "probe_runner_n2_dns4")
    assert runner.DNS_PIN is False and runner.dns_pin_refusal() == ""
    assert runner.start_dns_pin() is False


def test_image_and_overlay_ship_the_new_pieces():
    dockerfile = (_DIR / "Dockerfile").read_text()
    for name in ("landlock.py", "dns_pin.py", "resolv-pinned.conf"):
        assert f"probe_sandbox/{name}" in dockerfile
    assert dns_pin.resolv_conf_points_at("127.0.0.1", (_DIR / "resolv-pinned.conf").read_text())
    overlay = (_DIR.parents[1] / "docker-compose.sandbox-dns-pin.yml").read_text()
    assert "PROBE_DNS_RESOLVER=true" in overlay and "PROBE_DNS_PIN=1" in overlay
    assert "resolv-pinned.conf:/etc/resolv.conf:ro" in overlay
