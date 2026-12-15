"""f1: the egress never-list in the sandbox relay and the platform transport.

Covers the shared never_list module (and that the relay's copy and the
platform's copy are identical), every resolve / connect path of the relay
(HTTP proxy and CONNECT through resolve_checked_all, SOCKS TCP / UDP, the
transparent DNS resolver, the ADB broker) and the pinned transport.
"""

import importlib.util
import ipaddress
import socket
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_DIR = ROOT / "probe_sandbox"


def _load(name, alias):
    if alias in sys.modules:
        return sys.modules[alias]
    spec = importlib.util.spec_from_file_location(alias, _DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    return module


egress = _load("egress", "probe_egress_f1")
never = _load("never_list", "probe_never_list_f1")

NEVER = ["169.254.169.254", "169.254.170.2", "fd00:ec2::254", "100.100.100.200", "168.63.129.16",
         "192.0.0.192", "fd20:ce::254", "169.254.1.1", "fe80::1", "127.0.0.1", "127.8.9.10", "::1",
         "0.0.0.0", "0.1.2.3", "::", "224.0.0.251", "ff02::1", "255.255.255.255",
         "::ffff:169.254.169.254", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1",
         "2002:a9fe:a9fe::1", "2002:7f00:1::1", "::7f00:1", "64:ff9b:1::a9fe:a9fe"]
NON_PUBLIC = ["100.64.0.1", "100.127.255.254", "198.18.0.1", "198.19.255.1", "10.0.0.1", "172.17.0.2",
              "192.168.1.1", "fd12:3456::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "240.0.0.1"]
PUBLIC = ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"]


def test_platform_copy_is_identical():
    assert (ROOT / "app" / "services" / "never_list.py").read_bytes() == (_DIR / "never_list.py").read_bytes()


@pytest.mark.parametrize("address", NEVER)
def test_never_list(address):
    assert never.never_reason(address)
    assert not never.is_public(address)
    assert never.refusal(address, allow_private=True)


@pytest.mark.parametrize("address", NON_PUBLIC)
def test_non_public_needs_allow_private(address):
    assert never.never_reason(address) is None
    assert not never.is_public(address)
    assert never.refusal(address, allow_private=False) == "non-public address blocked"
    assert never.refusal(address, allow_private=True) is None


@pytest.mark.parametrize("address", PUBLIC)
def test_public(address):
    assert never.is_public(address) and never.refusal(address, allow_private=False) is None


def test_loopback_tier_is_optional_and_names_are_checked():
    assert never.never_reason("127.0.0.1", loopback=False) is None
    assert never.never_reason("::ffff:127.0.0.1", loopback=False) is None
    assert never.never_reason("169.254.169.254", loopback=False)
    for name in ("metadata.google.internal", "METADATA.google.internal.", "metadata", "metadata.foo.internal",
                 "instance-data.ec2.internal"):
        assert never.is_metadata_name(name)
    assert not never.is_metadata_name("metadata.example.com")
    assert "169.254.0.0/16" in never.NEVER_CIDRS and "100.64.0.0/10" in never.NON_PUBLIC_CIDRS


# -- the relay ------------------------------------------------------------------

@pytest.fixture
def relay(monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_LOOPBACK_FOR_TESTS", False)
    answers = {}

    def fake_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        if host not in answers:
            raise socket.gaierror("no such name")
        out = []
        for a in answers[host]:
            fam = socket.AF_INET6 if ":" in a else socket.AF_INET
            if family in (0, fam):
                out.append((fam, socket.SOCK_STREAM, 6, "", (a, port or 0)))
        if not out:
            raise socket.gaierror("no data")
        return out

    monkeypatch.setattr(egress.socket, "getaddrinfo", fake_getaddrinfo)
    return answers


@pytest.mark.parametrize("allow_private", [False, True])
@pytest.mark.parametrize("address", NEVER)
def test_relay_never_connects_to_never_list_literals(relay, monkeypatch, allow_private, address):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", allow_private)
    addresses, reason = egress.resolve_checked_all(address, 80, [address])
    assert addresses == [] and reason


@pytest.mark.parametrize("address", NEVER)
def test_relay_never_connects_to_names_resolving_to_the_never_list(relay, monkeypatch, address):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    relay["rebind.example.com"] = [address]
    addresses, reason = egress.resolve_checked_all("rebind.example.com", 443, ["rebind.example.com"])
    assert addresses == [] and "never reachable" in reason
    # A mixed answer keeps only the allowed address.
    relay["mixed.example.com"] = [address, "203.0.113.7"]
    assert egress.resolve_checked_all("mixed.example.com", 443, ["mixed.example.com"]) == (["203.0.113.7"], "")


def test_relay_metadata_names_are_refused_before_resolving(relay, monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    relay["metadata.google.internal"] = ["8.8.8.8"]
    assert egress.resolve_checked_all("metadata.google.internal", 80, ["metadata.google.internal"])[0] == []


def test_relay_cgnat_and_benchmark_ranges_need_allow_private(relay, monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", False)
    for address in ("100.64.0.1", "198.18.0.1"):
        assert egress.resolve_checked_all(address, 80, [address])[0] == []
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    for address in ("100.64.0.1", "198.18.0.1", "172.18.0.5"):
        assert egress.resolve_checked_all(address, 80, [address]) == ([address], "")


def test_relay_live_docker_lab_addresses_still_pass(relay, monkeypatch):
    """The live Docker fixture's targets sit on private Docker networks
    (fixtures/live_docker/lab.yml sets PROBE_ALLOW_PRIVATE_TARGETS)."""
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    relay["lab-a.lab.test"] = ["172.20.0.5"]
    assert egress.resolve_checked_all("lab-a.lab.test", 8080, ["lab-a.lab.test"]) == (["172.20.0.5"], "")


def _job(**over):
    job = {"allowed": ["rebind.example.com", "169.254.169.254"], "oob": [], "log": [], "exchanges": [],
           "recorded_bytes": 0, "dropped": 0, "tcp": {}, "tcp_count": 0, "policy": None,
           "max_requests": 100, "sent": 0, "job_id": "job-f1-00001", "session_key": "s-f1-00001",
           "streams": [], "udp": {}, "udp_log": [], "udp_count": 0, "adb": None, "adb_log": []}
    job.update(over)
    return job


def _dns_query(name, qtype=1):
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + qtype.to_bytes(2, "big") + b"\x00\x01"


def test_relay_udp_and_dns_resolver_apply_the_never_list(relay, monkeypatch):
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    relay["rebind.example.com"] = ["169.254.169.254"]
    job = _job()
    assert egress.udp_check(job, "rebind.example.com", 53)[0] == []
    assert egress.udp_check(job, "169.254.169.254", 53)[0] == []
    response, qname, allowed, reason = egress.scoped_dns_answer(job, _dns_query("rebind.example.com"))
    assert qname == "rebind.example.com" and not allowed and response[3] & 0x0F == 5  # REFUSED
    relay["rebind.example.com"] = ["::1"]
    response, _q, allowed, _r = egress.scoped_dns_answer(job, _dns_query("rebind.example.com", 28))
    assert not allowed and response[3] & 0x0F == 5
    job["allowed"].append("metadata.google.internal")
    relay["metadata.google.internal"] = ["8.8.8.8"]
    response, _q, allowed, reason = egress.scoped_dns_answer(job, _dns_query("metadata.google.internal"))
    assert not allowed and "metadata" in reason


@pytest.mark.parametrize("host, allow_loopback, refused", [
    ("169.254.169.254", True, True), ("fe80::1", True, True), ("100.100.100.200", True, True),
    ("127.0.0.1", False, True), ("0.0.0.0", True, True),
])
def test_adb_broker_applies_the_never_list(monkeypatch, host, allow_loopback, refused):
    monkeypatch.setattr(egress, "ALLOW_LOOPBACK_FOR_TESTS", False)
    connects = []

    class NoSocket:
        def __init__(self, *a, **k):
            connects.append(a)
            raise AssertionError("the broker must not connect")

    left, right = socket.socketpair()
    monkeypatch.setattr(egress.socket, "socket", NoSocket)
    policy = types.SimpleNamespace(host=host, port=5555, allow_loopback=allow_loopback)
    try:
        job = _job(adb=policy)
        egress._adb_broker(left, job, policy, host, 5555)
        assert right.recv(10)[1] != 0  # SOCKS failure reply
        assert job["adb_log"][-1]["decision"] == "deny_adb"
        assert "never reachable" in job["adb_log"][-1]["reason"]
        assert connects == []
    finally:
        left.close()
        right.close()


# -- the platform's pinned transport ---------------------------------------------

def test_pinned_transport_refuses_the_never_list_whatever_the_allowlists():
    from app.services import pinned_transport as pt

    validator = pt.public_only(allow_private=True, allow_hosts=["meta.example.com"],
                               allow_nets=[ipaddress.ip_network("169.254.0.0/16"),
                                           ipaddress.ip_network("168.63.129.0/24")])
    for address in ("169.254.169.254", "168.63.129.16", "100.100.100.200", "192.0.0.192", "fe80::1",
                    "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "0.0.0.0", "224.0.0.1"):
        pinner = pt.Pinner(validator, resolver=lambda h, p, a=address: [a])
        with pytest.raises(pt.EgressRefused):
            pinner.addresses("meta.example.com", 80)
        # Even a validator that admits everything cannot open them.
        with pytest.raises(pt.EgressRefused, match="never reachable"):
            pt.Pinner(lambda h, ip: None, resolver=lambda h, p, a=address: [a]).addresses("x.example.com", 80)
    with pytest.raises(pt.EgressRefused, match="metadata name"):
        pt.Pinner(lambda h, ip: None, resolver=lambda h, p: ["8.8.8.8"]).addresses("metadata.google.internal", 80)
    # Loopback stays the validator's call (local LLM servers with allow_private).
    assert pt.Pinner(validator, resolver=lambda h, p: ["127.0.0.1"]).addresses("ollama.local.test", 11434)
    with pytest.raises(pt.EgressRefused, match="loopback"):
        pt.Pinner(pt.public_only(), resolver=lambda h, p: ["127.0.0.1"]).addresses("x.example.com", 80)
    # Azure wireserver used to pass as "public".
    with pytest.raises(pt.EgressRefused):
        pt.Pinner(pt.public_only(), resolver=lambda h, p: ["168.63.129.16"]).addresses("x.example.com", 80)
    assert not pt.is_public(ipaddress.ip_address("100.64.0.1"))


def test_target_gate_uses_the_shared_metadata_list():
    from app.services import never_list as platform_never
    from app.services.agent import target_gate

    assert "192.0.0.192" in target_gate.METADATA_ADDRESSES
    assert target_gate.METADATA_NAMES == platform_never.METADATA_NAMES
