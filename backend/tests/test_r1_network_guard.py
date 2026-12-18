"""r1: the suite's network guard (conftest.py) catches stray traffic.

Each check drops the violations it caused itself, so the guard does not fail
this test for doing what it is testing."""

import os
import shutil
import socket
import subprocess
import sys

import httpx
import pytest

# conftest.py publishes its state here (its module name differs with how
# pytest was invoked, and importing it again would make a second copy).
_g = socket._r1_net_guard


class guard:  # noqa: N801 - a namespace mirroring the conftest names used below
    _net_violations = _g.violations
    _net_lock = _g.lock
    _net_state = _g.state


@pytest.fixture()
def caught():
    with guard._net_lock:
        start = len(guard._net_violations)
    found = []
    yield found
    with guard._net_lock:
        found.extend(guard._net_violations[start:])
        del guard._net_violations[start:]


def _kinds(found):
    return [kind for _test, kind, _detail in found]


def test_in_process_tcp_connect_off_loopback_is_refused(caught):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(OSError, match="test network guard"):
            sock.connect(("192.0.2.10", 443))
    finally:
        sock.close()
    with guard._net_lock:
        found = guard._net_violations[-1:]
    assert _kinds(found) == ["connect"]


def test_loopback_and_udp_connect_are_allowed(caught):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.create_connection(server.getsockname(), timeout=2)
    client.close()
    server.close()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.connect(("192.0.2.1", 9))  # route selection only; nothing is sent
    udp.close()
    with guard._net_lock:
        assert not any(k == "connect" for _t, k, _d in guard._net_violations
                       if _t and _t.endswith("test_loopback_and_udp_connect_are_allowed"))


def test_env_proxy_clients_land_on_the_refusing_proxy(caught):
    assert os.environ["HTTPS_PROXY"].startswith("http://127.0.0.1:")
    with httpx.Client(timeout=5) as client:  # trust_env: the environment proxy
        with pytest.raises(httpx.HTTPError):
            client.get("https://app.example.com/")
    with guard._net_lock:
        lines = [d for _t, k, d in guard._net_violations if k == "proxy"]
    assert any("CONNECT app.example.com:443" in line for line in lines)


@pytest.mark.skipif(not shutil.which("curl"), reason="curl not installed")
def test_subprocess_through_the_env_proxy_is_caught(caught):
    subprocess.run(["curl", "-s", "-m", "5", "https://app.example.com/"],
                   capture_output=True, check=False)
    with guard._net_lock:
        lines = [d for _t, k, d in guard._net_violations if k == "proxy"]
    assert any("app.example.com:443" in line for line in lines)


def test_a_subprocess_python_client_is_caught(caught):
    code = ("import urllib.request\n"
            "try:\n urllib.request.urlopen('https://app.example.com/', timeout=5)\n"
            "except Exception:\n pass\n")
    subprocess.run([sys.executable, "-c", code], capture_output=True, check=False, timeout=30)
    with guard._net_lock:
        lines = [d for _t, k, d in guard._net_violations if k == "proxy"]
    assert any("app.example.com:443" in line for line in lines)


@pytest.mark.allow_network
def test_allow_network_marker_lifts_the_socket_guard():
    assert guard._net_state["allowed"] is True


# -- s4: name lookups ---------------------------------------------------------------


def test_lookup_of_a_non_loopback_name_is_refused_and_recorded(caught):
    for call in (lambda: socket.getaddrinfo("app.example.com", 443),
                 lambda: socket.gethostbyname("app.example.com"),
                 lambda: socket.gethostbyname_ex("app.example.com"),
                 lambda: socket.gethostbyaddr("192.0.2.10")):
        with pytest.raises(socket.gaierror, match="test network guard"):
            call()
    with guard._net_lock:
        found = list(guard._net_violations)
    kinds = [k for _t, k, _d in found[-4:]]
    assert kinds == ["dns", "dns", "dns", "dns-reverse"]
    assert "app.example.com" in found[-4][2]


def test_async_lookups_go_through_the_guard(caught):
    import asyncio

    async def resolve():
        return await asyncio.get_running_loop().getaddrinfo("app.example.com", 80)

    with pytest.raises(socket.gaierror):
        asyncio.run(resolve())
    with guard._net_lock:
        assert guard._net_violations[-1][1] == "dns"


def test_loopback_names_and_literal_addresses_resolve(caught):
    assert socket.getaddrinfo("localhost", 80)
    assert socket.getaddrinfo("127.0.0.1", 80)
    assert socket.getaddrinfo("192.0.2.10", 80, flags=socket.AI_NUMERICHOST)
    assert socket.getaddrinfo(None, 0, flags=socket.AI_PASSIVE)
    assert socket.gethostbyname("localhost").startswith("127.")
    assert socket.getaddrinfo(socket.gethostname(), 0)
    with guard._net_lock:
        mine = [k for t, k, _d in guard._net_violations
                if t and t.endswith("test_loopback_names_and_literal_addresses_resolve")]
    assert mine == []

