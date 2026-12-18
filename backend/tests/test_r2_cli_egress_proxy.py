"""r2: the local pinning proxy for backend-launched CLIs, driven by real curl.

A fake target name resolves (through the proxy's resolver) to 127.0.0.2,
where the "in-scope" server listens. The policy treats exactly that address
as covered by the scope. 127.0.0.1 and 127.0.0.3 play internal services a
redirect or a DNS rebinding would like to reach.
"""

import http.server
import os
import shutil
import socket
import subprocess
import threading
import time

import pytest

from app.services import cli_egress
from app.services.cli_egress_proxy import EgressPolicy, PinningProxy, scope_policy
from app.core.subprocess_env import scanner_env

pytestmark = pytest.mark.skipif(shutil.which("curl") is None, reason="curl is needed")

IN_SCOPE = "app.example.test"
CHECKED = "127.0.0.2"


class _Server:
    def __init__(self, address, routes=None):
        self.hits = []
        outer = self
        routes = routes or {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                outer.hits.append((self.path, self.headers.get("Host")))
                target = routes.get(self.path)
                if target:
                    self.send_response(302)
                    self.send_header("Location", target)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = f"served-by-{address}".encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        try:
            self.httpd = http.server.ThreadingHTTPServer((address, 0), Handler)
        except OSError:
            pytest.skip(f"cannot bind {address}")
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def servers():
    internal = _Server("127.0.0.1")
    evil = _Server("127.0.0.3")
    good = _Server(CHECKED, routes={
        "/to-metadata": "http://169.254.169.254/latest/meta-data/",
        "/to-loopback": f"http://127.0.0.1:{internal.port}/secret",
        "/to-loopback-name": f"http://localhost:{internal.port}/secret",
        "/to-rebound": f"http://rebind.example.test:{internal.port}/secret",
    })
    yield {"good": good, "evil": evil, "internal": internal}
    for s in (good, evil, internal):
        s.close()


class _Resolver:
    """First answer for app.example.test is the checked address; any later
    lookup would answer the evil address (rebinding)."""

    def __init__(self):
        self.calls = []

    def __call__(self, host, port):
        self.calls.append(host)
        if host == IN_SCOPE:
            return [CHECKED] if self.calls.count(host) == 1 else ["127.0.0.3"]
        if host == "rebind.example.test":
            return ["127.0.0.1"]
        raise OSError("NXDOMAIN")


def _policy(resolver):
    allowed = {IN_SCOPE, "rebind.example.test", CHECKED}

    def refusal(host):
        return None if host in allowed else "outside the test scope"

    def validator(host, ip):
        return None if str(ip) == CHECKED else f"{ip} is not covered by the scope"

    return EgressPolicy(refusal=refusal, validator=validator, resolver=resolver)


@pytest.fixture
def proxy():
    resolver = _Resolver()
    p = PinningProxy(_policy(resolver), max_connections=8, idle_timeout=5, lifetime=60).start()
    p.test_resolver = resolver
    yield p
    p.close()


def _curl(*args, env=None, timeout=20):
    base = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp"}
    if env:
        base.update(env)
    out = subprocess.run(["curl", "-sS", "--max-time", "10", "-w", "\n%{http_code}", *args],
                         capture_output=True, text=True, timeout=timeout, env=base)
    body, _, code = out.stdout.rpartition("\n")
    return out.returncode, body, code


def test_in_scope_name_goes_to_the_checked_address(proxy, servers):
    good = servers["good"]
    rc, body, code = _curl("-x", proxy.http_url(), f"http://{IN_SCOPE}:{good.port}/")
    assert (rc, code, body) == (0, "200", f"served-by-{CHECKED}")
    assert proxy.connections[-1] == (IN_SCOPE, good.port, CHECKED)
    assert good.hits[-1] == ("/", f"{IN_SCOPE}:{good.port}")


def test_connect_tunnel_and_socks5_reach_the_same_checked_address(proxy, servers):
    good = servers["good"]
    rc, body, code = _curl("-p", "-x", proxy.http_url(), f"http://{IN_SCOPE}:{good.port}/t")
    assert (rc, code) == (0, "200") and body.endswith(CHECKED)
    rc, body, code = _curl("-x", proxy.socks_url(), f"http://{IN_SCOPE}:{good.port}/s")
    assert (rc, code) == (0, "200") and body.endswith(CHECKED)
    assert [h[0] for h in good.hits] == ["/t", "/s"]


def test_credentials_are_required(proxy, servers):
    url = f"http://{IN_SCOPE}:{servers['good'].port}/"
    _rc, _body, code = _curl("-x", f"http://127.0.0.1:{proxy.port}", url)
    assert code == "407"
    _rc, _body, code = _curl("-x", f"http://cli:wrong@127.0.0.1:{proxy.port}", url)
    assert code == "407"
    rc, _body, _code = _curl("-x", f"socks5h://cli:wrong@127.0.0.1:{proxy.port}", url)
    assert rc != 0
    rc, _body, _code = _curl("-x", f"socks5h://127.0.0.1:{proxy.port}", url)
    assert rc != 0
    assert servers["good"].hits == []


def test_redirects_to_metadata_and_loopback_are_refused(proxy, servers):
    good, internal = servers["good"], servers["internal"]
    for path in ("/to-metadata", "/to-loopback", "/to-loopback-name", "/to-rebound"):
        _rc, _body, code = _curl("-L", "-x", proxy.http_url(), f"http://{IN_SCOPE}:{good.port}{path}")
        assert code == "403", path
    assert internal.hits == []
    refused = " ".join(r[0] for r in proxy.refusals)
    assert "169.254.169.254" in refused and "127.0.0.1" in refused and "localhost" in refused
    # in scope by name, but it resolves only to loopback: the address check refuses it
    assert any(r[0] == "rebind.example.test" and "127.0.0.1" in r[2] for r in proxy.refusals)


def test_dns_rebinding_after_the_check_has_no_effect(proxy, servers):
    good, evil = servers["good"], servers["evil"]
    for _ in range(3):
        rc, body, code = _curl("-x", proxy.http_url(), f"http://{IN_SCOPE}:{good.port}/")
        assert (rc, code) == (0, "200") and body.endswith(CHECKED)
    # the evil server listens on the same port number only by chance; it must
    # never be reached, and the name was looked up exactly once
    assert evil.hits == []
    assert proxy.test_resolver.calls.count(IN_SCOPE) == 1


def test_bare_addresses_need_scope_or_a_pin(proxy, servers):
    good, evil = servers["good"], servers["evil"]
    # socks5 (local resolution by curl) sends a bare address
    rc, _b, _c = _curl("-x", proxy.socks_url(remote_dns=False).replace("socks5://", "socks5://"),
                       f"http://127.0.0.3:{evil.port}/")
    assert rc != 0 and evil.hits == []
    rc, body, code = _curl("-x", proxy.http_url(), f"http://{CHECKED}:{good.port}/ip")
    assert (rc, code) == (0, "200")


def test_connections_are_bounded(servers):
    resolver = _Resolver()
    p = PinningProxy(_policy(resolver), max_connections=1, idle_timeout=5, lifetime=60).start()
    try:
        held = socket.create_connection(("127.0.0.1", p.port))
        held.sendall(b"CONNECT x:1 HTTP/1.1\r\n")  # incomplete head: keeps the slot
        time.sleep(0.3)
        second = socket.create_connection(("127.0.0.1", p.port))
        second.settimeout(3)
        assert second.recv(1) == b""  # closed at once: no slot
        second.close()
        held.close()
    finally:
        p.close()


def test_job_wires_env_and_closes_the_proxy(servers):
    good = servers["good"]
    resolver = _Resolver()
    with cli_egress.job(_policy(resolver), label="test") as egress:
        argv = ["curl", f"http://{IN_SCOPE}:{good.port}/env"]
        env = scanner_env(argv)
        port = egress.started.port
        assert env["http_proxy"].endswith(f"@127.0.0.1:{port}") and env["NO_PROXY"] == ""
        out = subprocess.run(["curl", "-sS", "--max-time", "10", argv[1]], env=env,
                             capture_output=True, text=True, timeout=20)
        assert out.stdout == f"served-by-{CHECKED}"
    assert egress.started is None
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=2)
    with pytest.raises(cli_egress.EgressRefused):
        egress.proxy()


def test_lifetime_closes_the_proxy():
    p = PinningProxy(_policy(_Resolver()), lifetime=1).start()
    time.sleep(1.6)
    assert p.closed


class _Scope:
    """OrgTargetScope stand-in: example.com and 10.0.0.0/8 are in scope."""

    def check(self, target):
        from app.services.target_scope import never_refusal, target_host

        host = target_host(target)
        never = never_refusal(host)
        if never:
            return False, never
        if host == "example.com" or host.endswith(".example.com"):
            return True, "in scope"
        if host.startswith("10."):
            return True, "netblock"
        return False, "not an asset"


def test_scope_policy_uses_the_org_scope_never_list_and_run_scope():
    policy = scope_policy(_Scope(), extra_hosts=["approved.example.net"],
                          run_hosts=["app.example.com"])
    assert policy.refusal("app.example.com") is None
    assert policy.refusal("api.example.com") is None  # same registrable domain as a run host
    assert "outside" in policy.refusal("evil.test")
    assert policy.refusal("approved.example.net") is None
    assert policy.refusal("169.254.169.254")
    assert policy.refusal("localhost")
    assert policy.refusal("10.1.2.3") is None
    import ipaddress

    assert policy.validator("app.example.com", ipaddress.ip_address("127.0.0.1"))
    assert policy.validator("app.example.com", ipaddress.ip_address("192.168.1.1"))
    assert policy.validator("app.example.com", ipaddress.ip_address("10.1.2.3")) is None
    assert policy.validator("app.example.com", ipaddress.ip_address("93.184.216.34")) is None
    empty_run = scope_policy(_Scope(), run_hosts=[])
    assert "no target scope" in empty_run.refusal("app.example.com")


def test_scope_policy_refuses_every_address_of_a_mixed_answer():
    from app.services.cli_egress_proxy import Refused

    policy = scope_policy(_Scope())
    policy.resolver = lambda host, port: ["93.184.216.34", "127.0.0.1"]
    p = PinningProxy(policy)
    with pytest.raises(Refused):
        p.admit("www.example.com", 443)
    policy.resolver = lambda host, port: ["93.184.216.34"]
    p2 = PinningProxy(policy)
    assert p2.admit("www.example.com", 443) == (["93.184.216.34"], "www.example.com")
    # the address it handed out is admitted as that name; another one is not
    assert p2.admit("93.184.216.34", 443)[1] == "www.example.com"
    with pytest.raises(Refused):
        p2.admit("93.184.216.35", 443)
