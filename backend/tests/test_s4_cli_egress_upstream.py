"""s4: the CLI egress pinning proxy chained to an upstream (corporate) proxy.

The pinning proxy keeps every check it makes without an upstream (scope,
never-list, one lookup, every address judged) and then reaches the checked
address with ``CONNECT <ip>:<port>`` through the upstream. A local fake
upstream records what it was asked for. With ``CLI_EGRESS_UPSTREAM_RESOLVE``
the proxy sends the name instead and the upstream resolves it.
"""

import base64
import datetime
import shutil
import socket
import ssl
import threading

import pytest

from app.core.config import settings
from app.services import cli_egress
from app.services.cli_egress_proxy import PinningProxy, Upstream, upstream_from_settings
from tests.test_r2_cli_egress_proxy import (CHECKED, IN_SCOPE, _curl, _policy, _Resolver,
                                            _Server)

needs_curl = pytest.mark.skipif(shutil.which("curl") is None, reason="curl is needed")


class FakeUpstream:
    """A CONNECT-only HTTP proxy on 127.0.0.1. Names are resolved through
    ``names`` (an upstream may answer differently from the backend)."""

    def __init__(self, *, names=None, refuse=False, credential=None):
        self.requests = []
        self.auth = []
        self.names = dict(names or {})
        self.refuse = refuse
        self.credential = credential
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    @property
    def url(self):
        from urllib.parse import quote

        cred = ""
        if self.credential:
            user, _, password = self.credential.partition(":")
            cred = f"{quote(user, safe='')}:{quote(password, safe='')}@"
        return f"http://{cred}127.0.0.1:{self.port}"

    def _serve(self):
        while not self._stop:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client):
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = client.recv(1)
                if not chunk:
                    return
                head += chunk
            lines = head.decode("latin-1").split("\r\n")
            self.requests.append(lines[0])
            auth = [ln.split(":", 1)[1].strip() for ln in lines[1:]
                    if ln.lower().startswith("proxy-authorization:")]
            self.auth.append(auth[0] if auth else None)
            if self.credential:
                want = "Basic " + base64.b64encode(self.credential.encode()).decode()
                if auth != [want]:
                    client.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    return
            if self.refuse:
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            method, authority, _v = lines[0].split(" ")
            assert method == "CONNECT"
            host, _, port = authority.rpartition(":")
            host = host.strip("[]")
            target = socket.create_connection((self.names.get(host, host), int(port)), timeout=5)
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            _pipe(client, target)
        except Exception:
            pass
        finally:
            client.close()

    def close(self):
        self._stop = True
        self.sock.close()


def _pipe(a, b):
    def one(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    t = threading.Thread(target=one, args=(b, a), daemon=True)
    t.start()
    one(a, b)
    t.join(timeout=5)
    b.close()


@pytest.fixture
def servers():
    internal = _Server("127.0.0.1")
    evil = _Server("127.0.0.3")
    good = _Server(CHECKED, routes={
        "/to-metadata": "http://169.254.169.254/latest/meta-data/",
        "/to-loopback": f"http://127.0.0.1:{internal.port}/secret",
        "/to-loopback-name": f"http://localhost:{internal.port}/secret",
        "/to-outside": f"http://outside.example.net:{internal.port}/x",
    })
    yield {"good": good, "evil": evil, "internal": internal}
    for s in (good, evil, internal):
        s.close()


def _proxy(upstream=None, **kw):
    resolver = _Resolver()
    p = PinningProxy(_policy(resolver), max_connections=8, idle_timeout=5, lifetime=60,
                     upstream=upstream, **kw).start()
    p.test_resolver = resolver
    return p


# ---------------------------------------------------------------------------
# address mode (default): CONNECT <checked ip>:<port>
# ---------------------------------------------------------------------------

@needs_curl
def test_forward_request_goes_through_the_upstream_to_the_checked_address(servers):
    up = FakeUpstream()
    p = _proxy(Upstream.parse(up.url))
    try:
        good = servers["good"]
        rc, body, code = _curl("-x", p.http_url(), f"http://{IN_SCOPE}:{good.port}/")
        assert (rc, code, body) == (0, "200", f"served-by-{CHECKED}")
        assert up.requests == [f"CONNECT {CHECKED}:{good.port} HTTP/1.1"]
        assert good.hits[-1] == ("/", f"{IN_SCOPE}:{good.port}")  # Host keeps the name
        assert p.connections[-1] == (IN_SCOPE, good.port, CHECKED)
    finally:
        p.close()
        up.close()


@needs_curl
def test_connect_and_socks_through_the_upstream(servers):
    up = FakeUpstream()
    p = _proxy(Upstream.parse(up.url))
    try:
        good = servers["good"]
        rc, body, code = _curl("-p", "-x", p.http_url(), f"http://{IN_SCOPE}:{good.port}/t")
        assert (rc, code) == (0, "200") and body.endswith(CHECKED)
        rc, body, code = _curl("-x", p.socks_url(), f"http://{IN_SCOPE}:{good.port}/s")
        assert (rc, code) == (0, "200") and body.endswith(CHECKED)
        assert up.requests == [f"CONNECT {CHECKED}:{good.port} HTTP/1.1"] * 2
        # still one lookup for the whole job
        assert p.test_resolver.calls.count(IN_SCOPE) == 1
    finally:
        p.close()
        up.close()


@needs_curl
def test_refused_destinations_never_reach_the_upstream(servers):
    up = FakeUpstream()
    p = _proxy(Upstream.parse(up.url))
    try:
        good, internal = servers["good"], servers["internal"]
        for path in ("/to-metadata", "/to-loopback", "/to-loopback-name", "/to-outside"):
            _rc, _b, code = _curl("-L", "-x", p.http_url(), f"http://{IN_SCOPE}:{good.port}{path}")
            assert code == "403", path
        assert internal.hits == []
        assert all(r.startswith(f"CONNECT {CHECKED}:") for r in up.requests)
    finally:
        p.close()
        up.close()


@needs_curl
def test_upstream_credentials_are_sent(servers):
    up = FakeUpstream(credential="corp:s3cr@t")
    p = _proxy(Upstream.parse(up.url))
    try:
        good = servers["good"]
        rc, _b, code = _curl("-x", p.http_url(), f"http://{IN_SCOPE}:{good.port}/")
        assert (rc, code) == (0, "200")
        assert up.auth == ["Basic " + base64.b64encode(b"corp:s3cr@t").decode()]
    finally:
        p.close()
        up.close()


@needs_curl
def test_an_upstream_refusal_is_a_bad_gateway(servers):
    up = FakeUpstream(refuse=True)
    p = _proxy(Upstream.parse(up.url))
    try:
        good = servers["good"]
        _rc, _b, code = _curl("-x", p.http_url(), f"http://{IN_SCOPE}:{good.port}/")
        assert code == "502" and good.hits == []
    finally:
        p.close()
        up.close()


def _tls_server(address):
    """A TLS server on ``address`` recording the SNI each client sent."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, IN_SCOPE)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    import tempfile

    folder = tempfile.mkdtemp()
    cert_path, key_path = f"{folder}/c.pem", f"{folder}/k.pem"
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    snis = []
    ctx.sni_callback = lambda sslsock, server_name, _ctx: snis.append(server_name)
    sock = socket.socket()
    sock.bind((address, 0))
    sock.listen(4)

    def serve():
        while True:
            try:
                raw, _ = sock.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(raw, server_side=True) as tls:
                    tls.recv(65536)
                    body = b"tls-ok"
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                                % len(body) + body)
            except (OSError, ssl.SSLError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    return sock, snis, cert_path


@needs_curl
def test_tls_through_the_upstream_keeps_the_name_for_sni(servers):
    sock, snis, cert_path = _tls_server(CHECKED)
    port = sock.getsockname()[1]
    up = FakeUpstream()
    p = _proxy(Upstream.parse(up.url))
    try:
        rc, body, code = _curl("--cacert", cert_path, "-x", p.http_url(),
                               f"https://{IN_SCOPE}:{port}/")
        assert (rc, code, body) == (0, "200", "tls-ok")
        assert snis == [IN_SCOPE]  # the certificate was verified for the name
        assert up.requests == [f"CONNECT {CHECKED}:{port} HTTP/1.1"]
    finally:
        p.close()
        up.close()
        sock.close()


# ---------------------------------------------------------------------------
# name mode (CLI_EGRESS_UPSTREAM_RESOLVE): weaker, explicit
# ---------------------------------------------------------------------------

@needs_curl
def test_resolve_mode_sends_the_name_and_still_checks_the_scope(servers):
    good = servers["good"]
    up = FakeUpstream(names={IN_SCOPE: CHECKED})
    p = _proxy(Upstream.parse(up.url, resolve=True))
    try:
        rc, body, code = _curl("-x", p.http_url(), f"http://{IN_SCOPE}:{good.port}/")
        assert (rc, code) == (0, "200") and body.endswith(CHECKED)
        assert up.requests == [f"CONNECT {IN_SCOPE}:{good.port} HTTP/1.1"]
        assert p.test_resolver.calls == []  # the backend did not resolve
        for url in (f"http://outside.example.net:{good.port}/",
                    f"http://localhost:{good.port}/",
                    "http://metadata.google.internal/"):
            _rc, _b, code = _curl("-x", p.http_url(), url)
            assert code == "403", url
        assert len(up.requests) == 1
        # a bare address is still judged by the address policy
        _rc, _b, code = _curl("-x", p.http_url(), f"http://127.0.0.3:{good.port}/")
        assert code == "403" and len(up.requests) == 1
    finally:
        p.close()
        up.close()


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------

def test_unusable_upstream_refuses_every_connection(servers):
    p = _proxy(None, upstream_error="the upstream proxy must be an http:// proxy URL")
    try:
        with pytest.raises(Exception) as exc:
            p._connect(IN_SCOPE, servers["good"].port)
        assert "upstream proxy unusable" in str(exc.value)
        assert servers["good"].hits == []
    finally:
        p.close()


def test_upstream_settings(monkeypatch):
    monkeypatch.setattr(settings, "CLI_EGRESS_UPSTREAM_RESOLVE", False)
    monkeypatch.setattr(settings, "CLI_EGRESS_UPSTREAM_PROXY", "")
    assert upstream_from_settings() is None
    monkeypatch.setattr(settings, "CLI_EGRESS_UPSTREAM_PROXY", "http://u:p@proxy.corp:3128")
    up = upstream_from_settings()
    assert (up.host, up.port, up.resolve) == ("proxy.corp", 3128, False)
    assert up.authorization == "Basic " + base64.b64encode(b"u:p").decode()
    monkeypatch.setattr(settings, "CLI_EGRESS_UPSTREAM_PROXY", "env")
    monkeypatch.setenv("HTTPS_PROXY", "http://envproxy.corp:8080")
    assert upstream_from_settings().host == "envproxy.corp"
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ValueError):
        upstream_from_settings()
    monkeypatch.setattr(settings, "CLI_EGRESS_UPSTREAM_PROXY", "assessment")
    monkeypatch.setenv("AEGIS_ASSESSMENT_PROXY_URL", "http://caido.local:8080")
    assert upstream_from_settings().label == "caido.local:8080"
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL")
    with pytest.raises(ValueError):
        upstream_from_settings()
    for bad in ("https://proxy.corp:3128", "socks5://proxy.corp:1080", "http://proxy.corp/x",
                "http://proxy corp:1"):
        monkeypatch.setattr(settings, "CLI_EGRESS_UPSTREAM_PROXY", bad)
        with pytest.raises(ValueError):
            upstream_from_settings()
    monkeypatch.setattr(settings, "CLI_EGRESS_UPSTREAM_PROXY", "http://proxy.corp:3128")
    monkeypatch.setattr(settings, "CLI_EGRESS_UPSTREAM_RESOLVE", True)
    assert upstream_from_settings().resolve is True


def test_job_proxy_takes_the_upstream_setting_and_fails_closed_on_a_bad_one(monkeypatch):
    resolver = _Resolver()
    monkeypatch.setattr(settings, "CLI_EGRESS_UPSTREAM_RESOLVE", False)
    monkeypatch.setattr(settings, "CLI_EGRESS_UPSTREAM_PROXY", "http://proxy.corp:3128")
    job = cli_egress.EgressJob(policy=_policy(resolver), label="t")
    try:
        assert job.proxy().upstream.label == "proxy.corp:3128"
    finally:
        job.close()
    monkeypatch.setattr(settings, "CLI_EGRESS_UPSTREAM_PROXY", "ftp://nope")
    job = cli_egress.EgressJob(policy=_policy(resolver), label="t")
    try:
        proxy = job.proxy()
        assert proxy.upstream is None and "http://" in proxy.upstream_error
    finally:
        job.close()


# ---------------------------------------------------------------------------
# item 5 (same bug class): relays must work with descriptors above 1024
# ---------------------------------------------------------------------------

@pytest.fixture
def high_fds():
    import os
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 1300:
        if hard != resource.RLIM_INFINITY and hard < 1300:
            pytest.skip("RLIMIT_NOFILE too low")
        resource.setrlimit(resource.RLIMIT_NOFILE, (1300, hard))
    held = []
    while not held or held[-1] < 1030:
        held.append(os.open(os.devnull, os.O_RDONLY))
    yield
    for fd in held:
        os.close(fd)
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


@needs_curl
def test_relay_works_with_descriptors_above_the_select_limit(servers, high_fds):
    p = _proxy()
    try:
        good = servers["good"]
        rc, body, code = _curl("-p", "-x", p.http_url(), f"http://{IN_SCOPE}:{good.port}/hi")
        assert (rc, code) == (0, "200") and body.endswith(CHECKED)
    finally:
        p.close()


def test_probe_sandbox_relays_poll_descriptors_above_the_select_limit(high_fds):
    """Every relay loop of the probe sandbox and the CLI egress proxy uses the
    poll-based helper; it sees data on a descriptor select() cannot watch."""
    import importlib.util
    from pathlib import Path

    from app.services import cli_egress_proxy

    sandbox = Path(__file__).resolve().parents[1] / "probe_sandbox"
    helpers = [cli_egress_proxy._poll_ready]
    for name in ("pty_shell", "runner", "adb_proto", "egress"):
        spec = importlib.util.spec_from_file_location(f"s4_{name}", sandbox / f"{name}.py")
        source = (sandbox / f"{name}.py").read_text()
        assert "select.select(" not in source, name
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except Exception:  # some sandbox modules need their container; read the source only
            continue
        helpers.append(module._poll_ready)
    a, b = socket.socketpair()
    try:
        assert a.fileno() >= 1024
        b.sendall(b"x")
        for helper in helpers:
            ready, errored = helper([a], 2.0)
            assert ready == [a] and errored == []
            ready, _ = helper([a], 2.0, writable=True)
            assert ready == [a]
        a.recv(1)
        for helper in helpers:
            assert helper([a], 0.05) == ([], [])
        b.close()
        for helper in helpers:
            assert helper([a], 2.0)[0] == [a]  # hang-up reads as readable (recv -> b"")
    finally:
        a.close()
