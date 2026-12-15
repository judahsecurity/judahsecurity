"""Connect-time DNS checks and per-redirect-hop scope checks (egress_guard)."""

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from app.services.agent import egress_guard as EG


class Mgr:
    def __init__(self, *hosts):
        self._assessment_scope = set(hosts)
        self._fallback_target = ""


@pytest.fixture(autouse=True)
def _guard_on(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_DNS_GUARD", "david")
    monkeypatch.setattr(settings, "AGENT_DNS_GUARD_PRIVATE_HOSTS", "")


def test_address_policy(monkeypatch):
    assert EG.address_refusal("app.shop.test", ["93.184.216.34"], set()) == ""
    assert "non-public" in EG.address_refusal("app.shop.test", ["10.0.0.5"], set())
    assert "non-public" in EG.address_refusal("app.shop.test", ["93.184.216.34", "127.0.0.1"], set())
    assert EG.address_refusal("app.shop.test", ["10.0.0.5"], {"10.0.0.5"}) == ""
    assert "did not resolve" in EG.address_refusal("app.shop.test", [], set())
    assert "metadata" in EG.address_refusal("app.shop.test", ["169.254.169.254"], {"169.254.169.254"})
    assert "metadata" in EG.address_refusal("x.test", ["::ffff:169.254.169.254"], set())
    # IP literals were already scope-checked exactly; metadata stays refused.
    assert EG.address_refusal("127.0.0.1", ["127.0.0.1"], set()) == ""
    assert "metadata" in EG.address_refusal("169.254.169.254", ["169.254.169.254"], set())
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_DNS_GUARD_PRIVATE_HOSTS", "intranet.corp.test")
    assert EG.address_refusal("intranet.corp.test", ["10.1.2.3"], set()) == ""
    assert "metadata" in EG.address_refusal("intranet.corp.test", ["169.254.169.254"], set())


def test_activation_modes(monkeypatch):
    from app.core.config import settings

    assert not EG.is_active()
    token = EG.activate(Mgr("a.test"))
    try:
        assert EG.is_active()
        monkeypatch.setattr(settings, "AGENT_DNS_GUARD", "off")
        assert not EG.is_active()
    finally:
        EG.deactivate(token)
    monkeypatch.setattr(settings, "AGENT_DNS_GUARD", "all")
    assert EG.is_active()
    assert EG.client_kwargs(None)  # active everywhere
    monkeypatch.setattr(settings, "AGENT_DNS_GUARD", "david")
    assert EG.client_kwargs(Mgr("a.test")) == {}  # inactive: callers unchanged


@pytest.mark.asyncio
async def test_guarded_backend_pins_the_checked_address(monkeypatch):
    calls = []

    class Inner:
        async def connect_tcp(self, host, port, **kw):
            calls.append(host)
            return "stream"

        async def sleep(self, s):
            pass

    answers = {"app.shop.test": ["93.184.216.34"], "rebind.shop.test": ["169.254.169.254"]}

    async def fake_resolve(host, port):
        return answers.get(host, [])

    monkeypatch.setattr(EG, "resolve", fake_resolve)
    backend = EG.GuardedBackend(Inner())
    assert await backend.connect_tcp("rebind.shop.test", 80) == "stream"   # inactive: untouched
    token = EG.activate(Mgr("app.shop.test", "rebind.shop.test"))
    try:
        assert await backend.connect_tcp("app.shop.test", 443) == "stream"
        assert calls[-1] == "93.184.216.34"
        with pytest.raises(EG.EgressBlocked, match="metadata"):
            await backend.connect_tcp("rebind.shop.test", 80)
        with pytest.raises(EG.EgressBlocked):
            await backend.connect_unix_socket("/var/run/docker.sock")
    finally:
        EG.deactivate(token)


class _Bounce(BaseHTTPRequestHandler):
    hits: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        port = self.server.server_address[1]
        _Bounce.hits.append((self.headers.get("Host"), self.path))
        targets = {"/a": "/b", "/b": f"http://localhost:{port}/secret", "/out": f"http://localhost:{port}/secret"}
        if self.path in targets:
            self.send_response(302)
            self.send_header("Location", targets[self.path])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = f"page {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def bounce():
    _Bounce.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Bounce)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.mark.asyncio
async def test_redirect_hops_are_scope_checked_in_httpx_clients(bounce):
    mgr = Mgr("127.0.0.1")
    token = EG.activate(mgr)
    try:
        async with httpx.AsyncClient(follow_redirects=True, **EG.client_kwargs(mgr, verify=False)) as c:
            ok = await c.get(f"http://127.0.0.1:{bounce}/page")
            assert ok.text == "page /page"
            with pytest.raises(EG.EgressBlocked, match="Out-of-scope"):
                await c.get(f"http://127.0.0.1:{bounce}/a")   # in scope -> in scope -> localhost
        assert ("127.0.0.1:%d" % bounce, "/b") in _Bounce.hits
        assert not any(h[1] == "/secret" for h in _Bounce.hits)
    finally:
        EG.deactivate(token)


@pytest.mark.asyncio
async def test_forward_proxy_checks_every_connection(bounce, monkeypatch):
    async def fake_resolve(host, port):
        return {"lab.shop.test": ["127.0.0.1"], "meta.shop.test": ["169.254.169.254"]}.get(host, [host])

    monkeypatch.setattr(EG, "resolve", fake_resolve)
    scope = {"127.0.0.1", "lab.shop.test", "meta.shop.test"}
    proxy = EG.ScopedForwardProxy(EG.scope_host_check(lambda: sorted(scope)),
                                  allowed_ips=lambda: {"127.0.0.1"})
    port = await proxy.start()
    try:
        async with httpx.AsyncClient(proxies=f"http://127.0.0.1:{port}", trust_env=False) as c:
            r = await c.get(f"http://127.0.0.1:{bounce}/page")
            assert r.status_code == 200 and r.text == "page /page"
            # A scoped name pinned to the checked address (it is not in real DNS).
            r = await c.get(f"http://lab.shop.test:{bounce}/page")
            assert r.status_code == 200
            assert (await c.get(f"http://localhost:{bounce}/secret")).status_code == 403
            assert (await c.get(f"http://meta.shop.test:{bounce}/x")).status_code == 403
        assert any("metadata" in x for x in proxy.refused)
        assert any("localhost is not in scope" in x for x in proxy.refused)
        assert not any(h[1] == "/secret" for h in _Bounce.hits)
    finally:
        await proxy.close()
