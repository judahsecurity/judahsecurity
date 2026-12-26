"""In-process clients never follow a redirect off the session scope."""

import asyncio

import httpx
import pytest

from app.services.agent import assessment_proxy as ap


def _client(hosts_seen):
    def handler(request):
        hosts_seen.append(request.url.host)
        if request.url.path == "/off":
            return httpx.Response(302, headers={"location": "https://evil.example/steal"})
        if request.url.path == "/in":
            return httpx.Response(302, headers={"location": "/landing"})
        if request.url.path == "/sso":
            return httpx.Response(302, headers={"location": "https://login.shop.test/"})
        return httpx.Response(200, text="ok")

    hooks = ap.assessment_httpx_options(governed=False)["event_hooks"]
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True,
                             event_hooks=hooks)


def _get(url, hosts_seen):
    async def go():
        async with _client(hosts_seen) as client:
            return await client.get(url)
    return asyncio.run(go())


def test_off_scope_redirect_is_not_followed(monkeypatch):
    monkeypatch.setattr(ap, "_session_scope_hosts", lambda: {"shop.test", "*.shop.test"})
    seen = []
    with pytest.raises(ap.RedirectOutOfScope, match="evil.example"):
        _get("https://shop.test/off", seen)
    assert seen == ["shop.test"]                     # nothing was sent to evil.example
    seen.clear()
    assert _get("https://shop.test/in", seen).status_code == 200
    assert _get("https://shop.test/sso", seen).status_code == 200   # wildcard scope
    assert "login.shop.test" in seen


def test_no_scope_registered_changes_nothing(monkeypatch):
    monkeypatch.setattr(ap, "_session_scope_hosts", lambda: set())
    seen = []
    assert _get("https://shop.test/off", seen).status_code == 200
    assert seen == ["shop.test", "evil.example"]
