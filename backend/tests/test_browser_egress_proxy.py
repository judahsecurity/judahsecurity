"""execute_browser uses the run's forward proxy only for origin-scoped sessions."""

import asyncio
import sys
import types

import pytest

from app.services import browser_automation_service as bas


class _Stop(Exception):
    pass


def _fake_playwright(monkeypatch, launches):
    class Chromium:
        async def launch(self, **kwargs):
            launches.append(kwargs)
            raise _Stop()

    class PW:
        chromium = Chromium()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

    module = types.ModuleType("playwright.async_api")
    module.async_playwright = lambda: PW()
    monkeypatch.setitem(sys.modules, "playwright.async_api", module)
    monkeypatch.setattr(bas, "_check_playwright", lambda: True)


@pytest.mark.parametrize("scoped, proxied", [(True, True), (False, False)])
def test_scoped_sessions_launch_through_the_run_proxy(monkeypatch, scoped, proxied):
    from app.services.agent import egress_forward_proxy

    launches = []
    _fake_playwright(monkeypatch, launches)
    option = {"server": "http://127.0.0.1:9", "username": "u", "password": "p"}
    monkeypatch.setattr(egress_forward_proxy, "browser_proxy_for_current_run", lambda: option)
    spec = {"actions": [{"action": "navigate", "url": "https://app.test/"}]}
    if scoped:
        spec["allowed_origin"] = "https://app.test"
    with pytest.raises(_Stop):
        asyncio.run(bas.execute_browser_actions(spec))
    assert ("proxy" in launches[0]) is proxied
    if proxied:
        assert launches[0]["proxy"] == option
