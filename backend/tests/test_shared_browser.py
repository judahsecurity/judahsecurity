"""The scoped browser tools share one Chromium and never leak contexts."""

import asyncio
import sys
import types

import pytest

from app.services.agent.scoped_assessment import browser_runtime


class FakeContext:
    def __init__(self):
        self.closed = False

    async def close(self):
        self.closed = True


class FakeBrowser:
    def __init__(self):
        self.connected = True
        self.contexts = []

    def is_connected(self):
        return self.connected

    async def new_context(self, **kwargs):
        context = FakeContext()
        self.contexts.append(context)
        return context

    async def close(self):
        self.connected = False


@pytest.fixture
def fake_playwright(monkeypatch):
    launches = []

    class Chromium:
        async def launch(self, **options):
            launches.append(options)
            return FakeBrowser()

    class Driver:
        chromium = Chromium()

        async def stop(self):
            pass

    class Starter:
        async def start(self):
            return Driver()

    module = types.ModuleType("playwright.async_api")
    module.async_playwright = lambda: Starter()
    monkeypatch.setitem(sys.modules, "playwright.async_api", module)
    return launches


@pytest.mark.asyncio
async def test_browser_is_reused_and_contexts_are_closed(fake_playwright):
    try:
        async with browser_runtime.shared_browser({"headless": True}) as first:
            leaked = await first.new_context()
        async with browser_runtime.shared_browser({"headless": True}) as second:
            await second.new_context()
        assert len(fake_playwright) == 1
        assert leaked.closed
        assert first._browser is second._browser
    finally:
        await browser_runtime.close_shared_browsers()


@pytest.mark.asyncio
async def test_disconnected_browser_is_relaunched(fake_playwright):
    try:
        async with browser_runtime.shared_browser({"headless": True}) as first:
            first._browser.connected = False
        async with browser_runtime.shared_browser({"headless": True}):
            pass
        assert len(fake_playwright) == 2
    finally:
        await browser_runtime.close_shared_browsers()


@pytest.mark.asyncio
async def test_concurrent_operations_are_capped(fake_playwright, monkeypatch):
    monkeypatch.setenv("AEGIS_BROWSER_MAX_CONCURRENCY", "2")
    await browser_runtime.close_shared_browsers()
    active = peak = 0

    async def operation():
        nonlocal active, peak
        async with browser_runtime.shared_browser({"headless": True}):
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.01)
            active -= 1

    try:
        await asyncio.gather(*(operation() for _ in range(6)))
        assert peak == 2
        assert len(fake_playwright) == 1
    finally:
        await browser_runtime.close_shared_browsers()
