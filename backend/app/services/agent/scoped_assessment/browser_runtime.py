"""One Chromium launch configuration for the assessment worker and smoke check."""

from __future__ import annotations

import os

from app.services.agent.assessment_proxy import assessment_browser_proxy


# Chromium's own background services (component updates, Google account
# checks, safe-browsing and metrics pings) would otherwise leave through the
# assessment proxy alongside target traffic. Assessment browsers need none.
QUIET_CHROMIUM_ARGS = (
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-default-apps",
    "--disable-domain-reliability",
    "--disable-client-side-phishing-detection",
    "--disable-features=OptimizationHints,MediaRouter,Translate,AutofillServerCommunication",
    "--no-first-run",
    "--no-default-browser-check",
    "--metrics-recording-only",
)


def launch_options() -> dict:
    options = {
        "headless": True,
        "args": list(QUIET_CHROMIUM_ARGS),
        "chromium_sandbox": (
            os.getenv("AEGIS_BROWSER_ENABLE_SANDBOX", "0").lower() in ("1", "true", "yes")
            and os.getenv("AEGIS_BROWSER_DISABLE_SANDBOX", "0").lower() not in ("1", "true", "yes")
        ),
    }
    executable = os.getenv("AEGIS_CHROMIUM_PATH") or os.getenv("PROWL_CHROMIUM_PATH") or os.getenv("CHROME_BIN")
    if executable:
        options["executable_path"] = executable
    proxy = assessment_browser_proxy()
    if proxy:
        options["proxy"] = proxy
    return options


# ---------------------------------------------------------------------------
# Shared browser
# ---------------------------------------------------------------------------
#
# Starting Playwright and Chromium costs roughly 0.5-2 s and 100+ MB, and the
# browser tools used to do it on every call. Parallel specialists could then
# run a dozen Chromium processes at once. The pool below keeps one Playwright
# driver and one browser per event loop and launch configuration, and caps how
# many browser operations run at once. Each operation still gets fresh,
# isolated contexts: the yielded browser closes any context the caller left
# open, so a failed operation cannot leak cookies or pages into the next one.

import asyncio
import json
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator


def browser_concurrency() -> int:
    try:
        return max(1, int(os.getenv("AEGIS_BROWSER_MAX_CONCURRENCY", "3")))
    except ValueError:
        return 3


class _TrackedBrowser:
    """Browser handle for one operation; remembers the contexts it opened."""

    def __init__(self, browser: Any) -> None:
        self._browser = browser
        self._contexts: list[Any] = []

    async def new_context(self, **kwargs: Any) -> Any:
        context = await self._browser.new_context(**kwargs)
        self._contexts.append(context)
        return context

    async def close(self) -> None:
        """Close this operation's contexts; the shared browser stays up."""
        contexts, self._contexts = self._contexts, []
        for context in contexts:
            try:
                await context.close()
            except Exception:
                pass

    def __getattr__(self, name: str) -> Any:
        return getattr(self._browser, name)


class _BrowserPool:
    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        self.semaphore = asyncio.Semaphore(browser_concurrency())
        self.playwright: Any = None
        self.browsers: dict[str, Any] = {}

    async def browser(self, options: dict) -> Any:
        key = json.dumps(options, sort_keys=True, default=str)
        async with self.lock:
            browser = self.browsers.get(key)
            if browser is not None and browser.is_connected():
                return browser
            await self._close_orphaned()
            if self.playwright is None:
                from playwright.async_api import async_playwright

                self.playwright = await async_playwright().start()
            browser = await self.playwright.chromium.launch(**options)
            self.browsers[key] = browser
            return browser

    async def _close_orphaned(self) -> None:
        """Close browsers bound to a run's egress forward proxy that has shut down
        (the launch options, and so the pool key, carry that proxy's address)."""
        from app.services.agent.egress_forward_proxy import is_live_address

        for key in list(self.browsers):
            try:
                server = ((json.loads(key).get("proxy") or {}).get("server") or "")
            except (ValueError, AttributeError):
                continue
            if server.startswith("http://127.0.0.1:") and not is_live_address(server):
                browser = self.browsers.pop(key)
                try:
                    await browser.close()
                except Exception:
                    pass

    async def close(self) -> None:
        async with self.lock:
            browsers, self.browsers = self.browsers, {}
            for browser in browsers.values():
                try:
                    await browser.close()
                except Exception:
                    pass
            playwright, self.playwright = self.playwright, None
            if playwright is not None:
                try:
                    await playwright.stop()
                except Exception:
                    pass


_pools: dict[int, tuple[Any, _BrowserPool]] = {}


def _pool() -> _BrowserPool:
    loop = asyncio.get_running_loop()
    for key, (other, _) in list(_pools.items()):
        if other is not loop and other.is_closed():
            _pools.pop(key, None)
    entry = _pools.get(id(loop))
    if entry is None or entry[0] is not loop:
        entry = (loop, _BrowserPool())
        _pools[id(loop)] = entry
    return entry[1]


@asynccontextmanager
async def shared_browser(options: dict | None = None) -> AsyncIterator[_TrackedBrowser]:
    """Borrow the shared Chromium for one browser operation.

    At most ``AEGIS_BROWSER_MAX_CONCURRENCY`` operations (default 3) hold it
    at once. Contexts opened through the yielded handle are closed on exit."""
    pool = _pool()
    async with pool.semaphore:
        handle = _TrackedBrowser(await pool.browser(options or launch_options()))
        try:
            yield handle
        finally:
            await handle.close()


async def close_shared_browsers() -> None:
    """Shut down the current event loop's shared browsers (shutdown and tests)."""
    loop = asyncio.get_running_loop()
    entry = _pools.pop(id(loop), None)
    if entry is not None and entry[0] is loop:
        await entry[1].close()
