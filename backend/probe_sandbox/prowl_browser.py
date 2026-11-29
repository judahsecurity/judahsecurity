"""Headless Chromium for sandbox_browser jobs, wired to the job's proxy.

Installed into the probe-runner image's site-packages, so a job script
(run with ``python -I``) can do::

    from prowl_browser import open_page

    with open_page() as (page, dialogs):
        page.goto("https://target.example/search?q=%7B%7B7*7%7D%7D")
        page.wait_for_timeout(1000)
        print(page.title(), "49" in page.content(), dialogs)

Every request Chromium makes goes through the job's HTTP proxy (probe-egress):
scope-checked, counted against the run's request ceiling, and recorded as
evidence. The runner has no other route out. probe-egress re-signs HTTPS with
its own CA, so the browser context ignores certificate errors; probe-egress
verifies the real upstream certificate itself.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Iterator, List, Tuple
from urllib.parse import unquote, urlsplit

LAUNCH_ARGS = [
    # No user namespaces in the runner container; the container is the sandbox.
    "--no-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    # Keep Chromium's own background traffic (updates, sync, metrics) off the proxy.
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-default-apps",
    "--metrics-recording-only",
    "--disable-features=OptimizationHints,MediaRouter,Translate",
    "--mute-audio",
    # Never bypass the proxy, not even for loopback: probe-egress is the only
    # route out, and it scope-checks, counts and records every request.
    "--proxy-bypass-list=<-loopback>",
]


SYSTEM_CHROMIUM = "/usr/bin/chromium"


def proxy_settings() -> dict:
    """Playwright proxy settings from the job's HTTPS_PROXY (with credentials)."""
    raw = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or ""
    if not raw:
        return {}
    parts = urlsplit(raw)
    settings = {"server": f"{parts.scheme or 'http'}://{parts.hostname}:{parts.port or 3128}"}
    if parts.username:
        settings["username"] = unquote(parts.username)
        settings["password"] = unquote(parts.password or "")
    return settings


@contextmanager
def open_browser(**context_options) -> Iterator:
    """A Chromium browser context routed through the job's proxy."""
    from playwright.sync_api import sync_playwright

    proxy = proxy_settings()
    with sync_playwright() as playwright:
        launch = {"headless": True, "args": LAUNCH_ARGS}
        if proxy:
            launch["proxy"] = proxy
        # PROWL_CHROMIUM_PATH overrides the browser; otherwise Playwright's own
        # build, falling back to the distribution's chromium if that build is
        # missing or cannot start on this OS.
        executable = os.environ.get("PROWL_CHROMIUM_PATH", "")
        if executable:
            launch["executable_path"] = executable
        try:
            browser = playwright.chromium.launch(**launch)
        except Exception:
            if executable or not os.path.exists(SYSTEM_CHROMIUM):
                raise
            browser = playwright.chromium.launch(**launch, executable_path=SYSTEM_CHROMIUM)
        options = {"ignore_https_errors": bool(proxy), "service_workers": "block"}
        options.update(context_options)
        context = browser.new_context(**options)
        try:
            yield context
        finally:
            context.close()
            browser.close()


@contextmanager
def open_page(**context_options) -> Iterator[Tuple[object, List[str]]]:
    """(page, dialogs): dialogs collects alert/confirm/prompt messages, which
    are dismissed so a script never hangs on one."""
    with open_browser(**context_options) as context:
        page = context.new_page()
        dialogs: List[str] = []

        def on_dialog(dialog) -> None:
            dialogs.append(f"{dialog.type}: {dialog.message}"[:500])
            dialog.dismiss()

        page.on("dialog", on_dialog)
        yield page, dialogs
