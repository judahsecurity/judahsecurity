"""
Playwright screenshot engine (fallback when gowitness is unavailable).

One browser per run, a bounded number of pages in flight at once, and a hard
per-page deadline so a single hung site can't stall the run.
"""

import asyncio
import logging
import os
from typing import List, Optional

from app.services.screenshot_storage import (
    ScreenshotResult,
    file_sha256,
    image_dimensions,
    make_readable,
    new_session_dir,
    normalize_capture_url,
    relative_to_root,
    sanitize_filename,
)

logger = logging.getLogger(__name__)

_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
)
_LAUNCH_ARGS = [
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
]
MAX_SOURCE_BYTES = 2 * 1024 * 1024


def _check_playwright_available() -> bool:
    """Return True if the Playwright package is importable."""
    try:
        from playwright.async_api import async_playwright  # noqa: F401
        return True
    except ImportError:
        return False


async def _launch(p):
    try:
        return await p.chromium.launch(headless=True, args=_LAUNCH_ARGS)
    except Exception as exc:
        chrome = os.environ.get("CHROME_BIN")
        if chrome and os.access(chrome, os.X_OK):
            logger.info("Managed Chromium unavailable (%s); using CHROME_BIN=%s", exc, chrome)
            return await p.chromium.launch(headless=True, args=_LAUNCH_ARGS, executable_path=chrome)
        raise


async def capture_screenshots_playwright(
    urls: List[str],
    organization_id: int,
    *,
    timeout_ms: int = 30000,
    viewport_width: int = 1280,
    viewport_height: int = 720,
    concurrency: int = 6,
    screenshots_dir: Optional[str] = None,  # kept for call compatibility; root comes from SCREENSHOTS_DIR
) -> List[ScreenshotResult]:
    """Capture URLs concurrently. One result per distinct input URL, in order."""
    targets = list(dict.fromkeys(normalize_capture_url(u) for u in urls if u and u.strip()))
    if not targets:
        return []

    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return [ScreenshotResult(url=u, success=False, error_message="Playwright not installed",
                                 engine="playwright") for u in targets]

    session_dir = new_session_dir(organization_id)
    semaphore = asyncio.Semaphore(max(1, concurrency))
    # Navigation timeout plus settle time and screenshot; anything past this is hung.
    page_deadline = timeout_ms / 1000 + 20

    async with async_playwright() as p:
        browser = await _launch(p)
        try:
            async def run(url: str) -> ScreenshotResult:
                async with semaphore:
                    try:
                        return await asyncio.wait_for(
                            _capture_one(browser, url, session_dir, timeout_ms,
                                         viewport_width, viewport_height),
                            timeout=page_deadline,
                        )
                    except asyncio.TimeoutError:
                        return ScreenshotResult(url=url, success=False, engine="playwright",
                                                error_message="Timed out before capture")

            results = await asyncio.gather(*(run(u) for u in targets))
        finally:
            await browser.close()

    logger.info("Playwright: %d/%d captured", sum(r.success for r in results), len(results))
    return list(results)


async def _capture_one(browser, url: str, session_dir: str, timeout_ms: int,
                       viewport_width: int, viewport_height: int) -> ScreenshotResult:
    context = None
    try:
        context = await browser.new_context(
            viewport={"width": viewport_width, "height": viewport_height},
            ignore_https_errors=True,
            user_agent=_USER_AGENT,
        )
        page = await context.new_page()
        response = await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        try:
            await page.wait_for_load_state("networkidle", timeout=3000)
        except Exception:
            pass  # busy pages never go idle; screenshot what loaded

        base = sanitize_filename(url)
        shot_path = os.path.join(session_dir, base + ".png")
        await page.screenshot(path=shot_path, full_page=False, type="png")
        if not os.path.isfile(shot_path):
            return ScreenshotResult(url=url, success=False, engine="playwright",
                                    error_message="Screenshot file not created")
        make_readable(shot_path)

        headers = dict(await response.all_headers()) if response else {}
        server = headers.get("server")
        result = ScreenshotResult(
            url=url,
            success=True,
            engine="playwright",
            file_path=relative_to_root(shot_path),
            http_status=response.status if response else None,
            page_title=((await page.title()) or None),
            server_header=server[:256] if server else None,
            response_headers=headers or None,
            final_url=page.url,
            image_hash=file_sha256(shot_path),
            file_size=os.path.getsize(shot_path),
        )
        if result.page_title:
            result.page_title = result.page_title[:512]
        result.width, result.height = image_dimensions(shot_path)

        try:
            html = await page.content()
            source_file = os.path.join(session_dir, base + "_source.html")
            with open(source_file, "wb") as fh:
                fh.write(html.encode("utf-8", errors="replace")[:MAX_SOURCE_BYTES])
            make_readable(source_file)
            result.source_path = relative_to_root(source_file)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Could not save HTML for %s: %s", url, exc)
        return result
    except Exception as exc:  # noqa: BLE001
        logger.debug("Playwright capture failed for %s: %s", url, exc)
        return ScreenshotResult(url=url, success=False, engine="playwright", error_message=str(exc)[:500])
    finally:
        if context is not None:
            try:
                await context.close()
            except Exception:
                pass
