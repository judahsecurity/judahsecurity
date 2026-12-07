"""
gowitness screenshot engine (https://github.com/sensepost/gowitness).

Runs ``gowitness scan file`` once per batch of URLs, lets it capture in
parallel (``--threads``), and reads its JSON-lines output back into
``ScreenshotResult`` objects. Screenshots are written straight into the shared
screenshots volume as PNG; the rendered HTML is saved next to them so the
sitemap/evidence pipeline can analyse it.

gowitness only writes JSON lines for targets it reached, so any input URL
without a line is reported as a failed capture.
"""

from __future__ import annotations

import asyncio
import glob
import json
import logging
import math
import os
import shutil
import signal
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.services.screenshot_storage import (
    ScreenshotResult,
    file_sha256,
    image_dimensions,
    make_readable,
    new_session_dir,
    normalize_capture_url,
    relative_to_root,
)

logger = logging.getLogger(__name__)

# Upper bound on HTML kept per page (the evidence pipeline reads a prefix anyway).
MAX_SOURCE_BYTES = 2 * 1024 * 1024

_CHROME_CANDIDATES = (
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
)


@dataclass
class GowitnessConfig:
    timeout: int = 30          # per-page navigation timeout, seconds
    threads: int = 8           # concurrent pages
    delay: int = 2             # seconds between load and screenshot
    user_agent: Optional[str] = None
    proxy: Optional[str] = None  # proto://host:port
    full_page: bool = False
    window_width: int = 1280
    window_height: int = 720


def find_gowitness() -> Optional[str]:
    configured = os.environ.get("GOWITNESS_PATH")
    if configured and os.access(configured, os.X_OK):
        return configured
    return shutil.which("gowitness")


def find_chrome() -> Optional[str]:
    """A Chrome/Chromium binary gowitness can drive (never let it download one)."""
    for env_name in ("GOWITNESS_CHROME_PATH", "CHROME_BIN"):
        value = os.environ.get(env_name)
        if value and os.access(value, os.X_OK):
            return value
    for candidate in _CHROME_CANDIDATES:
        if os.access(candidate, os.X_OK):
            return candidate
    browsers = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    roots = [browsers] if browsers else []
    roots.append("/opt/pw-browsers")
    for root in roots:
        for pattern in ("chromium-*/chrome-linux*/chrome", "chromium-*/*/chrome-linux*/chrome"):
            for path in sorted(glob.glob(os.path.join(root, pattern)), reverse=True):
                if os.access(path, os.X_OK):
                    return path
    return None


def check_installation() -> Dict[str, Any]:
    binary = find_gowitness()
    chrome = find_chrome()
    status: Dict[str, Any] = {
        "installed": False,
        "version": None,
        "path": binary,
        "chrome_path": chrome,
        "error": None,
    }
    if not binary:
        status["error"] = "gowitness binary not found (set GOWITNESS_PATH or add it to PATH)"
        return status
    if not chrome:
        status["error"] = "No Chrome/Chromium binary found for gowitness (set CHROME_BIN)"
        return status
    try:
        proc = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=15)
        for line in (proc.stdout or "").splitlines():
            if line.lower().startswith("gowitness:"):
                status["version"] = line.split(":", 1)[1].strip()
        status["installed"] = proc.returncode == 0
        if proc.returncode != 0:
            status["error"] = (proc.stderr or proc.stdout or "gowitness version failed").strip()[:300]
    except Exception as exc:  # noqa: BLE001
        status["error"] = f"gowitness check failed: {exc}"
    return status


class GowitnessUnavailable(RuntimeError):
    """gowitness could not run at all (missing binary/browser, crashed on start)."""


def _wall_clock_limit(url_count: int, config: GowitnessConfig) -> int:
    rounds = math.ceil(url_count / max(1, config.threads))
    return rounds * (config.timeout + config.delay + 10) + 60


def _build_command(binary: str, chrome: str, urls_file: str, jsonl_file: str,
                   shots_dir: str, config: GowitnessConfig) -> List[str]:
    cmd = [
        binary, "scan", "file",
        "-f", urls_file,
        "--chrome-path", chrome,
        "--screenshot-path", shots_dir,
        "--screenshot-format", "png",
        "--write-jsonl", "--write-jsonl-file", jsonl_file,
        "--skip-network-logs",
        "--threads", str(max(1, config.threads)),
        "--timeout", str(max(5, config.timeout)),
        "--delay", str(max(0, config.delay)),
        "--chrome-window-x", str(config.window_width),
        "--chrome-window-y", str(config.window_height),
        "--quiet",
    ]
    if config.full_page:
        cmd.append("--screenshot-fullpage")
    if config.user_agent:
        cmd += ["--chrome-user-agent", config.user_agent]
    if config.proxy:
        cmd += ["--chrome-proxy", config.proxy]
    return cmd


def _headers_dict(raw: Any) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and item.get("key"):
                headers[str(item["key"])] = str(item.get("value") or "")
    elif isinstance(raw, dict):
        headers = {str(k): str(v) for k, v in raw.items()}
    return headers


def _technologies(raw: Any) -> List[str]:
    out: List[str] = []
    for item in raw or []:
        value = item.get("value") if isinstance(item, dict) else item
        if value:
            out.append(str(value))
    return out


def parse_jsonl_line(record: Dict[str, Any], shots_dir: str) -> ScreenshotResult:
    """Turn one gowitness JSON line into a ScreenshotResult (files already on disk)."""
    url = str(record.get("url") or "")
    headers = _headers_dict(record.get("headers"))
    server = next((v for k, v in headers.items() if k.lower() == "server"), None)
    status = record.get("response_code") or None
    base = ScreenshotResult(
        url=url,
        success=False,
        http_status=int(status) if status else None,
        page_title=(record.get("title") or None),
        server_header=(server[:256] if server else None),
        response_headers=headers or None,
        final_url=record.get("final_url") or None,
        technologies=_technologies(record.get("technologies")) or None,
        engine="gowitness",
    )
    if base.page_title:
        base.page_title = base.page_title[:512]

    if record.get("failed"):
        base.error_message = (record.get("failed_reason") or "gowitness capture failed")[:500]
        return base

    file_name = os.path.basename(str(record.get("file_name") or ""))
    shot_path = os.path.join(shots_dir, file_name) if file_name else ""
    if not file_name or not os.path.isfile(shot_path):
        base.error_message = "gowitness reported no screenshot file"
        return base

    make_readable(shot_path)
    base.success = True
    base.file_path = relative_to_root(shot_path)
    base.file_size = os.path.getsize(shot_path)
    base.width, base.height = image_dimensions(shot_path)
    phash = str(record.get("perception_hash") or "")
    base.image_hash = phash if phash.startswith("p:") and len(phash) <= 64 else file_sha256(shot_path)

    html = record.get("html")
    if html:
        source_file = os.path.join(shots_dir, os.path.splitext(file_name)[0] + "_source.html")
        try:
            with open(source_file, "wb") as fh:
                fh.write(str(html).encode("utf-8", errors="replace")[:MAX_SOURCE_BYTES])
            make_readable(source_file)
            base.source_path = relative_to_root(source_file)
        except OSError as exc:
            logger.debug("Could not save HTML source for %s: %s", url, exc)
    return base


def _kill_group(proc: asyncio.subprocess.Process) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass


async def capture_screenshots_gowitness(
    urls: List[str],
    organization_id: int,
    config: Optional[GowitnessConfig] = None,
) -> List[ScreenshotResult]:
    """Capture every URL with one gowitness run. One result per distinct input URL.

    Raises GowitnessUnavailable when gowitness can't run at all, so the caller
    can fall back to another engine.
    """
    config = config or GowitnessConfig()
    targets = list(dict.fromkeys(normalize_capture_url(u) for u in urls if u and u.strip()))
    if not targets:
        return []

    binary, chrome = find_gowitness(), find_chrome()
    if not binary:
        raise GowitnessUnavailable("gowitness binary not found")
    if not chrome:
        raise GowitnessUnavailable("No Chrome/Chromium binary found for gowitness")

    shots_dir = new_session_dir(organization_id)
    limit = _wall_clock_limit(len(targets), config)
    timed_out = False

    with tempfile.TemporaryDirectory(prefix="gowitness_") as work:
        urls_file = os.path.join(work, "targets.txt")
        jsonl_file = os.path.join(work, "results.jsonl")
        with open(urls_file, "w") as fh:
            fh.write("\n".join(targets) + "\n")

        cmd = _build_command(binary, chrome, urls_file, jsonl_file, shots_dir, config)
        logger.info("gowitness: capturing %d URLs (threads=%d, limit=%ds)",
                    len(targets), config.threads, limit)
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=work,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,  # own process group: kill Chrome children too
            )
        except OSError as exc:
            raise GowitnessUnavailable(f"could not start gowitness: {exc}") from exc

        try:
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=limit)
        except asyncio.TimeoutError:
            timed_out = True
            _kill_group(proc)
            _, stderr = await proc.communicate()
            logger.warning("gowitness hit the %ds wall-clock limit; keeping partial results", limit)
        except asyncio.CancelledError:
            _kill_group(proc)
            raise

        by_url: Dict[str, ScreenshotResult] = {}
        if os.path.exists(jsonl_file):
            with open(jsonl_file, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue  # truncated last line after a kill
                    result = parse_jsonl_line(record, shots_dir)
                    if result.url:
                        prior = by_url.get(result.url)
                        if prior is None or (result.success and not prior.success):
                            by_url[result.url] = result

    err_text = (stderr or b"").decode("utf-8", errors="replace").strip()
    if proc.returncode not in (0, None) and not by_url and not timed_out:
        raise GowitnessUnavailable(f"gowitness exited {proc.returncode}: {err_text[-500:]}")

    missing_reason = "Timed out before capture" if timed_out else "Unreachable or no response"
    results = [
        by_url.get(u) or ScreenshotResult(url=u, success=False, error_message=missing_reason, engine="gowitness")
        for u in targets
    ]
    ok = sum(1 for r in results if r.success)
    logger.info("gowitness: %d/%d captured", ok, len(results))
    return results
