"""Opt-in check for a newer platform release.

Off unless ``UPDATE_CHECK_ENABLED``: then at most one GET per 24 hours (a
failure also waits 24 hours) to ``UPDATE_CHECK_URL`` (GitHub "latest release"
API shape: ``tag_name``, ``html_url``). The request carries a generic
User-Agent and nothing else: no cookies, host, org, user or install
identifiers. Nothing is sent anywhere when the check is off.
"""

from __future__ import annotations

import re
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple

INTERVAL_SECONDS = 24 * 3600
USER_AGENT = "asm-platform-update-check"

_lock = threading.Lock()
_state: Dict[str, Any] = {"checked_at": 0.0, "latest": "", "release_url": "", "error": ""}


def parse_version(value: str) -> Tuple[int, ...]:
    """``v1.10.2-rc1`` -> (1, 10, 2). Non-numeric tails are ignored."""
    match = re.match(r"^\s*v?(\d+(?:\.\d+)*)", str(value or ""))
    if not match:
        return ()
    return tuple(int(p) for p in match.group(1).split("."))


def is_newer(latest: str, current: str) -> bool:
    a, b = parse_version(latest), parse_version(current)
    if not a or not b:
        return False
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)) > b + (0,) * (width - len(b))


def _fetch(url: str) -> Tuple[str, str]:
    import httpx

    if not url.lower().startswith("https://"):
        raise ValueError("UPDATE_CHECK_URL must be https")
    resp = httpx.get(url, timeout=5.0, follow_redirects=False,
                     headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"})
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    data = resp.json()
    tag = str((data or {}).get("tag_name") or "")[:64]
    link = str((data or {}).get("html_url") or "")
    if not link.startswith("https://"):
        link = ""
    return tag, link[:300]


def status(*, now: Optional[float] = None, fetch: Optional[Callable[[str], Tuple[str, str]]] = None,
           force: bool = False) -> Dict[str, Any]:
    from app.core.config import settings

    current = str(getattr(settings, "APP_VERSION", "") or "")
    if not getattr(settings, "UPDATE_CHECK_ENABLED", False):
        return {"enabled": False, "current": current, "latest": "", "update_available": False,
                "checked_at": None, "release_url": "", "error": ""}
    now = time.time() if now is None else now
    with _lock:
        due = force or not _state["checked_at"] or now - _state["checked_at"] >= INTERVAL_SECONDS
        if due:
            _state["checked_at"] = now
            try:
                tag, link = (fetch or _fetch)(settings.UPDATE_CHECK_URL)
                _state.update(latest=tag, release_url=link, error="")
            except Exception as exc:
                _state.update(error=f"{type(exc).__name__}: {str(exc)[:120]}")
        snapshot = dict(_state)
    return {
        "enabled": True, "current": current, "latest": snapshot["latest"],
        "update_available": bool(snapshot["latest"]) and is_newer(snapshot["latest"], current),
        "checked_at": snapshot["checked_at"] or None, "release_url": snapshot["release_url"],
        "error": snapshot["error"],
    }


def reset() -> None:
    with _lock:
        _state.update(checked_at=0.0, latest="", release_url="", error="")
