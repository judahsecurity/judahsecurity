"""Device-aware coverage gating (g1, ARTEX f90fb235).

Android coverage cells that need a device (``requires_device``) used to be
tracked but never block completion. That is right when no device can be
reached. When one can, a run that stops before testing them has skipped
work it was able to do.

A device counts as configured for an organization when ADB access is on
(``AGENT_ADB_ACCESS``, isolated sandbox: ``adb_access.enabled()``) and the
organization has at least one enabled ADB endpoint. Then open device cells
block ``ready_to_complete_coverage`` like static cells, unless an operator
waived the app: the existing coverage waiver (``AgentCoverageWaiver``, by
asset, for the session or the whole organization) on the app asset
``android:<package>`` releases that app's device cells.

``AGENT_DEVICE_AWARE_COVERAGE`` (default on) turns the behaviour off. It
changes nothing unless an admin enabled ADB access and registered an
endpoint, both off by default.

The lookup never touches the database on the event loop: there a missing or
stale entry is refreshed on a thread and the cached value (or "no device")
is used, as ``egress_governor.org_profile_name`` does.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger(__name__)

TTL_SECONDS = 60.0
_lock = threading.Lock()
_cache: Dict[Tuple[str, str], Tuple[float, Dict[str, Any]]] = {}
_refreshing: set = set()
_OFF: Dict[str, Any] = {"device": False, "waived_hosts": frozenset(), "endpoints": 0}


def enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_DEVICE_AWARE_COVERAGE", True))
    except Exception:
        return False


def _on_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def load_state(organization_id: Any, session_id: str = "") -> Dict[str, Any]:
    """Blocking: whether a device is configured, and which app hosts are waived."""
    if not organization_id or not enabled():
        return dict(_OFF)
    try:
        from app.services.agent import adb_access

        if not adb_access.enabled():
            return dict(_OFF)
        from app.db.database import SessionLocal
        from app.models.agent_adb import AgentAdbEndpoint

        db = SessionLocal()
        try:
            endpoints = (db.query(AgentAdbEndpoint)
                         .filter(AgentAdbEndpoint.organization_id == int(organization_id),
                                 AgentAdbEndpoint.enabled.is_(True)).count())
        finally:
            db.close()
    except Exception:
        logger.debug("device gate: endpoint lookup failed", exc_info=True)
        return dict(_OFF)
    if not endpoints:
        return dict(_OFF)
    waived: set = set()
    try:
        from app.services.agent.asset_frontier import active_waivers

        for waiver in active_waivers(int(organization_id), session_id or ""):
            value = str(waiver.get("asset_value") or "").strip().lower()
            if value.startswith("android:"):
                waived.add(value)
    except Exception:
        logger.debug("device gate: waivers unavailable", exc_info=True)
    return {"device": True, "waived_hosts": frozenset(waived), "endpoints": int(endpoints)}


def _refresh(key: Tuple[str, str]) -> None:
    try:
        state = load_state(key[0], key[1])
        with _lock:
            _cache[key] = (time.monotonic(), state)
    finally:
        with _lock:
            _refreshing.discard(key)


def state_for(organization_id: Any, session_id: str = "") -> Dict[str, Any]:
    """Cached gate state for an org and session (event-loop safe)."""
    if not organization_id or not enabled():
        return dict(_OFF)
    key = (str(organization_id), str(session_id or ""))
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
    if hit and now - hit[0] < TTL_SECONDS:
        return hit[1]
    if _on_event_loop():
        with _lock:
            start = key not in _refreshing
            _refreshing.add(key)
        if start:
            threading.Thread(target=_refresh, args=(key,), daemon=True,
                             name="device-gate").start()
        return hit[1] if hit else dict(_OFF)
    state = load_state(*key)
    with _lock:
        _cache[key] = (now, state)
    return state


def current_state() -> Dict[str, Any]:
    """Gate state for the run in context (tenant and session context variables)."""
    try:
        from app.services.agent.tools import current_organization_id, current_session_id
    except Exception:
        return dict(_OFF)
    return state_for(current_organization_id.get(), current_session_id.get() or "")


async def prime(organization_id: Any, session_id: str = "") -> Dict[str, Any]:
    """Load the state off the loop now (call at run start and from tools)."""
    if not organization_id or not enabled():
        return dict(_OFF)
    state = await asyncio.to_thread(load_state, organization_id, session_id)
    with _lock:
        _cache[(str(organization_id), str(session_id or ""))] = (time.monotonic(), state)
    return state


def invalidate(organization_id: Any = None) -> None:
    """Drop cached state (an endpoint or waiver changed)."""
    with _lock:
        if organization_id is None:
            _cache.clear()
        else:
            for key in [k for k in _cache if k[0] == str(organization_id)]:
                _cache.pop(key, None)


def blocks(cell: Dict[str, Any], state: Optional[Dict[str, Any]]) -> bool:
    """Whether an open device cell blocks completion under ``state``."""
    if not state or not state.get("device"):
        return False
    host = str(cell.get("host") or "").strip().lower()
    return host not in (state.get("waived_hosts") or ())


__all__ = ["blocks", "current_state", "enabled", "invalidate", "load_state", "prime",
           "state_for"]
