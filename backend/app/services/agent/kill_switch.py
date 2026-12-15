"""Kill switch: stop one session completely, or every run of an organization.

``stop_session`` is what ``POST /agent/sessions/{id}/stop`` does: cancel the
run task, its recon workers, its background tool executions and its in-flight
sandbox jobs (probe-egress drops the job credentials and probe-runner kills
the processes; ``end_session`` also reaps a per-session worker container).

The organization emergency stop (``engage``/``clear``) is stored in
``agent_emergency_stops``. While engaged:

* every running session of the organization in this process is stopped
  (``engage`` does it at once); runs in other processes (the autonomy worker)
  stop at their next loop checkpoint, because ``run_control.is_stop_requested``
  consults ``org_halted_cached``;
* new runs are refused (orchestrator entry points, ``refusal_for_org``);
* new sandbox jobs are refused (``custom_probe._post_to_relay``).

The cache keeps hot paths off the database: a stale entry is refreshed on a
background thread and the previous value is used meanwhile.

Fail closed (s2): when the state cannot be read (database error) and no
successful read younger than ``FALLBACK_MAX_AGE_SECONDS`` is cached, the
state is *unknown*. Unknown blocks new runs and new sandbox jobs
(``is_halted`` is True, ``refusal_for_org`` returns ``UNKNOWN_REFUSAL``). The
non-blocking ``org_halted_cached`` never touches the database; it returns
``unknown`` (default False) for an organization that has no successful read
yet, so a cold cache never stops a run that is already going: every run and
job passed the blocking gate when it started, which also warms the cache.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

CACHE_TTL_SECONDS = 5.0
# After a failed read, a successful read at most this old still decides; older
# (or none) makes the state unknown, which blocks new runs and sandbox jobs.
FALLBACK_MAX_AGE_SECONDS = 60.0
UNKNOWN_REFUSAL = (
    "Emergency stop state could not be verified for this organization (the database "
    "could not be read): no agent runs or sandbox jobs may start until it can be checked.")
# How long a stop waits for other processes to report what they cancelled.
BROADCAST_TIMEOUT_SECONDS = 15.0

_cache: Dict[int, tuple] = {}  # org -> (halted, reason, fetched_monotonic)
_cache_lock = threading.Lock()
_refreshing: set = set()
_pool: Optional[ThreadPoolExecutor] = None
_session = None  # session factory override (tests)


def _db():
    if _session is not None:
        return _session()
    from app.db.database import SessionLocal

    return SessionLocal()


def _executor() -> ThreadPoolExecutor:
    global _pool
    if _pool is None:
        _pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="kill-switch")
    return _pool


def _row(db, organization_id: int):
    from app.models.sandbox_control import AgentEmergencyStop

    return (db.query(AgentEmergencyStop)
            .filter(AgentEmergencyStop.organization_id == int(organization_id)).first())


def _serialize(row, organization_id: int) -> Dict[str, Any]:
    if row is None:
        return {"organization_id": organization_id, "engaged": False, "reason": "",
                "engaged_by": None, "engaged_at": None, "cleared_by": None,
                "cleared_at": None, "last_effect": {}}

    def iso(value):
        return value.isoformat() + "Z" if value else None

    return {"organization_id": organization_id, "engaged": bool(row.engaged),
            "reason": row.reason or "", "engaged_by": row.engaged_by,
            "engaged_at": iso(row.engaged_at), "cleared_by": row.cleared_by,
            "cleared_at": iso(row.cleared_at), "last_effect": row.last_effect or {}}


def _remember(organization_id: int, halted: bool, reason: str) -> None:
    with _cache_lock:
        _cache[int(organization_id)] = (bool(halted), reason or "", time.monotonic())


def status(organization_id: int) -> Dict[str, Any]:
    """Current state from the database (refreshes the cache)."""
    db = _db()
    try:
        row = _row(db, organization_id)
        out = _serialize(row, organization_id)
    finally:
        db.close()
    _remember(organization_id, out["engaged"], out["reason"])
    return out


def state(organization_id: Optional[int]) -> Dict[str, Any]:
    """Blocking: ``{"halted", "reason", "known"}``; unknown counts as halted.

    A database error falls back to a cached successful read no older than
    ``FALLBACK_MAX_AGE_SECONDS``; without one the state is unknown.
    """
    if not organization_id:
        return {"halted": False, "reason": "", "known": True}
    org = int(organization_id)
    try:
        out = status(org)
        return {"halted": bool(out["engaged"]), "reason": out["reason"], "known": True}
    except Exception:
        logger.warning("emergency stop read failed for organization %s", org, exc_info=True)
        with _cache_lock:
            cached = _cache.get(org)
        if cached is not None and time.monotonic() - cached[2] <= FALLBACK_MAX_AGE_SECONDS:
            return {"halted": bool(cached[0]), "reason": cached[1], "known": True}
        return {"halted": True, "reason": "", "known": False}


def is_halted(organization_id: Optional[int]) -> bool:
    """Blocking check (use from a thread). Unknown state counts as halted."""
    return bool(state(organization_id)["halted"])


def _refresh(organization_id: int) -> None:
    try:
        is_halted(organization_id)
    finally:
        with _cache_lock:
            _refreshing.discard(organization_id)


def org_halted_cached(organization_id: Optional[int], *, unknown: bool = False) -> bool:
    """Non-blocking check for hot paths (loop checkpoints).

    Never reads the database: a stale entry schedules a background refresh and
    the previous value is used meanwhile. ``unknown`` is returned while the
    organization has no successful read yet (cold cache or reads failing);
    callers that gate *new* work and cannot block should pass ``unknown=True``.
    """
    if not organization_id:
        return False
    org = int(organization_id)
    with _cache_lock:
        cached = _cache.get(org)
        stale = cached is None or time.monotonic() - cached[2] > CACHE_TTL_SECONDS
        if stale and org not in _refreshing:
            _refreshing.add(org)
            schedule = True
        else:
            schedule = False
    if schedule:
        try:
            _executor().submit(_refresh, org)
        except RuntimeError:  # interpreter shutting down
            with _cache_lock:
                _refreshing.discard(org)
    if cached is None:
        return bool(unknown)
    return bool(cached[0])


def refusal_for_org(organization_id: Optional[int]) -> str:
    """Blocking: the error text for a refused run, or "" when not halted.

    Fails closed: unknown state (database unreadable, no recent cached read)
    returns ``UNKNOWN_REFUSAL``.
    """
    if not organization_id:
        return ""
    current = state(organization_id)
    if not current["halted"]:
        return ""
    if not current["known"]:
        return UNKNOWN_REFUSAL
    reason = current["reason"]
    return ("Emergency stop is engaged for this organization: no agent runs or sandbox jobs "
            "may start until an admin clears it." + (f" Reason: {reason}" if reason else ""))


async def stop_session(session_id: str, *, end_session: bool = True,
                       broadcast: bool = True) -> Dict[str, Any]:
    """Stop a session's run, recon workers, background tools and sandbox jobs.

    With a shared coordination backend (G1) the same stop also runs in every
    other live process (``broadcast``), so a run, tool execution or sandbox
    job of the session held by another API replica or the autonomy worker is
    cancelled too; their counts are added to the result.
    """
    from app.services.agent import recon_workers, sandbox_jobs, tool_executions
    from app.services.agent.run_control import request_stop

    remote = []
    if broadcast:
        remote = await _broadcast("session.stop", {"session_id": session_id,
                                                   "end_session": bool(end_session)})
    cancelled = request_stop(session_id, route=False)
    recon = 0
    try:
        recon = len(getattr(recon_workers, "_registry", {}).get((session_id or "").strip() or "default", {}))
        recon_workers.clear_session(session_id)
    except Exception:
        logger.debug("recon worker clear on stop failed", exc_info=True)
    executions = 0
    try:
        executions = await tool_executions.cancel_session(session_id)
    except Exception:
        logger.debug("tool execution cancel on stop failed", exc_info=True)
    sandbox: Dict[str, Any] = {"jobs": 0}
    try:
        sandbox = await sandbox_jobs.cancel(session_id=session_id, end_session=end_session)
    except Exception:
        logger.debug("sandbox cancel on stop failed", exc_info=True)
    try:
        # n5: open PTY shells were in-flight jobs above (killed and reaped by
        # the runner); drop their registry entries so no tool reuses an id.
        from app.services.agent import sandbox_pty

        sandbox_pty.forget_session(session_id)
    except Exception:
        logger.debug("PTY shell forget on stop failed", exc_info=True)
    out = {"session_id": session_id, "task_cancelled": cancelled, "recon_workers": recon,
           "tool_executions": executions, "sandbox_jobs": int(sandbox.get("jobs") or 0)}
    for item in remote:
        result = item.get("result") if item.get("ok") else None
        if not isinstance(result, dict):
            continue
        out["task_cancelled"] = bool(out["task_cancelled"] or result.get("task_cancelled"))
        for key in ("recon_workers", "tool_executions", "sandbox_jobs"):
            out[key] += int(result.get(key) or 0)
    if remote:
        out["remote_processes"] = len(remote)
    return out


async def _broadcast(op: str, payload: Dict[str, Any]) -> list:
    try:
        from app.services import coordination

        return await coordination.get().abroadcast_request(op, payload, timeout=BROADCAST_TIMEOUT_SECONDS)
    except Exception:
        logger.warning("kill switch: %s broadcast failed", op, exc_info=True)
        return []


async def _local_engage(organization_id: int) -> Dict[str, Any]:
    """Stop everything of the org that runs in this process."""
    from app.services.agent import run_control, sandbox_jobs

    sessions = set(run_control.running_sessions(organization_id))
    sessions.update(sandbox_jobs.sessions_with_jobs(organization_id))
    results = []
    for session_id in sorted(sessions):
        results.append(await stop_session(session_id, broadcast=False))
    # Jobs whose session is unknown (no session context) but tagged with the org.
    leftover = await sandbox_jobs.cancel(organization_id=organization_id)
    return {
        "sessions": len(results),
        "tasks_cancelled": sum(1 for r in results if r["task_cancelled"]),
        "tool_executions": sum(r["tool_executions"] for r in results),
        "recon_workers": sum(r["recon_workers"] for r in results),
        "sandbox_jobs": sum(r["sandbox_jobs"] for r in results) + int(leftover.get("jobs") or 0),
        "session_ids": sorted(sessions)[:50],
    }


def _write(organization_id: int, *, engaged: bool, actor: str, reason: str = "",
           effect: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from app.models.sandbox_control import AgentEmergencyStop

    db = _db()
    try:
        row = _row(db, organization_id)
        if row is None:
            row = AgentEmergencyStop(organization_id=int(organization_id), last_effect={})
            db.add(row)
        now = datetime.utcnow()
        row.engaged = engaged
        if engaged:
            row.reason = (reason or "")[:2000]
            row.engaged_by = actor[:255]
            row.engaged_at = now
            row.cleared_by = None
            row.cleared_at = None
        else:
            row.cleared_by = actor[:255]
            row.cleared_at = now
        if effect is not None:
            row.last_effect = effect
        row.updated_at = now
        db.commit()
        db.refresh(row)
        out = _serialize(row, organization_id)
    finally:
        db.close()
    _remember(organization_id, out["engaged"], out["reason"])
    return out


async def engage(organization_id: int, *, actor: str, reason: str = "", user: Any = None,
                 request: Any = None) -> Dict[str, Any]:
    """Engage the emergency stop and stop everything running for the org."""
    state = await asyncio.to_thread(_write, organization_id, engaged=True, actor=actor, reason=reason)
    # Every other live process stops its own runs and jobs of the org at once
    # (G1); without a shared backend this returns nothing and those processes
    # stop at their next checkpoint through org_halted_cached.
    remote = await _broadcast("estop.engage", {"organization_id": int(organization_id),
                                               "reason": reason or ""})
    effect = await _local_engage(organization_id)
    try:
        # f4a: queued launches of the org are dropped, not started later.
        from app.services.agent.run_queue import cancel_org

        effect["queued_cancelled"] = await asyncio.to_thread(
            cancel_org, organization_id, by=actor[:64], reason="emergency stop engaged",
            session_factory=_db)
    except Exception:
        logger.warning("emergency stop: run queue clear failed", exc_info=True)
    session_ids = set(effect["session_ids"])
    for item in remote:
        result = item.get("result") if item.get("ok") else None
        if not isinstance(result, dict):
            continue
        for key in ("sessions", "tasks_cancelled", "tool_executions", "recon_workers", "sandbox_jobs"):
            effect[key] += int(result.get(key) or 0)
        session_ids.update(result.get("session_ids") or [])
    effect["session_ids"] = sorted(session_ids)[:50]
    if remote:
        effect["remote_processes"] = len(remote)
    state = await asyncio.to_thread(_write, organization_id, engaged=True, actor=actor,
                                    reason=reason, effect=effect)
    logger.critical("EMERGENCY STOP engaged for organization %s by %s: %s (effect=%s)",
                    organization_id, actor, reason or "-", effect)
    _audit("agent.emergency_stop.engage", organization_id, user, request,
           {"reason": reason, **{k: v for k, v in effect.items() if k != "session_ids"}})
    return {**state, "effect": effect}


async def clear(organization_id: int, *, actor: str, user: Any = None, request: Any = None) -> Dict[str, Any]:
    state = await asyncio.to_thread(_write, organization_id, engaged=False, actor=actor)
    await _broadcast("estop.cache", {"organization_id": int(organization_id), "engaged": False})
    logger.warning("Emergency stop cleared for organization %s by %s", organization_id, actor)
    _audit("agent.emergency_stop.clear", organization_id, user, request, {})
    return state


def _audit(action: str, organization_id: int, user: Any, request: Any, detail: Dict[str, Any]) -> None:
    try:
        from app.services.platform_audit import record

        record(action, user=user, organization_id=organization_id,
               target=f"organization:{organization_id}", request=request, detail=detail)
    except Exception:
        logger.debug("emergency stop audit failed", exc_info=True)


def reset_cache() -> None:
    """Tests only."""
    with _cache_lock:
        _cache.clear()
        _refreshing.clear()


# ------------------------------------------------------- cross-process (G1)


def _register_handlers() -> None:
    from app.services.coordination import handler

    @handler("session.stop", is_async=True)
    async def _on_session_stop(payload: Dict[str, Any]) -> Dict[str, Any]:
        return await stop_session(str(payload.get("session_id") or ""),
                                  end_session=bool(payload.get("end_session", True)),
                                  broadcast=False)

    @handler("estop.engage", is_async=True)
    async def _on_engage(payload: Dict[str, Any]) -> Dict[str, Any]:
        org = int(payload.get("organization_id") or 0)
        if not org:
            return {}
        _remember(org, True, str(payload.get("reason") or ""))
        effect = await _local_engage(org)
        if effect["sessions"] or effect["sandbox_jobs"]:
            logger.critical("EMERGENCY STOP (from another process) for organization %s: %s", org, effect)
        return effect

    @handler("estop.cache")
    def _on_cache(payload: Dict[str, Any]) -> bool:
        org = int(payload.get("organization_id") or 0)
        if org:
            _remember(org, bool(payload.get("engaged")), str(payload.get("reason") or ""))
        return True


_register_handlers()
