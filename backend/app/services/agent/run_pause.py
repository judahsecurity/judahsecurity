"""Pause and resume a live run (f4b, docs/parity/f4b-pause-resume.md).

A pause holds the run, it does not stop it:

* **Turn-boundary gates.** The commander checks ``hold()`` at the start of
  each think turn and before it executes tool calls; every specialist checks
  it before each model call. A held actor makes no new model or tool calls.
  Tool calls already in flight finish and their results are kept (they reach
  the next gate with the run's state).
* **Checkpoint.** When the commander reaches a gate it saves the run snapshot
  (brain, work items, phase) and the pause row gets a checkpoint: iteration,
  token usage, the recent trace window, work counts and the run deadline
  left. The row moves from ``pausing`` to ``paused`` once every running actor
  is held.
* **Clocks stop.** The run deadline (E68), the commander turn budget, the
  specialist soft deadlines, the member and wave timeouts and the outer
  request timeout all add the time spent paused (``paused_total``).
* **Stop wins.** A stop, a specialist kill or an emergency stop cancels or
  releases held actors exactly as it would a running one. A pause held longer
  than ``AGENT_RUN_PAUSE_MAX_SECONDS`` marks the run stopped with reason
  ``paused_timeout``.
* **Resume.** In the owner process (G1-routed like extend) the gates open and
  the run carries on from where it was. When the owner process is gone, the
  route rebuilds the run from the checkpoint through the existing
  continuation path (``revive_run``: same session, brain restored from the
  snapshot, deadline re-armed with what was left).

Pending approvals and operator questions are untouched by a pause and stay
pending. Nothing here frees state that a resume would need.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, Iterable, Optional, Set, Tuple

logger = logging.getLogger(__name__)

READ_MODEL = "run_pause"
COMMANDER = "commander"
PAUSED_TIMEOUT = "paused_timeout"
POLL_SECONDS = 0.5

_lock = threading.RLock()


@dataclass
class _Pause:
    session_id: str
    organization_id: Optional[int]
    paused_by: str
    reason: str
    requested_at: float
    requested_mono: float
    max_until: float
    row_id: Optional[int] = None
    held: Dict[str, float] = field(default_factory=dict)
    state: str = "pausing"
    checkpoint: Dict[str, Any] = field(default_factory=dict)
    checkpoint_at: Optional[float] = None
    deadline_remaining: Optional[int] = None


_pauses: Dict[str, _Pause] = {}
# Completed pause seconds per session (monotonic). Cumulative; cleared on purge.
_paused_total: Dict[str, float] = {}
_stop_reasons: Dict[str, str] = {}
_turn_ref: ContextVar[Optional[Tuple[str, float]]] = ContextVar("_pause_turn_ref", default=None)

# F4a hook: called as ``hook(session_id, organization_id)`` before a run is
# rebuilt from its checkpoint; return ``(False, reason)`` to refuse (e.g. the
# org's concurrency cap is full). Live resumes are not re-admitted: a paused
# run keeps its slot (see the doc).
ADMISSION_HOOK: Optional[Callable[[str, int], Tuple[bool, str]]] = None


def now() -> float:
    """Wall clock (tests replace it)."""
    return time.time()


def mono() -> float:
    return time.monotonic()


def _settings():
    from app.core.config import settings

    return settings


def enabled() -> bool:
    return bool(getattr(_settings(), "AGENT_RUN_PAUSE_ENABLED", True))


def max_pause_seconds() -> int:
    return max(60, int(getattr(_settings(), "AGENT_RUN_PAUSE_MAX_SECONDS", 86400) or 86400))


def _iso(ts: Optional[float]) -> Optional[str]:
    if not ts:
        return None
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc(ts: float) -> datetime:
    return datetime.utcfromtimestamp(float(ts))


# ---------------------------------------------------------------- clocks


def paused_total(session_id: Optional[str]) -> float:
    """Seconds this session has spent paused so far, the current pause included."""
    if not session_id:
        return 0.0
    with _lock:
        total = _paused_total.get(str(session_id), 0.0)
        pause = _pauses.get(str(session_id))
        if pause is not None:
            total += max(0.0, mono() - pause.requested_mono)
        return total


def arm_turn(session_id: Optional[str]) -> None:
    """Remember the paused total when a turn budget is armed (same context)."""
    _turn_ref.set((str(session_id), paused_total(session_id)) if session_id else None)


def turn_shift() -> float:
    """Seconds paused since the current context armed its turn budget."""
    ref = _turn_ref.get()
    if not ref:
        return 0.0
    return max(0.0, paused_total(ref[0]) - ref[1])


def shift_since(session_id: Optional[str], base: float) -> float:
    return max(0.0, paused_total(session_id) - float(base or 0.0))


async def wait(aws: Iterable[Any], timeout: float, session_id: Optional[str], *,
               return_when: str = asyncio.ALL_COMPLETED) -> Tuple[Set[Any], Set[Any]]:
    """``asyncio.wait`` whose timeout does not run while the session is paused."""
    pending: Set[Any] = set(aws)
    base = paused_total(session_id)
    deadline = mono() + max(0.0, float(timeout))
    done: Set[Any] = set()
    while pending:
        remaining = deadline + shift_since(session_id, base) - mono()
        if remaining <= 0:
            break
        got, pending = await asyncio.wait(pending, timeout=remaining, return_when=return_when)
        done |= got
        if got and return_when != asyncio.ALL_COMPLETED:
            break
    return done, pending


async def wait_run(aw: Any, timeout: float, session_id: Optional[str]) -> Any:
    """``asyncio.wait_for`` for a whole run: paused time does not count."""
    task = asyncio.ensure_future(aw)
    try:
        done, _ = await wait({task}, timeout, session_id)
    except asyncio.CancelledError:
        task.cancel()
        raise
    if not done:
        task.cancel()
        try:
            await task
        except BaseException:
            pass
        raise asyncio.TimeoutError()
    return task.result()


# ---------------------------------------------------------------- queries


def is_paused(session_id: Optional[str]) -> bool:
    with _lock:
        return str(session_id or "") in _pauses


def stop_reason(session_id: Optional[str]) -> Optional[str]:
    with _lock:
        return _stop_reasons.get(str(session_id or ""))


def _local_view(session_id: str) -> Optional[Dict[str, Any]]:
    with _lock:
        p = _pauses.get(str(session_id))
        if p is None:
            return None
        return {
            "session_id": p.session_id,
            "organization_id": p.organization_id,
            "state": p.state,
            "paused": True,
            "paused_by": p.paused_by,
            "reason": p.reason,
            "paused_at": _iso(p.requested_at),
            "max_until": _iso(p.max_until),
            "paused_seconds": int(max(0.0, mono() - p.requested_mono)),
            "held": sorted(p.held),
            "checkpoint_at": _iso(p.checkpoint_at),
            "deadline_remaining_seconds": p.deadline_remaining,
            "live": True,
        }


def _shared_view(session_id: str) -> Optional[Dict[str, Any]]:
    try:
        from app.services import coordination

        rows = coordination.get().read_model(READ_MODEL, str(session_id))
    except Exception:
        return None
    for row in rows:
        if isinstance(row.get("data"), dict):
            return dict(row["data"], source_process=row.get("process_id"))
    return None


def row_view(row: Any) -> Dict[str, Any]:
    cp = dict(row.checkpoint or {})
    active = row.status in ("pausing", "paused")
    return {
        "session_id": row.session_id,
        "organization_id": row.organization_id,
        "state": row.status,
        "paused": active,
        "paused_by": row.paused_by or "",
        "reason": row.reason or "",
        "paused_at": row.paused_at.strftime("%Y-%m-%dT%H:%M:%SZ") if row.paused_at else None,
        "max_until": row.max_until.strftime("%Y-%m-%dT%H:%M:%SZ") if row.max_until else None,
        "held": list(cp.get("held") or []),
        "checkpoint_at": (row.checkpoint_at.strftime("%Y-%m-%dT%H:%M:%SZ")
                          if row.checkpoint_at else None),
        "deadline_remaining_seconds": cp.get("deadline_remaining_seconds"),
        "resumed_at": row.resumed_at.strftime("%Y-%m-%dT%H:%M:%SZ") if row.resumed_at else None,
        "resumed_by": row.resumed_by or "",
        "resume_mode": row.resume_mode or "",
        "ended_reason": row.ended_reason or "",
        "live": False,
    }


def pause_state(organization_id: Optional[int], session_id: str) -> Optional[str]:
    """``pausing`` / ``paused`` when the session has an open operator pause, else None."""
    for getter in (_local_view, _shared_view):
        view = getter(session_id)
        if view is not None:
            org = view.get("organization_id")
            if organization_id is not None and org is not None and int(org) != int(organization_id):
                return None
            return str(view.get("state") or "paused")
    if organization_id is None:
        return None
    row = active_row(int(organization_id), session_id)
    return str(row.status) if row is not None else None


def view_for(session_id: str, organization_id: int) -> Dict[str, Any]:
    """Pause state of a session: live here, live elsewhere, else the newest row."""
    for source, getter in (("local", _local_view), ("shared", _shared_view)):
        view = getter(session_id)
        if view is None:
            continue
        org = view.get("organization_id")
        if org is not None and int(org) != int(organization_id):
            raise LookupError("session not found")
        view["source"] = source
        view.pop("organization_id", None)
        return view
    sweep_expired(organization_id, session_id)
    row = latest_row(organization_id, session_id)
    if row is None:
        return {"session_id": session_id, "state": "none", "paused": False, "source": "none"}
    view = row_view(row)
    view.pop("organization_id", None)
    view["source"] = "database"
    return view


# ---------------------------------------------------------------- persistence

_db_factory: Any = None  # tests: a sessionmaker


def _session():
    if _db_factory is not None:
        return _db_factory()
    from app.db.database import SessionLocal

    return SessionLocal()


def _model():
    from app.models.agent_run_pause import AgentRunPause

    return AgentRunPause


def latest_row(organization_id: int, session_id: str) -> Any:
    model = _model()
    try:
        with _session() as db:
            row = (db.query(model)
                   .filter(model.organization_id == int(organization_id),
                           model.session_id == str(session_id))
                   .order_by(model.id.desc()).first())
            if row is not None:
                db.expunge(row)
            return row
    except Exception:
        logger.debug("pause row read failed", exc_info=True)
        return None


def active_row(organization_id: int, session_id: str) -> Any:
    row = latest_row(organization_id, session_id)
    return row if row is not None and row.status in ("pausing", "paused") else None


def _insert_row(p: _Pause) -> Optional[int]:
    if not p.organization_id:
        return None
    model = _model()
    try:
        process_id = ""
        try:
            from app.services import coordination

            process_id = coordination.get().process_id
        except Exception:
            pass
        with _session() as db:
            for stale in (db.query(model)
                          .filter(model.organization_id == int(p.organization_id),
                                  model.session_id == p.session_id,
                                  model.status.in_(("pausing", "paused"))).all()):
                stale.status, stale.ended_reason = "stopped", "superseded by a new pause"
            row = model(organization_id=int(p.organization_id), session_id=p.session_id,
                        status="pausing", reason=p.reason[:500], paused_by=p.paused_by[:200],
                        paused_at=_utc(p.requested_at), max_until=_utc(p.max_until),
                        checkpoint={"deadline_remaining_seconds": p.deadline_remaining},
                        process_id=process_id[:200] or None)
            db.add(row)
            db.commit()
            return int(row.id)
    except Exception:
        logger.warning("pause row insert failed for %s", p.session_id, exc_info=True)
        return None


def _update_row(row_id: Optional[int], **fields: Any) -> None:
    if not row_id:
        return
    model = _model()
    try:
        with _session() as db:
            row = db.get(model, int(row_id))
            if row is None:
                return
            for key, value in fields.items():
                setattr(row, key, value)
            db.commit()
    except Exception:
        logger.warning("pause row update failed", exc_info=True)


def close_rows(organization_id: int, session_id: str, status: str, reason: str, *,
               by: str = "", mode: str = "") -> int:
    """Close every active pause row of a session (no live pause in any process)."""
    model = _model()
    try:
        with _session() as db:
            rows = (db.query(model)
                    .filter(model.organization_id == int(organization_id),
                            model.session_id == str(session_id),
                            model.status.in_(("pausing", "paused"))).all())
            for row in rows:
                row.status = status
                row.ended_reason = reason[:500] or None
                if status == "resumed":
                    row.resumed_at, row.resumed_by, row.resume_mode = datetime.utcnow(), by[:200], mode
            db.commit()
            return len(rows)
    except Exception:
        logger.warning("pause row close failed", exc_info=True)
        return 0


def sweep_expired(organization_id: Optional[int] = None, session_id: Optional[str] = None) -> int:
    """Time out active pause rows past ``max_until`` whose run is not live anywhere.

    A run held in a live process times out at its own gate. This covers a
    paused run whose process ended: it is stopped (never rebuilt) once the
    maximum pause has passed.
    """
    from app.services.agent.run_control import has_running_task

    model = _model()
    closed = 0
    try:
        with _session() as db:
            query = db.query(model).filter(model.status.in_(("pausing", "paused")),
                                           model.max_until.isnot(None),
                                           model.max_until < _utc(now()))
            if organization_id is not None:
                query = query.filter(model.organization_id == int(organization_id))
            if session_id:
                query = query.filter(model.session_id == str(session_id))
            for row in query.limit(200).all():
                if has_running_task(row.session_id):
                    continue
                row.status = "timed_out"
                row.ended_reason = (f"{PAUSED_TIMEOUT}: paused longer than "
                                    f"{max_pause_seconds()}s while its process was gone")
                closed += 1
            db.commit()
    except Exception:
        logger.debug("pause sweep failed", exc_info=True)
    return closed


# ---------------------------------------------------------------- pause / resume


def _remote_owner(session_id: str) -> Optional[str]:
    try:
        from app.services import coordination

        return coordination.remote_owner("run", str(session_id))
    except Exception:
        return None


def _route(owner: str, op: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    from app.services import coordination

    try:
        return coordination.get().request(owner, op, payload)
    except coordination.RemoteError as exc:
        exc.reraise()
    except coordination.CoordinationError as exc:
        raise LookupError(f"the process running this session did not answer ({exc})") from None
    raise LookupError("unreachable")  # pragma: no cover


def _mark_dirty(session_id: str) -> None:
    try:
        from app.services import coordination

        coordination.get().mark_dirty(READ_MODEL, session_id)
    except Exception:
        pass


def _audit_system(action: str, organization_id: Optional[int], session_id: str,
                  detail: Dict[str, Any]) -> None:
    try:
        from app.services.platform_audit import record

        record(action, organization_id=organization_id, actor="system", target=session_id,
               detail=detail)
    except Exception:
        logger.debug("pause audit skipped", exc_info=True)


def request_pause(session_id: str, *, organization_id: Optional[int], by: str = "",
                  reason: str = "") -> Dict[str, Any]:
    """Pause a live run (blocking; routed to the owner process). Raises
    LookupError when the run is not running and ValueError when it is already
    paused or stopping."""
    owner = _remote_owner(session_id)
    if owner:
        return _route(owner, "run.pause", {"session_id": session_id, "by": by, "reason": reason,
                                           "organization_id": organization_id})
    return _pause_local(session_id, organization_id, by, reason)


def _pause_local(session_id: str, organization_id: Optional[int], by: str,
                 reason: str) -> Dict[str, Any]:
    from app.services.agent import run_control, run_work

    if not run_control.has_local_task(session_id):
        raise LookupError("the run is not running")
    run_org = run_control.run_organization(session_id)
    if organization_id is not None and run_org is not None and int(run_org) != int(organization_id):
        raise LookupError("session not found")
    if run_control.is_stop_requested(session_id):
        raise ValueError("the run is stopping")
    with _lock:
        if session_id in _pauses:
            raise ValueError("the run is already paused")
        start = now()
        pause = _Pause(session_id=session_id, organization_id=organization_id or run_org,
                       paused_by=str(by or "")[:200], reason=str(reason or "")[:500],
                       requested_at=start, requested_mono=mono(),
                       max_until=start + max_pause_seconds())
        _pauses[session_id] = pause
    pause.deadline_remaining = run_work.pause_deadline(session_id)
    pause.row_id = _insert_row(pause)
    _mark_dirty(session_id)
    logger.info("[pause] run %s pause requested by %s", session_id, by or "?")
    view = _local_view(session_id) or {}
    view.pop("organization_id", None)
    return view


def request_resume(session_id: str, *, organization_id: Optional[int], by: str = "") -> Optional[Dict[str, Any]]:
    """Open the gates of a paused live run (routed to the owner). Returns None
    when no process holds a pause for this session (the caller may rebuild
    the run from its checkpoint)."""
    owner = _remote_owner(session_id)
    if owner:
        out = _route(owner, "run.resume", {"session_id": session_id, "by": by,
                                           "organization_id": organization_id})
        return out or None
    return _resume_local(session_id, organization_id, by)


def _resume_local(session_id: str, organization_id: Optional[int], by: str) -> Optional[Dict[str, Any]]:
    from app.services.agent import run_work

    with _lock:
        pause = _pauses.get(session_id)
        if pause is None:
            return None
        if (organization_id is not None and pause.organization_id is not None
                and int(pause.organization_id) != int(organization_id)):
            raise LookupError("session not found")
        held_for = max(0.0, mono() - pause.requested_mono)
        _paused_total[session_id] = _paused_total.get(session_id, 0.0) + held_for
        _pauses.pop(session_id, None)
    remaining = run_work.resume_deadline(session_id)
    _update_row(pause.row_id, status="resumed", resumed_at=datetime.utcnow(),
                resumed_by=str(by or "")[:200], resume_mode="live")
    _mark_dirty(session_id)
    logger.info("[pause] run %s resumed by %s after %.0fs", session_id, by or "?", held_for)
    return {"session_id": session_id, "state": "running", "resume_mode": "live",
            "paused_seconds": int(held_for), "deadline_remaining_seconds": remaining}


def admit_rebuild(session_id: str, organization_id: int) -> Tuple[bool, str]:
    hook = ADMISSION_HOOK
    if hook is None:
        return True, ""
    try:
        return hook(session_id, int(organization_id))
    except Exception as exc:
        return False, f"admission check failed: {type(exc).__name__}"


# ---------------------------------------------------------------- the gate


def _actor_name() -> str:
    try:
        from app.services.agent import specialist_control

        handle = specialist_control.current_handle.get()
        if handle is not None:
            return f"specialist:{handle.id}"
    except Exception:
        pass
    return COMMANDER


def _all_held(pause: _Pause) -> bool:
    if COMMANDER in pause.held:
        return True
    try:
        from app.services.agent import specialist_control

        running = [s for s in specialist_control._local_list(pause.session_id)
                   if s.get("status") == "running"]
    except Exception:
        running = []
    if not running:
        return False
    return all(f"specialist:{s.get('id')}" in pause.held for s in running)


def _base_checkpoint(pause: _Pause) -> Dict[str, Any]:
    from app.services.agent import run_trace_window, run_work

    view = run_work.local_view(pause.session_id) or {}
    return {
        "deadline_remaining_seconds": pause.deadline_remaining,
        "work_counts": view.get("counts") or {},
        "held": sorted(pause.held),
        "trace": run_trace_window.local_window(pause.session_id)[-12:],
    }


async def _settle(pause: _Pause, extra: Optional[Dict[str, Any]] = None) -> None:
    """Record the checkpoint; move ``pausing`` to ``paused`` once all actors are held."""
    with _lock:
        if _pauses.get(pause.session_id) is not pause:
            return
        checkpoint = dict(pause.checkpoint)
        checkpoint.update(_base_checkpoint(pause))
        if extra:
            checkpoint.update(extra)
        pause.checkpoint = checkpoint
        became = pause.state == "pausing" and _all_held(pause)
        if became:
            pause.state = "paused"
        if extra or became:
            pause.checkpoint_at = now()
    if extra or became:
        await asyncio.to_thread(_update_row, pause.row_id, status=pause.state,
                                checkpoint=pause.checkpoint,
                                checkpoint_at=_utc(pause.checkpoint_at or now()))
        _mark_dirty(pause.session_id)


def _timeout(pause: _Pause) -> None:
    from app.services.agent import run_control

    with _lock:
        if _pauses.get(pause.session_id) is not pause:
            return
        _pauses.pop(pause.session_id, None)
        held_for = max(0.0, mono() - pause.requested_mono)
        _paused_total[pause.session_id] = _paused_total.get(pause.session_id, 0.0) + held_for
        _stop_reasons[pause.session_id] = (
            f"{PAUSED_TIMEOUT}: the run was paused longer than {max_pause_seconds()}s")
    run_control.mark_stopped(pause.session_id)
    _update_row(pause.row_id, status="timed_out",
                ended_reason=f"{PAUSED_TIMEOUT}: paused longer than {max_pause_seconds()}s")
    _audit_system("agent.run.pause_timeout", pause.organization_id, pause.session_id,
                  {"paused_seconds": int(held_for)})
    _mark_dirty(pause.session_id)
    logger.warning("[pause] run %s stopped: %s", pause.session_id, PAUSED_TIMEOUT)


async def hold(session_id: Optional[str], *, actor: Optional[str] = None,
               checkpoint: Optional[Callable[[], Awaitable[Optional[Dict[str, Any]]]]] = None) -> str:
    """Wait here while the run is paused.

    Returns ``""`` when the run was not paused or was resumed, ``"stopped"``
    when it was stopped while held, and ``"timeout"`` when the pause ran past
    its maximum (the run is then marked stopped with ``paused_timeout``). A
    task cancel (stop, kill, emergency stop) propagates as usual.
    ``checkpoint`` (the commander's) saves the run state once per pause.
    """
    if not session_id:
        return ""
    sid = str(session_id)
    with _lock:
        pause = _pauses.get(sid)
    if pause is None:
        return ""
    from app.services.agent.run_control import is_stop_requested

    name = actor or _actor_name()
    with _lock:
        pause.held[name] = now()
    try:
        extra = None
        if checkpoint is not None:
            try:
                extra = await checkpoint()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.warning("pause checkpoint failed for %s", sid, exc_info=True)
        await _settle(pause, extra or None)
        logger.info("[pause] %s of run %s is held", name, sid)
        while True:
            with _lock:
                current = _pauses.get(sid)
            if current is not pause:
                return "timeout" if stop_reason(sid) else ""
            if is_stop_requested(sid):
                return "stopped"
            if now() >= pause.max_until:
                _timeout(pause)
                return "timeout"
            await asyncio.sleep(POLL_SECONDS)
    finally:
        with _lock:
            pause.held.pop(name, None)


# ---------------------------------------------------------------- run lifecycle


def begin_run(session_id: Optional[str], organization_id: Optional[int]) -> None:
    """A run starts on this session: a pause row left open by a run whose
    process ended is closed (a rebuild marks its row resumed before it starts)."""
    if not session_id or not organization_id:
        return
    with _lock:
        _stop_reasons.pop(str(session_id), None)
        if str(session_id) in _pauses:
            return
    if close_rows(int(organization_id), str(session_id), "stopped", "superseded by a new run"):
        _mark_dirty(str(session_id))


def end_run(session_id: Optional[str], *, stopped: bool = False) -> None:
    """The run ended (any way). A pause still open here is closed as stopped."""
    if not session_id:
        return
    sid = str(session_id)
    with _lock:
        pause = _pauses.pop(sid, None)
        if pause is not None:
            _paused_total[sid] = _paused_total.get(sid, 0.0) + max(0.0, mono() - pause.requested_mono)
        reason = _stop_reasons.pop(sid, None)
    if pause is not None:
        why = ("stopped while paused" if stopped
               else "the run ended before every actor reached a pause point")
        _update_row(pause.row_id, status="stopped", ended_reason=why)
        _mark_dirty(sid)
    elif reason:
        _mark_dirty(sid)


def purge_session_state(session_id: str) -> None:
    with _lock:
        _pauses.pop(str(session_id), None)
        _paused_total.pop(str(session_id), None)
        _stop_reasons.pop(str(session_id), None)


def _register() -> None:
    from app.services.coordination import handler, read_model

    def _published(key: Optional[str]) -> Optional[Dict[str, Any]]:
        return _local_view(key) if key else None

    read_model(READ_MODEL, ttl=3600.0)(_published)

    @handler("run.pause")
    def _on_pause(payload: Dict[str, Any]) -> Dict[str, Any]:
        org = payload.get("organization_id")
        return _pause_local(str(payload.get("session_id") or ""),
                            int(org) if org is not None else None,
                            str(payload.get("by") or ""), str(payload.get("reason") or ""))

    @handler("run.resume")
    def _on_resume(payload: Dict[str, Any]) -> Dict[str, Any]:
        org = payload.get("organization_id")
        return _resume_local(str(payload.get("session_id") or ""),
                             int(org) if org is not None else None,
                             str(payload.get("by") or "")) or {}


_register()


def _purge_hook(ctx) -> None:
    purge_session_state(ctx.session_id)


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("run_pause", _purge_hook)
