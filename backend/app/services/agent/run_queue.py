"""Run concurrency cap and FIFO launch queue (f4a).

Caps (both off by default):

* per org: ``agent_run_concurrency.max_running_runs`` (admin setting, 0 = off);
* global: ``AGENT_MAX_RUNNING_RUNS`` (0 = off).

With no cap set, ``admit_launch`` returns ``started`` without touching the
database, so launches behave exactly as before.

With a cap, every launch (REST and WS ``query``, triggers, scheduled template
launches, retarget, the orchestrator chat and MCP ``start_run`` — all of which
go through ``POST /agent/query`` — and E65/goal revives) asks for a slot:

* a free slot and no older queued launch of the same scope: an ``admitted``
  row is written (it holds the slot until the run's ledger row exists) and the
  caller starts the run as before;
* otherwise a ``queued`` row is written with the run's invoke arguments
  (JSON). The caller answers "queued" with a position.

Running runs are counted from the database, so every backend process sees the
same number: ledger rows still ``running`` (not past their deadline), plus
``admitted`` rows younger than ``ADMIT_GRACE_SECONDS`` (a run whose ledger row
is not written yet), plus this process's in-flight run tasks.

Admission (``admit_due``) runs in the worker loop, which wakes every
``AGENT_RUN_QUEUE_POLL_SECONDS`` and at once when a run ends in this process
(``kick``, called from ``action_ledger.finish_run``). Decisions are made under
one lock: ``pg_advisory_xact_lock`` on PostgreSQL (queued rows are read
``FOR UPDATE SKIP LOCKED``), a process lock on SQLite (tests). Any process may
admit and start an entry: the payload is self-contained.

Emergency stop: admission holds an org whose stop is engaged, and engaging
the stop cancels the org's queued launches (``cancel_org``).
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import os
import socket
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Any, Dict, Iterator, List, Optional

logger = logging.getLogger(__name__)

ADMIT_GRACE_SECONDS = 180
ADVISORY_LOCK_KEY = 0x50524F574C51  # "PROWLQ"
MAX_ORG_CAP = 1000
WORKER_ID = f"{socket.gethostname()[:32]}:{os.getpid()}:{uuid.uuid4().hex[:8]}"

# Set by callers that launch through POST /agent/query for a reason other
# than an operator request (retarget, schedule); read when the entry is made.
launch_kind: contextvars.ContextVar[str] = contextvars.ContextVar("run_queue_launch_kind", default="")

_lock = threading.Lock()
_loop: Optional[asyncio.AbstractEventLoop] = None
_wake: Optional[asyncio.Event] = None


class QueueRefused(Exception):
    """The launch can be neither started nor queued (already queued, emergency stop)."""


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def _models():
    from app.models.agent_run_queue import AgentRunConcurrency, AgentRunQueueEntry

    return AgentRunConcurrency, AgentRunQueueEntry


def _iso(value: Any) -> Any:
    return value.isoformat() if isinstance(value, datetime) else value


def global_cap() -> int:
    from app.core.config import settings

    return max(0, int(getattr(settings, "AGENT_MAX_RUNNING_RUNS", 0) or 0))


def org_cap(db: Any, organization_id: int) -> int:
    concurrency, _ = _models()
    row = db.get(concurrency, int(organization_id))
    return max(0, int(row.max_running_runs or 0)) if row is not None else 0


def current_kind(default: str = "http") -> str:
    kind = launch_kind.get()
    if kind:
        return kind
    try:
        from app.services.agent.run_triggers import launching_trigger

        if launching_trigger.get():
            return "trigger"
    except Exception:
        pass
    return default


# ---------------------------------------------------------------------------
# Locking and counting
# ---------------------------------------------------------------------------


def _postgres(db: Any) -> bool:
    try:
        return db.get_bind().dialect.name == "postgresql"
    except Exception:
        return False


@contextmanager
def _admission(db: Any) -> Iterator[None]:
    """Serialize admission decisions across processes (pg) or threads (sqlite)."""
    if _postgres(db):
        from sqlalchemy import text

        db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": ADVISORY_LOCK_KEY})
        yield
    else:
        with _lock:
            yield


def _halted(organization_id: int) -> bool:
    try:
        from app.services.agent.kill_switch import is_halted

        return bool(is_halted(int(organization_id)))
    except Exception:
        return True  # s2: unknown emergency-stop state holds the queue


def running_sessions(db: Any, organization_id: Optional[int] = None,
                     now: Optional[datetime] = None) -> Dict[int, set]:
    """{org_id: {session ids}} of runs that hold a slot."""
    from app.models.agent_run_ledger import AgentRunLedger
    from app.services.agent import run_control

    _, entry = _models()
    now = now or datetime.utcnow()
    out: Dict[int, set] = {}
    ledger = db.query(AgentRunLedger.organization_id, AgentRunLedger.session_id).filter(
        AgentRunLedger.status == "running", AgentRunLedger.ended_at.is_(None),
        (AgentRunLedger.deadline_at.is_(None)) | (AgentRunLedger.deadline_at > now))
    admitted = db.query(entry.organization_id, entry.session_id).filter(
        entry.status.in_(("admitted", "started")),
        entry.admitted_at > now - timedelta(seconds=ADMIT_GRACE_SECONDS))
    if organization_id is not None:
        ledger = ledger.filter(AgentRunLedger.organization_id == int(organization_id))
        admitted = admitted.filter(entry.organization_id == int(organization_id))
    for org, sid in list(ledger.all()) + list(admitted.all()):
        if org is not None:
            out.setdefault(int(org), set()).add(sid)
    for sid in run_control.running_sessions(organization_id):
        org = run_control._run_orgs.get(sid)
        if org is not None:
            out.setdefault(int(org), set()).add(sid)
    return out


def _count(running: Dict[int, set], organization_id: Optional[int] = None) -> int:
    if organization_id is not None:
        return len(running.get(int(organization_id), set()))
    return sum(len(v) for v in running.values())


# ---------------------------------------------------------------------------
# Launch admission
# ---------------------------------------------------------------------------


def is_queued(session_id: str) -> bool:
    _, entry = _models()
    with _session() as db:
        return db.query(entry.id).filter(entry.session_id == session_id,
                                         entry.status == "queued").first() is not None


def _json_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    return json.loads(json.dumps(payload, default=str))


def admit_launch(organization_id: int, session_id: str, user_id: Optional[int], *,
                 kind: str, payload: Dict[str, Any], now: Optional[datetime] = None) -> Dict[str, Any]:
    """``{"status": "started"}`` or ``{"status": "queued", "id", "position"}`` (blocking).

    Raises ``QueueRefused`` when the session already waits in the queue."""
    _, entry = _models()
    now = now or datetime.utcnow()
    gcap = global_cap()
    with _session() as db:
        ocap = org_cap(db, organization_id)
        if not ocap and not gcap:
            return {"status": "started", "capped": False}
        with _admission(db):
            if db.query(entry.id).filter(entry.session_id == session_id,
                                         entry.status == "queued").first():
                raise QueueRefused("This run is already queued; cancel it in the run queue first")
            running = running_sessions(db, None if gcap else organization_id, now)
            backlog = db.query(entry.id).filter(entry.status == "queued")
            if not gcap:
                backlog = backlog.filter(entry.organization_id == int(organization_id))
            busy = ((ocap and _count(running, organization_id) >= ocap)
                    or (gcap and _count(running) >= gcap))
            row = entry(organization_id=int(organization_id), session_id=session_id,
                        user_id=int(user_id) if user_id is not None else None,
                        kind=str(kind or "http")[:16], payload=_json_payload(payload),
                        origin_worker=WORKER_ID, enqueued_at=now)
            if not busy and backlog.first() is None and not _halted(organization_id):
                row.status = "admitted"
                row.admitted_at = now
                row.admitted_by = WORKER_ID
                row.payload = {}  # the caller starts it; nothing to keep
                db.add(row)
                db.commit()
                return {"status": "started", "capped": True, "id": row.id}
            row.status = "queued"
            db.add(row)
            db.commit()
            position = _position(db, row)
            return {"status": "queued", "id": row.id, "position": position,
                    "org_cap": ocap, "global_cap": gcap,
                    "running": _count(running, organization_id)}


def _position(db: Any, row: Any) -> int:
    _, entry = _models()
    return db.query(entry.id).filter(entry.status == "queued",
                                     entry.organization_id == row.organization_id,
                                     entry.id <= row.id).count()


def admit_due(now: Optional[datetime] = None, worker_id: str = WORKER_ID) -> List[Dict[str, Any]]:
    """Admit queued launches in FIFO order while slots are free (blocking).

    Returns the admitted entries (with payload) for the caller to start."""
    from app.core.config import settings

    _, entry = _models()
    now = now or datetime.utcnow()
    gcap = global_cap()
    max_wait = timedelta(hours=max(1, int(getattr(settings, "AGENT_RUN_QUEUE_MAX_WAIT_HOURS", 24) or 24)))
    admitted: List[Dict[str, Any]] = []
    with _session() as db:
        with _admission(db):
            db.query(entry).filter(entry.status == "queued", entry.enqueued_at < now - max_wait).update(
                {"status": "expired", "finished_at": now,
                 "reason": "waited longer than AGENT_RUN_QUEUE_MAX_WAIT_HOURS"},
                synchronize_session=False)
            query = db.query(entry).filter(entry.status == "queued").order_by(entry.id)
            if _postgres(db):
                query = query.with_for_update(skip_locked=True)
            rows = query.limit(500).all()
            if not rows:
                db.commit()
                return []
            running = running_sessions(db, None, now)
            caps: Dict[int, int] = {}
            blocked_orgs: set = set()
            halted: Dict[int, bool] = {}
            for row in rows:
                org = int(row.organization_id)
                if org in blocked_orgs:
                    continue  # FIFO within an org
                if org not in halted:
                    halted[org] = _halted(org)
                if halted[org]:
                    blocked_orgs.add(org)
                    continue
                if gcap and _count(running) >= gcap:
                    break
                if org not in caps:
                    caps[org] = org_cap(db, org)
                if caps[org] and _count(running, org) >= caps[org]:
                    blocked_orgs.add(org)
                    continue
                row.status = "admitted"
                row.admitted_at = now
                row.admitted_by = worker_id
                running.setdefault(org, set()).add(row.session_id)
                admitted.append({"id": row.id, "organization_id": org, "session_id": row.session_id,
                                 "user_id": row.user_id, "kind": row.kind,
                                 "payload": dict(row.payload or {})})
            db.commit()
    return admitted


def mark(entry_id: int, status: str, reason: str = "") -> None:
    _, entry = _models()
    with _session() as db:
        row = db.get(entry, int(entry_id))
        if row is None:
            return
        row.status = status
        if reason:
            row.reason = reason[:1000]
        if status in ("started", "failed", "cancelled", "expired"):
            row.finished_at = datetime.utcnow()
        db.commit()


# ---------------------------------------------------------------------------
# Operator views and actions
# ---------------------------------------------------------------------------


def entry_view(row: Any, position: Optional[int] = None) -> Dict[str, Any]:
    payload = row.payload or {}
    question = str(payload.get("question") or "")
    return {"id": row.id, "session_id": row.session_id, "user_id": row.user_id, "kind": row.kind,
            "status": row.status, "reason": row.reason, "position": position,
            "mode": payload.get("mode"), "objective_preview": question[:200],
            "enqueued_at": _iso(row.enqueued_at), "admitted_at": _iso(row.admitted_at),
            "finished_at": _iso(row.finished_at), "cancelled_by": row.cancelled_by}


def queue_state(db: Any, organization_id: int, *, history: int = 20) -> Dict[str, Any]:
    _, entry = _models()
    queued = db.query(entry).filter(entry.organization_id == int(organization_id),
                                    entry.status == "queued").order_by(entry.id).all()
    recent = db.query(entry).filter(entry.organization_id == int(organization_id),
                                    entry.status != "queued",
                                    entry.enqueued_at > datetime.utcnow() - timedelta(days=1)) \
        .order_by(entry.id.desc()).limit(max(0, min(int(history), 100))).all()
    running = running_sessions(db, int(organization_id))
    return {"organization_id": int(organization_id),
            "max_running_runs": org_cap(db, organization_id), "global_cap": global_cap(),
            "running": _count(running, organization_id),
            "running_sessions": sorted(running.get(int(organization_id), set()))[:100],
            "halted": _halted(organization_id),
            "queued": [entry_view(r, i) for i, r in enumerate(queued, start=1)],
            "recent": [entry_view(r) for r in recent]}


def cancel(organization_id: int, entry_id: int, *, by: str, reason: str = "cancelled") -> Dict[str, Any]:
    _, entry = _models()
    with _session() as db:
        with _admission(db):
            row = db.query(entry).filter(entry.id == int(entry_id),
                                         entry.organization_id == int(organization_id)).first()
            if row is None:
                raise LookupError("Queue entry not found")
            if row.status != "queued":
                raise ValueError(f"entry is {row.status}; only queued launches can be cancelled")
            row.status = "cancelled"
            row.cancelled_by = str(by)[:64]
            row.reason = reason[:1000]
            row.finished_at = datetime.utcnow()
            db.commit()
            return entry_view(row)


def cancel_org(organization_id: int, *, by: str, reason: str, session_factory: Any = None) -> int:
    """Cancel every queued launch of the org (emergency stop).

    ``session_factory`` lets the kill switch use its own database session."""
    _, entry = _models()
    with (session_factory or _session)() as db:
        with _admission(db):
            count = db.query(entry).filter(entry.organization_id == int(organization_id),
                                           entry.status == "queued").update(
                {"status": "cancelled", "cancelled_by": str(by)[:64], "reason": reason[:1000],
                 "finished_at": datetime.utcnow()}, synchronize_session=False)
            db.commit()
    return int(count or 0)


def settings_view(db: Any, organization_id: int) -> Dict[str, Any]:
    concurrency, _ = _models()
    row = db.get(concurrency, int(organization_id))
    from app.core.config import settings

    return {"organization_id": int(organization_id),
            "max_running_runs": int(row.max_running_runs or 0) if row else 0,
            "global_cap": global_cap(),
            "worker_enabled": bool(getattr(settings, "AGENT_RUN_QUEUE_WORKER", True)),
            "updated_by": row.updated_by if row else None,
            "updated_at": _iso(row.updated_at) if row else None}


def save_settings(db: Any, organization_id: int, max_running_runs: int, *, by: str) -> Dict[str, Any]:
    concurrency, _ = _models()
    value = int(max_running_runs)
    if not 0 <= value <= MAX_ORG_CAP:
        raise ValueError(f"max_running_runs must be between 0 and {MAX_ORG_CAP}")
    row = db.get(concurrency, int(organization_id))
    if row is None:
        row = concurrency(organization_id=int(organization_id))
        db.add(row)
    row.max_running_runs = value
    row.updated_by = str(by)[:64]
    row.updated_at = datetime.utcnow()
    db.commit()
    kick()
    return settings_view(db, organization_id)


# ---------------------------------------------------------------------------
# Starting admitted entries and the worker loop
# ---------------------------------------------------------------------------


async def start_entry(item: Dict[str, Any]) -> bool:
    """Start an admitted entry from its payload. False when it could not start."""
    from app.services.agent.run_control import has_running_task

    payload = item.get("payload") or {}
    session_id = item["session_id"]
    if has_running_task(session_id):
        await asyncio.to_thread(mark, item["id"], "failed", "a run of this session is already in flight")
        return False
    conv_ok = await asyncio.to_thread(_conversation_exists, item["organization_id"], session_id)
    if not conv_ok:
        await asyncio.to_thread(mark, item["id"], "failed", "the conversation no longer exists")
        return False
    try:
        await launch_background(int(item["organization_id"]), session_id, int(item["user_id"]),
                                payload, ws=item.get("kind") == "ws")
    except Exception as exc:
        logger.exception("queued run %s failed to start", item["id"])
        await asyncio.to_thread(mark, item["id"], "failed", str(exc)[:300])
        return False
    await asyncio.to_thread(mark, item["id"], "started")
    return True


def _conversation_exists(organization_id: int, session_id: str) -> bool:
    from app.models.agent_conversation import AgentConversation

    with _session() as db:
        conv = db.query(AgentConversation).filter(
            AgentConversation.session_id == session_id,
            AgentConversation.organization_id == int(organization_id)).first()
        return bool(conv is not None and getattr(conv, "archived_at", None) is None)


async def launch_background(organization_id: int, session_id: str, user_id: int,
                            payload: Dict[str, Any], *, ws: bool = False) -> None:
    """The background invoke of ``POST /agent/query`` for a queued launch.

    Status events go to the session's WebSocket when one is connected to this
    process; the conversation is saved as for a REST run."""
    from app.api.routes import agent as agent_routes
    from app.core.config import settings
    from app.services.agent.run_control import register_run

    mode = payload.get("mode") or "assist"
    kwargs = {k: payload.get(k) for k in (
        "question", "initial_todos", "load_session_id", "price_limit_usd", "assessment_policy",
        "pilot_config", "assessment_mode", "source_dir", "run_max_seconds")
        if payload.get(k) is not None}

    async def status_callback(msg: dict) -> None:
        await agent_routes.ws_manager.send_message(session_id, msg)

    orch = await agent_routes.get_agent_orchestrator(initialize=False)
    task = asyncio.create_task(orch.invoke(
        user_id=str(user_id), organization_id=organization_id, session_id=session_id, mode=mode,
        max_iterations=settings.AGENT_WS_MAX_ITERATIONS, status_callback=status_callback, **kwargs))
    register_run(session_id, task, organization_id)

    async def _finish() -> None:
        try:
            result = await asyncio.wait_for(task, timeout=agent_routes._run_timeout_s())
            text = result.error or result.answer or ""
        except asyncio.TimeoutError:
            result = agent_routes._timeout_result(session_id, organization_id, user_id)
            text = result.answer
        except asyncio.CancelledError:
            return
        except Exception:
            logger.exception("queued run failed session=%s", session_id)
            result, text = None, ("Agent failed before it could return a report. Check the run "
                                  "ledger for completed actions and backend logs for the failure.")
        finally:
            kick()
        await asyncio.to_thread(agent_routes._save_conversation, None, session_id, user_id,
                                organization_id, "agent", text, result, mode=mode)
        if result is not None:
            try:
                await agent_routes.ws_manager.send_message(
                    session_id, agent_routes._ws_response_payload(result) if not result.error
                    else {"type": "error", "message": result.error})
            except Exception:
                logger.debug("queued run ws notify failed", exc_info=True)

    asyncio.create_task(_finish())


def kick() -> None:
    """Wake the admission loop of this process (thread-safe, never raises)."""
    loop, wake = _loop, _wake
    if loop is None or wake is None:
        return
    try:
        loop.call_soon_threadsafe(wake.set)
    except RuntimeError:
        pass


async def process_once() -> int:
    started = 0
    for item in await asyncio.to_thread(admit_due):
        if await start_entry(item):
            started += 1
    return started


async def queue_loop(interval: Optional[float] = None) -> None:
    global _loop, _wake
    from app.core.config import settings

    interval = max(1.0, float(interval or getattr(settings, "AGENT_RUN_QUEUE_POLL_SECONDS", 10.0) or 10.0))
    _loop = asyncio.get_running_loop()
    _wake = asyncio.Event()
    while True:
        try:
            await process_once()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("run queue admission pass failed")
        try:
            await asyncio.wait_for(_wake.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass
        _wake.clear()


__all__ = ["admit_launch", "admit_due", "start_entry", "cancel", "cancel_org", "queue_state",
           "settings_view", "save_settings", "queue_loop", "kick", "QueueRefused", "launch_kind"]
