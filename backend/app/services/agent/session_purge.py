"""One entry point to forget everything a session id left behind (sec3).

Much run state is keyed by the session id: in-memory run control, the egress
ledger, cached interception controls, running specialist handles, request and
mutation budgets, the tool runtime on the singleton tool manager, the shared
browser, the workspace folder, evidence, engine memory rows and the LangGraph
checkpoint. When a conversation is deleted all of it must go, so that a later
session with the same id starts clean and inherits nothing.

Each module that holds per-session state registers a purge callback here
(``register``). ``apurge_session(org, session)`` runs them all; the delete
route, the batch delete and the archive trim call it. A callback receives a
``PurgeContext`` and may be sync or async.

Two kinds of callback:

- **memory** (``durable=False``): process-local state. Always run, including
  after an archive trim (``durable=False`` purge), which leaves the database
  and the files alone.
- **durable** (``durable=True``): database rows and files. Only run when the
  conversation itself is deleted. ``ctx.archived`` tells a callback whether a
  verified archive of the session exists; the engine-memory and trace rows
  are kept then (the archive points at a run whose memory a restore can use),
  and the workspace folder is kept only when no archive carries it.

This module imports nothing from the agent package at import time, so any
module can register without import cycles. Modules registering here are
listed in ``_REGISTRANTS`` and imported before a purge, so a purge never
misses a callback because a module was not loaded yet.
"""

from __future__ import annotations

import asyncio
import importlib
import inspect
import logging
import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PurgeContext:
    organization_id: Optional[int]
    session_id: str
    durable: bool = True
    # A verified archive of this session exists (durable purges only).
    archived: bool = False
    # A verified archive of this session carries its workspace files.
    workspace_archived: bool = False


Callback = Callable[[PurgeContext], Any]

_callbacks: Dict[str, Tuple[Callback, bool]] = {}
_lock = threading.Lock()

# Modules that register callbacks at import time.
_REGISTRANTS = (
    "app.services.agent.run_control",
    "app.services.agent.run_work",
    "app.services.agent.interception_store",
    "app.services.agent.mutation_leases",
    "app.services.agent.request_budget",
    "app.services.agent.egress_governor",
    "app.services.agent.target_health",
    "app.services.agent.llm_chain",
    "app.services.agent.session_workspace",
    "app.services.agent.evidence_store",
    "app.services.agent.session_runtime",
    "app.services.agent.run_snapshot",
    "app.services.agent.sandbox_pty",
    "app.services.agent.run_pause",
    "app.services.agent.run_trace_window",
    "app.services.agent.side_questions",
    # q2: passive lead books and the run's late-OOB watcher.
    "app.services.agent.passive_signals",
    "app.services.agent.oob_late",
    "app.services.agent.stagnation",
)


def register(name: str, callback: Callback, *, durable: bool = False) -> None:
    """Register (or replace) the purge callback called ``name``."""
    with _lock:
        _callbacks[str(name)] = (callback, bool(durable))


def registered() -> Dict[str, bool]:
    """Callback names and whether each is durable (tests, diagnostics)."""
    _ensure_registrants()
    with _lock:
        return {name: durable for name, (_cb, durable) in _callbacks.items()}


def _ensure_registrants() -> None:
    for module in _REGISTRANTS:
        try:
            importlib.import_module(module)
        except Exception:
            logger.warning("session purge: could not load %s", module, exc_info=True)


def _archive_state(organization_id: Optional[int], session_id: str) -> Tuple[bool, bool]:
    """(verified archive exists, one of them carries the workspace)."""
    if not organization_id:
        return False, False
    try:
        from app.db.database import SessionLocal
        from app.models.agent_run_objects import AgentRunArchive

        with SessionLocal() as db:
            rows = db.query(AgentRunArchive.manifest).filter(
                AgentRunArchive.organization_id == int(organization_id),
                AgentRunArchive.session_id == session_id,
                AgentRunArchive.status == "verified").all()
    except Exception:
        logger.warning("session purge: archive lookup failed for %s", session_id, exc_info=True)
        # Unknown: keep what an archive would need (fail towards keeping data).
        return True, False
    with_ws = any("workspace_files" in (((m or {}).get("counts")) or {}) for (m,) in rows)
    return bool(rows), with_ws


def _selected(durable: bool) -> List[Tuple[str, Callback, bool]]:
    _ensure_registrants()
    with _lock:
        items = list(_callbacks.items())
    return [(name, cb, is_durable) for name, (cb, is_durable) in items if durable or not is_durable]


async def apurge_session(organization_id: Optional[int], session_id: str, *,
                         durable: bool = True) -> Dict[str, str]:
    """Run every purge callback for this session; returns name -> "ok" or the error.

    Durable callbacks (DB rows, files) run in a worker thread. A failing
    callback is logged and reported, and the others still run.
    """
    sid = str(session_id or "").strip()
    if not sid:
        return {}
    archived, ws_archived = (await asyncio.to_thread(_archive_state, organization_id, sid)
                             if durable else (False, False))
    ctx = PurgeContext(organization_id=int(organization_id) if organization_id else None,
                       session_id=sid, durable=durable, archived=archived,
                       workspace_archived=ws_archived)
    results: Dict[str, str] = {}
    for name, callback, is_durable in _selected(durable):
        try:
            if inspect.iscoroutinefunction(callback):
                await callback(ctx)
            elif is_durable:
                outcome = await asyncio.to_thread(callback, ctx)
                if inspect.isawaitable(outcome):
                    await outcome
            else:
                outcome = callback(ctx)
                if inspect.isawaitable(outcome):
                    await outcome
            results[name] = "ok"
        except Exception as exc:
            logger.warning("session purge %s failed for %s", name, sid, exc_info=True)
            results[name] = f"error: {exc}"[:300]
    return results


def purge_session(organization_id: Optional[int], session_id: str, *,
                  durable: bool = False) -> Dict[str, str]:
    """Synchronous purge for code without an event loop (archive trim).

    Runs the sync callbacks only; async ones (the checkpoint, the shared
    browser) are skipped and reported as "skipped". Durable callbacks run
    only with ``durable=True``.
    """
    sid = str(session_id or "").strip()
    if not sid:
        return {}
    archived, ws_archived = _archive_state(organization_id, sid) if durable else (False, False)
    ctx = PurgeContext(organization_id=int(organization_id) if organization_id else None,
                       session_id=sid, durable=durable, archived=archived,
                       workspace_archived=ws_archived)
    results: Dict[str, str] = {}
    for name, callback, _is_durable in _selected(durable):
        if inspect.iscoroutinefunction(callback):
            results[name] = "skipped"
            continue
        try:
            outcome = callback(ctx)
            if inspect.isawaitable(outcome):
                close = getattr(outcome, "close", None)
                if close:
                    close()
                results[name] = "skipped"
                continue
            results[name] = "ok"
        except Exception as exc:
            logger.warning("session purge %s failed for %s", name, sid, exc_info=True)
            results[name] = f"error: {exc}"[:300]
    return results


# ---------------------------------------------------------------------------
# Callbacks for modules this file does not own.
#
# The confirmation store, specialist registry, shared browser and egress
# ledger are being reworked for cross-process coordination; their hooks live
# here and only call their public functions, so that work can change their
# internals without touching the purge path. The kill switch is per
# organization, not per session: nothing to purge.
# ---------------------------------------------------------------------------


def _purge_confirmations(ctx: PurgeContext) -> None:
    from app.services.agent.confirmation_service import get_store

    store = get_store()
    for pc in store.list_pending(organization_id=ctx.organization_id, session_id=ctx.session_id):
        store.decide(pc.token, approved=False, decided_by="system",
                     reason="The session was deleted.", kind="system")


def _purge_specialists(ctx: PurgeContext) -> None:
    from app.services.agent import specialist_control

    for view in specialist_control.list_specialists(ctx.session_id):
        handle = specialist_control.get(ctx.session_id, view.get("id"))
        if handle is not None:
            specialist_control.unregister(handle)
    specialist_control.set_status_sink(ctx.session_id, None)


def _purge_shared_browser(ctx: PurgeContext) -> None:
    from app.services.agent.shared_browser import schedule_close

    schedule_close(ctx.session_id, reason="session deleted")


def _purge_egress_ledger(ctx: PurgeContext) -> None:
    from app.services.agent import egress_ledger

    owner = egress_ledger.organization_of(ctx.session_id)
    if owner is None or ctx.organization_id is None or int(owner) == int(ctx.organization_id):
        egress_ledger.forget(ctx.session_id)


async def _purge_checkpoint(ctx: PurgeContext) -> None:
    # sec2: the LangGraph checkpoint is keyed by the session id alone.
    from app.services.agent.checkpointer import get_checkpointer

    await get_checkpointer().adelete_thread(ctx.session_id)


# Rows that are a session's working state: always deleted with it.
_SESSION_ROW_MODELS = (
    ("app.models.agent_autonomy_work", "AgentRunSnapshot"),
    ("app.models.agent_autonomy_work", "AgentAutonomyWork"),
    ("app.models.agent_autonomy_work", "AgentCandidateInbox"),
    ("app.models.agent_interception", "AgentSessionControl"),
    ("app.models.agent_interception", "AgentUntrustedArtifact"),
    ("app.models.agent_operator_control", "AgentOperatorConstraint"),
    ("app.models.agent_operator_control", "AgentDeepenRequest"),
    ("app.models.agent_operator_control", "AgentSideQuestion"),
    ("app.models.agent_operator_control", "AgentSessionCredential"),
    ("app.models.agent_traffic_shaping", "AgentScopeRequest"),
    ("app.models.agent_run_objects", "AgentRunGoal"),
    ("app.models.agent_run_pause", "AgentRunPause"),
    ("app.models.agent_run_pause", "AgentSideConversation"),
)
# Engine memory and traces: deleted unless a verified archive exists.
_ENGINE_MEMORY_MODELS = (
    ("app.models.agent_engine_memory", "AgentFact"),
    ("app.models.agent_engine_memory", "AgentGraphEdge"),
    ("app.models.agent_engine_memory", "AgentGraphNode"),
    ("app.models.agent_engine_memory", "AgentSpecialistTrace"),
    ("app.models.agent_engine_memory", "AgentCapability"),
    ("app.models.agent_engine_memory", "AgentCoverageWaiver"),
    ("app.models.agent_engine_memory", "AgentDreamerState"),
)


def _purge_session_rows(ctx: PurgeContext) -> Dict[str, int]:
    if not ctx.organization_id:
        return {}
    from app.db.database import SessionLocal

    models = list(_SESSION_ROW_MODELS) + ([] if ctx.archived else list(_ENGINE_MEMORY_MODELS))
    deleted: Dict[str, int] = {}
    with SessionLocal() as db:
        for module, name in models:
            model = getattr(importlib.import_module(module), name)
            try:
                with db.begin_nested():
                    deleted[name] = db.query(model).filter(
                        model.organization_id == int(ctx.organization_id),
                        model.session_id == ctx.session_id).delete(synchronize_session=False)
            except Exception:
                # A table missing on this deployment (or in a test database)
                # must not stop the others.
                logger.debug("session purge: %s rows skipped", name, exc_info=True)
        db.commit()
    return deleted


register("confirmations", _purge_confirmations)
register("specialist_registry", _purge_specialists)
register("shared_browser", _purge_shared_browser)
register("egress_ledger", _purge_egress_ledger)
register("checkpoint", _purge_checkpoint, durable=True)
register("session_rows", _purge_session_rows, durable=True)


__all__ = ["PurgeContext", "apurge_session", "purge_session", "register", "registered"]
