"""Live run work control routes: rerun, delay and deadline extension (E65, E66, E68).

See ``app/services/agent/run_work.py`` and ``docs/parity/n6-run-control.md``.

* ``GET  /agent/sessions/{id}/work`` lists the run's work items, its live
  budget admission and its deadline (viewer).
* ``POST /agent/sessions/{id}/work/{item_id}/rerun`` and
  ``POST /agent/sessions/{id}/work/rerun-blocked`` re-queue blocked/exhausted
  items (analyst, audited).
* ``POST /agent/sessions/{id}/work/{item_id}/schedule`` sets or clears an
  item's ``not_before`` (analyst, audited).
* ``POST /agent/sessions/{id}/extend`` adds seconds to the run deadline
  (analyst, audited, capped).
* ``DELETE /agent/sessions/{id}/deadline`` removes a live run's deadline
  (analyst, audited; idempotent; refused once it has passed; h1).
* ``GET  /agent/sessions/{id}/pause`` reads the pause state (viewer);
  ``POST /agent/sessions/{id}/pause`` and ``/resume`` hold and release a
  live run at its next turn boundary (analyst, audited, f4b). A paused run
  whose process ended is rebuilt from its checkpoint on resume.
* ``POST /agent/sessions/batch-pause`` and ``/batch-resume`` apply the same
  to up to 100 runs; each run gets the single-run org check, refusals and
  audit, and the batch itself is audited (g2).

A live run gets the command through its owner process (G1) and applies it at
its next think turn. A run that has ended is changed in its saved snapshot;
with ``revive`` (default) a rerun then starts a continuation run.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_analyst, require_viewer
from app.models.user import User
from app.services.agent import run_work

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/agent", tags=["agent-run-work"])


class RerunRequest(BaseModel):
    acknowledge_reconciliation: bool = False
    allowance: Optional[int] = Field(default=None, ge=1, le=run_work.MAX_RERUN_ALLOWANCE)
    revive: bool = True


class ScheduleRequest(BaseModel):
    # RFC 3339 with timezone, or seconds from now ("+600" / 600). Empty clears.
    not_before: Optional[Any] = None


class ExtendRequest(BaseModel):
    seconds: int = Field(gt=0, le=86400)


class PauseRequest(BaseModel):
    reason: str = Field(default="", max_length=500)


def _org(db: Session, user: User, session_id: str) -> int:
    from app.api.routes.agent import _require_session_org

    return _require_session_org(db, user, session_id)


def _by(user: User) -> str:
    return str(getattr(user, "email", "") or getattr(user, "username", "") or f"user:{user.id}")


def _conversation(db: Session, org_id: int, session_id: str):
    from app.models.agent_conversation import AgentConversation

    return db.query(AgentConversation).filter(
        AgentConversation.session_id == session_id,
        AgentConversation.organization_id == org_id).first()


def _run_stopped(db: Session, org_id: int, session_id: str) -> bool:
    """The operator stopped the run (stop flag, or its last ledger run was cancelled)."""
    from app.services.agent.run_control import has_running_task, is_stop_requested

    if is_stop_requested(session_id):
        return True
    if has_running_task(session_id):
        return False
    try:
        from app.models.agent_run_ledger import AgentRunLedger

        row = db.query(AgentRunLedger).filter(
            AgentRunLedger.session_id == session_id,
            AgentRunLedger.organization_id == org_id,
        ).order_by(AgentRunLedger.started_at.desc()).first()
        return bool(row is not None and row.status == "cancelled")
    except Exception:
        return False


def _halted(org_id: int) -> str:
    """"" when the org may run; otherwise why not (unknown state fails closed)."""
    from app.services.agent.kill_switch import state

    current = state(org_id)
    if not current["halted"]:
        return ""
    if not current["known"]:
        return "emergency stop state could not be verified for this organization"
    return "emergency stop is engaged for this organization"


def _audit(action: str, user: User, org_id: int, session_id: str, request: Request,
           outcome: str = "success", **detail: Any) -> None:
    from app.services import platform_audit

    platform_audit.record(action, user=user, organization_id=org_id, target=session_id,
                          outcome=outcome, request=request, detail=detail or None)


def _guard(db: Session, user: User, session_id: str, request: Request, action: str) -> int:
    """Org check, then refuse archived, stopped or emergency-stopped runs."""
    org_id = _org(db, user, session_id)
    reason = ""
    conv = _conversation(db, org_id, session_id)
    if conv is not None and getattr(conv, "archived_at", None) is not None:
        reason = "the run is archived"
    elif halted := _halted(org_id):
        reason = halted if isinstance(halted, str) else "emergency stop is engaged for this organization"
    elif _run_stopped(db, org_id, session_id):
        reason = "the run was stopped by an operator; start a new run instead"
    if reason:
        _audit(f"{action}_refused", user, org_id, session_id, request, outcome="denied", reason=reason)
        raise HTTPException(status_code=409, detail=reason)
    return org_id


def _live(session_id: str) -> bool:
    from app.services.agent.run_control import has_running_task

    return has_running_task(session_id)


def _http(exc: Exception) -> HTTPException:
    if isinstance(exc, LookupError):
        return HTTPException(status_code=404, detail=str(exc).strip("'\""))
    if isinstance(exc, PermissionError):
        return HTTPException(status_code=428, detail=str(exc))
    return HTTPException(status_code=409, detail=str(exc))


@router.get("/sessions/{session_id}/work")
def list_run_work(session_id: str, current_user: User = Depends(require_viewer),
                  db: Session = Depends(get_db)) -> Dict[str, Any]:
    org_id = _org(db, current_user, session_id)
    try:
        view = run_work.view_for(session_id, org_id)
    except LookupError as exc:
        raise _http(exc) from None
    view["running"] = _live(session_id)
    view.pop("organization_id", None)
    return view


# ---------------------------------------------------------------- revive (ended runs)

_reviving: set = set()


async def revive_run(session_id: str, org_id: int, conv: Any, note: str,
                     run_max_seconds: Optional[int] = None) -> Any:
    """Start a continuation run on an ended session so re-queued work runs.

    Same path as a REST launch (background invoke, conversation saved). The
    run restores its brain from the snapshot the rerun just changed. Returns
    False when the session cannot be revived (pilot, runtime unavailable, or
    a run already started), ``"queued"`` when the run waits in the run queue
    (f4a concurrency cap)."""
    from app.api.routes import agent as agent_routes
    from app.services.agent.run_control import has_running_task, register_run

    if conv is None or (conv.mode or "assist") == "pilot" or not agent_routes._agent_runtime_available():
        return False
    if session_id in _reviving or has_running_task(session_id):
        return False
    user_id, mode = conv.user_id, conv.mode or "assist"
    # f4a: a revive takes a run slot like any launch; past the cap it queues.
    try:
        queued = await agent_routes._queue_launch(org_id, session_id, user_id, "revive",
                                                  {"question": note, "mode": mode})
    except HTTPException:
        return False
    await asyncio.to_thread(agent_routes._save_conversation, None, session_id, user_id, org_id,
                            "user", note, mode=mode)
    if queued is not None:
        return "queued"  # type: ignore[return-value]
    _reviving.add(session_id)

    async def _run() -> None:
        try:
            from app.core.config import settings

            orch = await agent_routes.get_agent_orchestrator(initialize=False)
            from app.services.agent.run_pause import wait_run

            task = asyncio.create_task(orch.invoke(
                question=note, user_id=str(user_id), organization_id=org_id,
                session_id=session_id, mode=mode,
                max_iterations=settings.AGENT_WS_MAX_ITERATIONS,
                run_max_seconds=run_max_seconds))
            register_run(session_id, task, org_id)
            _reviving.discard(session_id)
            result = await wait_run(task, agent_routes._run_timeout_s(), session_id)
            await asyncio.to_thread(agent_routes._save_conversation, None, session_id, user_id,
                                    org_id, "agent", result.error or result.answer or "", result,
                                    mode=mode)
        except Exception:
            logger.exception("rerun revive failed for session %s", session_id)
        finally:
            _reviving.discard(session_id)

    asyncio.create_task(_run())
    return True


def _revive_note(items: List[Dict[str, Any]]) -> str:
    names = "; ".join(f"{i['id']} ({i['specialist']}: {i['title'][:80]})" for i in items[:8])
    return ("[operator rerun] Re-queued work items: " + names + ". Continue the assessment: "
            "dispatch fireteam_dispatch(specialists='auto') for the re-queued items, verify any "
            "candidates, then report.")


async def _rerun_ended(db: Session, org_id: int, session_id: str, item_ids: List[str],
                       body: RerunRequest, by: str) -> Dict[str, Any]:
    """Rerun items of an ended run in its snapshot, then optionally revive it."""
    from app.services.agent.run_snapshot import load_run_snapshot, save_run_snapshot

    snap = await asyncio.to_thread(load_run_snapshot, org_id, session_id)
    brain = snap.get("engagement_brain") if isinstance(snap, dict) else None
    if not isinstance(brain, dict):
        raise LookupError("this run has no saved work to rerun")
    done, skipped = [], []
    for item_id in item_ids:
        try:
            done.append(run_work.rerun_in_brain(
                brain, item_id, allowance=run_work.rerun_allowance(body.allowance),
                acknowledge_reconciliation=body.acknowledge_reconciliation, by=by))
        except (LookupError, ValueError, PermissionError) as exc:
            if len(item_ids) == 1:
                raise
            skipped.append({"id": item_id, "reason": str(exc)})
    if done:
        snap["engagement_brain"] = brain
        await asyncio.to_thread(save_run_snapshot, org_id, session_id, snap)
    revived = False
    if done and body.revive:
        revived = await revive_run(session_id, org_id, _conversation(db, org_id, session_id),
                                   _revive_note(done))
    return {"applied": "snapshot", "rerun": done, "skipped": skipped, "revived": revived}


@router.post("/sessions/{session_id}/work/{item_id}/rerun")
async def rerun_work_item(session_id: str, item_id: str, body: RerunRequest, request: Request,
                          current_user: User = Depends(require_analyst),
                          db: Session = Depends(get_db)) -> Dict[str, Any]:
    org_id = _guard(db, current_user, session_id, request, "agent.work.rerun")
    by = _by(current_user)
    try:
        if _live(session_id):
            out = await asyncio.to_thread(run_work.queue_command, session_id, {
                "kind": "rerun", "item_id": item_id, "organization_id": org_id, "by": by,
                "allowance": run_work.rerun_allowance(body.allowance),
                "acknowledge_reconciliation": body.acknowledge_reconciliation})
            out = {"applied": "next_turn", **out}
        else:
            out = await _rerun_ended(db, org_id, session_id, [item_id], body, by)
    except (LookupError, ValueError, PermissionError) as exc:
        _audit("agent.work.rerun_refused", current_user, org_id, session_id, request,
               outcome="denied", item_id=item_id, reason=str(exc))
        raise _http(exc) from None
    _audit("agent.work.rerun", current_user, org_id, session_id, request, item_id=item_id,
           applied=out.get("applied"), revived=out.get("revived", False),
           acknowledge_reconciliation=body.acknowledge_reconciliation)
    return {"ok": True, "session_id": session_id, **out}


@router.post("/sessions/{session_id}/work/rerun-blocked")
async def rerun_blocked_work(session_id: str, body: RerunRequest, request: Request,
                             current_user: User = Depends(require_analyst),
                             db: Session = Depends(get_db)) -> Dict[str, Any]:
    org_id = _guard(db, current_user, session_id, request, "agent.work.rerun_blocked")
    by = _by(current_user)
    try:
        view = run_work.view_for(session_id, org_id)
    except LookupError as exc:
        raise _http(exc) from None
    candidates = [i for i in view["items"] if i["state"] in run_work.RERUNNABLE]
    skipped = [{"id": i["id"], "reason": i["not_rerunnable_reason"]}
               for i in candidates if not i["rerunnable"]]
    wanted = []
    for item in candidates:
        if not item["rerunnable"]:
            continue
        if item["recovery_required"] and not body.acknowledge_reconciliation:
            skipped.append({"id": item["id"], "reason": "needs acknowledge_reconciliation"})
            continue
        wanted.append(item["id"])
    queued: List[str] = []
    out: Dict[str, Any] = {}
    if wanted and _live(session_id):
        for item_id in wanted:
            try:
                await asyncio.to_thread(run_work.queue_command, session_id, {
                    "kind": "rerun", "item_id": item_id, "organization_id": org_id, "by": by,
                    "allowance": run_work.rerun_allowance(body.allowance),
                    "acknowledge_reconciliation": body.acknowledge_reconciliation})
                queued.append(item_id)
            except (LookupError, ValueError, PermissionError) as exc:
                skipped.append({"id": item_id, "reason": str(exc)})
        out = {"applied": "next_turn", "queued": queued}
    elif wanted:
        try:
            out = await _rerun_ended(db, org_id, session_id, wanted, body, by)
        except (LookupError, ValueError, PermissionError) as exc:
            raise _http(exc) from None
        queued = [i["id"] for i in out.get("rerun", [])]
        skipped.extend(out.pop("skipped", []))
    _audit("agent.work.rerun_blocked", current_user, org_id, session_id, request,
           count=len(queued), skipped=len(skipped), applied=out.get("applied", "none"))
    return {"ok": True, "session_id": session_id, "count": len(queued), "skipped": skipped, **out}


@router.post("/sessions/{session_id}/work/{item_id}/schedule")
async def schedule_work_item(session_id: str, item_id: str, body: ScheduleRequest, request: Request,
                             current_user: User = Depends(require_analyst),
                             db: Session = Depends(get_db)) -> Dict[str, Any]:
    org_id = _guard(db, current_user, session_id, request, "agent.work.schedule")
    try:
        due = run_work.parse_not_before(body.not_before)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    try:
        if _live(session_id):
            out = await asyncio.to_thread(run_work.queue_command, session_id, {
                "kind": "schedule", "item_id": item_id, "organization_id": org_id,
                "by": _by(current_user), "not_before": due})
            out = {"applied": "next_turn", **out}
        else:
            from app.services.agent.run_snapshot import load_run_snapshot, save_run_snapshot

            snap = await asyncio.to_thread(load_run_snapshot, org_id, session_id)
            brain = snap.get("engagement_brain") if isinstance(snap, dict) else None
            if not isinstance(brain, dict):
                raise LookupError("this run has no saved work")
            item = run_work.schedule_in_brain(brain, item_id, due)
            snap["engagement_brain"] = brain
            await asyncio.to_thread(save_run_snapshot, org_id, session_id, snap)
            out = {"applied": "snapshot", "item": item}
    except (LookupError, ValueError, PermissionError) as exc:
        raise _http(exc) from None
    _audit("agent.work.schedule", current_user, org_id, session_id, request, item_id=item_id,
           not_before=run_work._iso(due) if due else "")
    return {"ok": True, "session_id": session_id, "not_before": run_work._iso(due) if due else "",
            **out}


@router.post("/sessions/{session_id}/extend")
async def extend_run_deadline(session_id: str, body: ExtendRequest, request: Request,
                              current_user: User = Depends(require_analyst),
                              db: Session = Depends(get_db)) -> Dict[str, Any]:
    org_id = _guard(db, current_user, session_id, request, "agent.run.extend")
    try:
        out = await asyncio.to_thread(run_work.extend_deadline, session_id, body.seconds,
                                      by=_by(current_user), organization_id=org_id)
    except (LookupError, ValueError, PermissionError) as exc:
        _audit("agent.run.extend_refused", current_user, org_id, session_id, request,
               outcome="denied", seconds=body.seconds, reason=str(exc))
        raise _http(exc) from None
    _audit("agent.run.extend", current_user, org_id, session_id, request, seconds=body.seconds,
           extended_seconds=out.get("extended_seconds"), deadline_at=out.get("deadline_at"))
    return {"ok": True, "session_id": session_id, **out}


@router.delete("/sessions/{session_id}/deadline")
async def remove_run_deadline(session_id: str, request: Request,
                              current_user: User = Depends(require_analyst),
                              db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Remove a live run's time limit (h1). Idempotent for an unbounded run."""
    org_id = _guard(db, current_user, session_id, request, "agent.run.deadline_remove")
    try:
        out = await asyncio.to_thread(run_work.remove_deadline, session_id,
                                      by=_by(current_user), organization_id=org_id)
    except (LookupError, ValueError, PermissionError) as exc:
        _audit("agent.run.deadline_remove_refused", current_user, org_id, session_id, request,
               outcome="denied", reason=str(exc))
        raise _http(exc) from None
    if out.get("removed"):
        _audit("agent.run.deadline_remove", current_user, org_id, session_id, request,
               previous=out.get("previous"))
    return {"ok": True, "session_id": session_id, **out}


# ---------------------------------------------------------------- pause / resume (f4b)


def _pause_enabled() -> None:
    from app.services.agent import run_pause

    if not run_pause.enabled():
        raise HTTPException(status_code=404, detail="pause/resume is disabled")


@router.get("/sessions/{session_id}/pause")
def get_run_pause(session_id: str, current_user: User = Depends(require_viewer),
                  db: Session = Depends(get_db)) -> Dict[str, Any]:
    from app.services.agent import run_pause

    org_id = _org(db, current_user, session_id)
    try:
        view = run_pause.view_for(session_id, org_id)
    except LookupError as exc:
        raise _http(exc) from None
    view["running"] = _live(session_id)
    view["enabled"] = run_pause.enabled()
    view["max_pause_seconds"] = run_pause.max_pause_seconds()
    return view


@router.post("/sessions/{session_id}/pause")
async def pause_run(session_id: str, body: PauseRequest, request: Request,
                    current_user: User = Depends(require_analyst),
                    db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Hold the commander and every specialist at their next turn boundary."""
    from app.services.agent import run_pause

    _pause_enabled()
    org_id = _guard(db, current_user, session_id, request, "agent.run.pause")
    try:
        out = await asyncio.to_thread(run_pause.request_pause, session_id,
                                      organization_id=org_id, by=_by(current_user),
                                      reason=body.reason)
    except (LookupError, ValueError, PermissionError) as exc:
        _audit("agent.run.pause_refused", current_user, org_id, session_id, request,
               outcome="denied", reason=str(exc))
        raise HTTPException(status_code=409, detail=str(exc).strip("'\"")) from None
    _audit("agent.run.pause", current_user, org_id, session_id, request, reason=body.reason[:200],
           deadline_remaining_seconds=out.get("deadline_remaining_seconds"))
    return {"ok": True, "session_id": session_id, **out}


def _resume_note(view: Dict[str, Any]) -> str:
    steps = [s for s in (view.get("trace") or []) if isinstance(s, dict)][-5:]
    recent = "; ".join(f"{s.get('tool') or 'think'}" for s in steps)
    return ("[operator resume] This run was paused and its process ended; it continues from the "
            "saved checkpoint (engagement brain and work items restored)."
            + (f" Last steps before the pause: {recent}." if recent else "")
            + " Re-check what was in flight, then continue the assessment from the open work "
              "items and report.")


@router.post("/sessions/{session_id}/resume")
async def resume_run(session_id: str, request: Request,
                     current_user: User = Depends(require_analyst),
                     db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Release a paused run, or rebuild it from its checkpoint when its process is gone."""
    from app.services.agent import run_pause

    _pause_enabled()
    org_id = _guard(db, current_user, session_id, request, "agent.run.resume")
    by = _by(current_user)

    def refuse(status: int, reason: str) -> HTTPException:  # noqa: E306
        _audit("agent.run.resume_refused", current_user, org_id, session_id, request,
               outcome="denied", reason=reason)
        return HTTPException(status_code=status, detail=reason)

    try:
        out = await asyncio.to_thread(run_pause.request_resume, session_id,
                                      organization_id=org_id, by=by)
    except (LookupError, ValueError, PermissionError) as exc:
        raise refuse(409, str(exc).strip("'\"")) from None
    if out:
        _audit("agent.run.resume", current_user, org_id, session_id, request, mode="live",
               paused_seconds=out.get("paused_seconds"))
        return {"ok": True, "session_id": session_id, **out}
    # No process holds a pause: rebuild from the checkpoint if one is open.
    try:
        out = await rebuild_paused_run(org_id, session_id, by)
    except RebuildRefused as exc:
        raise refuse(exc.status, str(exc)) from None
    _audit("agent.run.resume", current_user, org_id, session_id, request, mode="rebuilt",
           revived=out.get("revived"))
    return {"ok": True, "session_id": session_id, **out}


class BatchPauseRequest(BaseModel):
    session_ids: List[str] = Field(min_length=1, max_length=100)
    reason: str = Field(default="", max_length=500)


def _caller_org(db: Session, user: User) -> int:
    from app.api.routes.agent import _resolve_agent_organization_id

    org_id = _resolve_agent_organization_id(user, db)
    if not org_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(org_id)


async def _batch(db: Session, user: User, request: Request, session_ids: List[str], apply) -> tuple:
    done: List[Dict[str, Any]] = []
    refused: List[Dict[str, Any]] = []
    for sid in dict.fromkeys(s.strip() for s in session_ids):
        if not sid or len(sid) > 64:
            refused.append({"session_id": sid[:64], "status": 400, "reason": "invalid session_id"})
            continue
        try:
            out = await apply(sid)
        except HTTPException as exc:
            refused.append({"session_id": sid, "status": exc.status_code, "reason": str(exc.detail)})
            continue
        done.append({k: out.get(k) for k in ("session_id", "state", "resume_mode") if k in out})
    return done, refused


@router.post("/sessions/batch-pause")
async def batch_pause_runs(body: BatchPauseRequest, request: Request,
                           current_user: User = Depends(require_analyst),
                           db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Pause several runs; each goes through the single-run checks and audit."""
    _pause_enabled()
    org_id = _caller_org(db, current_user)
    reason = PauseRequest(reason=body.reason)

    async def apply(sid: str) -> Dict[str, Any]:
        return await pause_run(sid, reason, request, current_user=current_user, db=db)

    done, refused = await _batch(db, current_user, request, body.session_ids, apply)
    _audit("agent.run.batch_pause", current_user, org_id, f"{len(done)} sessions", request,
           paused=[d["session_id"] for d in done], refused=refused, reason=body.reason[:200])
    return {"paused": done, "refused": refused}


@router.post("/sessions/batch-resume")
async def batch_resume_runs(body: BatchPauseRequest, request: Request,
                            current_user: User = Depends(require_analyst),
                            db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Resume several paused runs (live release or rebuild from checkpoint)."""
    _pause_enabled()
    org_id = _caller_org(db, current_user)

    async def apply(sid: str) -> Dict[str, Any]:
        return await resume_run(sid, request, current_user=current_user, db=db)

    done, refused = await _batch(db, current_user, request, body.session_ids, apply)
    _audit("agent.run.batch_resume", current_user, org_id, f"{len(done)} sessions", request,
           resumed=[d["session_id"] for d in done], refused=refused)
    return {"resumed": done, "refused": refused}


class RebuildRefused(ValueError):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status


async def rebuild_paused_run(org_id: int, session_id: str, by: str) -> Dict[str, Any]:
    """Continue a paused run whose process ended, from its saved checkpoint.

    Uses the rerun revive path: same session and conversation, brain and work
    items restored from the run snapshot, the deadline re-armed with what was
    left at the pause. Raises RebuildRefused (``status`` = HTTP code)."""
    from app.services.agent import run_pause

    await asyncio.to_thread(run_pause.sweep_expired, org_id, session_id)
    row = await asyncio.to_thread(run_pause.active_row, org_id, session_id)
    if row is None:
        raise RebuildRefused(409, "the run is not paused")
    if _live(session_id):
        raise RebuildRefused(409, "the run is still running; its pause is being applied, try again")

    def _conv():
        with run_pause._session() as db:
            conv = _conversation(db, org_id, session_id)
            if conv is not None:
                db.expunge(conv)
            return conv

    conv = await asyncio.to_thread(_conv)
    if conv is None or (conv.mode or "assist") == "pilot":
        raise RebuildRefused(409, "this run cannot be rebuilt here (pilot or missing "
                                  "conversation); start a new run instead")
    admitted, why = run_pause.admit_rebuild(session_id, org_id)
    if not admitted:
        raise RebuildRefused(429, why or "the organization cannot start another run now")
    checkpoint = dict(row.checkpoint or {})
    remaining = checkpoint.get("deadline_remaining_seconds")
    await asyncio.to_thread(run_pause.close_rows, org_id, session_id, "resumed",
                            "rebuilt from the checkpoint", by=by, mode="rebuilt")
    revived = await revive_run(session_id, org_id, conv, _resume_note(checkpoint),
                               run_max_seconds=int(remaining) if remaining else None)
    # f4a: past the concurrency cap the rebuilt run waits in the run queue
    # (it then starts with the run's default deadline, not the remainder).
    state = "queued" if revived == "queued" else ("running" if revived else "resumed")
    return {"state": state, "resume_mode": "rebuilt",
            "revived": revived, "deadline_remaining_seconds": remaining}
