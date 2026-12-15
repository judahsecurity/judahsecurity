"""Run concurrency cap and launch queue routes (f4a).

* ``GET    /agent/run-queue``               queued launches with positions, running count, caps (viewer)
* ``DELETE /agent/run-queue/{entry_id}``    cancel a queued launch (analyst, audited)
* ``GET    /agent/run-queue/settings``      the org's ``max_running_runs`` (viewer)
* ``PUT    /agent/run-queue/settings``      set it; 0 turns the cap off (admin, audited)

See ``app/services/agent/run_queue.py``.
"""

from __future__ import annotations

import asyncio
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_analyst, require_viewer
from app.models.user import User
from app.services import platform_audit

router = APIRouter(prefix="/agent", tags=["agent-run-queue"])


class QueueSettings(BaseModel):
    max_running_runs: int = Field(ge=0, le=1000)


def _org(db: Session, user: User) -> int:
    from app.api.routes.agent import _resolve_agent_organization_id

    org_id = _resolve_agent_organization_id(user, db)
    if not org_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(org_id)


def _by(user: User) -> str:
    return str(getattr(user, "email", "") or f"user:{user.id}")


@router.get("/run-queue/settings")
def get_queue_settings(current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    from app.services.agent import run_queue

    return run_queue.settings_view(db, _org(db, current_user))


@router.put("/run-queue/settings")
def put_queue_settings(body: QueueSettings, request: Request,
                       current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    from app.services.agent import run_queue

    org_id = _org(db, current_user)
    before = run_queue.settings_view(db, org_id)["max_running_runs"]
    try:
        result = run_queue.save_settings(db, org_id, body.max_running_runs, by=_by(current_user))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    platform_audit.record("agent.run_queue.settings", user=current_user, organization_id=org_id,
                          target="run concurrency", request=request,
                          detail={"from": before, "to": body.max_running_runs})
    return result


@router.get("/run-queue")
def get_run_queue(history: int = Query(20, ge=0, le=100),
                  current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    from app.services.agent import run_queue

    return run_queue.queue_state(db, _org(db, current_user), history=history)


@router.delete("/run-queue/{entry_id}")
async def cancel_queued_run(entry_id: int, request: Request,
                            reason: Optional[str] = Query(None, max_length=500),
                            current_user: User = Depends(require_analyst),
                            db: Session = Depends(get_db)):
    from app.api.routes.agent import _save_conversation
    from app.services.agent import run_queue

    org_id = _org(db, current_user)
    try:
        entry = await asyncio.to_thread(run_queue.cancel, org_id, entry_id, by=_by(current_user),
                                        reason=(reason or "cancelled by operator"))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    platform_audit.record("agent.run_queue.cancel", user=current_user, organization_id=org_id,
                          target=entry["session_id"], request=request,
                          detail={"entry_id": entry_id, "kind": entry["kind"], "reason": reason or ""})
    if entry.get("user_id"):
        try:
            await asyncio.to_thread(_save_conversation, None, entry["session_id"], entry["user_id"],
                                    org_id, "agent", "Queued run cancelled by an operator; it did "
                                    "not start.", mode=entry.get("mode") or "assist")
        except Exception:
            pass
    return entry
