"""Operator control of a live agent run (parity phase P5).

All routes are under ``/agent/sessions/{session_id}`` and tenant-checked with
``_require_session_org``. Reads need a viewer; anything that changes the run
needs an analyst.

* ``GET  /run-control``: one view for the Run control panel.
* ``GET/POST /constraints``, ``PATCH/DELETE /constraints/{id}``: durable
  allow/deny constraints and hints (steers are stored as hints too).
* ``GET /specialists``; ``POST /specialists/{id}/steer|kill|answer``: one
  running specialist, without stopping the run.
* ``GET/POST /findings/deepen``, ``GET /findings/deepenable``: queue a
  critical follow-up for a finding into the session's task graph.
* ``GET/POST /side-questions``: ask about the run from a read-only snapshot.
* ``GET/POST /credentials``, ``POST /credentials/{id}/rotate|approve``,
  ``DELETE /credentials/{id}``: encrypted test identities, masked in output.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_analyst, require_viewer
from app.models.user import User
from app.services.agent import operator_constraints, operator_deepen, session_credentials
from app.services.agent import side_questions, specialist_control

router = APIRouter(prefix="/agent/sessions", tags=["agent-run-control"])


def _session_org(db: Session, current_user: User, session_id: str) -> int:
    from app.api.routes.agent import _require_session_org

    if not session_id or len(session_id) > 64:
        raise HTTPException(status_code=400, detail="invalid session_id")
    return _require_session_org(db, current_user, session_id)


def _actor(user: User) -> str:
    return getattr(user, "email", None) or getattr(user, "username", None) or f"user:{user.id}"


def _audit(user: User, action: str, organization_id: Optional[int], target: str,
           detail: Dict[str, Any]) -> None:
    from app.services.platform_audit import record as audit

    audit(action, user=user, organization_id=organization_id, target=target, detail=detail)


# --------------------------------------------------------------------------
# overview
# --------------------------------------------------------------------------


@router.get("/{session_id}/run-control")
def run_control_view(session_id: str, current_user: User = Depends(require_viewer),
                     db: Session = Depends(get_db)):
    from app.core.config import settings
    from app.services.agent.run_control import has_running_task

    org_id = _session_org(db, current_user, session_id)
    return {
        "session_id": session_id,
        "run_in_progress": has_running_task(session_id),
        "specialists": specialist_control.list_specialists(session_id),
        "pending_questions": specialist_control.pending_questions(session_id),
        "constraints": operator_constraints.list_constraints(org_id, session_id, db=db),
        "deepen_requests": operator_deepen.list_deepen(org_id, session_id, db=db),
        "flags": {
            "constraints": bool(getattr(settings, "AGENT_OPERATOR_CONSTRAINTS", True)),
            "specialist_ask_operator": bool(getattr(settings, "AGENT_SPECIALIST_ASK_OPERATOR", False)),
            "side_questions": bool(getattr(settings, "AGENT_SIDE_QUESTIONS", True)),
            "hypothesis_reopen_gate": bool(getattr(settings, "AGENT_HYPOTHESIS_REOPEN_GATE", False)),
        },
    }


# --------------------------------------------------------------------------
# constraints (E6, E7, T36)
# --------------------------------------------------------------------------


class ConstraintIn(BaseModel):
    kind: str = Field(pattern="^(allow|deny|hint)$")
    text: str = Field(min_length=1, max_length=operator_constraints.MAX_TEXT)


class ConstraintPatch(BaseModel):
    kind: Optional[str] = Field(default=None, pattern="^(allow|deny|hint)$")
    text: Optional[str] = Field(default=None, min_length=1, max_length=operator_constraints.MAX_TEXT)
    active: Optional[bool] = None


@router.get("/{session_id}/constraints")
def list_constraints(session_id: str, current_user: User = Depends(require_viewer),
                     db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    rows = operator_constraints.list_constraints(org_id, session_id, db=db)
    return {"constraints": rows,
            "prompt_block": operator_constraints.format_block(rows)}


@router.post("/{session_id}/constraints", status_code=201)
def add_constraint(session_id: str, payload: ConstraintIn,
                   current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    try:
        row = operator_constraints.add_constraint(org_id, session_id, kind=payload.kind,
                                                  text=payload.text, origin="human",
                                                  created_by=_actor(current_user), db=db)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit(current_user, "agent.constraint_added", org_id, session_id,
           {"id": row["id"], "kind": row["kind"]})
    return row


@router.patch("/{session_id}/constraints/{constraint_id}")
def patch_constraint(session_id: str, constraint_id: int, payload: ConstraintPatch,
                     current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    try:
        row = operator_constraints.update_constraint(org_id, session_id, constraint_id,
                                                     text=payload.text, kind=payload.kind,
                                                     active=payload.active, db=db)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if row is None:
        raise HTTPException(status_code=404, detail="constraint not found")
    _audit(current_user, "agent.constraint_updated", org_id, session_id,
           {"id": constraint_id, "fields": sorted(payload.model_dump(exclude_none=True))})
    return row


@router.delete("/{session_id}/constraints/{constraint_id}")
def delete_constraint(session_id: str, constraint_id: int,
                      current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    if not operator_constraints.delete_constraint(org_id, session_id, constraint_id, db=db):
        raise HTTPException(status_code=404, detail="constraint not found")
    _audit(current_user, "agent.constraint_deleted", org_id, session_id, {"id": constraint_id})
    return {"deleted": True, "id": constraint_id}


# --------------------------------------------------------------------------
# running specialists (E8, E9, T43)
# --------------------------------------------------------------------------


class SpecialistMessage(BaseModel):
    message: str = Field(min_length=1, max_length=specialist_control.MAX_MESSAGE)


class SpecialistKill(BaseModel):
    reason: str = Field(default="", max_length=300)


class SpecialistAnswer(BaseModel):
    question_id: str = Field(default="", max_length=64)
    answer: str = Field(min_length=1, max_length=specialist_control.MAX_MESSAGE)


@router.get("/{session_id}/specialists")
def list_specialists(session_id: str, current_user: User = Depends(require_viewer),
                     db: Session = Depends(get_db)):
    _session_org(db, current_user, session_id)
    return {"specialists": specialist_control.list_specialists(session_id),
            "pending_questions": specialist_control.pending_questions(session_id)}


@router.post("/{session_id}/specialists/{specialist_id}/steer")
def steer_specialist(session_id: str, specialist_id: str, payload: SpecialistMessage,
                     current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    try:
        out = specialist_control.steer(session_id, specialist_id, payload.message,
                                       by=_actor(current_user))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit(current_user, "agent.specialist_steered", org_id, session_id,
           {"specialist_id": specialist_id, "delivered": out["delivered"]})
    return out


@router.post("/{session_id}/specialists/{specialist_id}/kill")
def kill_specialist(session_id: str, specialist_id: str, payload: SpecialistKill,
                    current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    try:
        out = specialist_control.kill(session_id, specialist_id, reason=payload.reason,
                                      by=_actor(current_user))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _audit(current_user, "agent.specialist_killed", org_id, session_id,
           {"specialist_id": specialist_id, "specialist": out["specialist"]["specialist"],
            "tool_inflight": out["tool_inflight"]})
    return out


@router.post("/{session_id}/specialists/{specialist_id}/answer")
def answer_specialist(session_id: str, specialist_id: str, payload: SpecialistAnswer,
                      current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    try:
        delivered = specialist_control.answer(session_id, specialist_id, payload.question_id,
                                              payload.answer, by=_actor(current_user))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit(current_user, "agent.specialist_answered", org_id, session_id,
           {"specialist_id": specialist_id})
    return {"delivered": delivered}


# --------------------------------------------------------------------------
# deepen finding (E10)
# --------------------------------------------------------------------------


class DeepenIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    vuln_type: str = Field(default="", max_length=64)
    target: str = Field(default="", max_length=500)
    evidence: str = Field(default="", max_length=4000)
    note: str = Field(default="", max_length=1000)
    finding_ref: str = Field(default="", max_length=128)


@router.get("/{session_id}/findings/deepen")
def list_deepen(session_id: str, current_user: User = Depends(require_viewer),
                db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return {"requests": operator_deepen.list_deepen(org_id, session_id, db=db)}


@router.get("/{session_id}/findings/deepenable")
async def deepenable_findings(session_id: str, current_user: User = Depends(require_viewer),
                              db: Session = Depends(get_db)):
    """Confirmed findings and candidates of this session, from its run snapshot."""
    from app.services.agent.run_snapshot import load_run_snapshot

    org_id = _session_org(db, current_user, session_id)
    snap = await asyncio.to_thread(load_run_snapshot, org_id, session_id)
    brain = (snap or {}).get("engagement_brain") or {}
    items = [{"ref": f"finding:{i}", "title": str(t)[:300], "kind": "confirmed"}
             for i, t in enumerate(brain.get("confirmed_findings") or [])]
    for cand in (brain.get("candidates") or [])[-40:]:
        if not isinstance(cand, dict) or not (cand.get("title") or cand.get("id")):
            continue
        items.append({"ref": f"candidate:{cand.get('id') or ''}",
                      "title": str(cand.get("title") or cand.get("id"))[:300],
                      "kind": "candidate", "status": cand.get("status") or "",
                      "vuln_type": str(cand.get("vulnerability_class") or cand.get("vuln_type") or "")[:64],
                      "target": str(cand.get("target") or cand.get("url") or "")[:500]})
    return {"findings": items}


@router.post("/{session_id}/findings/deepen", status_code=202)
def deepen_finding(session_id: str, payload: DeepenIn,
                   current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.services.agent.run_control import has_running_task

    org_id = _session_org(db, current_user, session_id)
    try:
        row = operator_deepen.queue_deepen(org_id, session_id, **payload.model_dump(),
                                           created_by=_actor(current_user), db=db)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit(current_user, "agent.finding_deepen_queued", org_id, session_id,
           {"id": row["id"], "title": row["title"][:120]})
    return {**row, "run_in_progress": has_running_task(session_id),
            "applies": "next think turn of a running assessment, else the next run or resume"}


# --------------------------------------------------------------------------
# side questions (E44)
# --------------------------------------------------------------------------


class SideQuestionIn(BaseModel):
    question: str = Field(min_length=1, max_length=side_questions.MAX_QUESTION)


@router.get("/{session_id}/side-questions")
async def list_side_questions(session_id: str, current_user: User = Depends(require_viewer),
                              db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return {"items": await asyncio.to_thread(side_questions.list_questions, org_id, session_id)}


@router.post("/{session_id}/side-questions")
async def ask_side_question(session_id: str, payload: SideQuestionIn,
                            current_user: User = Depends(require_analyst),
                            db: Session = Depends(get_db)):
    if not side_questions.enabled():
        raise HTTPException(status_code=404, detail="side questions are disabled")
    org_id = _session_org(db, current_user, session_id)
    try:
        return await side_questions.ask(org_id, session_id, payload.question,
                                        user_id=current_user.id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


# --------------------------------------------------------------------------
# credentials tab (T44)
# --------------------------------------------------------------------------


class CredentialSecret(BaseModel):
    username: str = Field(default="", max_length=200)
    password: str = Field(default="", max_length=500)
    cookies: Any = None
    headers: Optional[Dict[str, str]] = None


class CredentialIn(CredentialSecret):
    name: str = Field(min_length=1, max_length=40)
    target: str = Field(min_length=1, max_length=500)
    role: str = Field(default="", max_length=100)
    tenant: str = Field(default="", max_length=100)


@router.get("/{session_id}/credentials")
def list_credentials(session_id: str, current_user: User = Depends(require_analyst),
                     db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    return {"credentials": session_credentials.list_credentials(org_id, session_id, db=db)}


@router.post("/{session_id}/credentials", status_code=201)
def add_credential(session_id: str, payload: CredentialIn,
                   current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    secret = payload.model_dump(include={"username", "password", "cookies", "headers"})
    try:
        row = session_credentials.add_credential(org_id, session_id, name=payload.name,
                                                 target=payload.target, secret=secret,
                                                 role=payload.role, tenant=payload.tenant,
                                                 origin="human", created_by=_actor(current_user),
                                                 db=db)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit(current_user, "agent.credential_added", org_id, session_id,
           {"id": row["id"], "name": row["name"], "target": row["target"]})
    return row


@router.post("/{session_id}/credentials/{credential_id}/rotate")
def rotate_credential(session_id: str, credential_id: str, payload: CredentialSecret,
                      current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    try:
        row = session_credentials.rotate_credential(org_id, session_id, credential_id,
                                                    secret=payload.model_dump(),
                                                    by=_actor(current_user), db=db)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if row is None:
        raise HTTPException(status_code=404, detail="credential not found")
    _audit(current_user, "agent.credential_rotated", org_id, session_id,
           {"id": credential_id, "version": row["version"]})
    return row


@router.post("/{session_id}/credentials/{credential_id}/approve")
def approve_credential(session_id: str, credential_id: str,
                       current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    row = session_credentials.approve_credential(org_id, session_id, credential_id,
                                                 by=_actor(current_user), db=db)
    if row is None:
        raise HTTPException(status_code=404, detail="credential not found")
    _audit(current_user, "agent.credential_approved", org_id, session_id,
           {"id": credential_id, "name": row["name"], "origin": row["origin"]})
    return row


@router.delete("/{session_id}/credentials/{credential_id}")
def delete_credential(session_id: str, credential_id: str,
                      current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    org_id = _session_org(db, current_user, session_id)
    if not session_credentials.delete_credential(org_id, session_id, credential_id, db=db):
        raise HTTPException(status_code=404, detail="credential not found")
    _audit(current_user, "agent.credential_deleted", org_id, session_id, {"id": credential_id})
    return {"deleted": True, "id": credential_id}
