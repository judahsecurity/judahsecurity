"""Target-gate exemptions and posture API (n5, T61).

* ``GET    /agent/target-gate/exemptions``: active exemptions (viewer; ``include_removed``).
* ``POST   /agent/target-gate/exemptions``: add one (admin, audited, reason required).
* ``POST   /agent/target-gate/exemptions/validate``: dry run of the checks (admin).
* ``DELETE /agent/target-gate/exemptions/{id}?reason=``: remove (admin, audited).
* ``GET    /agent/target-gate/exemptions/history``: every change, newest first (admin).
* ``GET    /agent/target-gate/posture``: unfinished runs that are ungated, opted
  out of the RoE, or in turbo (viewer).

Superusers may pass ``organization_id``; everyone else acts on their own org.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_viewer
from app.models.user import User
from app.services.agent import target_gate

router = APIRouter(prefix="/agent/target-gate", tags=["Agent target gate"])


class ExemptionPayload(BaseModel):
    host: str = Field(..., min_length=1, max_length=300)
    reason: str = Field(default="", max_length=2000)
    allow_private: bool = False


def _org(user: User, organization_id: Optional[int] = None) -> int:
    if organization_id is not None and getattr(user, "is_superuser", False):
        return int(organization_id)
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _actor(user: User) -> str:
    return getattr(user, "email", None) or getattr(user, "username", None) or f"user:{user.id}"


def _audit(action: str, user: User, org: int, target: str, detail: Dict[str, Any],
           request: Any = None, outcome: str = "success") -> None:
    from app.services.platform_audit import record

    record(action, user=user, organization_id=org, target=target, detail=detail,
           request=request, outcome=outcome)


@router.get("/exemptions")
def get_exemptions(include_removed: bool = False, organization_id: Optional[int] = None,
                   current_user: User = Depends(require_viewer),
                   db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    return {"organization_id": org, "enabled": target_gate._flag(),
            "exemptions": target_gate.list_exemptions(db, org, include_removed=include_removed)}


@router.get("/exemptions/history")
def get_history(limit: int = Query(200, ge=1, le=1000), organization_id: Optional[int] = None,
                current_user: User = Depends(require_admin),
                db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    return {"organization_id": org, "changes": target_gate.history(db, org, limit)}


@router.post("/exemptions/validate")
def validate_exemption(payload: ExemptionPayload,
                       current_user: User = Depends(require_admin)) -> Dict[str, Any]:
    try:
        checked = target_gate.validate_host(payload.host, allow_private=payload.allow_private)
    except target_gate.ExemptionRefused as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, **checked}


@router.post("/exemptions", status_code=201)
def add_exemption(payload: ExemptionPayload, request: Request,
                  organization_id: Optional[int] = None,
                  current_user: User = Depends(require_admin),
                  db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Runs in the threadpool: validation resolves the name."""
    org = _org(current_user, organization_id)
    try:
        row = target_gate.add_exemption(db, org, payload.host, reason=payload.reason,
                                        actor=_actor(current_user),
                                        allow_private=payload.allow_private)
    except target_gate.ExemptionRefused as exc:
        _audit("agent.target_gate.exemption_refused", current_user, org, payload.host[:255],
               {"reason": str(exc)[:500], "allow_private": payload.allow_private}, request,
               outcome="failure")
        raise HTTPException(status_code=422, detail=str(exc))
    _audit("agent.target_gate.exemption_add", current_user, org, row["host"],
           {"id": row["id"], "reason": row["reason"], "allow_private": row["allow_private"],
            "resolved": row["resolved"]}, request)
    return row


@router.delete("/exemptions/{exemption_id}")
def remove_exemption(exemption_id: int, request: Request,
                     reason: str = Query(..., min_length=3, max_length=2000),
                     organization_id: Optional[int] = None,
                     current_user: User = Depends(require_admin),
                     db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    try:
        row = target_gate.remove_exemption(db, org, exemption_id, reason=reason,
                                           actor=_actor(current_user))
    except target_gate.ExemptionRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    if row is None:
        raise HTTPException(status_code=404, detail="Exemption not found")
    _audit("agent.target_gate.exemption_remove", current_user, org, row["host"],
           {"id": row["id"], "reason": reason}, request)
    return row


@router.get("/posture")
def get_posture(organization_id: Optional[int] = None,
                current_user: User = Depends(require_viewer),
                db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    return target_gate.posture(db, org)
