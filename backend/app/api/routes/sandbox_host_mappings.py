"""Operator host mappings for the sandbox (n2, P77).

* ``GET    /agent/sandbox/host-mappings``: the org's mappings (viewer).
* ``POST   /agent/sandbox/host-mappings/validate``: dry run of the checks (admin).
* ``POST   /agent/sandbox/host-mappings``: add one (admin, audited; refusals audited).
* ``PUT    /agent/sandbox/host-mappings/{id}``: change one (admin, audited).
* ``DELETE /agent/sandbox/host-mappings/{id}``: remove one (admin, audited).

A mapping with ``session_id`` applies to that agent session only (checked to
belong to the organization). Superusers may pass ``organization_id``.
See ``services/agent/sandbox_host_mappings.py`` for the rules.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_viewer
from app.models.user import User
from app.services.agent import sandbox_host_mappings as mappings

router = APIRouter(prefix="/agent/sandbox", tags=["Agent sandbox host mappings"])


class MappingPayload(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=253)
    addresses: List[str] = Field(..., min_length=1, max_length=mappings.MAX_ADDRESSES)
    reason: str = Field(default="", max_length=2000)
    enabled: bool = True
    session_id: Optional[str] = Field(default=None, max_length=64)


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


def _session(db: Session, user: User, org: int, session_id: Optional[str]) -> Optional[str]:
    if not session_id:
        return None
    from app.api.routes.agent import _require_session_org

    owner = _require_session_org(db, user, session_id)
    if owner is not None and int(owner) != int(org):
        raise HTTPException(status_code=404, detail="Session not found")
    return session_id


def _public(payload: MappingPayload) -> Dict[str, Any]:
    return {"hostname": payload.hostname[:253], "addresses": payload.addresses[:mappings.MAX_ADDRESSES],
            "session_id": payload.session_id, "enabled": payload.enabled}


@router.get("/host-mappings")
def list_mappings(organization_id: Optional[int] = None, current_user: User = Depends(require_viewer),
                  db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    return {"organization_id": org, "enabled": mappings.enabled(),
            "mappings": mappings.list_mappings(db, org)}


@router.post("/host-mappings/validate")
def validate_mapping(payload: MappingPayload, organization_id: Optional[int] = None,
                     current_user: User = Depends(require_admin),
                     db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    session_id = _session(db, current_user, org, payload.session_id)
    try:
        host, checked = mappings.validate(db, org, payload.hostname, payload.addresses, session_id)
    except mappings.MappingRefused as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "hostname": host, "addresses": checked}


@router.post("/host-mappings", status_code=201)
def create_mapping(payload: MappingPayload, request: Request, organization_id: Optional[int] = None,
                   current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    org = _org(current_user, organization_id)
    session_id = _session(db, current_user, org, payload.session_id)
    try:
        row = mappings.save(db, org, hostname=payload.hostname, addresses=payload.addresses,
                            reason=payload.reason, enabled_=payload.enabled, session_id=session_id,
                            actor=_actor(current_user))
    except mappings.MappingRefused as exc:
        db.rollback()
        _audit("agent.sandbox_host_mapping.refused", current_user, org, f"host:{payload.hostname[:253]}",
               {**_public(payload), "reason": str(exc)}, request, outcome="denied")
        raise HTTPException(status_code=422, detail=str(exc)) from None
    out = mappings.to_dict(row)
    _audit("agent.sandbox_host_mapping.create", current_user, org, f"sandbox_host_mapping:{row.id}",
           {k: out[k] for k in ("hostname", "addresses", "session_id", "enabled", "reason")}, request)
    return out


@router.put("/host-mappings/{mapping_id}")
def update_mapping(mapping_id: int, payload: MappingPayload, request: Request,
                   organization_id: Optional[int] = None,
                   current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    org = _org(current_user, organization_id)
    row = mappings.get(db, org, mapping_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Mapping not found")
    session_id = _session(db, current_user, org, payload.session_id)
    before = mappings.to_dict(row)
    try:
        row = mappings.save(db, org, hostname=payload.hostname, addresses=payload.addresses,
                            reason=payload.reason, enabled_=payload.enabled, session_id=session_id,
                            actor=_actor(current_user), row=row)
    except mappings.MappingRefused as exc:
        db.rollback()
        _audit("agent.sandbox_host_mapping.refused", current_user, org,
               f"sandbox_host_mapping:{mapping_id}", {**_public(payload), "reason": str(exc)},
               request, outcome="denied")
        raise HTTPException(status_code=422, detail=str(exc)) from None
    after = mappings.to_dict(row)
    changed = {k: {"from": before[k], "to": after[k]} for k in after
               if k not in ("updated_at",) and before.get(k) != after[k]}
    _audit("agent.sandbox_host_mapping.update", current_user, org, f"sandbox_host_mapping:{row.id}",
           {"hostname": row.hostname, "changed": changed}, request)
    return after


@router.delete("/host-mappings/{mapping_id}", status_code=204)
def delete_mapping(mapping_id: int, request: Request, organization_id: Optional[int] = None,
                   current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    org = _org(current_user, organization_id)
    row = mappings.get(db, org, mapping_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Mapping not found")
    detail = {"hostname": row.hostname, "addresses": list(row.addresses or []), "session_id": row.session_id}
    db.delete(row)
    db.commit()
    _audit("agent.sandbox_host_mapping.delete", current_user, org, f"sandbox_host_mapping:{mapping_id}",
           detail, request)
