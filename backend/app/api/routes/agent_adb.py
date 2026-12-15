"""Registered Android device endpoints for controlled ADB access (n7, T57).

* ``GET    /agent/adb/endpoints``: the org's endpoints (viewer).
* ``POST   /agent/adb/endpoints/validate``: dry run of the checks (admin).
* ``POST   /agent/adb/endpoints``: register one (admin, audited; refusals audited).
* ``PUT    /agent/adb/endpoints/{id}``: change one (admin, audited).
* ``DELETE /agent/adb/endpoints/{id}``: remove one (admin, audited).
* ``GET    /agent/sessions/{id}/adb``: the session's allow_adb / deny_adb
  decisions from the egress ledger (viewer, org-checked).

Superusers may pass ``organization_id``; everyone else acts on their own org.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_viewer
from app.models.user import User
from app.services.agent import adb_access

router = APIRouter(prefix="/agent", tags=["Agent ADB access"])


class EndpointPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    host: str = Field(..., min_length=1, max_length=255)
    port: Optional[int] = None
    mode: str = "server"
    serials: List[str] = Field(default_factory=list)
    allow_install: bool = False
    forward_ports: List[int] = Field(default_factory=list)
    push_prefixes: Optional[List[str]] = None
    lab_loopback: bool = False
    reason: str = Field(default="", max_length=2000)
    enabled: bool = True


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


def _validated(payload: EndpointPayload) -> Dict[str, Any]:
    return adb_access.validate_endpoint(
        name=payload.name, host=payload.host, port=payload.port, mode=payload.mode,
        serials=payload.serials, lab_loopback=payload.lab_loopback, reason=payload.reason,
        forward_ports=payload.forward_ports, push_prefixes=payload.push_prefixes)


def _public(payload: EndpointPayload) -> Dict[str, Any]:
    return {"name": payload.name, "host": payload.host, "port": payload.port, "mode": payload.mode,
            "serials": payload.serials[:64], "lab_loopback": payload.lab_loopback,
            "allow_install": payload.allow_install}


@router.get("/adb/endpoints")
def list_endpoints(organization_id: Optional[int] = None, current_user: User = Depends(require_viewer),
                   db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    return {"organization_id": org, "enabled": adb_access.enabled(),
            "endpoints": adb_access.list_endpoints(db, org)}


@router.post("/adb/endpoints/validate")
def validate_endpoint(payload: EndpointPayload, current_user: User = Depends(require_admin)) -> Dict[str, Any]:
    try:
        return {"ok": True, **_validated(payload)}
    except adb_access.EndpointRefused as exc:
        return {"ok": False, "error": str(exc)}


@router.post("/adb/endpoints", status_code=201)
def create_endpoint(payload: EndpointPayload, request: Request, organization_id: Optional[int] = None,
                    current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    org = _org(current_user, organization_id)
    try:
        fields = _validated(payload)
        row = adb_access.create_endpoint(db, org, fields, allow_install=payload.allow_install,
                                         enabled_=payload.enabled, actor=_actor(current_user))
    except adb_access.EndpointRefused as exc:
        _audit("agent.adb_endpoint.refused", current_user, org, f"adb:{payload.host}",
               {**_public(payload), "reason": str(exc)}, request, outcome="denied")
        raise HTTPException(status_code=422, detail=str(exc)) from None
    out = adb_access.to_dict(row)
    _audit("agent.adb_endpoint.create", current_user, org, f"adb_endpoint:{row.id}",
           {k: out[k] for k in ("name", "host", "port", "mode", "serials", "allow_install",
                                "lab_loopback", "reason", "resolved", "forward_ports")}, request)
    return out


@router.put("/adb/endpoints/{endpoint_id}")
def update_endpoint(endpoint_id: int, payload: EndpointPayload, request: Request,
                    organization_id: Optional[int] = None,
                    current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    org = _org(current_user, organization_id)
    row = adb_access.get_endpoint(db, org, endpoint_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    before = adb_access.to_dict(row)
    try:
        fields = _validated(payload)
        row = adb_access.update_endpoint(db, row, fields, allow_install=payload.allow_install,
                                         enabled_=payload.enabled)
    except adb_access.EndpointRefused as exc:
        _audit("agent.adb_endpoint.refused", current_user, org, f"adb_endpoint:{endpoint_id}",
               {**_public(payload), "reason": str(exc)}, request, outcome="denied")
        raise HTTPException(status_code=422, detail=str(exc)) from None
    after = adb_access.to_dict(row)
    changed = {k: {"from": before[k], "to": after[k]} for k in after
               if k not in ("updated_at",) and before.get(k) != after[k]}
    _audit("agent.adb_endpoint.update", current_user, org, f"adb_endpoint:{row.id}",
           {"name": row.name, "changed": changed}, request)
    return after


@router.delete("/adb/endpoints/{endpoint_id}", status_code=204)
def delete_endpoint(endpoint_id: int, request: Request, organization_id: Optional[int] = None,
                    current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    org = _org(current_user, organization_id)
    row = adb_access.get_endpoint(db, org, endpoint_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    detail = {"name": row.name, "host": row.host, "port": row.port}
    db.delete(row)
    db.commit()
    adb_access._device_gate_changed(org)
    _audit("agent.adb_endpoint.delete", current_user, org, f"adb_endpoint:{endpoint_id}", detail, request)


@router.get("/sessions/{session_id}/adb")
def session_adb_decisions(session_id: str, current_user: User = Depends(require_viewer),
                          db: Session = Depends(get_db)) -> Dict[str, Any]:
    from app.api.routes.agent import _require_session_org
    from app.services.agent import egress_ledger

    _require_session_org(db, current_user, session_id)
    return {"session_id": session_id, "decisions": egress_ledger.adb_decisions(session_id)}
