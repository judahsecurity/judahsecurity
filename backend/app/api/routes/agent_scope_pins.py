"""Approved-target pins: list and revoke (parity T60).

An approved ``request_network_access`` request adds a host to one session's
scope, pinned to the addresses it resolved to. These routes list those grants
for a session or the whole organization and let an operator withdraw one
mid-run.

* ``GET /agent/scope-pins`` (viewer): approved (and, with
  ``include_revoked``, revoked) requests; ``session_id`` narrows to a session.
* ``POST /agent/scope-pins/{id}/revoke`` (analyst, the role that approves):
  the host leaves the session's scope before the next tool call, in this
  process and, through the coordination layer, in the process running the
  session. Audited as ``agent.scope.revoked``.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_analyst, require_viewer
from app.models.agent_traffic_shaping import AgentScopeRequest
from app.models.user import User
from app.services import platform_audit
from app.services.agent import scope_requests

router = APIRouter(prefix="/agent", tags=["Agent scope pins"])


def _org(user: User) -> int:
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _actor(user: User) -> str:
    return user.email or getattr(user, "username", "") or ""


@router.get("/scope-pins")
def list_scope_pins(session_id: Optional[str] = Query(None, max_length=64),
                    include_revoked: bool = False,
                    limit: int = Query(200, ge=1, le=500),
                    current_user: User = Depends(require_viewer),
                    db: Session = Depends(get_db)):
    org = _org(current_user)
    if session_id:
        from app.api.routes.agent import _require_session_org

        _require_session_org(db, current_user, session_id)
    statuses = ("approved", "revoked") if include_revoked else ("approved",)
    query = db.query(AgentScopeRequest).filter(AgentScopeRequest.organization_id == org,
                                               AgentScopeRequest.status.in_(statuses))
    if session_id:
        query = query.filter(AgentScopeRequest.session_id == session_id)
    rows = query.order_by(AgentScopeRequest.id.desc()).limit(limit).all()
    return {"pins": [scope_requests.to_dict(r) for r in rows]}


class Revocation(BaseModel):
    note: str = Field("", max_length=1000)


@router.post("/scope-pins/{request_id}/revoke")
def revoke_scope_pin(request_id: int, payload: Revocation,
                     current_user: User = Depends(require_analyst),
                     db: Session = Depends(get_db)):
    org = _org(current_user)
    row = db.get(AgentScopeRequest, request_id)
    if row is None or row.organization_id != org:
        raise HTTPException(status_code=404, detail="Request not found")
    try:
        out = scope_requests.revoke(db, row, by=_actor(current_user), note=payload.note)
    except scope_requests.NotApproved as exc:
        db.rollback()
        platform_audit.record("agent.scope.revoke_refused", user=current_user, organization_id=org,
                              target=row.host, outcome="denied",
                              detail={"request_id": request_id, "session_id": row.session_id,
                                      "reason": str(exc)})
        raise HTTPException(status_code=409, detail=str(exc))
    platform_audit.record("agent.scope.revoked", user=current_user, organization_id=org,
                          target=row.host,
                          detail={"request_id": request_id, "session_id": row.session_id,
                                  "pinned_addresses": out["pinned_addresses"],
                                  "note": payload.note,
                                  "processes_notified": out.get("processes_notified", 0)})
    out.pop("organization_id", None)
    return out
