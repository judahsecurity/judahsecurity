"""Hash-chained governance audit: list, verify and export (org admins; superusers any org).

Lives under ``/audit/chain`` so the existing ``audit.read`` route permission
applies. See ``app/services/audit_chain.py``.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.db.database import get_db
from app.models.governance_audit import GovernanceAuditRecord
from app.models.user import User
from app.services import audit_chain

router = APIRouter(prefix="/audit/chain", tags=["Audit"])


def _org(user: User, organization_id: Optional[int]) -> int:
    if user.is_superuser:
        return int(organization_id if organization_id is not None else (user.organization_id or 0))
    if not user.organization_id:
        raise HTTPException(status_code=403, detail="No organization")
    if organization_id is not None and organization_id != user.organization_id:
        raise HTTPException(status_code=403, detail="Access denied")
    return int(user.organization_id)


@router.get("")
def list_chain(
    organization_id: Optional[int] = None,
    event_type: Optional[str] = Query(None, description="Exact type or prefix with *"),
    run_id: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    org = _org(current_user, organization_id)
    query = db.query(GovernanceAuditRecord).filter(GovernanceAuditRecord.chain_org == org)
    if event_type:
        query = query.filter(GovernanceAuditRecord.event_type.like(event_type.rstrip("*") + "%"))
    if run_id:
        query = query.filter(GovernanceAuditRecord.run_id == run_id)
    query = query.order_by(GovernanceAuditRecord.seq.desc())
    return {"total": query.count(),
            "items": [audit_chain.to_dict(row) for row in query.offset(offset).limit(limit)]}


@router.get("/verify")
def verify_chain(
    organization_id: Optional[int] = None,
    current_user: User = Depends(require_admin),
):
    org = _org(current_user, organization_id)
    from app.services.platform_audit import record as audit

    result = audit_chain.verify_chain(org)
    audit("audit.chain_verify", user=current_user, organization_id=org or None,
          target="governance_audit_chain", outcome="success" if result["ok"] else "failed",
          detail={"checked": result["checked"], "first_break": result.get("first_break")})
    return result


@router.get("/export")
def export_chain(
    organization_id: Optional[int] = None,
    current_user: User = Depends(require_admin),
):
    org = _org(current_user, organization_id)
    from app.services.platform_audit import record as audit

    audit("audit.chain_export", user=current_user, organization_id=org or None,
          target="governance_audit_chain")
    return StreamingResponse(
        audit_chain.export_chain(org), media_type="application/x-ndjson",
        headers={"Content-Disposition": f'attachment; filename="audit_chain_org{org}.jsonl"'},
    )
