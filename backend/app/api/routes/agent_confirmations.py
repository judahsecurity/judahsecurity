"""
Agent per-tool confirmation routes.

Workflow:

    1. Agent calls a dangerous tool.
    2. The confirmation gate returns ``{"decision": "confirm", "token": ...}``.
    3. Frontend/operator calls ``POST /agent/confirmations/{token}/decide``
       with ``{"approved": true|false, "reason": "..."}``.
    4. The paused agent tool-call resumes (approved) or fails (denied).

An org admin can also call ``POST /agent/confirmations/{token}/always-allow``
to save an ``auto`` approval rule for the pending command's prefix. The
command comes from the stored request, never from the caller, and the request
itself stays pending until someone decides it.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import require_analyst
from app.db.database import get_db
from app.models.project_settings import ProjectSettings
from app.models.user import User, UserRole
from app.services.agent.confirmation_service import get_store, preview_tool_args
from app.services.agent.governance.approvals import check_approver, public_view, record_decision

router = APIRouter(prefix="/agent/confirmations", tags=["agent-confirmations"])


class DecidePayload(BaseModel):
    approved: bool
    reason: Optional[str] = None


@router.get("")
def list_confirmations(
    organization_id: Optional[int] = None,
    session_id: Optional[str] = None,
    current_user: User = Depends(require_analyst),
):
    org_id = organization_id
    if not current_user.is_superuser and organization_id and current_user.organization_id != organization_id:
        raise HTTPException(status_code=403, detail="Access denied")
    if not current_user.is_superuser and org_id is None:
        org_id = current_user.organization_id
    pending = get_store().list_pending(organization_id=org_id, session_id=session_id)
    return [
        {
            "token": pc.token,
            "tool_name": pc.tool_name,
            "tool_args": preview_tool_args(pc.tool_args),
            "organization_id": pc.organization_id,
            "session_id": pc.session_id,
            "created_at": pc.created_at,
            "timeout_seconds": pc.timeout_seconds,
            "status": pc.status,
            # Set when the AI reviewer passed this call to a human, with its reason.
            "ai_review": pc.ai_review,
            # Risky class / risk score reasons when governance requires a human.
            "governance": public_view(pc),
        }
        for pc in pending
    ]


@router.post("/{token}/decide", status_code=status.HTTP_200_OK)
def decide_confirmation(
    token: str,
    payload: DecidePayload,
    current_user: User = Depends(require_analyst),
):
    pc = get_store().get(token)
    if not pc:
        raise HTTPException(status_code=404, detail="Unknown or expired confirmation token")
    if not current_user.is_superuser and pc.organization_id and pc.organization_id != current_user.organization_id:
        raise HTTPException(status_code=403, detail="Access denied to this confirmation")
    refusal = check_approver(pc, current_user, approved=payload.approved, reason=payload.reason or "")
    if refusal:
        raise HTTPException(status_code=refusal[0], detail=refusal[1])
    decided = get_store().decide(
        token,
        approved=payload.approved,
        decided_by=current_user.email or current_user.username or "",
        reason=payload.reason or "",
    )
    if not decided:
        raise HTTPException(status_code=409, detail="Confirmation is no longer pending; refresh the approval queue")
    from app.services.platform_audit import record as audit

    audit("agent.confirmation_" + ("approve" if payload.approved else "deny"), user=current_user,
          organization_id=pc.organization_id, target=getattr(pc, "tool_name", "") or "",
          detail={"session_id": getattr(pc, "session_id", ""), "reason": payload.reason or ""})
    record_decision(pc, current_user, approved=payload.approved, reason=payload.reason or "")
    return {
        "token": decided.token,
        "status": decided.status,
        "decided_by": decided.decided_by,
        "reason": decided.reason,
        "decided_at": decided.decided_at,
    }


@router.post("/{token}/always-allow", status_code=status.HTTP_200_OK)
def always_allow_confirmation(
    token: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Save an ``auto`` rule for this pending command's prefix (org admins).

    Takes no body: the command is the one stored with the request. Programs
    that can run arbitrary code, and tools that always need a person, are
    refused. Deny rules, deny policy, Rules of Engagement, pilots and
    governance still apply over the new rule. The request stays pending.
    """
    from app.services.agent.approval_rules import RuleError, always_allow_rule
    from app.services.platform_audit import record as audit

    pc = get_store().get(token)
    if not pc:
        raise HTTPException(status_code=404, detail="Unknown or expired confirmation token")
    if not current_user.is_superuser and pc.organization_id and pc.organization_id != current_user.organization_id:
        raise HTTPException(status_code=403, detail="Access denied to this confirmation")
    if not (current_user.is_superuser or getattr(current_user, "role", None) == UserRole.ADMIN):
        raise HTTPException(status_code=403, detail="Only organization admins can add approval rules")
    if pc.organization_id is None:
        raise HTTPException(status_code=422, detail="This request belongs to no organization")
    if pc.status != "pending":
        raise HTTPException(status_code=409, detail="Confirmation is no longer pending")
    if getattr(pc, "governance", None):
        raise HTTPException(status_code=422, detail="Risky actions always need a person; "
                                                    "they cannot be always allowed")

    org_id = pc.organization_id
    ProjectSettings.config_version(db, org_id, "agent", lock=True)
    rules = list((ProjectSettings.get_config(db, org_id, "agent") or {}).get("tool_confirmation_rules") or [])
    who = current_user.email or current_user.username or ""
    try:
        rule, created = always_allow_rule(rules, pc.tool_name, pc.tool_args or {},
                                          note=f"always allow from approval {token[:8]} by {who}")
    except RuleError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc))
    if created:
        ProjectSettings.set_config(db, org_id, "agent", {"tool_confirmation_rules": rules + [rule]})
        db.commit()
        audit("settings.update", user=current_user, organization_id=org_id, target="agent",
              detail={"always_allow": rule, "token": token[:8]})
    else:
        db.rollback()
    return {"rule": rule, "created": created}
