"""
Agent per-tool confirmation routes.

Workflow:

    1. Agent calls a dangerous tool.
    2. The confirmation gate returns ``{"decision": "confirm", "token": ...}``.
    3. Frontend/operator calls ``POST /agent/confirmations/{token}/decide``
       with ``{"approved": true|false, "reason": "..."}``.
    4. The paused agent tool-call resumes (approved) or fails (denied).
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from app.api.deps import require_analyst
from app.models.user import User
from app.services.agent.confirmation_service import get_store, preview_tool_args
from app.services.agent.governance.approvals import check_approver, public_view, record_decision

router = APIRouter(prefix="/agent/confirmations", tags=["agent-confirmations"])


class DecidePayload(BaseModel):
    approved: bool
    reason: Optional[str] = None
    # "run": also approve this tool against the same hosts for the rest of the
    # session (never for the riskiest tools, deletes, scope or governance).
    remember: Optional[str] = None


def _risk(pc) -> dict:
    """Deterministic risk score for the approval card (no model call)."""
    try:
        from app.services.agent.governance.risk_scorer import assess

        verdict = assess(pc.tool_name, pc.tool_args or {})
        return {"score": verdict.score, "level": verdict.level,
                "reasons": verdict.reasons[:6]}
    except Exception:
        return {}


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
            # Risk score for every pending call (ARTEX intercept/risk.go).
            "risk": _risk(pc),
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
    remembered = bool(payload.approved and payload.remember == "run" and get_store().remember(pc))
    return {
        "remembered": remembered,
        "token": decided.token,
        "status": decided.status,
        "decided_by": decided.decided_by,
        "reason": decided.reason,
        "decided_at": decided.decided_at,
    }
