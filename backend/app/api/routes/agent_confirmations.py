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

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_analyst
from app.models.user import User, UserRole
from app.services.agent.confirmation_service import get_store, preview_tool_args

router = APIRouter(prefix="/agent/confirmations", tags=["agent-confirmations"])


class DecidePayload(BaseModel):
    approved: bool
    reason: Optional[str] = None


class BatchDecidePayload(BaseModel):
    approved: bool
    reason: Optional[str] = None
    # Either the tokens to decide, or a session whose pending requests all get
    # the same decision.
    tokens: list[str] = Field(default_factory=list, max_length=500)
    session_id: Optional[str] = None


class AlwaysAllowPayload(BaseModel):
    # "session": this run only (analyst). "org": every run (admin).
    scope: Literal["session", "org"] = "session"
    reason: Optional[str] = None


def _actor(user: User) -> str:
    return user.email or user.username or ""


def _caller_org(current_user: User) -> Optional[int]:
    """None (every organization) for superusers; otherwise the caller's org.

    A non-superuser without an organization sees and decides nothing: passing
    None on to the store would mean "all organizations"."""
    if current_user.is_superuser:
        return None
    if not current_user.organization_id:
        raise HTTPException(status_code=403, detail="User must belong to an organization")
    return current_user.organization_id


def _may_access(pc, current_user: User) -> bool:
    if current_user.is_superuser:
        return True
    # Requests without an organization (system runs) are superuser-only.
    return bool(pc.organization_id) and pc.organization_id == current_user.organization_id


def _check_access(pc, current_user: User) -> None:
    if not _may_access(pc, current_user):
        raise HTTPException(status_code=403, detail="Access denied to this confirmation")


def _pending_dict(pc) -> dict:
    return {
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
        # Deterministic 0-100 estimate with its reasons (interception_rules.risk_score).
        "risk": pc.risk,
        # Set when an interception rule asked for this confirmation.
        "rule_id": pc.rule_id,
        # n3 (T59): "target_supplied_code" with the exact origins; only a
        # person may approve such a request.
        "reason_class": getattr(pc, "reason_class", None),
        "untrusted": getattr(pc, "untrusted", None),
    }


def _audit_decision(current_user: User, pc, approved: bool, reason: str, via: str = "") -> None:
    from app.services.platform_audit import record as audit

    audit("agent.confirmation_" + ("approve" if approved else "deny"), user=current_user,
          organization_id=pc.organization_id, target=getattr(pc, "tool_name", "") or "",
          detail={"session_id": getattr(pc, "session_id", ""), "reason": reason or "", "via": via})


@router.get("")
def list_confirmations(
    organization_id: Optional[int] = None,
    session_id: Optional[str] = None,
    current_user: User = Depends(require_analyst),
):
    org_id = organization_id
    if not current_user.is_superuser:
        own = _caller_org(current_user)
        if organization_id and organization_id != own:
            raise HTTPException(status_code=403, detail="Access denied")
        org_id = own
    pending = get_store().list_pending(organization_id=org_id, session_id=session_id)
    return [_pending_dict(pc) for pc in pending]


@router.get("/summary")
def pending_summary(current_user: User = Depends(require_analyst)):
    """Pending approvals per session for the caller's organization."""
    org_id = _caller_org(current_user)
    sessions: dict[str, dict] = {}
    for pc in get_store().list_pending(organization_id=org_id):
        entry = sessions.setdefault(pc.session_id or "", {
            "session_id": pc.session_id, "pending": 0, "oldest_created_at": pc.created_at,
            "highest_risk": 0, "tools": {},
        })
        entry["pending"] += 1
        entry["oldest_created_at"] = min(entry["oldest_created_at"], pc.created_at)
        entry["highest_risk"] = max(entry["highest_risk"], int((pc.risk or {}).get("score") or 0))
        entry["tools"][pc.tool_name] = entry["tools"].get(pc.tool_name, 0) + 1
    return {"sessions": sorted(sessions.values(), key=lambda e: e["oldest_created_at"]),
            "total": sum(e["pending"] for e in sessions.values())}


@router.get("/history")
def approval_history(
    session_id: Optional[str] = None,
    kind: Optional[str] = Query(None, description="human | rule | model | system | turbo"),
    limit: int = Query(100, ge=1, le=1000),
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Durable approval history: every request, its outcome and who decided it."""
    from app.models.agent_interception import AgentApprovalDecision
    from app.services.agent.interception_store import decision_row_dict

    query = db.query(AgentApprovalDecision)
    org_id = _caller_org(current_user)
    if org_id is not None:
        query = query.filter(AgentApprovalDecision.organization_id == org_id)
    if session_id:
        query = query.filter(AgentApprovalDecision.session_id == session_id)
    if kind:
        query = query.filter(AgentApprovalDecision.decided_by_kind == kind)
    rows = query.order_by(AgentApprovalDecision.created_at.desc()).limit(limit).all()
    return [decision_row_dict(row) for row in rows]


@router.post("/batch-decide")
def batch_decide(payload: BatchDecidePayload, current_user: User = Depends(require_analyst)):
    """Approve or deny many pending requests at once (each is audited)."""
    store = get_store()
    org_id = _caller_org(current_user)
    if payload.tokens:
        candidates = [store.get(t) for t in payload.tokens]
    elif payload.session_id:
        candidates = store.list_pending(organization_id=org_id, session_id=payload.session_id)
    else:
        raise HTTPException(status_code=400, detail="Give tokens or a session_id")
    decided, skipped = [], []
    for pc in candidates:
        if pc is None:
            continue
        if not _may_access(pc, current_user):
            skipped.append(pc.token)
            continue
        result = store.decide(pc.token, approved=payload.approved, decided_by=_actor(current_user),
                              reason=payload.reason or "")
        if result is None:
            skipped.append(pc.token)
            continue
        _audit_decision(current_user, pc, payload.approved, payload.reason or "", via="batch")
        decided.append(pc.token)
    return {"decided": decided, "skipped": skipped,
            "status": "approved" if payload.approved else "denied"}


@router.post("/{token}/always-allow")
def always_allow(
    token: str,
    payload: AlwaysAllowPayload,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Approve this request and add a narrow allow rule for calls like it.

    Shell commands become an argv rule over the program and its leading
    words; other tools a tool rule. DELETE requests, MCP, credentials, custom
    code and other protected tools are refused. An allow rule never lifts a
    Rules-of-Engagement, pilot or login-crawl confirmation.
    """
    from app.services.agent.interception_rules import derive_always_allow
    from app.services.agent import interception_store

    store = get_store()
    pc = store.get(token)
    if not pc or pc.status != "pending":
        raise HTTPException(status_code=404, detail="Unknown or no longer pending confirmation")
    _check_access(pc, current_user)
    if getattr(pc, "reason_class", None) == "target_supplied_code":
        raise HTTPException(status_code=422, detail=(
            "This call runs or loads target-supplied code: it is approved one call at a time "
            "and no rule can cover it."))
    try:
        derived = derive_always_allow(pc.tool_name, pc.tool_args)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    derived["note"] = (payload.reason or "")[:500]
    actor = _actor(current_user)
    if payload.scope == "org":
        if not (current_user.is_superuser or current_user.role == UserRole.ADMIN):
            raise HTTPException(status_code=403, detail="Only an admin can add an organization rule")
        if not pc.organization_id:
            raise HTTPException(status_code=400, detail="This request has no organization")
        rules = interception_store.list_org_rules(db, pc.organization_id)
        rule = {**derived, "created_by": actor}
        saved = interception_store.save_org_rules(db, pc.organization_id, [*rules, rule])[-1]
    else:
        if not pc.session_id:
            raise HTTPException(status_code=400, detail="This request has no session")
        rules = interception_store.list_session_rules(db, pc.session_id, pc.organization_id)
        rule = {**derived, "created_by": actor}
        try:
            saved = interception_store.save_session_rules(db, pc.session_id, pc.organization_id,
                                                          [*rules, rule], by=actor)[-1]
        except interception_store.ControlOwnedElsewhere:
            db.rollback()
            raise HTTPException(status_code=409, detail=(
                "This session's controls belong to another organization")) from None
    interception_store.invalidate()
    decided = store.decide(token, approved=True, decided_by=actor,
                           reason=payload.reason or f"Always allow ({payload.scope})")
    if decided is not None:
        _audit_decision(current_user, pc, True, payload.reason or "", via=f"always_allow:{payload.scope}")
    from app.services.platform_audit import record as audit

    audit("agent.interception_rule_add", user=current_user, organization_id=pc.organization_id,
          target=pc.tool_name, detail={"scope": payload.scope, "rule": saved,
                                       "session_id": pc.session_id})
    return {"rule": saved, "scope": payload.scope,
            "status": decided.status if decided else "no_longer_pending"}


@router.post("/{token}/decide", status_code=status.HTTP_200_OK)
def decide_confirmation(
    token: str,
    payload: DecidePayload,
    current_user: User = Depends(require_analyst),
):
    pc = get_store().get(token)
    if not pc:
        raise HTTPException(status_code=404, detail="Unknown or expired confirmation token")
    _check_access(pc, current_user)
    decided = get_store().decide(
        token,
        approved=payload.approved,
        decided_by=_actor(current_user),
        reason=payload.reason or "",
    )
    if not decided:
        raise HTTPException(status_code=409, detail="Confirmation is no longer pending; refresh the approval queue")
    _audit_decision(current_user, pc, payload.approved, payload.reason or "")
    return {
        "token": decided.token,
        "status": decided.status,
        "decided_by": decided.decided_by,
        "decided_by_kind": decided.decided_by_kind,
        "reason": decided.reason,
    }
