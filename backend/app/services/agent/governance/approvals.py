"""Single-approver gate for risky Prowl actions.

Reuses the existing per-tool confirmation flow (``confirmation_service`` +
``/agent/confirmations``): a governed call is a normal pending confirmation
with a ``governance`` block attached, which forces it to a human (never the
AI reviewer, never autonomous auto-approval).

One approval from one Judah user is enough (no two-person rule). The approver
must hold ``agent.approve_tools``; with ``AGENT_APPROVAL_SEPARATE_APPROVER``
on (default off) they must also be a different user than the run's initiator.
Who approved, when and why is kept on the confirmation and written to the
hash-chained audit log.

Role/permission model follows ARTEX-Ultra ``server/rbac.go`` (a dedicated
approve permission separate from operate); independent implementation.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional, Tuple

APPROVE_PERMISSION = "agent.approve_tools"


def _setting(name: str, default: Any) -> Any:
    from app.core.config import settings

    return getattr(settings, name, default)


def check_approver(pc: Any, user: Any, *, approved: bool, reason: str) -> Optional[Tuple[int, str]]:
    """Return ``(http_status, message)`` when ``user`` may not decide ``pc``."""
    governance = getattr(pc, "governance", None)
    if not governance:
        return None
    from app.core.permissions import user_can

    if not user_can(user, APPROVE_PERMISSION):
        return 403, f"Approving a governed action requires the '{APPROVE_PERMISSION}' permission"
    if approved and bool(_setting("AGENT_APPROVAL_SEPARATE_APPROVER", False)):
        initiator = getattr(pc, "initiator_user_id", None)
        if initiator is not None and getattr(user, "id", None) == initiator:
            return 403, "A different user than the run's initiator must approve this action"
    if approved and bool(_setting("AGENT_APPROVAL_REQUIRE_REASON", True)) and not (reason or "").strip():
        return 400, "Say why you approve this governed action (reason is required)"
    return None


def decision_record(pc: Any, user: Any, *, approved: bool, reason: str) -> Dict[str, Any]:
    governance = getattr(pc, "governance", None) or {}
    return {
        "token": str(getattr(pc, "token", ""))[:8],
        "tool": getattr(pc, "tool_name", ""),
        "decision": "approved" if approved else "denied",
        "approver_user_id": getattr(user, "id", None),
        "approver": getattr(user, "email", None) or getattr(user, "username", None) or "",
        "decided_at": time.time(),
        "reason": (reason or "")[:500],
        "initiator_user_id": getattr(pc, "initiator_user_id", None),
        "separate_approver_required": bool(_setting("AGENT_APPROVAL_SEPARATE_APPROVER", False)),
        "risk_classes": governance.get("triggered_classes") or governance.get("risk_classes") or [],
        "risk_score": (governance.get("verdict") or {}).get("score"),
        "risk_reasons": (governance.get("verdict") or {}).get("reasons", [])[:8],
    }


def record_decision(pc: Any, user: Any, *, approved: bool, reason: str) -> None:
    """Chain the decision for a governed confirmation; clear the taint it resolved."""
    governance = getattr(pc, "governance", None)
    if not governance:
        return
    from app.services.audit_chain import append

    detail = decision_record(pc, user, approved=approved, reason=reason)
    append("agent.governed_" + ("approve" if approved else "deny"),
           organization_id=getattr(pc, "organization_id", None), user_id=getattr(user, "id", None),
           actor=detail["approver"], session_id=getattr(pc, "session_id", "") or "",
           run_id=str(governance.get("task_key", "")).removeprefix("run:")
           if str(governance.get("task_key", "")).startswith("run:") else "",
           target=getattr(pc, "tool_name", ""), outcome="success" if approved else "denied",
           risk_class=",".join(detail["risk_classes"]), detail=detail)
    # Ultra taint.go: a human approving the tainted task lets it continue clean.
    verdict = governance.get("verdict") or {}
    if approved and verdict.get("tainted") and governance.get("task_key"):
        from app.services.agent.governance.hooks import taint_tracker

        taint_tracker().clear(governance["task_key"])


def public_view(pc: Any) -> Optional[Dict[str, Any]]:
    governance = getattr(pc, "governance", None)
    if not governance:
        return None
    verdict = governance.get("verdict") or {}
    return {
        "risk_classes": governance.get("triggered_classes") or governance.get("risk_classes") or [],
        "score": verdict.get("score"),
        "level": verdict.get("level"),
        "reasons": verdict.get("reasons", [])[:8],
        "tainted": bool(verdict.get("tainted")),
        "separate_approver": bool(_setting("AGENT_APPROVAL_SEPARATE_APPROVER", False)),
        "reason_required": bool(_setting("AGENT_APPROVAL_REQUIRE_REASON", True)),
        "initiator_user_id": getattr(pc, "initiator_user_id", None),
    }
