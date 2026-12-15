"""Approval-gated tool calls: visible, recorded, and never a silent failure.

The platform's confirmation gate (``confirmation_service.gate``) holds a tool
call that the organization's policy marks "confirm" until an analyst approves
or denies it, and announces the request through the orchestrator's status
callback. David sets that callback for its runs, so the request reaches the
agent page's approve/deny dialog, and it records the wait on the graph:

* the intent making the call carries ``awaiting_approval`` (tool, token,
  argument preview, expiry) while the call is held;
* every request and its outcome go into the run's ``approval_log`` (the
  audit trail, also in the outcome record);
* a denied or expired request is told to the worker in plain words and
  written as a blocked fact whose revisit condition is the approval, so the
  planner sees it among continuations instead of a generic tool failure.
"""

from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable, Dict, Optional

from sqlalchemy.orm import Session

from app.models.david_exploration import DavidNode
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S

logger = logging.getLogger(__name__)

APPROVAL_ERRORS = {"confirmation_denied": "denied", "confirmation_expired": "expired",
                   "policy_denied": "denied by policy"}
LOG_KEEP = 100
StatusCallback = Callable[[Dict[str, Any]], Awaitable[None]]


def _log(db: Session, run_id: str, entry: Dict[str, Any]) -> None:
    rc = gs.run_context(db, run_id)
    log = [e for e in rc.get("approval_log") or [] if isinstance(e, dict)]
    for e in log:
        if entry.get("token") and e.get("token") == entry["token"]:
            e.update(entry)
            break
    else:
        log.append(entry)
    gs.save_run_context(db, run_id, approval_log=log[-LOG_KEEP:])


def requested(db: Session, intent_id: str, msg: Dict[str, Any]) -> Optional[str]:
    """Record a pending approval on the intent making the call. Returns its run id."""
    node = db.query(DavidNode).filter(DavidNode.id == intent_id).one_or_none() if intent_id else None
    if node is None:
        return None
    pending = {
        "token": str(msg.get("token") or ""),
        "tool": str(msg.get("tool_name") or ""),
        "args": msg.get("tool_args") if isinstance(msg.get("tool_args"), dict) else {},
        "expires_at": msg.get("expires_at"),
        "since": gs.utcnow().isoformat(),
    }
    gs.patch_payload(db, node.run_id, node.id, {"awaiting_approval": pending})
    _log(db, node.run_id, {**pending, "intent_id": node.id, "status": "pending"})
    return node.run_id


def make_callback(forward: Optional[StatusCallback], db_factory: Callable[[], Session]) -> StatusCallback:
    """The status callback David installs for its runs (forwards everything)."""

    async def callback(msg: Dict[str, Any]) -> None:
        if isinstance(msg, dict) and msg.get("type") == "pending_confirmation":
            from app.services.agent.david.hostlock import current_intent

            intent_id = current_intent.get()[0]
            db = db_factory()
            try:
                run_id = requested(db, intent_id, msg)
                if run_id:
                    from app.services.agent.david import notify

                    notify.needs_input(db, run_id, kind="approval",
                                       detail=f"Tool: {str(msg.get('tool_name') or '')[:80]}")
            except Exception:
                logger.warning("david: recording an approval request failed", exc_info=True)
                db.rollback()
            finally:
                db.close()
            msg = {**msg, "agent": "david", "intent_id": intent_id}
        if forward is not None:
            await forward(msg)

    return callback


def settle(db: Session, run_id: str, intent_id: str, tool: str, result: Any) -> str:
    """After a tool call: clear the wait, log the outcome. Returns a note for the worker."""
    node = gs.get_node(db, run_id, intent_id)
    pending = dict((node.payload or {}).get("awaiting_approval") or {}) if node is not None else {}
    error = str(result.get("error") or "") if isinstance(result, dict) else ""
    outcome = APPROVAL_ERRORS.get(error)
    if pending and node is not None:
        gs.patch_payload(db, run_id, intent_id, {"awaiting_approval": None})
        _log(db, run_id, {"token": pending.get("token"), "tool": tool, "intent_id": intent_id,
                          "status": outcome or "approved", "decided": gs.utcnow().isoformat()})
    if outcome is None:
        return ""
    if not pending:
        _log(db, run_id, {"token": "", "tool": tool, "intent_id": intent_id, "status": outcome,
                          "decided": gs.utcnow().isoformat()})
    gs.add_node(
        db, run_id, kind=S.KIND_FACT, state="confirmed", origin="approval",
        payload=S.FactPayload(
            summary=f"{tool} was not run: operator approval {outcome}",
            source=S.SOURCE_TOOL_OUTPUT, confidence=S.CONFIDENCE_INFERRED,
            provenance=S.PROVENANCE_UNVERIFIED, outcome="blocked",
            revisit_condition=f"an operator approves {tool} for this target",
        ).to_dict(),
        parents=[intent_id], parent_edge=S.EDGE_YIELDS,
    )
    if outcome == "expired":
        return (f"NOTE: {tool} needs operator approval and nobody approved it in time. Do not retry it "
                f"blindly: use a tool that needs no approval, or ask_operator if only {tool} will do.")
    return f"NOTE: the operator did not allow {tool}. Do not retry it; use another approach or finish."
