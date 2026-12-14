"""Tenant isolation helpers for agent runs.

Two rules the agent depends on:

1. **A session id belongs to one organization.** Session ids are chosen by the
   client, and much run state is keyed by the session id alone: the LangGraph
   checkpoint (``thread_id``), in-memory run control (steers, stop, load
   briefs), the shared browser profile, the egress ledger and the background
   tool executions. ``session_owner_org`` finds the organization a session id
   already belongs to, and every entry point that starts, resumes or drives a
   run refuses a session id owned by another organization
   (``session_owned_elsewhere``).

2. **A missing organization fails closed.** Agent tools read the run's
   organization from the ``current_organization_id`` context variable. When it
   is unset (a background task that lost its context, a test harness, a bug),
   a lookup must refuse, never fall back to "every organization".
   ``require_run_org`` and ``org_filter`` make that explicit.
"""

from __future__ import annotations

import logging
from typing import Any, Optional

logger = logging.getLogger(__name__)

NO_ORG_MESSAGE = "Error: no organization context for this run; the lookup was refused."


class TenantContextMissing(RuntimeError):
    """The run has no organization; tenant data must not be read or written."""


def run_org() -> Optional[int]:
    """The organization of the agent run on this task, or None."""
    from app.services.agent.tools import current_organization_id

    value = current_organization_id.get()
    try:
        return int(value) if value else None
    except (TypeError, ValueError):
        return None


def require_run_org() -> int:
    """The run's organization; raises ``TenantContextMissing`` when unset."""
    org = run_org()
    if not org:
        raise TenantContextMissing(NO_ORG_MESSAGE)
    return org


def org_filter(query: Any, column: Any, organization_id: Any) -> Any:
    """``query.filter(column == organization_id)``; refuses a missing org.

    Use it in place of ``if org_id: query = query.filter(...)``, which reads
    every organization when the context is missing.
    """
    if not organization_id:
        raise TenantContextMissing(NO_ORG_MESSAGE)
    return query.filter(column == int(organization_id))


def _session_factory():
    from app.db.database import SessionLocal

    return SessionLocal()


def session_owner_org(session_id: Optional[str], db: Any = None) -> Optional[int]:
    """The organization a session id already belongs to, or None if unused.

    Looks at, in order: the conversation row, a live run in this process, the
    run ledger, and the run snapshot. A lookup error is re-raised: callers
    must not treat "could not check" as "free".
    """
    sid = str(session_id or "").strip()
    if not sid:
        return None
    from app.services.agent.run_control import run_organization

    own = db is None
    session = db if db is not None else _session_factory()
    try:
        from app.models.agent_conversation import AgentConversation

        conv = session.query(AgentConversation).filter(AgentConversation.session_id == sid).first()
        if conv is not None and conv.organization_id is not None:
            return int(conv.organization_id)
        live = run_organization(sid)
        if live:
            return int(live)
        from app.models.agent_run_ledger import AgentRunLedger

        row = (session.query(AgentRunLedger.organization_id)
               .filter(AgentRunLedger.session_id == sid)
               .order_by(AgentRunLedger.started_at.desc()).first())
        if row is not None and row[0] is not None:
            return int(row[0])
        if len(sid) <= 64:
            from app.models.agent_autonomy_work import AgentRunSnapshot

            snap = session.get(AgentRunSnapshot, sid)
            if snap is not None and snap.organization_id is not None:
                return int(snap.organization_id)
        return None
    finally:
        if own:
            session.close()


def session_owned_elsewhere(organization_id: Any, session_id: Optional[str], db: Any = None) -> bool:
    """True when ``session_id`` belongs to an organization other than this one.

    A missing organization counts as "elsewhere" (fail closed).
    """
    if not organization_id:
        return True
    owner = session_owner_org(session_id, db=db)
    return owner is not None and owner != int(organization_id)


def can_drive_agent(user: Any) -> bool:
    """Starting or controlling agent runs needs the analyst role or higher.

    Custom roles may withhold ``agent.run`` further (see app.core.permissions).
    """
    if user is None or not getattr(user, "is_active", True):
        return False
    from app.core.permissions import user_can

    return user_can(user, "agent.run")


__all__ = [
    "NO_ORG_MESSAGE", "TenantContextMissing", "can_drive_agent", "org_filter", "require_run_org",
    "run_org", "session_owned_elsewhere", "session_owner_org",
]
