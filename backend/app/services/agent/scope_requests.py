"""Target gate approval flow (parity T34).

An out-of-scope destination used to be refused outright. Now the agent can
ask: ``request_network_access(host, reason)`` files a pending request, an
operator approves or denies it (API + run control UI), and an approval adds
the host to that session's network scope.

Safety rules, enforced here and not in the UI:

* A host the organization's Rules of Engagement exclude (``scope_out``,
  including a CIDR that covers one of its addresses) can never be approved,
  even with RoE enforcement switched off. With enforcement on, the host must
  also pass ``roe_service.check_target`` (``scope_in`` coverage).
* Wildcards and URLs are not accepted, only one host name or address.
* At approval the host is resolved and every address is checked: private,
  loopback, link-local and reserved addresses are refused unless
  ``AGENT_SCOPE_REQUEST_ALLOW_PRIVATE`` (labs). The addresses are stored as
  the host's DNS pin; the transport refuses a request once the host resolves
  outside them (``traffic_shaping.check_pin_*``).
* The same checks run again when the agent picks up the approval.

Every request and decision is audited (``agent.scope.*``) and a new request
emits the ``scope.request`` notification event.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
from datetime import datetime
from typing import Callable, Optional

logger = logging.getLogger(__name__)

_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
MAX_PENDING_PER_SESSION = 20

# Replaceable in tests: host -> list of addresses.
resolver: Callable[[str], list] = lambda host: sorted({
    info[4][0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})


class ScopeRequestRefused(ValueError):
    pass


def normalize_host(value: str) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if "://" in text or "/" in text or "*" in text or "@" in text:
        raise ScopeRequestRefused("give one host name or address, not a URL or wildcard")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if ":" in text:
        raise ScopeRequestRefused("give the host without a port")
    if not _HOST.match(text):
        raise ScopeRequestRefused("not a valid host name")
    return text


def _allow_private() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_SCOPE_REQUEST_ALLOW_PRIVATE", False))


def roe_exclusion(db, organization_id: Optional[int], host: str,
                  addresses: Optional[list] = None) -> Optional[str]:
    """Why the RoE forbid this host (or one of its addresses), else None."""
    if not organization_id:
        return None
    from app.services import roe_service

    roe = roe_service.load_roe(db, int(organization_id)) or {}
    for rule in roe.get("scope_out") or []:
        for candidate in [host, *(addresses or [])]:
            if roe_service._host_matches(candidate, str(rule)):
                return (f"{host} is excluded by the Rules of Engagement rule '{rule}'"
                        + (f" (resolves to {candidate})" if candidate != host else ""))
    allowed, reason = roe_service.check_target(db, int(organization_id), host)
    if not allowed:
        return reason or "blocked by the Rules of Engagement"
    return None


def resolve_and_check(host: str) -> list:
    """Addresses of ``host``; refuses unresolvable and non-public ones."""
    try:
        addresses = [str(ipaddress.ip_address(host))]
    except ValueError:
        try:
            addresses = list(resolver(host))
        except OSError as exc:
            raise ScopeRequestRefused(f"{host} does not resolve: {exc}") from exc
    if not addresses:
        raise ScopeRequestRefused(f"{host} does not resolve")
    if not _allow_private():
        for address in addresses:
            ip = ipaddress.ip_address(address.split("%", 1)[0])
            if not ip.is_global:
                raise ScopeRequestRefused(
                    f"{host} resolves to a non-public address ({address})")
    return sorted(addresses)


def to_dict(row) -> dict:
    return {"id": row.id, "session_id": row.session_id, "host": row.host,
            "reason": row.reason or "", "status": row.status,
            "pinned_addresses": list(row.pinned_addresses or []),
            "decided_by": row.decided_by, "decision_note": row.decision_note or "",
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "decided_at": row.decided_at.isoformat() if row.decided_at else None}


def _db():
    from app.db.database import SessionLocal

    return SessionLocal()


def file_request(organization_id: Optional[int], session_id: str, host: str,
                 reason: str = "") -> dict:
    """Create (or return the existing) request for this session and host. Blocking."""
    from app.models.agent_traffic_shaping import AgentScopeRequest
    from app.services import platform_audit

    host = normalize_host(host)
    db = _db()
    try:
        excluded = roe_exclusion(db, organization_id, host)
        if excluded:
            raise ScopeRequestRefused(excluded)
        existing = (db.query(AgentScopeRequest)
                    .filter(AgentScopeRequest.session_id == session_id,
                            AgentScopeRequest.host == host,
                            AgentScopeRequest.status.in_(("pending", "approved", "denied")))
                    .order_by(AgentScopeRequest.id.desc()).first())
        if existing is not None:
            return to_dict(existing)
        pending = db.query(AgentScopeRequest).filter(
            AgentScopeRequest.session_id == session_id,
            AgentScopeRequest.status == "pending").count()
        if pending >= MAX_PENDING_PER_SESSION:
            raise ScopeRequestRefused("too many pending network access requests in this session")
        row = AgentScopeRequest(organization_id=organization_id, session_id=session_id,
                                host=host, reason=str(reason or "")[:1000], status="pending")
        db.add(row)
        db.commit()
        db.refresh(row)
        out = to_dict(row)
    finally:
        db.close()
    platform_audit.record("agent.scope.requested", organization_id=organization_id,
                          target=host, actor="agent",
                          detail={"session_id": session_id, "request_id": out["id"],
                                  "reason": out["reason"][:300]})
    try:
        from app.services import notification_service

        notification_service.emit(organization_id, "scope.request", notification_service.make_event(
            "scope.request", title=f"Network access requested: {host}",
            text=f"An agent session asks to reach {host}: {out['reason'][:500]}",
            path="/agent", data={"session_id": session_id, "host": host,
                                 "request_id": out["id"]}))
    except Exception:
        logger.debug("scope.request notification failed", exc_info=True)
    return out


def get_request(request_id: int) -> Optional[dict]:
    from app.models.agent_traffic_shaping import AgentScopeRequest

    db = _db()
    try:
        row = db.get(AgentScopeRequest, int(request_id))
        return to_dict(row) if row is not None else None
    finally:
        db.close()


def decide(db, row, *, approve: bool, by: str, note: str = "") -> dict:
    """Approve (after the RoE and address checks) or deny a pending request."""
    from app.services.agent import traffic_shaping_store

    if row.status != "pending":
        raise ScopeRequestRefused(f"request is already {row.status}")
    if approve:
        excluded = roe_exclusion(db, row.organization_id, row.host)
        if excluded:
            raise ScopeRequestRefused(excluded)
        addresses = resolve_and_check(row.host)
        excluded = roe_exclusion(db, row.organization_id, row.host, addresses)
        if excluded:
            raise ScopeRequestRefused(excluded)
        row.pinned_addresses = addresses
        row.status = "approved"
    else:
        row.status = "denied"
    row.decided_by = by
    row.decision_note = str(note or "")[:1000]
    row.decided_at = datetime.utcnow()
    db.commit()
    db.refresh(row)
    traffic_shaping_store.invalidate(row.organization_id)
    return to_dict(row)


def recheck_approved(organization_id: Optional[int], host: str) -> Optional[str]:
    """Run the RoE check again when the agent picks up an approval. Blocking."""
    db = _db()
    try:
        return roe_exclusion(db, organization_id, host)
    finally:
        db.close()
