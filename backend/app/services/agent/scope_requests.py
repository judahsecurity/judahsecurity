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
* An IPv6 address that carries an IPv4 address (IPv4-mapped ``::ffff:a.b.c.d``
  or NAT64 ``64:ff9b::/96``) is also judged, and matched against the RoE, by
  that IPv4 address.
* A single-label name (``intranet``) is refused: what it resolves to depends
  on the resolver's search domains, so no RoE rule can name it reliably.
* A name that does not exist (each address family asked on its own says so)
  cannot ever be approved: approving it closes the request as denied by the
  system with the lookup error as the reason, and pins nothing. Any other
  lookup failure (timeout, SERVFAIL) refuses the approval and leaves the
  request open. A later call for the name files a new request.
* The first decision wins and keeps its reason: the decision is written only
  while the row is still pending (one conditional UPDATE), so a concurrent
  second decision fails with "already decided" instead of overwriting it.
* The same checks run again when the agent picks up the approval.

Every request and decision is audited (``agent.scope.*``) and a new request
emits the ``scope.request`` notification event.

Revocation (parity T60)
-----------------------

An operator can withdraw an approval mid-run (``revoke``). The row becomes
``revoked`` (only while it is still ``approved``: one conditional UPDATE), so
its DNS pin leaves the traffic shaping policy. The host also leaves the live
session's scope before the next tool call:

* ``note_grant`` records which request put a host into a tool manager's
  scope; ``prune_revoked`` (called from ``assessment_scope.allowed_hosts``)
  drops every host whose request is revoked.
* This process learns of a revocation at once (``mark_revoked``); other
  processes through the coordination broadcast ``scope.pin_revoked``, which
  also clears their policy caches. Without the coordination layer, a policy
  reloaded after the grant that no longer carries the host's pin counts as
  revocation too, so a missed message still takes effect within the policy
  cache lifetime (seconds).

A later ``request_network_access`` for the host files a new request.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Callable, Optional

logger = logging.getLogger(__name__)

_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
MAX_PENDING_PER_SESSION = 20

SYSTEM_DECIDER = "system"


def _getaddrinfo(host: str, family: int = socket.AF_UNSPEC) -> list:
    return sorted({info[4][0] for info in socket.getaddrinfo(
        host, None, family=family, type=socket.SOCK_STREAM)})


# Replaceable in tests: host -> list of addresses (both families), and
# (host, family) -> list of addresses of one family.
resolver: Callable[[str], list] = lambda host: _getaddrinfo(host)
family_resolver: Callable[[str, int], list] = lambda host, family: _getaddrinfo(host, family)

_NOT_FOUND_CODES = {code for code in (getattr(socket, "EAI_NONAME", None),
                                      getattr(socket, "EAI_NODATA", None)) if code is not None}


class ScopeRequestRefused(ValueError):
    pass


class NameDoesNotExist(ScopeRequestRefused):
    """The resolver answered that the name does not exist (no A and no AAAA)."""


class AlreadyDecided(ScopeRequestRefused):
    """Another decision closed the request first; its reason stands."""


class ClosedUnresolvable(ScopeRequestRefused):
    """Approval closed the request as denied: the name does not exist."""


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
    if "." not in text:
        raise ScopeRequestRefused(
            "give a fully qualified host name: a single-label name resolves through the "
            "resolver's search domains, so the Rules of Engagement cannot tell what it names")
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


_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def embedded_ipv4(address: str) -> Optional[str]:
    """The IPv4 address an IPv4-mapped or NAT64 IPv6 address reaches."""
    try:
        ip = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return None
    if ip.version != 6:
        return None
    if ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    if ip in _NAT64:
        return str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return None


def _not_found(exc: BaseException) -> bool:
    return isinstance(exc, socket.gaierror) and exc.errno in _NOT_FOUND_CODES


def lookup(host: str) -> list:
    """Addresses of ``host`` from both families.

    A merged lookup can say "not found" when one family failed (SERVFAIL) and
    the other was empty. So "not found" is confirmed by asking for A and AAAA
    on their own, in parallel; only when both say so is ``NameDoesNotExist``
    raised. Any other failure is raised as it is (``OSError``).
    """
    try:
        found = list(resolver(host))
    except OSError as exc:
        if not _not_found(exc):
            raise
        merged = exc
    else:
        return found
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(family_resolver, host, family)
                   for family in (socket.AF_INET, socket.AF_INET6)]
        results = []
        for future in futures:
            try:
                results.append((list(future.result()), None))
            except OSError as exc:
                results.append(([], exc))
    addresses = sorted({a for found, _ in results for a in found})
    if addresses:
        return addresses
    for _, exc in results:
        if exc is not None and not _not_found(exc):
            raise exc
    raise NameDoesNotExist(f"{host} does not exist ({merged.strerror or merged})")


def resolve_and_check(host: str) -> list:
    """Addresses of ``host``; refuses unresolvable and non-public ones.

    Raises ``NameDoesNotExist`` when the name does not exist and
    ``ScopeRequestRefused`` for any other refusal.
    """
    try:
        addresses = [str(ipaddress.ip_address(host))]
    except ValueError:
        try:
            addresses = lookup(host)
        except NameDoesNotExist:
            raise
        except OSError as exc:
            raise ScopeRequestRefused(f"{host} does not resolve: {exc}") from exc
    if not addresses:
        raise ScopeRequestRefused(f"{host} does not resolve")
    if not _allow_private():
        for address in addresses:
            ip = ipaddress.ip_address(address.split("%", 1)[0])
            inner = embedded_ipv4(address)
            if not ip.is_global or (inner and not ipaddress.ip_address(inner).is_global):
                raise ScopeRequestRefused(
                    f"{host} resolves to a non-public address ({address}"
                    + (f", which reaches {inner}" if inner else "") + ")")
    return sorted(addresses)


def roe_candidates(addresses: list) -> list:
    """Addresses plus the IPv4 address each IPv4-mapped / NAT64 one reaches."""
    out = list(addresses or [])
    for address in addresses or []:
        inner = embedded_ipv4(address)
        if inner and inner not in out:
            out.append(inner)
    return out


def to_dict(row) -> dict:
    return {"id": row.id, "session_id": row.session_id, "host": row.host,
            "reason": row.reason or "", "status": row.status,
            "pinned_addresses": list(row.pinned_addresses or []),
            "decided_by": row.decided_by, "decision_note": row.decision_note or "",
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "decided_at": row.decided_at.isoformat() if row.decided_at else None,
            "revoked_by": getattr(row, "revoked_by", None),
            "revoke_note": getattr(row, "revoke_note", None) or "",
            "revoked_at": row.revoked_at.isoformat() if getattr(row, "revoked_at", None) else None}


def _db():
    from app.db.database import SessionLocal

    return SessionLocal()


def file_request(organization_id: Optional[int], session_id: str, host: str,
                 reason: str = "") -> dict:
    """Create (or return the existing) request for this session and host. Blocking."""
    from app.models.agent_traffic_shaping import AgentScopeRequest
    from app.services import platform_audit

    host = normalize_host(host)
    if not organization_id:
        # sec2: without the run's organization neither the Rules of Engagement
        # nor the request's owner are known.
        raise ScopeRequestRefused("no organization context for this run")
    db = _db()
    try:
        excluded = roe_exclusion(db, organization_id, host)
        if excluded:
            raise ScopeRequestRefused(excluded)
        existing = (db.query(AgentScopeRequest)
                    .filter(AgentScopeRequest.organization_id == organization_id,
                            AgentScopeRequest.session_id == session_id,
                            AgentScopeRequest.host == host,
                            AgentScopeRequest.status.in_(("pending", "approved", "denied")))
                    .order_by(AgentScopeRequest.id.desc()).first())
        # A request the system closed because the name did not exist is not an
        # operator's answer: a later call asks again.
        if existing is not None and not (existing.status == "denied"
                                         and existing.decided_by == SYSTEM_DECIDER):
            return to_dict(existing)
        pending = db.query(AgentScopeRequest).filter(
            AgentScopeRequest.organization_id == organization_id,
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


def _already(row) -> AlreadyDecided:
    return AlreadyDecided(
        f"request is already {row.status}"
        + (f" by {row.decided_by}" if row.decided_by else "")
        + (f": {row.decision_note}" if row.decision_note else ""))


def _settle(db, row, *, status: str, by: str, note: str, pinned: Optional[list] = None) -> bool:
    """Write a decision only while the row is still pending. False when
    another decision got there first (the row is refreshed to show it)."""
    from sqlalchemy import update

    from app.models.agent_traffic_shaping import AgentScopeRequest

    values = {"status": status, "decided_by": by, "decision_note": str(note or "")[:1000],
              "decided_at": datetime.utcnow()}
    if pinned is not None:
        values["pinned_addresses"] = pinned
    result = db.execute(update(AgentScopeRequest)
                        .where(AgentScopeRequest.id == row.id,
                               AgentScopeRequest.status == "pending")
                        .values(**values)
                        .execution_options(synchronize_session=False))
    db.commit()
    db.refresh(row)
    return bool(result.rowcount)


def decide(db, row, *, approve: bool, by: str, note: str = "") -> dict:
    """Approve (after the RoE and address checks) or deny a pending request.

    Raises ``AlreadyDecided`` when the row is no longer pending (also when a
    concurrent decision lands while this one resolves the name: the first one
    keeps its reason), ``ClosedUnresolvable`` when approving found that the
    name does not exist (the row is then closed as denied by the system), and
    ``ScopeRequestRefused`` when the approval is refused and the row stays open.
    """
    from app.services.agent import traffic_shaping_store

    if row.status != "pending":
        raise _already(row)
    pinned = None
    if approve:
        excluded = roe_exclusion(db, row.organization_id, row.host)
        if excluded:
            raise ScopeRequestRefused(excluded)
        try:
            addresses = resolve_and_check(row.host)
        except NameDoesNotExist as exc:
            reason = f"{row.host} did not resolve on approval ({exc}), so nothing was pinned"
            if not _settle(db, row, status="denied", by=SYSTEM_DECIDER, note=reason):
                raise _already(row) from exc
            raise ClosedUnresolvable(reason) from exc
        excluded = roe_exclusion(db, row.organization_id, row.host, roe_candidates(addresses))
        if excluded:
            raise ScopeRequestRefused(excluded)
        pinned = addresses
    if not _settle(db, row, status="approved" if approve else "denied", by=by,
                   note=note, pinned=pinned):
        raise _already(row)
    traffic_shaping_store.invalidate(row.organization_id)
    return to_dict(row)


def recheck_approved(organization_id: Optional[int], host: str) -> Optional[str]:
    """Run the RoE check again when the agent picks up an approval. Blocking."""
    db = _db()
    try:
        return roe_exclusion(db, organization_id, host)
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Revocation (T60)
# ---------------------------------------------------------------------------

MAX_REVOKED_REMEMBERED = 4096
_revoked_lock = threading.Lock()
_revoked: "OrderedDict[int, tuple]" = OrderedDict()  # request id -> (org, session, host)


class NotApproved(ScopeRequestRefused):
    """Only an approved request can be revoked."""


def mark_revoked(request_id: int, organization_id=None, session_id: str = "", host: str = "") -> None:
    """Remember in this process that ``request_id`` no longer grants its host."""
    with _revoked_lock:
        _revoked[int(request_id)] = (organization_id, str(session_id or ""), str(host or ""))
        _revoked.move_to_end(int(request_id))
        while len(_revoked) > MAX_REVOKED_REMEMBERED:
            _revoked.popitem(last=False)


def is_revoked(request_id) -> bool:
    try:
        key = int(request_id)
    except (TypeError, ValueError):
        return False
    with _revoked_lock:
        return key in _revoked


def _invalidate_caches(organization_id) -> None:
    from app.services.agent import traffic_shaping_store

    traffic_shaping_store.invalidate(organization_id)
    if organization_id not in (None, ""):
        try:
            traffic_shaping_store.invalidate(int(organization_id))
        except (TypeError, ValueError):
            pass


def _on_remote_revocation(payload: dict) -> dict:
    """Coordination handler: another process revoked an approval."""
    request_id = payload.get("request_id")
    if request_id is None:
        return {"ok": False}
    mark_revoked(int(request_id), payload.get("organization_id"), payload.get("session_id") or "",
                 payload.get("host") or "")
    _invalidate_caches(payload.get("organization_id"))
    return {"ok": True}


def _register_handler() -> None:
    try:
        from app.services.coordination import handler

        handler("scope.pin_revoked")(_on_remote_revocation)
    except Exception:  # pragma: no cover - coordination is optional
        logger.debug("scope.pin_revoked handler not registered", exc_info=True)


_register_handler()


def broadcast_revocation(out: dict) -> int:
    """Tell every other live process; 0 when there is no coordination layer."""
    try:
        from app.services import coordination

        coordinator = coordination.get()
        if not getattr(coordinator, "distributed", False):
            return 0
        return int(coordinator.broadcast("scope.pin_revoked", {
            "request_id": out["id"], "organization_id": out.get("organization_id"),
            "session_id": out.get("session_id"), "host": out.get("host")}) or 0)
    except Exception:
        logger.debug("scope.pin_revoked broadcast failed", exc_info=True)
        return 0


def revoke(db, row, *, by: str, note: str = "") -> dict:
    """Withdraw an approved request. Raises ``NotApproved`` otherwise (also
    when a concurrent revocation got there first)."""
    from sqlalchemy import update

    from app.models.agent_traffic_shaping import AgentScopeRequest

    if row.status != "approved":
        raise NotApproved(f"request is {row.status}; only an approved request can be revoked")
    result = db.execute(update(AgentScopeRequest)
                        .where(AgentScopeRequest.id == row.id,
                               AgentScopeRequest.status == "approved")
                        .values(status="revoked", revoked_by=str(by or "")[:200],
                                revoke_note=str(note or "")[:1000], revoked_at=datetime.utcnow())
                        .execution_options(synchronize_session=False))
    db.commit()
    db.refresh(row)
    if not result.rowcount:
        raise NotApproved(f"request is {row.status}; only an approved request can be revoked")
    out = to_dict(row)
    out["organization_id"] = row.organization_id
    mark_revoked(row.id, row.organization_id, row.session_id, row.host)
    _invalidate_caches(row.organization_id)
    out["processes_notified"] = broadcast_revocation(out)
    return out


def note_grant(manager, host: str, request_id) -> None:
    """Record that ``request_id`` put ``host`` into this manager's scope."""
    grants = getattr(manager, "_scope_grants", None)
    if not isinstance(grants, dict):
        grants = {}
        try:
            manager._scope_grants = grants
        except Exception:
            return
    try:
        grants[str(host)] = (int(request_id), time.monotonic())
    except (TypeError, ValueError):
        pass


def _policy_dropped_pin(organization_id, session_id: str, host: str, granted_at: float) -> bool:
    """True when a policy loaded after the grant no longer pins ``host``.

    Reads only the in-process policy cache (never the database). The policy
    holds a pin for every approved request of the session, so its absence
    after the grant means the approval was withdrawn.
    """
    try:
        from app.services.agent import traffic_shaping_store as store

        key = ("policy", organization_id, session_id or "")
        with store._lock:
            hit = store._cache.get(key)
        if not hit:
            return False
        loaded_at, policy = hit
        if loaded_at <= granted_at or time.monotonic() - loaded_at > store.CACHE_TTL:
            return False
        return host not in (getattr(policy, "pins", None) or {})
    except Exception:
        return False


def prune_revoked(manager) -> list:
    """Drop hosts whose approval was revoked from the manager's scope.

    Returns the hosts removed. Never touches the database.
    """
    grants = getattr(manager, "_scope_grants", None)
    if not isinstance(grants, dict) or not grants:
        return []
    organization_id = session_id = None
    try:
        from app.services.agent.tools import current_organization_id, current_session_id

        organization_id = current_organization_id.get()
        session_id = str(current_session_id.get() or "")
    except Exception:
        pass
    removed = []
    for host, (request_id, granted_at) in list(grants.items()):
        if is_revoked(request_id) or (
                organization_id not in (None, "") and session_id
                and _policy_dropped_pin(organization_id, session_id, host, granted_at)):
            grants.pop(host, None)
            scope = getattr(manager, "_assessment_scope", None)
            if isinstance(scope, set):
                scope.discard(host)
            removed.append(host)
    if removed:
        logger.info("Scope approval revoked; removed from session scope: %s", ", ".join(removed))
    return removed
