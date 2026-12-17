"""Operator host mappings for the sandbox (n2, P77).

An admin maps a host name to one or more addresses for the organization's
runs (or one agent session), e.g. ``staging.example.com -> 203.0.113.7`` for
a virtual host public DNS does not point at. Each sandbox job carries the
mappings for hosts in its scope (``host_map``); probe-egress's resolver
answers with them and its admission connects to them.

Rules, checked when a mapping is saved and again for every job:

* the host is a name (not an address), not a metadata or local name, and is
  in the organization's approved scope (``target_scope``);
* each address passes the never-list (metadata, loopback, link-local,
  multicast, unspecified, and their IPv6 embeddings);
* a private or reserved address only where the organization's scope covers
  that address itself (an IP asset, netblock, IP range, RoE ``scope_in`` rule
  or target-gate exemption); the job then marks it ``private_ok`` so the
  relay accepts it for that name only.

At job time a mapping that no longer passes is dropped and reported; when
mappings exist but the scope cannot be read the job is refused
(``job_fields`` raises). An unreadable mapping table sends the job without
mappings (nothing unverified is applied; names resolve as usual).

Idea from ARTEX's task extra hosts (``TaskExtraHosts``); independent
implementation that keeps resolution in the egress, not in ``/etc/hosts``.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

MAX_ADDRESSES = 8
MAX_MAPPINGS_PER_ORG = 200
MAX_PER_JOB = 64  # probe-egress refuses a larger host_map


class MappingRefused(ValueError):
    pass


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_SANDBOX_HOST_MAPPINGS", True))


def _norm(host: Any) -> str:
    return str(host or "").strip().lower().rstrip(".").strip("[]")


def check_mapping(scope: Any, hostname: str, addresses: Iterable[Any]) -> Tuple[str, List[Dict[str, Any]]]:
    """``(host, [{"address", "private"}])`` or MappingRefused (pure: no DB, no DNS)."""
    from app.services import never_list
    from app.services.target_scope import never_refusal, target_host

    host = _norm(target_host(hostname) or hostname)
    if not host or "/" in host or never_list.parse_ip(host) is not None:
        raise MappingRefused("the mapped host must be a host name, not an address or range")
    if len(host) > 253 or not all(part and len(part) <= 63 for part in host.split(".")):
        raise MappingRefused("not a valid host name")
    why = never_refusal(host)
    if why:
        raise MappingRefused(why)
    ok, why = scope.check(host)
    if not ok:
        raise MappingRefused(f"{host} is outside the organization's scope: {why}")
    values = [str(a).strip() for a in (addresses or []) if str(a).strip()]
    if not values:
        raise MappingRefused("at least one address is required")
    if len(values) > MAX_ADDRESSES:
        raise MappingRefused(f"at most {MAX_ADDRESSES} addresses")
    out: List[Dict[str, Any]] = []
    for value in values:
        ip = never_list.parse_ip(value.strip("[]"))
        if ip is None:
            raise MappingRefused(f"{value[:60]} is not an IP address")
        never = never_list.never_reason(ip)  # loopback included
        if never:
            raise MappingRefused(f"{ip}: {never}")
        private = not all(never_list.is_public(c) for c in never_list.effective_ips(ip))
        if private:
            for candidate in never_list.effective_ips(ip):
                ok, why = scope.check(str(candidate))
                if not ok:
                    raise MappingRefused(
                        f"private or reserved address {ip} is not covered by the organization's "
                        f"scope ({why})")
        if str(ip) not in {o["address"] for o in out}:
            out.append({"address": str(ip), "private": private})
    return host, out


def _scope(db, org: int, session_id: Optional[str] = None):
    from app.services.target_scope import OrgTargetScope

    try:
        return OrgTargetScope.load(db, int(org), session_id)
    except Exception as exc:  # fails closed
        raise MappingRefused(f"the organization's scope could not be checked ({type(exc).__name__})") from None


def validate(db, org: int, hostname: str, addresses: Iterable[Any],
             session_id: Optional[str] = None) -> Tuple[str, List[Dict[str, Any]]]:
    return check_mapping(_scope(db, org, session_id), hostname, addresses)


def to_dict(row: Any) -> Dict[str, Any]:
    return {"id": row.id, "organization_id": row.organization_id, "session_id": row.session_id,
            "hostname": row.hostname, "addresses": list(row.addresses or []),
            "reason": row.reason or "", "enabled": bool(row.enabled), "created_by": row.created_by or "",
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None}


def list_mappings(db, org: int) -> List[Dict[str, Any]]:
    from app.models.sandbox_host_mapping import SandboxHostMapping

    rows = (db.query(SandboxHostMapping).filter(SandboxHostMapping.organization_id == int(org))
            .order_by(SandboxHostMapping.hostname, SandboxHostMapping.id).all())
    return [to_dict(r) for r in rows]


def get(db, org: int, mapping_id: int):
    from app.models.sandbox_host_mapping import SandboxHostMapping

    return db.query(SandboxHostMapping).filter(SandboxHostMapping.organization_id == int(org),
                                               SandboxHostMapping.id == int(mapping_id)).first()


def _duplicate(db, org: int, host: str, session_id: Optional[str], exclude: Optional[int] = None) -> bool:
    from app.models.sandbox_host_mapping import SandboxHostMapping

    query = db.query(SandboxHostMapping.id).filter(
        SandboxHostMapping.organization_id == int(org), SandboxHostMapping.hostname == host)
    query = query.filter(SandboxHostMapping.session_id.is_(None) if not session_id
                         else SandboxHostMapping.session_id == session_id)
    if exclude is not None:
        query = query.filter(SandboxHostMapping.id != exclude)
    return query.first() is not None


def save(db, org: int, *, hostname: str, addresses: Iterable[Any], reason: str = "",
         enabled_: bool = True, session_id: Optional[str] = None, actor: str = "",
         row: Any = None):
    """Create (row None) or update a mapping after validation; MappingRefused on refusal."""
    from app.models.sandbox_host_mapping import SandboxHostMapping

    host, checked = validate(db, org, hostname, addresses, session_id)
    if _duplicate(db, org, host, session_id, exclude=row.id if row is not None else None):
        raise MappingRefused(f"{host} is already mapped" + (" for this session" if session_id else ""))
    if row is None:
        count = db.query(SandboxHostMapping.id).filter(SandboxHostMapping.organization_id == int(org)).count()
        if count >= MAX_MAPPINGS_PER_ORG:
            raise MappingRefused(f"at most {MAX_MAPPINGS_PER_ORG} mappings per organization")
        row = SandboxHostMapping(organization_id=int(org), created_by=actor[:255])
        db.add(row)
    row.session_id = session_id or None
    row.hostname = host
    row.addresses = [c["address"] for c in checked]
    row.reason = str(reason or "")[:2000]
    row.enabled = bool(enabled_)
    row.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(row)
    return row


def _covered(host: str, allowed: Iterable[str]) -> bool:
    for item in allowed or []:
        item = _norm(item).lstrip(".")
        if item and (host == item or host.endswith("." + item)):
            return True
    return False


def job_fields(organization_id: Any, hosts: Iterable[str], session_id: str = "",
               db_factory: Any = None) -> Dict[str, Any]:
    """``{"host_map": {...}}`` for one sandbox job (blocking: DB).

    Only mappings whose host the job may reach (its run scope) and that still
    pass the rules. Raises MappingRefused when mappings exist but the scope
    cannot be read: the job is refused rather than sent without its checks.
    """
    if not organization_id or not enabled():
        return {}
    from app.models.sandbox_host_mapping import SandboxHostMapping

    if db_factory is None:
        from app.db.database import SessionLocal as db_factory
    db = db_factory()
    try:
        try:
            query = db.query(SandboxHostMapping).filter(
                SandboxHostMapping.organization_id == int(organization_id),
                SandboxHostMapping.enabled.is_(True))
            rows = [r for r in query.all() if not r.session_id or r.session_id == session_id]
        except Exception as exc:
            # Nothing unverified is applied: the job goes without mappings and
            # its names resolve through the scope-checked resolver as usual.
            logger.warning("sandbox host mappings unreadable (%s); job sent without them",
                           type(exc).__name__)
            return {}
        rows = [r for r in rows if _covered(_norm(r.hostname), hosts)]
        if not rows:
            return {}
        scope = _scope(db, int(organization_id), session_id or None)
    finally:
        db.close()
    host_map: Dict[str, Any] = {}
    dropped: List[Dict[str, str]] = []
    # A session mapping overrides the organization's mapping of the same host.
    for row in sorted(rows, key=lambda r: (r.session_id is not None, r.id)):
        try:
            host, checked = check_mapping(scope, row.hostname, row.addresses or [])
        except MappingRefused as exc:
            dropped.append({"hostname": row.hostname, "reason": str(exc)[:200]})
            continue
        host_map[host] = {"addresses": [c["address"] for c in checked],
                          "private_ok": any(c["private"] for c in checked)}
    if dropped:
        logger.warning("sandbox host mappings dropped for org %s: %s", organization_id, dropped)
    out: Dict[str, Any] = {}
    if host_map:
        out["host_map"] = dict(list(host_map.items())[:MAX_PER_JOB])
    if dropped:
        out["host_map_dropped"] = dropped
    return out
