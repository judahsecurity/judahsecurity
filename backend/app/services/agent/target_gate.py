"""Target-gate exemptions and posture (n5, T61).

**Exemptions.** An admin keeps a per-organization list of hosts that need no
target approval: each active entry joins the scope of every agent run of the
organization (``assessment_scope.allowed_hosts``), so the agent reaches it
without ``request_network_access``. Every change is kept
(``agent_target_exemption_events``: who, when, why) and audited.

What can never be exempt (``validate_host``):

* loopback, link-local (``169.254.0.0/16``, ``fe80::/10``), unspecified,
  "this network" (``0.0.0.0/8``), multicast and reserved addresses;
* instance-metadata endpoints: ``169.254.169.254``, ``fd00:ec2::254``,
  ``100.100.100.200``, ``168.63.129.16`` and the names
  ``metadata.google.internal``, ``metadata``, ``instance-data`` (and
  ``*.internal`` / ``localhost`` names);
* private addresses (RFC 1918, ULA ``fc00::/7``, CGNAT ``100.64.0.0/10``),
  as a literal or as what a name resolves to, unless the entry is flagged
  ``allow_private``; metadata / loopback / link-local resolution refuses the
  name even then;
* wildcards other than one leading ``*.``, and wildcards broader than a
  registrable domain (``*.com``, ``*.co.uk``, ``*.github.io`` ...). There is
  no Public Suffix List dependency here: a built-in list of common
  multi-label and shared-hosting suffixes plus the rule "a two-label base
  whose first label is com/net/org/gov/edu/ac/co/... is a suffix" decides;
* hosts the organization's Rules of Engagement exclude (``scope_out`` or
  ``check_target``).

**Posture.** ``posture(db, org)`` counts the organization's unfinished runs
(run ledger rows still running and inside their deadline) that run without
the per-tool approval gate (approvals off, or autonomous auto-approve), that
are opted out of the Rules of Engagement (RoE off, or RoE on without agent
confirmation), and that are in turbo.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

METADATA_ADDRESSES = frozenset({
    "169.254.169.254", "fd00:ec2::254", "100.100.100.200", "168.63.129.16", "169.254.170.2",
})
METADATA_NAMES = frozenset({
    "metadata.google.internal", "metadata", "instance-data", "instance-data.ec2.internal",
    "metadata.azure.com", "metadata.packet.net",
})
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_THIS_NET = ipaddress.ip_network("0.0.0.0/8")

# Suffixes under which anyone can register (no PSL dependency; see docstring).
MULTI_LABEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz", "net.nz",
    "co.za", "org.za", "com.br", "net.br", "org.br", "co.jp", "ne.jp", "or.jp", "ac.jp",
    "go.jp", "com.mx", "com.cn", "net.cn", "org.cn", "gov.cn", "com.tw", "co.in", "net.in",
    "org.in", "co.kr", "or.kr", "com.sg", "com.hk", "co.il", "com.tr", "com.ar", "co.id",
    "com.my", "com.ph", "com.vn", "com.pl", "co.th", "in.th", "com.ua", "co.at", "or.at",
    # shared hosting / cloud platforms where tenants are sibling subdomains
    "github.io", "gitlab.io", "herokuapp.com", "cloudfront.net", "amazonaws.com",
    "s3.amazonaws.com", "elasticbeanstalk.com", "azurewebsites.net", "cloudapp.net",
    "blob.core.windows.net", "trafficmanager.net", "appspot.com", "web.app", "firebaseapp.com",
    "vercel.app", "netlify.app", "pages.dev", "workers.dev", "blogspot.com", "fly.dev",
    "onrender.com", "ngrok.io", "ngrok-free.app", "azurefd.net", "run.app",
    "cloudfunctions.net", "fastly.net", "edgekey.net", "akamaized.net", "myshopify.com",
    "wordpress.com", "glitch.me", "repl.co", "readthedocs.io", "surge.sh", "now.sh",
})
_GENERIC_SECOND_LEVEL = frozenset({
    "com", "net", "org", "gov", "edu", "ac", "co", "or", "ne", "go", "mil", "ltd", "plc", "nom",
    "biz", "info", "gob", "gouv",
})

MAX_EXEMPTIONS_PER_ORG = 200
CACHE_TTL_SECONDS = 30.0


class ExemptionRefused(ValueError):
    pass


# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------

def _address_problem(ip: ipaddress._BaseAddress, allow_private: bool) -> Optional[str]:
    """Why this address can never (or not without the flag) be exempt."""
    text = str(ip)
    if text in METADATA_ADDRESSES:
        return "an instance-metadata address"
    if ip.is_loopback:
        return "a loopback address"
    if ip.is_link_local:
        return "a link-local address (cloud metadata range)"
    if ip.is_unspecified:
        return "the unspecified address"
    if ip.version == 4 and ip in _THIS_NET:
        return 'a "this network" (0.0.0.0/8) address'
    if ip.is_multicast:
        return "a multicast address"
    if ip.version == 6:
        from app.services.agent.scope_requests import embedded_ipv4

        inner = embedded_ipv4(text)
        if inner:
            problem = _address_problem(ipaddress.ip_address(inner), allow_private)
            if problem:
                return f"{problem} (embedded {inner})"
    private = ip.is_private or (ip.version == 4 and ip in _CGNAT)
    if ip.is_reserved and not private:
        return "a reserved address"
    if private and not allow_private:
        return "a private address (RFC 1918 / ULA / CGNAT); set allow_private to exempt it on purpose"
    return None


def _local_name(name: str) -> bool:
    return (name in METADATA_NAMES or name == "localhost"
            or name.endswith((".localhost", ".internal", ".local")))


def registrable_suffix(name: str) -> bool:
    """True when ``name`` is a public suffix (anyone can register under it)."""
    labels = name.split(".")
    if len(labels) < 2:
        return True
    if name in MULTI_LABEL_SUFFIXES:
        return True
    return len(labels) == 2 and labels[0] in _GENERIC_SECOND_LEVEL


def normalize(raw: str) -> Tuple[str, bool]:
    """(host, wildcard) from an operator entry; raises ExemptionRefused."""
    from app.services.agent.scope_requests import ScopeRequestRefused, normalize_host

    text = str(raw or "").strip().lower().rstrip(".")
    if not text:
        raise ExemptionRefused("host is required")
    if "/" in text and "://" not in text:
        raise ExemptionRefused("CIDR ranges and paths are not accepted; give one host")
    if "://" in text:
        from urllib.parse import urlsplit

        parts = urlsplit(text)
        if parts.path not in ("", "/") or parts.query or parts.username:
            raise ExemptionRefused("give a host, not a URL with a path or credentials")
        text = (parts.hostname or "").rstrip(".")
    wildcard = text.startswith("*.")
    base = text[2:] if wildcard else text
    if "*" in base:
        raise ExemptionRefused("only one leading '*.' wildcard is accepted")
    if wildcard and "." not in base:
        raise ExemptionRefused(f"*.{base} is broader than a registrable domain")
    if _local_name(base):
        raise ExemptionRefused(f"{base} names a local or metadata service and cannot be exempt")
    try:
        host = normalize_host(base)
    except ScopeRequestRefused as exc:
        raise ExemptionRefused(str(exc)) from None
    if wildcard:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ExemptionRefused("a wildcard needs a domain, not an address")
        if registrable_suffix(host):
            raise ExemptionRefused(
                f"*.{host} is broader than a registrable domain; name the organization's "
                "own domain (e.g. *.example.co.uk)")
    return host, wildcard


def validate_host(raw: str, *, allow_private: bool = False, resolve: bool = True) -> Dict[str, Any]:
    """Normalise and check one exemption entry.

    Returns ``{"host", "wildcard", "resolved", "notes"}``; raises
    ``ExemptionRefused`` with the reason otherwise. A name is resolved (its
    base, for a wildcard) and refused when any address is one that can never
    be exempt; an unresolvable name is accepted with a note (it is checked
    again by the transport when the agent connects).
    """
    host, wildcard = normalize(raw)
    entry = f"*.{host}" if wildcard else host
    notes: List[str] = []
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        problem = _address_problem(ip, allow_private)
        if problem:
            raise ExemptionRefused(f"{host} is {problem} and cannot be exempt from target approval")
        return {"host": entry, "wildcard": False, "resolved": [str(ip)], "notes": notes}
    if _local_name(host):
        raise ExemptionRefused(f"{host} names a local or metadata service and cannot be exempt")
    resolved: List[str] = []
    if resolve:
        from app.services.agent import scope_requests

        try:
            resolved = scope_requests.lookup(host)
        except OSError as exc:
            notes.append(f"{host} did not resolve now ({type(exc).__name__}); "
                         "the transport checks it again on use")
        for address in resolved:
            problem = _address_problem(ipaddress.ip_address(address.split("%", 1)[0]),
                                       allow_private)
            if problem:
                raise ExemptionRefused(f"{host} resolves to {address}, {problem}")
    return {"host": entry, "wildcard": wildcard, "resolved": sorted(resolved)[:16], "notes": notes}


# ---------------------------------------------------------------------------
# storage
# ---------------------------------------------------------------------------

def _iso(value) -> Optional[str]:
    return value.isoformat() + "Z" if value else None


def to_dict(row) -> Dict[str, Any]:
    return {"id": row.id, "organization_id": row.organization_id, "host": row.host,
            "allow_private": bool(row.allow_private), "reason": row.reason or "",
            "resolved": list(row.resolved or []), "active": bool(row.active),
            "created_by": row.created_by, "created_at": _iso(row.created_at),
            "removed_by": row.removed_by, "removed_at": _iso(row.removed_at),
            "removed_reason": row.removed_reason}


def event_dict(row) -> Dict[str, Any]:
    return {"id": row.id, "organization_id": row.organization_id,
            "exemption_id": row.exemption_id, "action": row.action, "host": row.host,
            "actor": row.actor, "reason": row.reason or "", "detail": row.detail or {},
            "created_at": _iso(row.created_at)}


def list_exemptions(db, organization_id: int, *, include_removed: bool = False) -> List[Dict[str, Any]]:
    from app.models.agent_target_gate import AgentTargetExemption

    query = db.query(AgentTargetExemption).filter(
        AgentTargetExemption.organization_id == int(organization_id))
    if not include_removed:
        query = query.filter(AgentTargetExemption.active.is_(True))
    return [to_dict(r) for r in query.order_by(AgentTargetExemption.id.desc()).limit(1000).all()]


def history(db, organization_id: int, limit: int = 200) -> List[Dict[str, Any]]:
    from app.models.agent_target_gate import AgentTargetExemptionEvent

    rows = (db.query(AgentTargetExemptionEvent)
            .filter(AgentTargetExemptionEvent.organization_id == int(organization_id))
            .order_by(AgentTargetExemptionEvent.id.desc()).limit(max(1, min(int(limit), 1000))).all())
    return [event_dict(r) for r in rows]


def add_exemption(db, organization_id: int, raw_host: str, *, reason: str, actor: str,
                  allow_private: bool = False, resolve: bool = True) -> Dict[str, Any]:
    from app.models.agent_target_gate import AgentTargetExemption, AgentTargetExemptionEvent
    from app.services.agent.scope_requests import roe_candidates, roe_exclusion

    reason = str(reason or "").strip()
    if len(reason) < 3:
        raise ExemptionRefused("a reason is required (who needs it and why)")
    checked = validate_host(raw_host, allow_private=allow_private, resolve=resolve)
    host = checked["host"]
    base = host[2:] if host.startswith("*.") else host
    excluded = roe_exclusion(db, organization_id, base, roe_candidates(checked["resolved"]))
    if excluded:
        raise ExemptionRefused(excluded)
    active = db.query(AgentTargetExemption).filter(
        AgentTargetExemption.organization_id == int(organization_id),
        AgentTargetExemption.active.is_(True))
    if active.filter(AgentTargetExemption.host == host).first() is not None:
        raise ExemptionRefused(f"{host} is already exempt")
    if active.count() >= MAX_EXEMPTIONS_PER_ORG:
        raise ExemptionRefused(f"at most {MAX_EXEMPTIONS_PER_ORG} active exemptions")
    now = datetime.utcnow()
    row = AgentTargetExemption(organization_id=int(organization_id), host=host,
                               allow_private=bool(allow_private), reason=reason[:2000],
                               resolved=checked["resolved"], active=True,
                               created_by=str(actor)[:255], created_at=now)
    db.add(row)
    db.flush()
    db.add(AgentTargetExemptionEvent(
        organization_id=int(organization_id), exemption_id=row.id, action="add", host=host,
        actor=str(actor)[:255], reason=reason[:2000], created_at=now,
        detail={"allow_private": bool(allow_private), "resolved": checked["resolved"],
                "notes": checked["notes"]}))
    db.commit()
    db.refresh(row)
    invalidate(organization_id)
    return {**to_dict(row), "notes": checked["notes"]}


def remove_exemption(db, organization_id: int, exemption_id: int, *, reason: str,
                     actor: str) -> Optional[Dict[str, Any]]:
    from app.models.agent_target_gate import AgentTargetExemption, AgentTargetExemptionEvent

    reason = str(reason or "").strip()
    if len(reason) < 3:
        raise ExemptionRefused("a reason is required")
    row = db.query(AgentTargetExemption).filter(
        AgentTargetExemption.id == int(exemption_id),
        AgentTargetExemption.organization_id == int(organization_id)).first()
    if row is None:
        return None
    if not row.active:
        raise ExemptionRefused("already removed")
    now = datetime.utcnow()
    row.active = False
    row.removed_by = str(actor)[:255]
    row.removed_at = now
    row.removed_reason = reason[:2000]
    db.add(AgentTargetExemptionEvent(
        organization_id=int(organization_id), exemption_id=row.id, action="remove",
        host=row.host, actor=str(actor)[:255], reason=reason[:2000], created_at=now, detail={}))
    db.commit()
    db.refresh(row)
    invalidate(organization_id)
    return to_dict(row)


# ---------------------------------------------------------------------------
# hot path: exempt hosts of an org (non-blocking cache)
# ---------------------------------------------------------------------------

_cache: Dict[int, Tuple[frozenset, float]] = {}
_cache_lock = threading.Lock()
_refreshing: set = set()
_pool: Optional[ThreadPoolExecutor] = None
_session = None  # session factory override (tests)


def _db():
    if _session is not None:
        return _session()
    from app.db.database import SessionLocal

    return SessionLocal()


def load_hosts(organization_id: int) -> frozenset:
    """Blocking read of the active exempt hosts (refreshes the cache)."""
    from app.models.agent_target_gate import AgentTargetExemption

    db = _db()
    try:
        rows = db.query(AgentTargetExemption.host).filter(
            AgentTargetExemption.organization_id == int(organization_id),
            AgentTargetExemption.active.is_(True)).all()
        hosts = frozenset(str(r[0]) for r in rows if r[0])
    finally:
        db.close()
    with _cache_lock:
        _cache[int(organization_id)] = (hosts, time.monotonic())
    return hosts


def invalidate(organization_id: int) -> None:
    with _cache_lock:
        _cache.pop(int(organization_id), None)


def _refresh(organization_id: int) -> None:
    try:
        load_hosts(organization_id)
    except Exception:
        logger.debug("target-gate exemption refresh failed", exc_info=True)
    finally:
        with _cache_lock:
            _refreshing.discard(organization_id)


def _on_event_loop() -> bool:
    import asyncio

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def exempt_hosts(organization_id: Optional[int]) -> frozenset:
    """Active exempt hosts of the org. Never blocks the event loop: there a
    stale entry is refreshed on a background thread and the previous value
    is used meanwhile; elsewhere (worker threads) it reads at once."""
    from app.core.config import settings

    if not organization_id or not getattr(settings, "AGENT_TARGET_GATE_EXEMPTIONS", True):
        return frozenset()
    org = int(organization_id)
    with _cache_lock:
        cached = _cache.get(org)
    fresh = cached is not None and time.monotonic() - cached[1] <= CACHE_TTL_SECONDS
    if fresh:
        return cached[0]
    if not _on_event_loop():
        try:
            return load_hosts(org)
        except Exception:
            logger.debug("target-gate exemption read failed", exc_info=True)
            return cached[0] if cached else frozenset()
    with _cache_lock:
        schedule = org not in _refreshing
        if schedule:
            _refreshing.add(org)
    if schedule:
        global _pool
        if _pool is None:
            _pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="target-gate")
        try:
            _pool.submit(_refresh, org)
        except RuntimeError:
            with _cache_lock:
                _refreshing.discard(org)
    return cached[0] if cached else frozenset()


def matches(host: str, entries) -> bool:
    host = str(host or "").lower().rstrip(".")
    for entry in entries or ():
        if entry == host or (entry.startswith("*.") and host.endswith(entry[1:])
                             and host != entry[2:]):
            return True
    return False


# ---------------------------------------------------------------------------
# posture
# ---------------------------------------------------------------------------

def posture(db, organization_id: int) -> Dict[str, Any]:
    """Counts of the org's unfinished runs by how they are gated."""
    from app.models.agent_interception import AgentSessionControl
    from app.models.agent_run_ledger import AgentRunLedger
    from app.models.agent_target_gate import AgentTargetExemption
    from app.models.project_settings import ProjectSettings
    from app.services import roe_service

    org = int(organization_id)
    now = datetime.utcnow()
    runs = (db.query(AgentRunLedger.id, AgentRunLedger.session_id, AgentRunLedger.mode,
                     AgentRunLedger.deadline_at)
            .filter(AgentRunLedger.organization_id == org, AgentRunLedger.status == "running",
                    AgentRunLedger.ended_at.is_(None)).all())
    unfinished = [r for r in runs if r.deadline_at is None or r.deadline_at > now]
    stale = len(runs) - len(unfinished)
    try:
        from app.models.project_settings import MODULE_AGENT

        policy = ProjectSettings.get_config(db, org, MODULE_AGENT) or {}
    except Exception:
        policy = {}
    roe = roe_service.load_roe(db, org) or {}
    roe_on = roe_service.is_enabled(roe)
    roe_requires = roe_on and bool(roe.get("requires_agent_confirmation", True))
    approvals_off = not policy.get("tool_confirmation_enabled", True)
    auto_approve = bool(policy.get("agent_autonomous_auto_approve", False))
    sessions = {r.session_id for r in unfinished}
    turbo_sessions = set()
    if sessions:
        turbo_sessions = {r[0] for r in db.query(AgentSessionControl.session_id).filter(
            AgentSessionControl.session_id.in_(sessions), AgentSessionControl.turbo.is_(True),
            (AgentSessionControl.organization_id == org)
            | AgentSessionControl.organization_id.is_(None)).all()}
    ungated = {"approvals_off": 0, "autonomous_auto_approve": 0}
    ungated_runs = turbo_runs = 0
    samples: Dict[str, List[str]] = {"ungated": [], "roe_opt_out": [], "turbo": []}
    for run in unfinished:
        reason = None
        if approvals_off:
            reason = "approvals_off"
        elif auto_approve and run.mode == "agent" and not roe_requires:
            reason = "autonomous_auto_approve"
        if reason:
            ungated[reason] += 1
            ungated_runs += 1
            if len(samples["ungated"]) < 10:
                samples["ungated"].append(run.session_id)
        if run.session_id in turbo_sessions:
            turbo_runs += 1
            if len(samples["turbo"]) < 10:
                samples["turbo"].append(run.session_id)
    roe_opt_out = 0 if roe_requires else len(unfinished)
    if roe_opt_out:
        samples["roe_opt_out"] = [r.session_id for r in unfinished[:10]]
    exemptions = db.query(AgentTargetExemption).filter(
        AgentTargetExemption.organization_id == org,
        AgentTargetExemption.active.is_(True)).count()
    return {
        "organization_id": org,
        "unfinished_runs": len(unfinished),
        "stale_running_rows": stale,
        "ungated_unfinished_runs": ungated_runs,
        "ungated_reasons": ungated,
        "roe_opt_out_unfinished_runs": roe_opt_out,
        "roe": {"enabled": roe_on, "requires_agent_confirmation": roe_requires},
        "turbo_unfinished_runs": turbo_runs,
        "active_exemptions": exemptions,
        "exemptions_enabled": _flag(),
        "sample_sessions": samples,
        "observed_at": now.isoformat() + "Z",
    }


def _flag() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_TARGET_GATE_EXEMPTIONS", True))
