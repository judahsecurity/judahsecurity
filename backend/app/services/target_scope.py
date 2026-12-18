"""Is a scan target inside the organization's approved scope? (s3)

One check for every place the platform sends traffic to a target someone
named: platform routes that launch scans or probes (LLM red team, discovery,
custom template re-checks, ...), agent run launches, and the agent's own
target-taking tools. It reuses the platform's existing scope decisions
rather than adding new ones:

1. **Never-list** (``never_list``): cloud metadata names and addresses,
   link-local, loopback, unspecified, multicast and broadcast addresses,
   plus ``localhost`` / ``*.localhost`` / ``*.internal`` names, are refused
   whatever the scope says. Host names are not resolved here: the request
   itself goes through the existing transport checks (the agent's pinned
   assessment transport, and for the platform routes a per-request host
   check on every redirect hop).
2. **Asset block / allow rules** (f6, ``asset_scope_rules``) and the Rules of
   Engagement ``scope_out`` list refuse the host. With RoE enforcement on and
   ``scope_in`` entries, the host must match one of them, and an enabled RoE
   without an accepted document refuses everything (as ``roe_service``).
3. **Coverage**: the host must be an in-scope asset of the organization or a
   name under one (DOMAIN / SUBDOMAIN / URL / API_ENDPOINT assets), an
   in-scope IP asset, or an address inside an in-scope netblock or IP_RANGE
   asset (``import_scope.ImportScope`` plus those two asset kinds), or match
   an RoE ``scope_in`` rule. The organization's active target-gate
   exemptions (n5, admin-managed and audited) also count as covered: they
   are the platform's existing explicit approval for a host outside the
   asset inventory. Nothing else bypasses the check, superusers included.

``check_target_in_org_scope`` answers one target; ``OrgTargetScope`` loads
the decision data once for many targets (and for in-memory checks of
redirect hops). ``refuse_unless_in_scope`` is the route helper: HTTP 403
naming the host and the reason, with an audit row. ``agent_check`` is the
non-blocking, cached form the agent's tools use.
"""

from __future__ import annotations

import contextlib
import contextvars
import ipaddress
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, Tuple

logger = logging.getLogger(__name__)

CACHE_TTL_SECONDS = 30.0
_LOCAL_SUFFIXES = (".localhost", ".internal", ".local")


def target_host(value: Any) -> str:
    """Bare lower-case host or IP (no port, no brackets) from a URL, host:port,
    host or CIDR. A CIDR keeps its ``/prefix``."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "/" in text and "://" not in text:
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            pass
    from app.services.import_scope import normalize_host

    return normalize_host(text)


def never_refusal(host: str) -> Optional[str]:
    """Why ``host`` can never be a target, or None."""
    from app.services import never_list

    name = str(host or "").strip().strip("[]").lower().rstrip(".")
    if not name:
        return "no host"
    if never_list.is_metadata_name(name):
        return "a cloud metadata service name is never a scan target"
    if name == "localhost" or name.endswith(_LOCAL_SUFFIXES):
        return "a local host name is never a scan target"
    if "/" in name:
        try:
            net = ipaddress.ip_network(name, strict=False)
        except ValueError:
            return "not a valid address range"
        for cidr in never_list.NEVER_CIDRS:
            other = ipaddress.ip_network(cidr)
            if other.version == net.version and net.overlaps(other):
                return f"the range overlaps never-reachable addresses ({cidr})"
        return None
    ip = never_list.parse_ip(name)
    if ip is not None:
        why = never_list.never_reason(ip)
        if why:
            return f"{why}: never a scan target"
    return None


@dataclass
class OrgTargetScope:
    """The decision data of one organization, loaded once."""

    organization_id: int
    base: Any  # import_scope.ImportScope
    roe: dict = field(default_factory=dict)
    exemptions: frozenset = frozenset()
    roe_problem: Optional[str] = None
    # m3: hosts the asset inventory marks out of scope (an asset with
    # ``in_scope`` false and no in-scope asset of the same value). Refused
    # even under an in-scope parent domain: the person excluded that host.
    excluded: frozenset = frozenset()

    @classmethod
    def load(cls, db, organization_id: int, session_id: Optional[str] = None) -> "OrgTargetScope":
        """Raises ``asset_scope_rules.AssetRulesUnavailable`` when rules cannot be read."""
        from app.models.asset import Asset, AssetType
        from app.services import roe_service
        from app.services.import_scope import ImportScope, is_ip, normalize_host

        org = int(organization_id)
        base = ImportScope.load(db, org, session_id)
        # URL / API endpoint assets name a host; IP_RANGE assets (and any
        # in-scope value written as a CIDR) are ranges, as in mcp_direct_guard.
        rows = db.query(Asset.value, Asset.asset_type).filter(
            Asset.organization_id == org, Asset.in_scope.is_(True),
            Asset.asset_type.in_([AssetType.URL, AssetType.API_ENDPOINT, AssetType.IP_RANGE]),
        ).all()
        for value, asset_type in rows:
            text = str(value or "").strip()
            if asset_type == AssetType.IP_RANGE or ("/" in text and "://" not in text):
                try:
                    base.networks.append(ipaddress.ip_network(text, strict=False))
                except ValueError:
                    pass
                continue
            host = normalize_host(text)
            if host:
                (base.ips if is_ip(host) else base.roots).add(host)
        excluded = set()
        for (value,) in db.query(Asset.value).filter(
                Asset.organization_id == org, Asset.in_scope.is_(False),
                Asset.asset_type.in_([AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP_ADDRESS,
                                      AssetType.URL, AssetType.API_ENDPOINT])).all():
            host = normalize_host(str(value or ""))
            if host:
                excluded.add(host)
        if excluded:
            in_scope_values = set()
            for (value,) in db.query(Asset.value).filter(
                    Asset.organization_id == org, Asset.in_scope.is_(True),
                    Asset.asset_type.in_([AssetType.DOMAIN, AssetType.SUBDOMAIN,
                                          AssetType.IP_ADDRESS, AssetType.URL,
                                          AssetType.API_ENDPOINT])).all():
                in_scope_values.add(normalize_host(str(value or "")))
            excluded -= in_scope_values
        roe = roe_service.load_roe(db, org) or {}
        problem = None
        if roe_service.is_enabled(roe) and not roe.get("document_text") and not roe.get("document_hash"):
            problem = "Rules of Engagement are enabled but no document has been accepted"
        exemptions: frozenset = frozenset()
        try:
            from app.core.config import settings
            from app.models.agent_target_gate import AgentTargetExemption

            if getattr(settings, "AGENT_TARGET_GATE_EXEMPTIONS", True):
                exemptions = frozenset(
                    str(r[0]) for r in db.query(AgentTargetExemption.host).filter(
                        AgentTargetExemption.organization_id == org,
                        AgentTargetExemption.active.is_(True)).all() if r[0])
        except Exception:  # the exemption table is optional context
            exemptions = frozenset()
        return cls(organization_id=org, base=base, roe=roe, exemptions=exemptions,
                   roe_problem=problem, excluded=frozenset(excluded))

    def _range_check(self, net) -> Tuple[bool, str]:
        from app.services.mcp_direct_guard import _roe_problem

        if self.base.rules is not None:
            allowed, why, _rule = self.base.rules.evaluate(str(net.network_address))
            if not allowed:
                return False, why
        problem = _roe_problem(self.roe, str(net))
        if problem:
            return False, problem
        for rule in self.base.scope_out:
            try:
                if net.overlaps(ipaddress.ip_network(rule, strict=False)):
                    return False, f"overlaps the excluded rule {rule}"
            except (ValueError, TypeError):
                continue
        for own in self.base.networks:
            try:
                if own.version == net.version and net.subnet_of(own):
                    return True, f"inside the in-scope netblock {own}"
            except (TypeError, ValueError):
                continue
        return False, "range not inside an in-scope netblock or IP range asset"

    def check(self, target: Any) -> Tuple[bool, str]:
        """``(in_scope, reason)``: in-memory, no DB and no DNS."""
        from app.services.agent.target_gate import matches as exemption_matches

        host = target_host(target)
        if not host:
            return False, "no host in the target"
        never = never_refusal(host)
        if never:
            return False, never
        if self.roe_problem:
            return False, self.roe_problem
        if "/" in host:
            return self._range_check(ipaddress.ip_network(host, strict=False))
        if self.base.rules is not None:
            allowed, why, _rule = self.base.rules.evaluate(host)
            if not allowed:
                return False, why
        from app.services.roe_service import _host_matches

        for rule in self.base.scope_out:
            if _host_matches(host, rule):
                return False, f"excluded by the Rules of Engagement rule {rule}"
        if host in self.excluded:
            return False, "the asset inventory marks this host out of scope (not an in-scope asset)"
        ok, reason = self.base.check(host)
        if ok:
            return True, reason
        enforced_in = self.base.roe_enforced and self.base.scope_in
        if not enforced_in and exemption_matches(host, self.exemptions):
            return True, "target-gate exemption of the organization"
        if enforced_in:
            return False, reason
        return False, f"{reason} of this organization"

    def check_many(self, targets: Iterable[Any]) -> Optional[Tuple[str, str]]:
        """``(host, reason)`` of the first refused target, or None."""
        for target in targets:
            ok, reason = self.check(target)
            if not ok:
                return target_host(target) or str(target or "")[:200], reason
        return None


def check_target_in_org_scope(db, organization_id: int, target: Any, *,
                              session_id: Optional[str] = None) -> Tuple[bool, str]:
    """``(ok, reason)`` for one target. Fails closed when the rules cannot be read."""
    if not organization_id:
        return False, "no organization to check the target against"
    never = never_refusal(target_host(target))
    if never:
        return False, never
    try:
        scope = OrgTargetScope.load(db, int(organization_id), session_id)
    except Exception as exc:
        logger.warning("target scope could not be loaded (%s)", type(exc).__name__)
        return False, f"the organization's scope could not be checked ({type(exc).__name__})"
    return scope.check(target)


def refusal_message(host: str, reason: str) -> str:
    return f"Target {host} is outside this organization's approved scope: {reason}."


def refuse_unless_in_scope(db, *, organization_id: Optional[int], targets: Iterable[Any],
                           action: str, user: Any = None, request: Any = None,
                           session_id: Optional[str] = None) -> "OrgTargetScope":
    """Route helper: 403 (and an audit row) unless every target is in scope.

    Returns the loaded scope so the caller can check redirect hops with it.
    """
    from fastapi import HTTPException

    from app.services.platform_audit import record

    items = [t for t in targets if str(t or "").strip()]

    def refuse(host: str, reason: str):
        record(f"{action}.target_refused", user=user, organization_id=organization_id,
               target=host[:500], outcome="refused", request=request,
               detail={"reason": reason[:500], "targets": [str(t)[:200] for t in items[:20]]})
        return HTTPException(status_code=403, detail=refusal_message(host, reason))

    if not organization_id:
        raise refuse(target_host(items[0]) if items else "", "no organization to check the target against")
    try:
        scope = OrgTargetScope.load(db, int(organization_id), session_id)
    except Exception as exc:
        logger.warning("target scope could not be loaded (%s)", type(exc).__name__)
        raise refuse(target_host(items[0]) if items else "",
                     f"the organization's scope could not be checked ({type(exc).__name__})")
    bad = scope.check_many(items)
    if bad:
        raise refuse(*bad)
    return scope


def redirect_guard(scope: "OrgTargetScope", extra_hosts: Iterable[str] = ()):
    """An httpx ``request`` event hook refusing any hop outside ``scope``
    (redirects included). Raises ``httpx.RequestError`` so callers' error
    handling treats it like a failed connection. ``extra_hosts`` are hosts a
    person approved for an agent run (scope requests); the never-list still
    applies to them."""
    import httpx

    extra = {str(h).lower().rstrip(".") for h in extra_hosts if h}

    async def hook(request):
        host = (request.url.host or "").lower().rstrip(".")
        if host in extra and not never_refusal(host):
            return
        ok, reason = scope.check(str(request.url))
        if not ok:
            raise httpx.ConnectError(
                f"Refused {request.url.host}: outside the organization's scope ({reason})",
                request=request)

    return hook


# ---------------------------------------------------------------------------
# connect-time pinning (m3)
# ---------------------------------------------------------------------------

def scope_validator(scope: "OrgTargetScope"):
    """``pinned_transport`` validator for scan traffic of one organization.

    The pinner already refuses metadata, link-local, unspecified and multicast
    addresses. On top of that: loopback is never a target, and a private or
    reserved address is accepted only when the organization's scope covers
    that address itself (an in-scope IP asset, netblock or IP range, an RoE
    ``scope_in`` rule or a target-gate exemption). Public addresses of a host
    that passed the scope check are accepted."""
    from app.services import never_list

    def validate(host: str, ip) -> Optional[str]:
        candidates = never_list.effective_ips(ip)
        for c in candidates:
            if c.is_loopback:
                return "loopback address is never a scan target"
        if all(never_list.is_public(c) for c in candidates):
            return None
        for c in candidates:
            ok, why = scope.check(str(c))
            if not ok:
                return (f"private or reserved address {c} is not covered by the "
                        f"organization's scope ({why})")
        return None

    return validate


def scope_pinner(scope: "OrgTargetScope", *, label: str = "scan target"):
    """A ``pinned_transport.Pinner``: each host is resolved once, every address
    judged with :func:`scope_validator`, and the connection made to a judged
    address (SNI, certificate checks and ``Host`` keep the name), so DNS
    rebinding cannot move the request elsewhere."""
    from app.services.pinned_transport import Pinner

    return Pinner(scope_validator(scope), label=label)


def pinned_transport_factory(scope: "OrgTargetScope", *, verify: Any = False):
    """A callable returning a fresh pinned ``httpx.AsyncHTTPTransport`` (one
    per client; the pinner and its lookups are shared)."""
    from app.services.pinned_transport import pinned_transport

    pinner = scope_pinner(scope)

    def factory():
        return pinned_transport(pinner, asynchronous=True, verify=verify)

    factory.pinner = pinner
    return factory


def scoped_client_kwargs(scope: Optional["OrgTargetScope"], extra_hosts: Iterable[str] = (),
                         *, verify: Any = False) -> dict:
    """``httpx.AsyncClient`` keyword arguments holding a client to ``scope``:
    a pinned transport and the per-hop scope hook. ``{}`` without a scope."""
    if scope is None:
        return {}
    return {"transport": pinned_transport_factory(scope, verify=verify)(),
            "event_hooks": {"request": [redirect_guard(scope, extra_hosts)]}}


def scoped_sync_client_kwargs(scope: Optional["OrgTargetScope"], *, verify: Any = False) -> dict:
    """``httpx.Client`` (synchronous) form of :func:`scoped_client_kwargs` (q5)."""
    if scope is None:
        return {}
    import httpx

    from app.services.pinned_transport import pinned_transport

    def hook(request):
        ok, reason = scope.check(str(request.url))
        if not ok:
            raise httpx.ConnectError(
                f"Refused {request.url.host}: outside the organization's scope ({reason})",
                request=request)

    return {"transport": pinned_transport(scope_pinner(scope), asynchronous=False, verify=verify),
            "event_hooks": {"request": [hook]}}


# ---------------------------------------------------------------------------
# platform scan services (q5, r1)
# ---------------------------------------------------------------------------
#
# Some platform services fetch target URLs from code several calls below
# their caller: takeover (``_probe_http``), GraphQL, JS recon, jsluice, JS URL
# secrets, retire.js and the HTTP probe used by discovery. Every caller sets a
# fetch policy here once (``platform_scope``); every client those services
# create takes the policy's pinned transport and per-hop check and ignores
# environment proxies.
#
# r1: there is no unscoped fallback. A service called with no policy refuses
# (``PlatformScopeMissing``) before anything is sent. The callers are:
#
# * scanner-worker jobs: the job organization's ``OrgTargetScope``;
# * the agent's tools: ``FetchPolicy`` holding the run's assessment scope plus
#   the organization's scope, on the assessment pinner (``tools.py``);
# * MCP wrappers: the calling organization's scope (``mcp/server.py``);
# * routes: the requesting user's organization's scope (403 if unreadable).


class PlatformScopeMissing(RuntimeError):
    """A target-fetching platform service was called with no fetch policy."""

    def __init__(self, service: str = "platform service"):
        super().__init__(
            f"{service}: refused, no organization or run scope is set for this fetch "
            "(target_scope.platform_scope)")
        self.service = service


@dataclass(frozen=True)
class FetchPolicy:
    """What a platform service may fetch, and how it connects.

    ``check(url)`` returns a refusal reason or None; it runs before every
    request, redirect hops included. ``pinner`` judges every address at
    connect time. ``proxy`` (with ``proxy_verify``) routes through an
    explicit proxy (the assessment proxy) instead: the proxy resolves names,
    so nothing is pinned, as for every other assessment client."""

    check: Any
    pinner: Any
    label: str = "platform fetch"
    proxy: Optional[str] = None
    proxy_verify: Any = None
    organization_id: Optional[int] = None
    org_scope: Optional["OrgTargetScope"] = None


def org_fetch_policy(scope: "OrgTargetScope", extra_hosts: Iterable[str] = ()) -> FetchPolicy:
    """The policy of one organization's scope (``extra_hosts``: hosts a person
    approved for an agent call; the never-list still applies to them)."""
    extra = frozenset(str(h).lower().rstrip(".") for h in extra_hosts if h)

    def check(url: str) -> Optional[str]:
        host = target_host(url)
        if host in extra and not never_refusal(host):
            return None
        ok, reason = scope.check(str(url))
        return None if ok else f"outside the organization's scope ({reason})"

    return FetchPolicy(check=check, pinner=scope_pinner(scope), label="organization scope",
                       organization_id=getattr(scope, "organization_id", None), org_scope=scope)


def _as_policy(value: Any) -> Optional[FetchPolicy]:
    if value is None or isinstance(value, FetchPolicy):
        return value
    if callable(getattr(value, "check", None)):  # an OrgTargetScope (or a stand-in)
        return org_fetch_policy(value)
    raise TypeError(f"platform_scope needs an OrgTargetScope or FetchPolicy, not {type(value).__name__}")


_platform_scope: "contextvars.ContextVar[Optional[FetchPolicy]]" = contextvars.ContextVar(
    "platform_scan_scope", default=None)


@contextlib.contextmanager
def platform_scope(scope: Any):
    """Hold service HTTP clients created inside this block to ``scope`` (an
    ``OrgTargetScope`` or a ``FetchPolicy``). ``None`` leaves no policy, so
    the services refuse."""
    policy = _as_policy(scope)
    token = _platform_scope.set(policy)
    try:
        yield policy
    finally:
        _platform_scope.reset(token)


def current_platform_scope() -> Optional[FetchPolicy]:
    return _platform_scope.get()


def require_platform_scope(service: str = "platform service") -> FetchPolicy:
    """The current policy; raises ``PlatformScopeMissing`` without one."""
    policy = _platform_scope.get()
    if policy is None:
        raise PlatformScopeMissing(service)
    return policy


def _refusal(request, policy: FetchPolicy):
    import httpx

    try:
        why = policy.check(str(request.url))
    except ValueError as exc:
        why = str(exc) or "outside the scope"
    if why:
        raise httpx.ConnectError(f"Refused {request.url.host}: {why}"[:400], request=request)


def _transport(policy: FetchPolicy, *, asynchronous: bool, verify: Any):
    import httpx

    from app.services.pinned_transport import pinned_transport

    if policy.proxy:
        cls = httpx.AsyncHTTPTransport if asynchronous else httpx.HTTPTransport
        bundle = policy.proxy_verify if policy.proxy_verify is not None else verify
        return cls(proxy=httpx.Proxy(policy.proxy), verify=bundle, trust_env=False)
    return pinned_transport(policy.pinner, asynchronous=asynchronous, verify=verify,
                            trust_env=False)


def resolve_fetch_policy(scope: Any = None, extra_hosts: Iterable[str] = (), *,
                         service: str = "platform service") -> FetchPolicy:
    """s4: the policy for one service call. An explicit ``scope`` (an
    ``OrgTargetScope`` or a ``FetchPolicy``) wins; otherwise the current
    ``platform_scope``. Raises ``PlatformScopeMissing`` with neither, before
    anything is resolved or sent (no unscoped fallback)."""
    if scope is None:
        return require_platform_scope(service)
    if isinstance(scope, FetchPolicy):
        return scope
    if callable(getattr(scope, "check", None)):
        return org_fetch_policy(scope, extra_hosts)
    raise TypeError(f"{service}: scope must be an OrgTargetScope or FetchPolicy, "
                    f"not {type(scope).__name__}")


def policy_client_kwargs(policy: FetchPolicy, *, verify: Any = False,
                         asynchronous: bool = True) -> dict:
    """httpx client options holding a client to ``policy``: never environment
    proxies, the policy's pinned transport (or its explicit proxy) and the
    per-hop check."""
    if asynchronous:
        async def hook(request):
            _refusal(request, policy)
    else:
        def hook(request):
            _refusal(request, policy)

    return {"trust_env": False,
            "transport": _transport(policy, asynchronous=asynchronous, verify=verify),
            "event_hooks": {"request": [hook]}}


def platform_client_kwargs(*, verify: Any = False, service: str = "platform service") -> dict:
    """``httpx.AsyncClient`` options for a service request to a scan target:
    never environment proxies, the policy's pinned transport and the per-hop
    check. Raises ``PlatformScopeMissing`` with no policy (fail closed)."""
    return policy_client_kwargs(require_platform_scope(service), verify=verify)


def platform_sync_client_kwargs(*, verify: Any = False, service: str = "platform service") -> dict:
    """``httpx.Client`` form of :func:`platform_client_kwargs`."""
    return policy_client_kwargs(require_platform_scope(service), verify=verify,
                                asynchronous=False)


def platform_check(url: str) -> Optional[str]:
    """Why ``url`` may not be fetched: outside the policy, or no policy at all."""
    policy = _platform_scope.get()
    if policy is None:
        return "no organization or run scope is set for this fetch"
    try:
        return policy.check(url)
    except ValueError as exc:
        return str(exc) or "outside the scope"


def load_org_scope(organization_id: Any) -> Optional["OrgTargetScope"]:
    """Blocking: the organization's scope, or None (no org, or unreadable)."""
    if organization_id in (None, ""):
        return None
    db = _db()
    try:
        return OrgTargetScope.load(db, int(organization_id))
    except Exception as exc:
        logger.warning("org scope load failed (%s)", type(exc).__name__)
        return None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# agent: cached, never blocks the event loop
# ---------------------------------------------------------------------------

_cache_lock = threading.Lock()
_cache: dict = {}
_refreshing: set = set()
_pool: Optional[ThreadPoolExecutor] = None
_session_factory = None  # tests may point this at their sessionmaker


def _db():
    if _session_factory is not None:
        return _session_factory()
    from app.db.database import SessionLocal

    return SessionLocal()


def agent_enforced() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_RUN_ORG_SCOPE", True))


def prime(organization_id: Any) -> Optional[OrgTargetScope]:
    """Blocking: (re)load the organization's scope into the cache."""
    if organization_id in (None, ""):
        return None
    org = int(organization_id)
    db = _db()
    try:
        scope = OrgTargetScope.load(db, org)
    except Exception as exc:
        logger.warning("agent org scope load failed (%s)", type(exc).__name__)
        scope = None
    finally:
        db.close()
    with _cache_lock:
        _cache[org] = (scope, time.monotonic())
    return scope


def invalidate(organization_id: Any = None) -> None:
    with _cache_lock:
        if organization_id in (None, ""):
            _cache.clear()
        else:
            _cache.pop(int(organization_id), None)


def _refresh(org: int) -> None:
    try:
        prime(org)
    finally:
        with _cache_lock:
            _refreshing.discard(org)


def _on_event_loop() -> bool:
    import asyncio

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def cached_scope(organization_id: Any) -> Tuple[Optional[OrgTargetScope], bool]:
    """``(scope, loaded)``. Off the event loop a stale or missing entry is read
    at once; on the loop it is refreshed on a worker thread and the previous
    value (or nothing yet) is returned meanwhile."""
    global _pool
    org = int(organization_id)
    with _cache_lock:
        hit = _cache.get(org)
    if hit is not None and time.monotonic() - hit[1] <= CACHE_TTL_SECONDS:
        return hit[0], True
    if not _on_event_loop():
        return prime(org), True
    with _cache_lock:
        schedule = org not in _refreshing
        if schedule:
            _refreshing.add(org)
    if schedule:
        if _pool is None:
            _pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="target-scope")
        try:
            _pool.submit(_refresh, org)
        except RuntimeError:
            with _cache_lock:
                _refreshing.discard(org)
    return (hit[0], True) if hit is not None else (None, False)


async def ensure_loaded(organization_id: Any) -> None:
    """Load the organization's scope off the event loop when the cache has
    none yet, so the checks that follow on the loop do not answer "still
    loading" (MCP chokepoint, m3)."""
    import asyncio

    if not agent_enforced() or organization_id in (None, ""):
        return
    with _cache_lock:
        hit = _cache.get(int(organization_id))
    if hit is None or time.monotonic() - hit[1] > CACHE_TTL_SECONDS:
        await asyncio.to_thread(prime, organization_id)


def agent_check(organization_id: Any, target: Any) -> Tuple[bool, str]:
    """The org-scope half of the agent's target checks. ``(True, ...)`` when
    enforcement is off or there is no organization context (CLI, tests)."""
    if not agent_enforced() or organization_id in (None, ""):
        return True, "organization scope not enforced"
    host = target_host(target)
    never = never_refusal(host)
    if never:
        return False, never
    scope, loaded = cached_scope(organization_id)
    if not loaded:
        return False, "the organization's scope is still loading; retry in a moment"
    if scope is None:
        return False, "the organization's scope could not be read"
    return scope.check(host)


__all__ = [
    "OrgTargetScope", "agent_check", "agent_enforced", "cached_scope",
    "check_target_in_org_scope", "ensure_loaded", "invalidate", "never_refusal", "prime",
    "pinned_transport_factory", "redirect_guard", "refusal_message", "scope_pinner",
    "scope_validator", "scoped_client_kwargs", "refuse_unless_in_scope", "target_host",
    "FetchPolicy", "PlatformScopeMissing", "current_platform_scope", "load_org_scope",
    "org_fetch_policy", "platform_check", "platform_client_kwargs", "platform_scope",
    "platform_sync_client_kwargs", "require_platform_scope", "resolve_fetch_policy",
    "policy_client_kwargs",
]
