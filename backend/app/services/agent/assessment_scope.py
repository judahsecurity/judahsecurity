"""Deterministic network scope checks for assessment-owned HTTP traffic."""

from __future__ import annotations

import ipaddress
from urllib.parse import urljoin, urlsplit


def _host(value: str) -> str:
    parsed = urlsplit(value if "://" in value else f"https://{value}")
    return (parsed.hostname or "").strip().lower().rstrip(".")


def register_scope(manager, *targets: str) -> set[str]:
    """Add operator/orchestrator supplied targets to this assessment session."""
    scope = manager._assessment_scope
    for target in targets:
        host = _host(str(target or ""))
        if host:
            scope.add(host)
    _note_allowlist(manager)
    return set(scope)


def _note_allowlist(manager, scope=None) -> None:
    """Keep the session egress ledger's allowlist current (egress card, retry note)."""
    try:
        from app.services.agent import egress_ledger

        egress_ledger.note_allowlist(None, scope if scope is not None else allowed_hosts(manager))
    except Exception:
        pass


def _note_denial(host: str, reason: str) -> None:
    try:
        from app.services.agent import egress_ledger

        egress_ledger.record_denial(None, host, reason=reason, source="scope_guard")
    except Exception:
        pass


def allowed_hosts(manager) -> set[str]:
    from app.services.agent.assessment_sessions import identity_registry
    from app.services.agent.tools import current_seed_target

    if getattr(manager, "_scope_grants", None):
        # T60: an approval revoked mid-run leaves the scope before the next call.
        from app.services.agent.scope_requests import prune_revoked

        prune_revoked(manager)
    hosts = set(getattr(manager, "_assessment_scope", set()) or set())
    for target in (
        current_seed_target.get(),
        getattr(manager, "_fallback_target", ""),
    ):
        host = _host(str(target or ""))
        if host:
            hosts.add(host)
    registry = identity_registry(manager)
    for identity in registry.identities.values():
        host = _host(identity.get("target", ""))
        if host:
            hosts.add(host)
    hosts = _within_org_scope(manager, hosts)
    if hosts:
        # n5 (T61): the organization's admin-managed target-gate exemptions
        # join a run that has a scope (never create one on their own).
        try:
            from app.services.agent.target_gate import exempt_hosts
            from app.services.agent.tools import current_organization_id

            hosts.update(exempt_hosts(current_organization_id.get()))
        except Exception:
            pass
    return hosts


def _within_org_scope(manager, hosts: set[str]) -> set[str]:
    """s3: a run's scope is a subset of its organization's scope.

    Seed, registered, fallback and identity hosts the organization's scope
    does not cover (``target_scope.agent_check``) are dropped, so every tool
    that checks the run scope refuses them. A host a person approved through
    ``request_network_access`` (``_scope_grants``) stays: that is the
    explicit, audited approval for a host outside the inventory. Exemptions
    are added by the caller. Without an organization context (CLI, unit
    tests) or with ``AGENT_RUN_ORG_SCOPE`` off nothing is dropped.
    """
    from app.services import target_scope

    if not hosts or not target_scope.agent_enforced():
        return hosts
    try:
        from app.services.agent.tools import current_organization_id

        organization_id = current_organization_id.get()
    except Exception:
        organization_id = None
    if organization_id in (None, ""):
        return hosts
    grants = getattr(manager, "_scope_grants", None) or {}
    kept = set()
    for host in hosts:
        if host in grants:
            kept.add(host)
            continue
        ok, reason = target_scope.agent_check(organization_id, host.lstrip("*."))
        if ok:
            kept.add(host)
        else:
            dropped = getattr(manager, "_org_scope_dropped", None)
            if not isinstance(dropped, set):
                dropped = set()
                try:
                    manager._org_scope_dropped = dropped
                except Exception:
                    pass
            if host not in dropped:
                dropped.add(host)
                _note_denial(host, f"outside the organization's scope: {reason}")
    return kept


def observation_scope_hosts(manager) -> set[str]:
    """A scheduled autonomous turn only admits its saved host contract."""
    from app.services.agent.autonomy_limits import current_autonomy_limits

    limits = current_autonomy_limits.get()
    return set(limits.allowed_hosts) if limits else allowed_hosts(manager)


def assert_url_in_scope(manager, url: str) -> str:
    """Reject network destinations not explicitly registered for this assessment."""
    parsed = urlsplit(str(url or ""))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("An absolute HTTP(S) assessment URL is required")
    if parsed.username or parsed.password:
        raise ValueError("Embedded URL credentials are not allowed")
    host = parsed.hostname.lower().rstrip(".")
    scope = allowed_hosts(manager)
    if not scope:
        if host in (getattr(manager, "_org_scope_dropped", None) or set()):
            raise ValueError(f"Out-of-scope network destination blocked: {host} is outside the "
                             "organization's approved scope")
        _note_denial(host, "no assessment scope registered")
        raise ValueError("No assessment network scope is registered")
    _note_allowlist(manager, scope)
    exact = host in scope
    wildcard = any(
        item.startswith("*.") and host.endswith(item[1:]) and host != item[2:]
        for item in scope
    )
    if not exact and not wildcard:
        dropped = getattr(manager, "_org_scope_dropped", None) or set()
        if host in dropped:
            raise ValueError(f"Out-of-scope network destination blocked: {host} is outside the "
                             "organization's approved scope (add it as an in-scope asset, or ask "
                             "with request_network_access(host, reason))")
        _note_denial(host, "host not in assessment scope")
        raise ValueError(f"Out-of-scope network destination blocked: {host} "
                         "(if the work needs it, ask with request_network_access(host, reason))")
    # Literal special-use addresses are usable only when the operator registered
    # that exact address. This avoids suffix tricks while keeping local labs usable.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not exact:
            _note_denial(host, "IP destinations need an exact scope entry")
            raise ValueError("IP address destinations require an exact scope entry")
    return host


def assert_method_allowed(manager, url: str, method: str) -> None:
    """Enforce operator write rules before any agent HTTP exchange.

    A DELETE always needs a person's approval of the exact path
    (request_delete_approval), in every run. Other writes are free in an
    unscoped run or under a policy with allow_writes; otherwise POST needs an
    exact operator-approved path.
    """
    from urllib.parse import urlsplit

    from app.services.agent.write_ledger import allow_writes, approved_deletes

    method = str(method or "GET").upper().strip()
    path = urlsplit(url).path or "/"
    if method in {"GET", "HEAD"}:
        return
    if method == "DELETE":
        if path in approved_deletes(manager):
            return
        raise ValueError(f"DELETE {path} needs operator approval first: call "
                         "request_delete_approval(url, reason) and wait for the decision")
    if allow_writes(manager):
        return
    if method == "POST" and path in (
        (getattr(manager, "_scoped_body_replay_paths", None) or set())
        | (getattr(manager, "_scoped_race_action_paths", None) or set())
        | (getattr(manager, "_scoped_csrf_action_paths", None) or set())
        | ({getattr(manager, "_scoped_auth_login_path", "")}
           if getattr(manager, "_scoped_auth_login_path", "") else set())
    ):
        return
    raise ValueError(f"{method} {path} requires an exact operator-approved path")


def prepare_browser_scope(manager, spec: dict, *, fallback_target: str = "") -> dict:
    """Bind an Agent mode browser call to one registered HTTP origin."""
    if not isinstance(spec, dict) or not isinstance(spec.get("actions"), list):
        raise ValueError("Browser actions require a JSON object with an actions array")
    bounded = dict(spec)
    bounded["actions"] = [dict(action) if isinstance(action, dict) else action
                          for action in spec["actions"]]
    base = str(fallback_target or getattr(manager, "_fallback_target", "") or "")
    if base and not urlsplit(base).scheme:
        base = f"https://{base}"

    def normalize_url(value: str) -> str:
        raw = str(value).strip()
        if raw.startswith("//"):
            if not base:
                raise ValueError("A protocol-relative browser URL requires an assessment target")
            # Browser-observed //host/path links use the seed scheme. The exact
            # host and single-origin checks below still reject external links.
            return f"{urlsplit(base).scheme}:{raw}"
        parsed = urlsplit(raw)
        if parsed.scheme:
            return raw
        if not base:
            raise ValueError("A relative browser URL requires an assessment target")
        # A bare FQDN is an explicit destination, while catalog?search=x is a
        # path relative to the assessment seed. Keep that distinction before
        # applying the exact-host check below.
        first = raw.lstrip("/").split("/", 1)[0].split("?", 1)[0]
        if not raw.startswith("/") and ("." in first or ":" in first):
            return f"{urlsplit(base).scheme}://{raw}"
        return urljoin(base, raw)

    urls = []
    for action in bounded["actions"]:
        if isinstance(action, dict) and action.get("url"):
            action["url"] = normalize_url(action["url"])
            urls.append(action["url"])
    login = bounded.get("login")
    if isinstance(login, dict) and login.get("url"):
        bounded["login"] = dict(login)
        bounded["login"]["url"] = normalize_url(login["url"])
        urls.append(bounded["login"]["url"])
    if not urls and fallback_target:
        urls.append(fallback_target)
    if not urls:
        raise ValueError("Browser actions require an assessment URL")
    origins = set()
    for url in urls:
        assert_url_in_scope(manager, str(url))
        parsed = urlsplit(str(url))
        origins.add((parsed.scheme, parsed.hostname.lower(), parsed.port or
                     (443 if parsed.scheme == "https" else 80)))
    if len(origins) != 1:
        raise ValueError("Browser actions must stay on one origin per call")
    bounded["allowed_origin"] = str(urls[0])
    return bounded


def scope_check(manager):
    """``check(url) -> reason | None`` for ``scoped_assessment_options``: the
    run's assessment scope (``assert_url_in_scope``) for every request."""

    def check(url: str):
        try:
            assert_url_in_scope(manager, url)
        except ValueError as exc:
            return str(exc) or "outside the assessment scope"
        return None

    return check
