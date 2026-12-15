"""Storage for traffic shaping: rewrite rules, signing hooks, per-org traffic
settings, the upstream proxy pool and scope requests (parity P11).

The transport reads a compiled ``ShapingPolicy`` per (organization, session),
cached for a few seconds. Async callers load it with ``asyncio.to_thread``;
``peek_policy`` returns only what is cached, never touching the database.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional
from urllib.parse import quote

from app.services.agent.rewrite_rules import CompiledRule, validate_rule
from app.services.agent.signing_hooks import FAIL_MODES, validate_secrets, validate_spec

logger = logging.getLogger(__name__)

CACHE_TTL = 5.0
MAX_RULES = 200
MAX_HOOKS = 50
SEARCH_BACKENDS = ("tavily", "brave", "duckduckgo")
KEYLESS_SEARCH_BACKENDS = ("duckduckgo",)
PROXY_SCHEMES = ("http", "https")
_cache: dict[tuple, tuple[float, Any]] = {}
_lock = threading.Lock()


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def invalidate(organization_id: Any = None) -> None:
    with _lock:
        if organization_id is None:
            _cache.clear()
            return
        for key in [k for k in _cache if k[1] == organization_id]:
            _cache.pop(key, None)


def _cached(key: tuple, loader):
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_TTL:
            return hit[1]
    value = loader()
    with _lock:
        _cache[key] = (now, value)
        if len(_cache) > 2048:
            for stale in sorted(_cache, key=lambda k: _cache[k][0])[:512]:
                _cache.pop(stale, None)
    return value


def _peek(key: tuple) -> Any:
    with _lock:
        hit = _cache.get(key)
    return hit[1] if hit else None


# ---------------------------------------------------------------------------
# Compiled policy
# ---------------------------------------------------------------------------


@dataclass
class HookRuntime:
    id: int
    version: int
    name: str
    fail_mode: str
    priority: int
    match: dict
    spec: dict
    secrets: dict
    _rule: Any = None

    def matches(self, message) -> bool:
        if self._rule is None:
            self._rule = CompiledRule.from_dict(self.id, {"phase": "request", "match": self.match,
                                                          "actions": []})
        return self._rule.matches(message)


@dataclass
class ShapingPolicy:
    rules: list = field(default_factory=list)          # [CompiledRule]
    hooks: list = field(default_factory=list)          # [HookRuntime]
    user_agent: str = ""
    header_name: str = ""
    header_value: str = ""
    identify_cli_tools: bool = True
    upstream_proxy: str = ""                           # URL with credentials
    upstream_proxy_label: str = ""
    pins: dict = field(default_factory=dict)           # host -> [addresses]

    @property
    def empty(self) -> bool:
        return not (self.rules or self.hooks or self.user_agent or self.header_name
                    or self.pins)


def _settings_row(db, organization_id: int):
    from app.models.agent_traffic_shaping import AgentTrafficSettings

    return db.get(AgentTrafficSettings, int(organization_id))


def proxy_url(row, *, with_credentials: bool = True) -> str:
    from app.services.secret_box import decrypt_text

    auth = ""
    if with_credentials and row.username:
        auth = quote(row.username, safe="") + ":" + quote(
            decrypt_text(row.password_encrypted or ""), safe="") + "@"
    elif row.username:
        auth = quote(row.username, safe="") + ":***@"
    host = f"[{row.host}]" if ":" in row.host else row.host
    return f"{row.scheme}://{auth}{host}:{int(row.port)}"


def _load_policy_sync(organization_id: Any, session_id: Optional[str]) -> ShapingPolicy:
    from sqlalchemy import or_

    from app.models.agent_traffic_shaping import (
        AgentRewriteRule, AgentScopeRequest, AgentSigningHook, AgentSigningHookVersion,
        AgentUpstreamProxy,
    )
    from app.services.secret_box import decrypt_json

    policy = ShapingPolicy()
    if organization_id in (None, ""):
        return policy
    db = _session()
    try:
        scope = [AgentRewriteRule.session_id.is_(None)]
        if session_id:
            scope.append(AgentRewriteRule.session_id == session_id)
        for row in (db.query(AgentRewriteRule)
                    .filter(AgentRewriteRule.organization_id == int(organization_id),
                            AgentRewriteRule.enabled.is_(True), or_(*scope))
                    .limit(MAX_RULES).all()):
            try:
                clean = validate_rule({"name": row.name, "phase": row.phase,
                                       "priority": row.priority, "match": row.match,
                                       "actions": row.actions, "enabled": True})
            except ValueError:
                logger.warning("Skipping invalid rewrite rule %s", row.id)
                continue
            if getattr(row, "secrets_encrypted", None):
                clean["actions"] = _with_sensitive_values(
                    clean["actions"], decrypt_json(row.secrets_encrypted or ""))
            policy.rules.append(CompiledRule.from_dict(row.id, clean))
        hook_scope = [AgentSigningHook.session_id.is_(None)]
        if session_id:
            hook_scope.append(AgentSigningHook.session_id == session_id)
        for hook in (db.query(AgentSigningHook)
                     .filter(AgentSigningHook.organization_id == int(organization_id),
                             AgentSigningHook.enabled.is_(True), or_(*hook_scope))
                     .order_by(AgentSigningHook.priority, AgentSigningHook.id)
                     .limit(MAX_HOOKS).all()):
            version = (db.query(AgentSigningHookVersion)
                       .filter(AgentSigningHookVersion.hook_id == hook.id,
                               AgentSigningHookVersion.version == hook.current_version).first())
            if version is None:
                continue
            policy.hooks.append(HookRuntime(
                id=hook.id, version=version.version, name=hook.name, fail_mode=hook.fail_mode,
                priority=hook.priority, match=hook.match or {}, spec=version.spec or {},
                secrets=decrypt_json(version.secrets_encrypted or "")))
        row = _settings_row(db, organization_id)
        if row is not None:
            policy.user_agent = (row.identification_user_agent or "").strip()
            policy.header_name = (row.identification_header_name or "").strip()
            policy.header_value = (row.identification_header_value or "").strip()
            policy.identify_cli_tools = bool(row.identify_cli_tools)
            if row.assessment_proxy_id:
                proxy = db.get(AgentUpstreamProxy, row.assessment_proxy_id)
                if proxy is not None and proxy.enabled and proxy.organization_id == int(organization_id):
                    policy.upstream_proxy = proxy_url(proxy)
                    policy.upstream_proxy_label = proxy.name
        if session_id:
            for request in (db.query(AgentScopeRequest)
                            .filter(AgentScopeRequest.session_id == session_id,
                                    AgentScopeRequest.organization_id == int(organization_id),
                                    AgentScopeRequest.status == "approved").limit(200).all()):
                policy.pins[request.host] = list(request.pinned_addresses or [])
    finally:
        db.close()
    return policy


def load_policy(organization_id: Any, session_id: Optional[str]) -> ShapingPolicy:
    """Blocking; call from a worker thread in async code."""
    key = ("policy", organization_id, session_id or "")
    try:
        return _cached(key, lambda: _load_policy_sync(organization_id, session_id))
    except Exception:
        logger.debug("traffic shaping policy unavailable", exc_info=True)
        return ShapingPolicy()


def peek_policy(organization_id: Any, session_id: Optional[str]) -> Optional[ShapingPolicy]:
    return _peek(("policy", organization_id, session_id or ""))


def org_retention_seconds(organization_id: Any) -> Optional[int]:
    def loader():
        db = _session()
        try:
            row = _settings_row(db, int(organization_id))
            return int(row.retention_seconds) if row is not None and row.retention_seconds else None
        finally:
            db.close()

    return _cached(("retention", int(organization_id)), loader)


def peek_org_retention(organization_id: Any) -> tuple[bool, Optional[int]]:
    """(known, seconds) from the cache only: never touches the database."""
    try:
        key = ("retention", int(organization_id))
    except (TypeError, ValueError):
        return True, None
    with _lock:
        hit = _cache.get(key)
    return (True, hit[1]) if hit else (False, None)


# ---------------------------------------------------------------------------
# Rewrite rules CRUD
# ---------------------------------------------------------------------------


def _sensitive_key(index: int, action: dict) -> str:
    return f"{index}:{action.get('type')}:{action.get('name') or action.get('pattern') or ''}"


def _with_sensitive_values(actions: list, secrets: dict) -> list:
    out = []
    for index, action in enumerate(actions):
        action = dict(action)
        if action.get("sensitive"):
            action["value"] = str(secrets.get(_sensitive_key(index, action), ""))
        out.append(action)
    return out


def _public_actions(actions: list) -> list:
    """Actions as the API shows them: sensitive values masked, fingerprint kept."""
    from app.services.agent.rewrite_rules import SENSITIVE_MASK

    out = []
    for action in actions or []:
        action = dict(action)
        if action.get("sensitive"):
            action["value"] = SENSITIVE_MASK
        out.append(action)
    return out


def _stat_time(value) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return datetime.utcfromtimestamp(value).isoformat()
    return value.isoformat()


def rule_dict(row) -> dict:
    from app.services.agent.rewrite_rules import peek_stats

    pending = peek_stats(row.id) or {}
    last_error_at = pending.get("last_error_at") or getattr(row, "last_error_at", None)
    return {"id": row.id, "session_id": row.session_id, "name": row.name, "enabled": row.enabled,
            "phase": row.phase, "priority": row.priority, "match": row.match or {},
            "actions": _public_actions(row.actions or []), "note": row.note or "",
            "created_by": row.created_by,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
            # d4: hits and the last error (this process's unflushed part included).
            "hit_count": int(getattr(row, "hit_count", 0) or 0) + int(pending.get("hits") or 0),
            "last_hit_at": _stat_time(pending.get("last_hit_at") or getattr(row, "last_hit_at", None)),
            "last_error": pending.get("last_error") or getattr(row, "last_error", None),
            "last_error_at": _stat_time(last_error_at)}


def save_rule(db, organization_id: int, data: dict, *, by: str, row=None):
    from app.models.agent_traffic_shaping import AgentRewriteRule
    from app.services.agent.rewrite_rules import SENSITIVE_MASK, fingerprint
    from app.services.secret_box import decrypt_json, encrypt_json

    clean = validate_rule(data)
    if row is None:
        count = db.query(AgentRewriteRule).filter(
            AgentRewriteRule.organization_id == organization_id).count()
        if count >= MAX_RULES:
            raise ValueError(f"at most {MAX_RULES} rewrite rules")
        row = AgentRewriteRule(organization_id=organization_id, created_by=by,
                               session_id=(str(data.get("session_id") or "") or None))
        db.add(row)
    # Sensitive values: kept encrypted, the stored action holds a fingerprint.
    # Sending the mask back keeps the stored value of the same action.
    previous = decrypt_json(getattr(row, "secrets_encrypted", None) or "")
    secrets: dict = {}
    actions = []
    for index, action in enumerate(clean["actions"]):
        action = dict(action)
        if action.get("sensitive"):
            key = _sensitive_key(index, action)
            value = str(action.get("value") or "")
            if value == SENSITIVE_MASK:
                if key not in previous:
                    raise ValueError(f"action {index + 1}: re-enter the sensitive value")
                value = str(previous[key])
            secrets[key] = value
            action["value"] = ""
            action["value_fingerprint"] = fingerprint(value)
        actions.append(action)
    row.name, row.phase, row.priority = clean["name"], clean["phase"], clean["priority"]
    row.enabled, row.match, row.actions, row.note = (clean["enabled"], clean["match"],
                                                     actions, clean["note"])
    row.secrets_encrypted = encrypt_json(secrets) if secrets else None
    row.last_error = None
    row.last_error_at = None
    row.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(row)
    invalidate(organization_id)
    return row


def flush_rule_stats(db=None) -> int:
    """Write pending per-rule hit counts and last errors to the rows."""
    from app.models.agent_traffic_shaping import AgentRewriteRule
    from app.services.agent.rewrite_rules import _stats, _stats_lock, take_stats

    pending = take_stats()
    if not pending:
        return 0
    own = db is None
    db = db or _session()
    written = 0
    try:
        for rule_id, stats in pending.items():
            row = db.get(AgentRewriteRule, rule_id)
            if row is None:
                continue
            row.hit_count = int(row.hit_count or 0) + int(stats.get("hits") or 0)
            if stats.get("last_hit_at"):
                row.last_hit_at = datetime.utcfromtimestamp(stats["last_hit_at"])
            if stats.get("last_error"):
                row.last_error = stats["last_error"]
                row.last_error_at = datetime.utcfromtimestamp(stats["last_error_at"])
            written += 1
        db.commit()
    except Exception:
        db.rollback()
        logger.debug("rewrite rule stats flush failed", exc_info=True)
        # Put them back so the next flush retries.
        with _stats_lock:
            for rule_id, stats in pending.items():
                entry = _stats.setdefault(rule_id, {"hits": 0, "last_hit_at": None,
                                                    "last_error": None, "last_error_at": None})
                entry["hits"] += int(stats.get("hits") or 0)
                for key in ("last_hit_at", "last_error", "last_error_at"):
                    entry[key] = entry[key] or stats.get(key)
        return 0
    finally:
        if own:
            db.close()
    return written


_flusher_started = False
STATS_FLUSH_SECONDS = 30.0


def start_stats_flusher() -> None:
    """Daemon thread flushing rule stats every STATS_FLUSH_SECONDS (main.py startup)."""
    global _flusher_started
    if _flusher_started:
        return
    _flusher_started = True

    def loop() -> None:
        while True:
            time.sleep(STATS_FLUSH_SECONDS)
            try:
                flush_rule_stats()
            except Exception:
                logger.debug("rewrite stats flusher error", exc_info=True)

    threading.Thread(target=loop, daemon=True, name="rewrite-stats").start()


# ---------------------------------------------------------------------------
# Signing hooks CRUD (versions + rollback)
# ---------------------------------------------------------------------------


def _mask(secrets: dict) -> dict:
    from app.services.secret_box import mask_secret

    return {name: mask_secret(value) for name, value in (secrets or {}).items()}


def hook_dict(db, row, *, with_versions: bool = False) -> dict:
    from app.models.agent_traffic_shaping import AgentSigningHookVersion
    from app.services.secret_box import decrypt_json

    versions = (db.query(AgentSigningHookVersion)
                .filter(AgentSigningHookVersion.hook_id == row.id)
                .order_by(AgentSigningHookVersion.version.desc()).all())
    current = next((v for v in versions if v.version == row.current_version), None)
    out = {"id": row.id, "session_id": row.session_id, "name": row.name, "enabled": row.enabled,
           "fail_mode": row.fail_mode, "priority": row.priority, "match": row.match or {},
           "current_version": row.current_version,
           "spec": current.spec if current else {},
           "secrets": _mask(decrypt_json(current.secrets_encrypted or "")) if current else {},
           "created_by": row.created_by,
           "updated_at": row.updated_at.isoformat() if row.updated_at else None}
    if with_versions:
        out["versions"] = [{"version": v.version, "note": v.note or "", "created_by": v.created_by,
                            "created_at": v.created_at.isoformat() if v.created_at else None,
                            "spec": v.spec, "secret_names": sorted(
                                decrypt_json(v.secrets_encrypted or ""))}
                           for v in versions]
    return out


def resolve_secrets(new: Any, previous: dict) -> dict:
    """Secrets from a request: a masked or empty value keeps the stored one."""
    from app.services.secret_box import is_masked

    raw = new if isinstance(new, dict) else {}
    merged = {}
    for name, value in raw.items():
        if is_masked(value) or value in (None, ""):
            if name in previous:
                merged[name] = previous[name]
            elif value in (None, ""):
                merged[name] = ""
            else:
                raise ValueError(f"secret {name} has no stored value")
        else:
            merged[name] = value
    return validate_secrets(merged)


def save_hook(db, organization_id: int, data: dict, *, by: str, row=None):
    from app.models.agent_traffic_shaping import AgentSigningHook, AgentSigningHookVersion
    from app.services.agent.rewrite_rules import validate_match
    from app.services.secret_box import decrypt_json, encrypt_json

    name = str(data.get("name") or "").strip()
    if not name or len(name) > 120:
        raise ValueError("name is required (at most 120 characters)")
    fail_mode = str(data.get("fail_mode") or "closed")
    if fail_mode not in FAIL_MODES:
        raise ValueError("fail_mode must be open or closed")
    match = validate_match(data.get("match"), "request")
    previous_secrets: dict = {}
    if row is not None:
        current = (db.query(AgentSigningHookVersion)
                   .filter(AgentSigningHookVersion.hook_id == row.id,
                           AgentSigningHookVersion.version == row.current_version).first())
        previous_secrets = decrypt_json(current.secrets_encrypted or "") if current else {}
    secrets = resolve_secrets(data.get("secrets"), previous_secrets)
    spec = validate_spec(data.get("spec"), set(secrets))
    try:
        priority = max(-1000, min(1000, int(data.get("priority") or 0)))
    except (TypeError, ValueError) as exc:
        raise ValueError("priority must be an integer") from exc
    is_new = row is None
    if row is None:
        if db.query(AgentSigningHook).filter(
                AgentSigningHook.organization_id == organization_id).count() >= MAX_HOOKS:
            raise ValueError(f"at most {MAX_HOOKS} signing hooks")
        row = AgentSigningHook(organization_id=organization_id, created_by=by, current_version=0,
                               session_id=(str(data.get("session_id") or "") or None),
                               name=name, fail_mode=fail_mode, match=match, priority=priority)
        db.add(row)
        db.flush()
    latest = (db.query(AgentSigningHookVersion.version)
              .filter(AgentSigningHookVersion.hook_id == row.id)
              .order_by(AgentSigningHookVersion.version.desc()).first())
    number = (latest[0] if latest else 0) + 1
    db.add(AgentSigningHookVersion(hook_id=row.id, version=number, spec=spec,
                                   secrets_encrypted=encrypt_json(secrets) if secrets else None,
                                   note=str(data.get("version_note") or "")[:500], created_by=by))
    row.name, row.fail_mode, row.match, row.priority = name, fail_mode, match, priority
    row.enabled = bool(data.get("enabled", False if is_new else row.enabled))
    row.current_version = number
    row.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(row)
    invalidate(organization_id)
    return row


def rollback_hook(db, row, version: int, *, by: str):
    """Make an older version current again (as a new version, so history is linear)."""
    from app.models.agent_traffic_shaping import AgentSigningHookVersion

    old = (db.query(AgentSigningHookVersion)
           .filter(AgentSigningHookVersion.hook_id == row.id,
                   AgentSigningHookVersion.version == int(version)).first())
    if old is None:
        raise LookupError("version not found")
    latest = (db.query(AgentSigningHookVersion.version)
              .filter(AgentSigningHookVersion.hook_id == row.id)
              .order_by(AgentSigningHookVersion.version.desc()).first())
    number = latest[0] + 1
    db.add(AgentSigningHookVersion(hook_id=row.id, version=number, spec=old.spec,
                                   secrets_encrypted=old.secrets_encrypted,
                                   note=f"rollback to v{old.version}", created_by=by))
    row.current_version = number
    row.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(row)
    invalidate(row.organization_id)
    return row


# ---------------------------------------------------------------------------
# Organization traffic settings
# ---------------------------------------------------------------------------


def settings_dict(db, organization_id: int) -> dict:
    from app.services.agent.evidence_store import (
        RETENTION_MAX_SECONDS, RETENTION_MIN_SECONDS, evidence_retention_seconds,
    )
    from app.services.secret_box import decrypt_json, mask_secret

    row = _settings_row(db, organization_id)
    keys = decrypt_json(row.search_keys_encrypted or "") if row is not None else {}
    return {
        "retention_seconds": row.retention_seconds if row is not None else None,
        "effective_retention_seconds": evidence_retention_seconds(organization_id),
        "retention_min_seconds": RETENTION_MIN_SECONDS,
        "retention_max_seconds": RETENTION_MAX_SECONDS,
        "keep_bound_evidence": True,
        "identification_user_agent": (row.identification_user_agent if row is not None else "") or "",
        "identification_header_name": (row.identification_header_name if row is not None else "") or "",
        "identification_header_value": (row.identification_header_value if row is not None else "") or "",
        "identify_cli_tools": bool(row.identify_cli_tools) if row is not None else True,
        "assessment_proxy_id": row.assessment_proxy_id if row is not None else None,
        "llm_proxy_id": row.llm_proxy_id if row is not None else None,
        "llm_egress_proxy_id": row.llm_egress_proxy_id if row is not None else None,
        "search_backend": (row.search_backend if row is not None else None) or "",
        **_egress_settings(row),
        "search_keys": {name: mask_secret(keys.get(name, "")) for name in SEARCH_BACKENDS
                        if name not in KEYLESS_SEARCH_BACKENDS},
    }


def _egress_settings(row) -> dict:
    from app.core.config import settings as app_settings
    from app.services.agent.egress_governor import PROFILES

    chosen = (getattr(row, "egress_profile", None) if row is not None else None) or ""
    env_default = str(getattr(app_settings, "AGENT_EGRESS_PROFILE", "passthrough") or "passthrough")
    profiles = [{"name": p.name, "rate_per_second": p.rate_per_second, "burst": p.burst,
                 "max_concurrent": p.max_concurrent, "jitter_ms": p.jitter_ms,
                 "backoff_cap_seconds": p.backoff_cap_seconds}
                for p in PROFILES.values()]
    full_cap = getattr(row, "full_body_max_bytes", None) if row is not None else None
    return {
        "egress_profile": chosen,
        "effective_egress_profile": chosen or env_default.strip().lower(),
        "egress_profile_default": env_default.strip().lower(),
        "egress_profiles": profiles,
        "full_body_max_bytes": full_cap,
        "effective_full_body_max_bytes": effective_full_body_max(full_cap),
        "full_body_max_limit": FULL_BODY_HARD_MAX,
        **_tcp_capture_settings(row),
    }


def _tcp_capture_settings(row) -> dict:
    value = getattr(row, "tcp_capture_bytes", None) if row is not None else None
    udp = getattr(row, "udp_capture_bytes", None) if row is not None else None
    return {"tcp_capture_bytes": value, "effective_tcp_capture_bytes": effective_tcp_capture(value),
            "tcp_capture_max": tcp_capture_hard_max(),
            "udp_capture_bytes": udp, "effective_udp_capture_bytes": effective_udp_capture(udp),
            "udp_capture_max": udp_capture_hard_max()}


# s2 (T12): hard ceiling of the per-datagram UDP preview (one datagram).
UDP_CAPTURE_CEILING = 65535


def udp_capture_hard_max() -> int:
    from app.core.config import settings as app_settings

    configured = int(getattr(app_settings, "AGENT_UDP_CAPTURE_MAX_BYTES", 4096) or 0)
    return max(0, min(configured, UDP_CAPTURE_CEILING))


def effective_udp_capture(org_value=None) -> int:
    """Per-datagram UDP preview for an org: 0 (off) unless the org set it."""
    if org_value in (None, ""):
        return 0
    return max(0, min(int(org_value), udp_capture_hard_max()))


def org_udp_capture(organization_id: Any) -> int:
    """Cached; call off the event loop (s2, T12)."""
    def loader():
        db = _session()
        try:
            row = _settings_row(db, int(organization_id))
            return getattr(row, "udp_capture_bytes", None) if row is not None else None
        finally:
            db.close()

    try:
        value = _cached(("udp_capture", int(organization_id)), loader)
    except Exception:
        value = None
    return effective_udp_capture(value)


def tcp_capture_hard_max() -> int:
    from app.core.config import settings as app_settings

    configured = int(getattr(app_settings, "AGENT_TCP_CAPTURE_MAX_BYTES", 256 * 1024) or 0)
    return max(0, min(configured, TCP_CAPTURE_CEILING))


def effective_tcp_capture(org_value=None) -> int:
    """Per-direction raw TCP capture for an org: 0 (off) unless the org set it."""
    if org_value in (None, ""):
        return 0
    return max(0, min(int(org_value), tcp_capture_hard_max()))


def org_tcp_capture(organization_id: Any) -> int:
    """Cached; call off the event loop (f7, T11)."""
    def loader():
        db = _session()
        try:
            row = _settings_row(db, int(organization_id))
            return getattr(row, "tcp_capture_bytes", None) if row is not None else None
        finally:
            db.close()

    try:
        value = _cached(("tcp_capture", int(organization_id)), loader)
    except Exception:
        value = None
    return effective_tcp_capture(value)


# f7 (T11): hard ceiling of the per-direction raw TCP capture (the relay
# clamps to its own PROBE_TCP_CAPTURE_MAX as well).
TCP_CAPTURE_CEILING = 1024 * 1024

# Full response bodies stored for the blob endpoint (d4): default from
# AGENT_TRAFFIC_FULL_BODY_MAX_BYTES, per-org override, hard ceiling.
FULL_BODY_HARD_MAX = 64 * 1024 * 1024


def effective_full_body_max(org_value=None) -> int:
    from app.core.config import settings as app_settings

    if org_value not in (None, ""):
        return max(0, min(int(org_value), FULL_BODY_HARD_MAX))
    default = int(getattr(app_settings, "AGENT_TRAFFIC_FULL_BODY_MAX_BYTES", 0) or 0)
    return max(0, min(default, FULL_BODY_HARD_MAX))


def org_full_body_max(organization_id: Any) -> int:
    """Cached; call off the event loop (or accept a DB read on a thread)."""
    def loader():
        db = _session()
        try:
            row = _settings_row(db, int(organization_id))
            return getattr(row, "full_body_max_bytes", None) if row is not None else None
        finally:
            db.close()

    try:
        value = _cached(("full_body", int(organization_id)), loader)
    except Exception:
        value = None
    return effective_full_body_max(value)


def save_settings(db, organization_id: int, data: dict, *, by: str) -> dict:
    import re

    from app.models.agent_traffic_shaping import AgentTrafficSettings, AgentUpstreamProxy
    from app.services.agent.evidence_store import RETENTION_MAX_SECONDS, RETENTION_MIN_SECONDS
    from app.services.agent.rewrite_rules import header_protected
    from app.services.secret_box import decrypt_json, encrypt_json, is_masked

    row = _settings_row(db, organization_id)
    if row is None:
        row = AgentTrafficSettings(organization_id=organization_id)
        db.add(row)
    if "retention_seconds" in data:
        value = data.get("retention_seconds")
        if value in (None, ""):
            row.retention_seconds = None
        else:
            seconds = int(value)
            if not RETENTION_MIN_SECONDS <= seconds <= RETENTION_MAX_SECONDS:
                raise ValueError(f"retention must be between {RETENTION_MIN_SECONDS} and "
                                 f"{RETENTION_MAX_SECONDS} seconds")
            row.retention_seconds = seconds
    if "keep_bound_evidence" in data and not data.get("keep_bound_evidence"):
        raise ValueError("evidence bound to a finding is always kept")
    for key, limit in (("identification_user_agent", 300), ("identification_header_value", 300)):
        if key in data:
            text = str(data.get(key) or "").strip()
            if len(text) > limit or any(ch in text for ch in "\r\n\0"):
                raise ValueError(f"{key} must be one line of at most {limit} characters")
            setattr(row, key, text or None)
    if "identification_header_name" in data:
        name = str(data.get("identification_header_name") or "").strip()
        if name and (not re.fullmatch(r"[A-Za-z0-9-]{1,64}", name) or header_protected(name)
                     or name.lower() in ("user-agent", "cookie", "authorization")):
            raise ValueError("identification header name is not allowed")
        row.identification_header_name = name or None
    if "identify_cli_tools" in data:
        row.identify_cli_tools = bool(data.get("identify_cli_tools"))
    for key in ("assessment_proxy_id", "llm_proxy_id", "llm_egress_proxy_id"):
        if key in data:
            value = data.get(key)
            if value in (None, "", 0):
                setattr(row, key, None)
                continue
            proxy = db.get(AgentUpstreamProxy, int(value))
            if proxy is None or proxy.organization_id != organization_id:
                raise ValueError("proxy not found")
            setattr(row, key, proxy.id)
    if "search_backend" in data:
        backend = str(data.get("search_backend") or "").strip().lower()
        if backend and backend not in SEARCH_BACKENDS:
            raise ValueError(f"search backend must be one of {', '.join(SEARCH_BACKENDS)}")
        row.search_backend = backend or None
    if "egress_profile" in data:
        from app.services.agent.egress_governor import PROFILES

        name = str(data.get("egress_profile") or "").strip().lower()
        if name and name not in PROFILES:
            raise ValueError(f"egress profile must be one of {', '.join(PROFILES)}")
        row.egress_profile = name or None
    if "full_body_max_bytes" in data:
        value = data.get("full_body_max_bytes")
        if value in (None, ""):
            row.full_body_max_bytes = None
        else:
            cap = int(value)
            if not 0 <= cap <= FULL_BODY_HARD_MAX:
                raise ValueError(f"full body cap must be between 0 and {FULL_BODY_HARD_MAX} bytes")
            row.full_body_max_bytes = cap
    if "tcp_capture_bytes" in data:
        value = data.get("tcp_capture_bytes")
        if value in (None, ""):
            row.tcp_capture_bytes = None
        else:
            cap = int(value)
            if not 0 <= cap <= tcp_capture_hard_max():
                raise ValueError(f"raw TCP capture must be between 0 and {tcp_capture_hard_max()} bytes")
            row.tcp_capture_bytes = cap
    if "udp_capture_bytes" in data:
        value = data.get("udp_capture_bytes")
        if value in (None, ""):
            row.udp_capture_bytes = None
        else:
            cap = int(value)
            if not 0 <= cap <= udp_capture_hard_max():
                raise ValueError(f"UDP datagram capture must be between 0 and {udp_capture_hard_max()} bytes")
            row.udp_capture_bytes = cap
    if isinstance(data.get("search_keys"), dict):
        keys = decrypt_json(row.search_keys_encrypted or "")
        for name, value in data["search_keys"].items():
            if name not in SEARCH_BACKENDS or name in KEYLESS_SEARCH_BACKENDS or is_masked(value):
                continue
            text = str(value or "").strip()
            if len(text) > 500:
                raise ValueError("search API key is too long")
            if text:
                keys[name] = text
            else:
                keys.pop(name, None)
        row.search_keys_encrypted = encrypt_json(keys) if keys else None
    row.updated_by = by
    row.updated_at = datetime.utcnow()
    db.commit()
    invalidate(organization_id)
    with _lock:
        _cache.pop(("retention", organization_id), None)
        _cache.pop(("full_body", organization_id), None)
    if "egress_profile" in data:
        from app.services.agent.egress_governor import set_org_profile

        set_org_profile(organization_id, row.egress_profile)
    return settings_dict(db, organization_id)


def search_config(organization_id: Any) -> dict:
    """{"backend", "keys": {name: key}, "proxy": url} for web search (blocking)."""
    def loader():
        from app.models.agent_traffic_shaping import AgentUpstreamProxy
        from app.services.secret_box import decrypt_json

        if organization_id in (None, ""):
            return {"backend": "", "keys": {}, "proxy": ""}
        db = _session()
        try:
            row = _settings_row(db, int(organization_id))
            if row is None:
                return {"backend": "", "keys": {}, "proxy": ""}
            proxy = ""
            if row.llm_proxy_id:
                proxy_row = db.get(AgentUpstreamProxy, row.llm_proxy_id)
                if proxy_row is not None and proxy_row.enabled:
                    proxy = proxy_url(proxy_row)
            return {"backend": row.search_backend or "",
                    "keys": decrypt_json(row.search_keys_encrypted or ""), "proxy": proxy}
        finally:
            db.close()

    try:
        return _cached(("search", organization_id), loader)
    except Exception:
        logger.debug("search config unavailable", exc_info=True)
        return {"backend": "", "keys": {}, "proxy": ""}


def llm_egress_proxy(organization_id: Any) -> str:
    """Proxy URL (with credentials) for LLM provider clients, or "" for direct.

    The org's ``llm_egress_proxy_id`` (an enabled pool proxy) wins; otherwise
    the operator default ``LLM_EGRESS_PROXY_URL``. Blocking (cached 5 s).
    """
    from app.core.config import settings

    default = str(getattr(settings, "LLM_EGRESS_PROXY_URL", "") or "").strip()

    def loader():
        from app.models.agent_traffic_shaping import AgentUpstreamProxy

        db = _session()
        try:
            row = _settings_row(db, int(organization_id))
            if row is None or not row.llm_egress_proxy_id:
                return ""
            proxy_row = db.get(AgentUpstreamProxy, row.llm_egress_proxy_id)
            if (proxy_row is None or not proxy_row.enabled
                    or proxy_row.organization_id != int(organization_id)):
                return ""
            return proxy_url(proxy_row)
        finally:
            db.close()

    if organization_id in (None, ""):
        return default
    try:
        return _cached(("llm_proxy", int(organization_id)), loader) or default
    except Exception:
        logger.debug("LLM egress proxy unavailable", exc_info=True)
        return default


# ---------------------------------------------------------------------------
# Upstream proxy pool
# ---------------------------------------------------------------------------


def proxy_dict(row) -> dict:
    return {"id": row.id, "name": row.name, "scheme": row.scheme, "host": row.host,
            "port": row.port, "username": row.username or "",
            "has_password": bool(row.password_encrypted), "enabled": row.enabled,
            "url": proxy_url(row, with_credentials=False), "last_health": row.last_health,
            "created_at": row.created_at.isoformat() if row.created_at else None}


def save_proxy(db, organization_id: int, data: dict, row=None):
    import re

    from app.models.agent_traffic_shaping import AgentUpstreamProxy
    from app.services.secret_box import encrypt_text, is_masked

    name = str(data.get("name") or "").strip()
    if not name or len(name) > 120:
        raise ValueError("name is required")
    scheme = str(data.get("scheme") or "http").lower()
    if scheme not in PROXY_SCHEMES:
        raise ValueError(f"scheme must be one of {', '.join(PROXY_SCHEMES)}")
    host = str(data.get("host") or "").strip().lower().strip("[]")
    if not host or len(host) > 255 or not re.fullmatch(r"[a-z0-9.\-:]+", host):
        raise ValueError("host must be a host name or IP address")
    try:
        port = int(data.get("port"))
    except (TypeError, ValueError) as exc:
        raise ValueError("port is required") from exc
    if not 1 <= port <= 65535:
        raise ValueError("port must be 1 to 65535")
    username = str(data.get("username") or "").strip()
    if len(username) > 200 or any(ch in username for ch in "\r\n\0"):
        raise ValueError("username is not valid")
    if row is None:
        row = AgentUpstreamProxy(organization_id=organization_id)
        db.add(row)
    row.name, row.scheme, row.host, row.port = name, scheme, host, port
    row.username = username or None
    password = data.get("password")
    if password is not None and not is_masked(password):
        row.password_encrypted = encrypt_text(str(password)) if password else None
    row.enabled = bool(data.get("enabled", True))
    db.commit()
    db.refresh(row)
    invalidate(organization_id)
    return row
