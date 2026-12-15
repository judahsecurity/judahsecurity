"""Storage for interception rules, approval history and turbo mode.

Organization rules are the ``interception_rules`` list in the agent settings
module. Session rules and the turbo switch are one ``agent_session_controls``
row per session.

Reads used by the confirmation gate are cached for a few seconds and run in
a worker thread, so the gate never blocks the event loop on the database.
Approval-history writes go through a single background thread: callers
(the async gate, the synchronous FastAPI decide route) never wait on them,
and one writer keeps a request's create/decide rows in order.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Optional

from app.services.agent.interception_rules import InterceptionRule, validate_rule

logger = logging.getLogger(__name__)

_CACHE_TTL = 5.0
_cache: dict[tuple, tuple[float, Any]] = {}
_cache_lock = threading.Lock()
_writer: Optional[ThreadPoolExecutor] = None
_writer_lock = threading.Lock()

DECIDER_KINDS = ("human", "rule", "model", "model_judge", "system", "turbo")


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def _cached(key: tuple, loader):
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < _CACHE_TTL:
            return hit[1]
    value = loader()
    with _cache_lock:
        _cache[key] = (now, value)
        if len(_cache) > 2048:
            for stale in sorted(_cache, key=lambda k: _cache[k][0])[:512]:
                _cache.pop(stale, None)
    return value


def invalidate(organization_id: Optional[int] = None) -> None:
    with _cache_lock:
        if organization_id is None:
            _cache.clear()
            return
        for key in [k for k in _cache if len(k) > 1 and k[1] == organization_id]:
            _cache.pop(key, None)


# ---------------------------------------------------------------------------
# Rules and session controls
# ---------------------------------------------------------------------------

ORG_RULES_KEY = "interception_rules"
MAX_RULES = 200


def _fail_closed_rule(item: dict, session_id: Optional[str]) -> Optional[InterceptionRule]:
    """d1 (T26): a stored deny/confirm rule that no longer validates still
    holds calls in its tool scope: a deny rule denies every call of that
    tool, a confirm rule asks a person. Allow rules (and entries whose action
    cannot be read) are dropped, which only ever removes an approval."""
    action = str(item.get("action") or "").strip().lower()
    if action not in ("deny", "confirm") or item.get("enabled", True) is False:
        return None
    tool = item.get("tool")
    tool = tool.strip() if isinstance(tool, str) and 0 < len(tool.strip()) <= 128 else "*"
    rule_id = str(item.get("id") or "invalid")[:64]
    return InterceptionRule(
        id=rule_id, action=action, match_type="tool", tool=tool,
        priority=1000, name=f"{str(item.get('name') or rule_id)[:80]} (invalid rule: held for every call of '{tool}')",
        session_id=session_id, origin="fail_closed")


def parse_rules(raw: Any, *, session_id: Optional[str] = None,
                fail_closed: bool = False) -> list[InterceptionRule]:
    """Valid rules from stored dicts.

    Invalid entries are logged. For display and editing they are skipped;
    with ``fail_closed`` (the gate) an invalid deny/confirm rule becomes a
    match-all rule of the same action for its tool pattern instead."""
    rules = []
    for item in raw if isinstance(raw, list) else []:
        try:
            rule = validate_rule({**item, "session_id": session_id} if session_id else item)
        except (ValueError, TypeError):
            logger.warning("Invalid interception rule %r%s", (item or {}).get("id")
                           if isinstance(item, dict) else item,
                           " (held fail-closed)" if fail_closed else " (skipped)")
            if fail_closed and isinstance(item, dict):
                held = _fail_closed_rule(item, session_id)
                if held is not None:
                    rules.append(held)
            continue
        rules.append(rule)
    return rules


def _controls_sync(session_id: str) -> dict:
    from app.models.agent_interception import AgentSessionControl

    db = _session()
    try:
        row = db.get(AgentSessionControl, session_id)
        if row is None:
            return {"turbo": False, "rules": []}
        return {"turbo": bool(row.turbo), "rules": list(row.rules or []),
                "organization_id": row.organization_id}
    finally:
        db.close()


def _last_known(key: tuple) -> Any:
    with _cache_lock:
        hit = _cache.get(key)
    return hit[1] if hit else None


async def session_controls(session_id: Optional[str]) -> dict:
    """Turbo state and session-only rules, cached for a few seconds.

    d1 (T26): if the database cannot be read, the last value read for this
    session is used, however old (turbo included: it was the operator's
    last choice). With nothing cached the result has ``unknown: True``,
    turbo off and no rules; the gate then asks a person for every tool that
    is not read-only, since a session deny rule may exist."""
    if not session_id:
        return {"turbo": False, "rules": []}
    key = ("controls", None, session_id)
    try:
        return await asyncio.to_thread(_cached, key, lambda: _controls_sync(session_id))
    except Exception as exc:
        last = _last_known(key)
        if last is not None:
            logger.warning("Session controls of %s unavailable (%s); using the last known value",
                           session_id, type(exc).__name__)
            return last
        logger.warning("Session controls of %s unavailable (%s); session rules unknown",
                       session_id, type(exc).__name__)
        return {"turbo": False, "rules": [], "unknown": True}


def rules_for(policy_cfg: dict, controls: dict, session_id: Optional[str]) -> list[InterceptionRule]:
    """Org and session rules for the gate: invalid deny/confirm rules fail closed."""
    return (parse_rules((policy_cfg or {}).get(ORG_RULES_KEY), fail_closed=True)
            + parse_rules(controls.get("rules"), session_id=session_id, fail_closed=True))


def _drop_cached_controls(session_id: str) -> None:
    with _cache_lock:
        _cache.pop(("controls", None, session_id), None)


class ControlOwnedElsewhere(PermissionError):
    """The session's controls row belongs to another organization."""


def controls_apply(controls: dict, organization_id: Optional[int]) -> bool:
    """Whether a session's stored controls may steer a run of this org.

    Session ids are not secrets and a controls row can be written before the
    run's conversation row exists, so the gate uses turbo and session rules
    only when the row was written for the run's own organization."""
    if "organization_id" not in controls:  # no stored row
        return True
    return controls.get("organization_id") == organization_id


def get_control(db, session_id: str, organization_id: Optional[int] = None):
    from app.models.agent_interception import AgentSessionControl

    row = db.get(AgentSessionControl, session_id)
    if row is not None and organization_id is not None and row.organization_id != organization_id:
        return None
    return row


def _ensure_control(db, session_id: str, organization_id: Optional[int]):
    from app.models.agent_interception import AgentSessionControl

    row = db.get(AgentSessionControl, session_id)
    if row is not None and row.organization_id != organization_id:
        if row.organization_id is not None:
            raise ControlOwnedElsewhere(session_id)
        row.organization_id = organization_id  # legacy unbound row: bind to the writer
    if row is None:
        row = AgentSessionControl(session_id=session_id, organization_id=organization_id,
                                  turbo=False, rules=[], history=[])
        db.add(row)
    return row


def _flip(row, field: str, previous: Any, new: Any, by: str, client: str) -> None:
    history = list(row.history or [])
    history.append({"field": field, "from": previous, "to": new, "by": by,
                    "client": (client or "")[:64], "at": datetime.utcnow().isoformat() + "Z"})
    row.history = history[-200:]


def set_turbo(db, session_id: str, organization_id: Optional[int], enabled: bool,
              by: str, client: str = "") -> Any:
    row = _ensure_control(db, session_id, organization_id)
    previous = bool(row.turbo)
    if previous != bool(enabled):
        _flip(row, "turbo", previous, bool(enabled), by, client)
    row.turbo = bool(enabled)
    row.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(row)
    _drop_cached_controls(session_id)
    return row


def list_org_rules(db, organization_id: int) -> list[dict]:
    from app.models.project_settings import MODULE_AGENT, ProjectSettings

    cfg = ProjectSettings.get_config(db, organization_id, MODULE_AGENT) or {}
    return [r.to_dict() for r in parse_rules(cfg.get(ORG_RULES_KEY))]


def gate_rules(db, organization_id: int, session_id: Optional[str] = None) -> list[InterceptionRule]:
    """The rules the gate would evaluate, read now: org rules, then the
    session's, invalid deny/confirm rules held fail-closed (for dry runs)."""
    from app.models.project_settings import MODULE_AGENT, ProjectSettings

    cfg = ProjectSettings.get_config(db, organization_id, MODULE_AGENT) or {}
    controls: dict = {"rules": []}
    if session_id:
        row = get_control(db, session_id, organization_id)
        controls = {"rules": list(row.rules or []) if row is not None else []}
    return rules_for(cfg, controls, session_id)


def save_org_rules(db, organization_id: int, rules: list[dict]) -> list[dict]:
    from app.models.project_settings import MODULE_AGENT, ProjectSettings

    if len(rules) > MAX_RULES:
        raise ValueError(f"at most {MAX_RULES} rules")
    clean = [validate_rule({**r, "session_id": None}).to_dict() for r in rules]
    # Row lock (PostgreSQL) so a concurrent settings save cannot interleave
    # with this read-modify-write of the agent module.
    ProjectSettings.config_version(db, organization_id, MODULE_AGENT, lock=True)
    ProjectSettings.set_config(db, organization_id, MODULE_AGENT, {ORG_RULES_KEY: clean})
    db.commit()
    return clean


def list_session_rules(db, session_id: str, organization_id: Optional[int] = None) -> list[dict]:
    row = get_control(db, session_id, organization_id)
    return [r.to_dict() for r in parse_rules(row.rules if row else [], session_id=session_id)]


def save_session_rules(db, session_id: str, organization_id: Optional[int], rules: list[dict],
                       by: str, client: str = "") -> list[dict]:
    if len(rules) > MAX_RULES:
        raise ValueError(f"at most {MAX_RULES} rules")
    clean = [validate_rule({**r, "session_id": session_id}).to_dict() for r in rules]
    row = _ensure_control(db, session_id, organization_id)
    before = len(row.rules or [])
    row.rules = clean
    _flip(row, "rules", before, len(clean), by, client)
    row.updated_at = datetime.utcnow()
    db.commit()
    _drop_cached_controls(session_id)
    return clean


# ---------------------------------------------------------------------------
# Approval history
# ---------------------------------------------------------------------------


def _executor() -> ThreadPoolExecutor:
    global _writer
    with _writer_lock:
        if _writer is None:
            _writer = ThreadPoolExecutor(max_workers=1, thread_name_prefix="approval-history")
        return _writer


def _write_decision(record: dict) -> None:
    from app.models.agent_interception import AgentApprovalDecision

    db = _session()
    try:
        row = db.get(AgentApprovalDecision, record["token"])
        if row is None:
            row = AgentApprovalDecision(token=record["token"])
            db.add(row)
        for key, value in record.items():
            if key != "token" and value is not None:
                setattr(row, key, value)
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Could not record approval decision %s", record.get("token", "")[:8])
    finally:
        db.close()


def record_decision(pc, *, kind: Optional[str] = None, rule_id: Optional[str] = None) -> None:
    """Queue an upsert of a PendingConfirmation's state; never blocks the caller."""
    from app.services.agent.confirmation_service import preview_tool_args

    try:
        preview = preview_tool_args(pc.tool_args)
    except Exception:
        preview = {}
    record = {
        "token": pc.token,
        "organization_id": pc.organization_id,
        "session_id": pc.session_id,
        "tool_name": pc.tool_name,
        "args_preview": preview,
        "status": pc.status,
        "decided_by_kind": kind or getattr(pc, "decided_by_kind", None),
        "decided_by": pc.decided_by,
        "reason": pc.reason,
        "rule_id": rule_id or getattr(pc, "rule_id", None),
        "risk": getattr(pc, "risk", None),
        "created_at": datetime.utcfromtimestamp(pc.created_at),
        "decided_at": datetime.utcfromtimestamp(pc.decided_at) if pc.decided_at else None,
    }
    try:
        _executor().submit(_write_decision, record)
    except RuntimeError:  # interpreter shutting down
        pass


def decision_row_dict(row) -> dict:
    return {
        "token": row.token, "session_id": row.session_id, "tool_name": row.tool_name,
        "tool_args": row.args_preview or {}, "status": row.status,
        "decided_by_kind": row.decided_by_kind, "decided_by": row.decided_by,
        "reason": row.reason, "rule_id": row.rule_id, "risk": row.risk,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "decided_at": row.decided_at.isoformat() if row.decided_at else None,
    }


# ---------------------------------------------------------------------------
# Untrusted artifacts (n3, T59): the session ledger of downloaded content
# ---------------------------------------------------------------------------

MAX_ARTIFACTS_PER_SESSION = 500
_artifacts: dict[str, list[dict]] = {}
_artifacts_loaded: set[str] = set()
_artifacts_lock = threading.Lock()


def _load_artifacts_sync(session_id: str) -> list[dict]:
    from app.models.agent_interception import AgentUntrustedArtifact

    db = _session()
    try:
        rows = (db.query(AgentUntrustedArtifact)
                .filter(AgentUntrustedArtifact.session_id == session_id)
                .order_by(AgentUntrustedArtifact.id.desc())
                .limit(MAX_ARTIFACTS_PER_SESSION).all())
        return [{"path": r.path, "origin": r.origin or "", "source": r.source or "",
                 "is_dir": bool(r.is_dir), "organization_id": r.organization_id}
                for r in reversed(rows)]
    finally:
        db.close()


def _merge(loaded: list[dict], extra: list[dict]) -> list[dict]:
    seen = {(i["path"], i["is_dir"]) for i in loaded}
    return loaded + [i for i in extra if (i["path"], i["is_dir"]) not in seen]


def untrusted_artifacts_sync(session_id: Optional[str],
                             organization_id: Optional[int] = None) -> list[dict]:
    """Paths this session stored from a target or a third party. Blocking on
    first use per process; then served from memory (writes go through it).
    While the database cannot be read, what this process recorded is used
    and the database is tried again on the next call."""
    if not session_id:
        return []
    with _artifacts_lock:
        known = _artifacts.get(session_id)
        loaded_already = session_id in _artifacts_loaded
    if not loaded_already:
        try:
            loaded = _load_artifacts_sync(session_id)
        except Exception as exc:
            logger.warning("Untrusted-artifact ledger of %s unavailable (%s)", session_id,
                           type(exc).__name__)
            loaded = None
        with _artifacts_lock:
            if loaded is not None:
                known = _artifacts[session_id] = _merge(loaded, _artifacts.get(session_id) or [])
                _artifacts_loaded.add(session_id)
            else:
                known = _artifacts.get(session_id)
    items = list(known or [])
    if organization_id is not None:
        # Entries written for another organization never steer this run.
        items = [i for i in items if i.get("organization_id") in (None, organization_id)]
    return items


async def untrusted_artifacts(session_id: Optional[str],
                              organization_id: Optional[int] = None) -> list[dict]:
    if not session_id:
        return []
    return await asyncio.to_thread(untrusted_artifacts_sync, session_id, organization_id)


def _write_artifact(record: dict) -> None:
    from app.models.agent_interception import AgentUntrustedArtifact

    db = _session()
    try:
        db.add(AgentUntrustedArtifact(**record))
        db.commit()
    except Exception:
        db.rollback()
        logger.warning("Could not record untrusted artifact for %s", record.get("session_id"))
    finally:
        db.close()


def mark_untrusted(session_id: Optional[str], organization_id: Optional[int], path: str,
                   origin: str, *, source: str = "", is_dir: bool = False) -> bool:
    """Record that ``path`` holds content from ``origin``. Never blocks on the
    database (the write is queued). False if nothing was recorded."""
    from app.services.agent.untrusted_code import normalize_path

    norm = normalize_path(path)
    if not session_id or not norm:
        return False
    entry = {"path": norm[:512], "origin": str(origin or "")[:2000],
             "source": str(source or "")[:64], "is_dir": bool(is_dir),
             "organization_id": organization_id}
    with _artifacts_lock:
        # Not loaded yet: keep what we know now; the first read merges.
        items = _artifacts.setdefault(session_id, [])
        if any(i["path"] == entry["path"] and i["is_dir"] == entry["is_dir"] for i in items):
            return False
        items.append(entry)
        del items[:-MAX_ARTIFACTS_PER_SESSION]
    try:
        _executor().submit(_write_artifact, {**entry, "session_id": session_id,
                                             "created_at": datetime.utcnow()})
    except RuntimeError:
        pass
    return True


def forget_untrusted(session_id: str) -> None:
    with _artifacts_lock:
        _artifacts.pop(session_id, None)
        _artifacts_loaded.discard(session_id)


def _purge_hook(ctx) -> None:
    """sec3: a deleted session's cached turbo/rules must not outlive it (the
    controls row itself goes with the session rows); nor its untrusted-artifact
    ledger (rows: session_purge)."""
    _drop_cached_controls(ctx.session_id)
    forget_untrusted(ctx.session_id)


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("interception_controls_cache", _purge_hook)
