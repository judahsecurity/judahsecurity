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

DECIDER_KINDS = ("human", "rule", "model", "system", "turbo")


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


def parse_rules(raw: Any, *, session_id: Optional[str] = None) -> list[InterceptionRule]:
    """Valid rules from stored dicts; invalid entries are skipped and logged."""
    rules = []
    for item in raw if isinstance(raw, list) else []:
        try:
            rule = validate_rule({**item, "session_id": session_id} if session_id else item)
        except (ValueError, TypeError):
            logger.warning("Skipping invalid interception rule %r", (item or {}).get("id")
                           if isinstance(item, dict) else item)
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


async def session_controls(session_id: Optional[str]) -> dict:
    """Turbo state and session-only rules, cached for a few seconds.

    If the database cannot be read, turbo is off and there are no session
    rules. The gate loads the organization policy from the same database
    first and refuses non-read-only tools when that fails, so this does not
    open a path around a session deny rule.
    """
    if not session_id:
        return {"turbo": False, "rules": []}
    try:
        return await asyncio.to_thread(
            _cached, ("controls", None, session_id), lambda: _controls_sync(session_id))
    except Exception as exc:
        logger.debug("Session controls unavailable (%s); turbo off", type(exc).__name__)
        return {"turbo": False, "rules": []}


def rules_for(policy_cfg: dict, controls: dict, session_id: Optional[str]) -> list[InterceptionRule]:
    return (parse_rules((policy_cfg or {}).get(ORG_RULES_KEY))
            + parse_rules(controls.get("rules"), session_id=session_id))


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


def _purge_hook(ctx) -> None:
    """sec3: a deleted session's cached turbo/rules must not outlive it (the
    controls row itself goes with the session rows)."""
    _drop_cached_controls(ctx.session_id)


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("interception_controls_cache", _purge_hook)
