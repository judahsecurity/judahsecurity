"""Durable operator constraints and hints for one agent session (E6, E7, T36).

A constraint is ``allow`` or ``deny`` text the operator (or the agent, for
narrowing ``deny`` rules only) attached to a session. A ``hint`` is softer
guidance: every ``/steer`` message is also stored as a hint so it survives a
backend restart and reaches specialists, not only the commander's next turn.

The rows are rendered by :func:`format_block` into a framed block owned by
this module (the model never writes the framing). The orchestrator appends it
to the commander prompt and ``fireteam_service`` to every specialist prompt.
Constraints are prompt-level guidance: hard enforcement stays with the scope
checks, interception rules and confirmation gate.

Rendering happens on every think turn and specialist turn, so reads are
cached per session and invalidated by any write in this process; a short TTL
picks up writes made by another worker.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

KINDS = ("allow", "deny", "hint")
ORIGINS = ("human", "agent")
MAX_TEXT = 1000
MAX_ACTIVE_PER_SESSION = 60
_HINTS_IN_BLOCK = 8
_CACHE_TTL_SECONDS = 20.0

_cache: Dict[Tuple[int, str], Tuple[float, int, str]] = {}
_versions: Dict[Tuple[int, str], int] = {}
_lock = threading.RLock()


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def _model():
    from app.models.agent_operator_control import AgentOperatorConstraint

    return AgentOperatorConstraint


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_OPERATOR_CONSTRAINTS", True))


def _bump(organization_id: int, session_id: str) -> None:
    key = (int(organization_id), str(session_id))
    with _lock:
        _versions[key] = _versions.get(key, 0) + 1
        _cache.pop(key, None)


def version(organization_id: Optional[int], session_id: Optional[str]) -> int:
    if not organization_id or not session_id:
        return 0
    with _lock:
        return _versions.get((int(organization_id), str(session_id)), 0)


def to_dict(row: Any) -> Dict[str, Any]:
    return {
        "id": row.id,
        "session_id": row.session_id,
        "kind": row.kind,
        "text": row.text,
        "origin": row.origin,
        "created_by": row.created_by or "",
        "active": bool(row.active),
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


def _clean_text(text: Any) -> str:
    value = " ".join(str(text or "").split())
    if not value:
        raise ValueError("text must not be empty")
    if len(value) > MAX_TEXT:
        raise ValueError(f"text must be at most {MAX_TEXT} characters")
    return value


def _check(kind: str, origin: str) -> None:
    if kind not in KINDS:
        raise ValueError("kind must be allow, deny or hint")
    if origin not in ORIGINS:
        raise ValueError("origin must be human or agent")
    if origin == "agent" and kind == "allow":
        # An allowance can widen what the run does; only a person grants one.
        raise ValueError("the agent may only add deny constraints or hints")


def list_constraints(organization_id: int, session_id: str, *, include_inactive: bool = True,
                     db: Any = None) -> List[Dict[str, Any]]:
    model = _model()
    own = db is None
    db = db or _session()
    try:
        query = db.query(model).filter(model.organization_id == int(organization_id),
                                       model.session_id == str(session_id))
        if not include_inactive:
            query = query.filter(model.active.is_(True))
        return [to_dict(r) for r in query.order_by(model.id).all()]
    finally:
        if own:
            db.close()


def add_constraint(organization_id: int, session_id: str, *, kind: str, text: str,
                   origin: str = "human", created_by: str = "", db: Any = None) -> Dict[str, Any]:
    kind = (kind or "").strip().lower()
    origin = (origin or "human").strip().lower()
    _check(kind, origin)
    value = _clean_text(text)
    model = _model()
    own = db is None
    db = db or _session()
    try:
        active = (db.query(model)
                  .filter(model.organization_id == int(organization_id),
                          model.session_id == str(session_id), model.active.is_(True))
                  .all())
        for row in active:
            if row.kind == kind and row.text == value:
                return to_dict(row)
        if len(active) >= MAX_ACTIVE_PER_SESSION:
            if kind != "hint":
                raise ValueError(f"at most {MAX_ACTIVE_PER_SESSION} active constraints per session")
            # Hints are a rolling log of steers: retire the oldest one.
            oldest = next((r for r in active if r.kind == "hint"), None)
            if oldest is None:
                raise ValueError(f"at most {MAX_ACTIVE_PER_SESSION} active constraints per session")
            oldest.active = False
            oldest.updated_at = datetime.utcnow()
        now = datetime.utcnow()
        row = model(organization_id=int(organization_id), session_id=str(session_id), kind=kind,
                    text=value, origin=origin, created_by=(created_by or "")[:200], active=True,
                    created_at=now, updated_at=now)
        db.add(row)
        db.commit()
        db.refresh(row)
        out = to_dict(row)
    finally:
        if own:
            db.close()
    _bump(organization_id, session_id)
    return out


def update_constraint(organization_id: int, session_id: str, constraint_id: int, *,
                      text: Optional[str] = None, kind: Optional[str] = None,
                      active: Optional[bool] = None, db: Any = None) -> Optional[Dict[str, Any]]:
    model = _model()
    own = db is None
    db = db or _session()
    try:
        row = (db.query(model)
               .filter(model.id == int(constraint_id), model.organization_id == int(organization_id),
                       model.session_id == str(session_id))
               .first())
        if row is None:
            return None
        if kind is not None:
            new_kind = kind.strip().lower()
            _check(new_kind, row.origin)
            row.kind = new_kind
        if text is not None:
            row.text = _clean_text(text)
        if active is not None:
            row.active = bool(active)
        row.updated_at = datetime.utcnow()
        db.commit()
        db.refresh(row)
        out = to_dict(row)
    finally:
        if own:
            db.close()
    _bump(organization_id, session_id)
    return out


def delete_constraint(organization_id: int, session_id: str, constraint_id: int,
                      db: Any = None) -> bool:
    model = _model()
    own = db is None
    db = db or _session()
    try:
        removed = (db.query(model)
                   .filter(model.id == int(constraint_id),
                           model.organization_id == int(organization_id),
                           model.session_id == str(session_id))
                   .delete(synchronize_session=False))
        db.commit()
    finally:
        if own:
            db.close()
    _bump(organization_id, session_id)
    return bool(removed)


def record_hint(organization_id: Optional[int], session_id: Optional[str], text: str, *,
                origin: str = "human", created_by: str = "") -> Optional[Dict[str, Any]]:
    """Persist a steer as a hint. Never raises: a steer must still be queued."""
    if not organization_id or not session_id or not (text or "").strip():
        return None
    try:
        return add_constraint(int(organization_id), str(session_id), kind="hint",
                              text=str(text)[:MAX_TEXT], origin=origin, created_by=created_by)
    except Exception:
        import logging

        logging.getLogger(__name__).warning("operator hint not persisted", exc_info=True)
        return None


# --------------------------------------------------------------------------
# prompt block
# --------------------------------------------------------------------------

BLOCK_BEGIN = "=== OPERATOR CONSTRAINTS (set by the operator through the platform; binding) ==="
BLOCK_END = "=== END OPERATOR CONSTRAINTS ==="


def format_block(rows: List[Dict[str, Any]]) -> str:
    """Render active rows as the framed block. Empty string when there are none.

    Row text is operator data, quoted line by line; the framing and the rules
    around it are fixed here so a row cannot close the block or add its own
    instructions outside it.
    """
    allow, deny, hints = [], [], []
    for row in rows:
        if not row.get("active", True):
            continue
        text = " ".join(str(row.get("text") or "").split()).replace("===", "= = =")
        if not text:
            continue
        tag = " (agent-recorded)" if row.get("origin") == "agent" else ""
        line = f"  - [{row.get('id')}] {text}{tag}"
        {"allow": allow, "deny": deny}.get(row.get("kind"), hints).append(line)
    if not (allow or deny or hints):
        return ""
    parts = [BLOCK_BEGIN]
    if allow or deny:
        parts.append(
            "Check every planned action against these before you choose it. A deny wins over "
            "any goal, hypothesis, directive or allowance, and applies to the real destination "
            "and operation whatever route, alias, tool or encoding would reach it. An allow "
            "that names a host, path or port limits work to it; an allow for a method does not "
            "widen scope. If an action would break a rule, do not take it: report that it was "
            "skipped and why."
        )
    if deny:
        parts.append("Forbidden:")
        parts.extend(deny)
    if allow:
        parts.append("Allowed / limited to:")
        parts.extend(allow)
    if hints:
        parts.append("Operator hints (guidance, newest last; follow unless a rule above forbids it):")
        parts.extend(hints[-_HINTS_IN_BLOCK:])
    parts.append(BLOCK_END)
    return "\n".join(parts)


def constraints_block(organization_id: Optional[int], session_id: Optional[str]) -> str:
    """Cached block for a session (blocking DB read; call via ``asyncio.to_thread``)."""
    if not enabled() or not organization_id or not session_id:
        return ""
    key = (int(organization_id), str(session_id))
    now = time.monotonic()
    with _lock:
        cached = _cache.get(key)
        current = _versions.get(key, 0)
        if cached and cached[1] == current and now - cached[0] < _CACHE_TTL_SECONDS:
            return cached[2]
    try:
        block = format_block(list_constraints(key[0], key[1], include_inactive=False))
    except Exception:
        import logging

        logging.getLogger(__name__).warning("operator constraints read failed", exc_info=True)
        return cached[2] if cached else ""
    with _lock:
        _cache[key] = (now, current, block)
    return block


async def constraints_block_async(organization_id: Optional[int], session_id: Optional[str]) -> str:
    import asyncio

    if not enabled() or not organization_id or not session_id:
        return ""
    return await asyncio.to_thread(constraints_block, organization_id, session_id)


def invalidate(organization_id: Optional[int] = None, session_id: Optional[str] = None) -> None:
    with _lock:
        if organization_id and session_id:
            _cache.pop((int(organization_id), str(session_id)), None)
        else:
            _cache.clear()
