"""Shared plumbing for the P13a engine-memory stores.

Every store module (facts, exploration graph, specialist traces, capability
ledger, coverage frontier, lesson usage, Dreamer) opens its database session
through :func:`session` so tests can swap in one sqlite factory, and reads
the run's tenant and session from the agent context variables.
"""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Iterator, Optional, Tuple


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


@contextmanager
def session(db: Any = None) -> Iterator[Any]:
    """Yield ``db`` when given (caller owns it), else a new session closed on exit."""
    if db is not None:
        yield db
        return
    own = _session()
    try:
        yield own
    finally:
        own.close()


def now() -> datetime:
    return datetime.utcnow()


def iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def digest(*parts: Any) -> str:
    raw = "\x1f".join(" ".join(str(p or "").lower().split()) for p in parts)
    return hashlib.sha256(raw.encode()).hexdigest()[:40]


def clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def run_context() -> Tuple[Optional[int], str]:
    """(organization_id, session_id) of the agent run on this task, if any."""
    try:
        from app.services.agent.tools import current_session_id, get_tenant_context

        _uid, org_id = get_tenant_context()
        return (int(org_id) if org_id else None), str(current_session_id.get() or "")
    except Exception:
        return None, ""


def current_specialist() -> str:
    """Name of the fireteam specialist running on this task, or ""."""
    try:
        from app.services.agent import specialist_control

        handle = specialist_control.current_handle.get()
        return str(getattr(handle, "specialist", "") or "") if handle is not None else ""
    except Exception:
        return ""


def int_list(values: Any, limit: int = 20) -> list:
    out: list = []
    if isinstance(values, (str, int)):
        values = [values]
    for value in values or []:
        try:
            number = int(value)
        except (TypeError, ValueError):
            continue
        if number > 0 and number not in out:
            out.append(number)
        if len(out) >= limit:
            break
    return out


def str_list(values: Any, limit: int = 20, width: int = 120) -> list:
    if isinstance(values, str):
        values = [v for v in values.replace(",", " ").split() if v]
    out: list = []
    for value in values or []:
        text = str(value or "").strip()[:width]
        if text and text not in out:
            out.append(text)
        if len(out) >= limit:
            break
    return out
