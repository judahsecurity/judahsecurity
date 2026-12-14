"""Refuse a specialist dispatch that duplicates one already running (P16).

Task-graph and coverage-cell leases already stop two specialists from
claiming the same hypothesis node or the same coverage cell. They do not
cover a member that carries neither (an explicit specialist, a judge role,
a wave with no ready cell), nor a member of an earlier wave that is still
running after its wave returned (a cancelled member whose tool is still in
flight). Two such members on the same target do the same work twice.

``find_in_flight_duplicate`` compares a new member with the specialists the
``specialist_control`` registry lists as running in the same session. A
duplicate is the same specialist on the same target (normalized URL or host)
and either

* overlapping hypothesis ids, or
* the same coverage cell, or
* no goal on either side (neither binds a hypothesis nor a cell).

Different goals on the same target are not duplicates.

Gated by ``AGENT_DISPATCH_INFLIGHT_DEDUP`` (default off). Within one wave a
specialist name is always kept once: directives and leases are keyed by
name, so a repeated name would run twice under one lease.

Idea from ARTEX #1397 (agent/duplicate_intent.go); independent implementation.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_DISPATCH_INFLIGHT_DEDUP", False))


def unique_names(names: Iterable[str]) -> List[str]:
    """Names in order, each once."""
    return list(dict.fromkeys(str(n) for n in names if n))


def normalize_target(value: Any) -> str:
    """Scheme-less ``host[:port]/path`` in lower case, without query, fragment
    or trailing slash, so spellings of one target compare equal."""
    text = str(value or "").strip()
    if not text:
        return ""
    parts = urlsplit(text if "://" in text else "//" + text)
    host = (parts.hostname or "").rstrip(".").lower()
    port = parts.port if parts.port else None
    scheme = (parts.scheme or "").lower()
    if (scheme, port) in (("http", 80), ("https", 443)):
        port = None
    path = (parts.path or "").rstrip("/")
    return f"{host}{':' + str(port) if port else ''}{path}"


def in_flight(session_id: str) -> List[Dict[str, Any]]:
    """Running specialists of one session (registry views)."""
    if not session_id:
        return []
    from app.services.agent import specialist_control

    return [view for view in specialist_control.list_specialists(session_id)
            if view.get("status") != specialist_control.STATUS_KILLING]


def find_in_flight_duplicate(specialist: str, *, target: str, hypothesis_ids: Iterable[str] = (),
                             coverage_cell_id: str = "",
                             running: Iterable[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The running specialist the new member duplicates, or None (pure)."""
    wanted = normalize_target(target)
    hyps = {str(h) for h in hypothesis_ids or [] if h}
    cell = str(coverage_cell_id or "")
    for view in running:
        if str(view.get("specialist") or "") != specialist:
            continue
        if normalize_target(view.get("target")) != wanted:
            continue
        other_hyps = {str(h) for h in view.get("hypothesis_ids") or [] if h}
        other_cell = str(view.get("coverage_cell_id") or "")
        if hyps & other_hyps:
            return view
        if cell and cell == other_cell:
            return view
        if not hyps and not cell and not other_hyps and not other_cell:
            return view
    return None


def refusal_message(specialist: str, target: str, view: Dict[str, Any]) -> str:
    goal = ", ".join(view.get("hypothesis_ids") or []) or view.get("coverage_cell_id") or ""
    running = view.get("running_seconds")
    return (
        f"{specialist} on {target or 'this target'} duplicates specialist {view.get('id')} "
        f"({view.get('specialist')} on {view.get('target') or 'the same target'}"
        + (f", goal {goal}" if goal else "")
        + (f", running {running:g}s" if isinstance(running, (int, float)) else "")
        + "), which is still running. Wait for its report, or steer it from run control, "
        "instead of dispatching the same work again."
    )


__all__ = ["enabled", "find_in_flight_duplicate", "in_flight", "normalize_target",
           "refusal_message", "unique_names"]
