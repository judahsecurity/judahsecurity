"""Persisted specialist traces (E30).

The in-memory ``PeerTraceBoard`` in ``fireteam_service`` lets specialists of
one live run read each other's tool results. It is lost on restart and the
commander cannot query it. This module writes the same rows, plus one
``report`` row per finished specialist run, to ``agent_specialist_traces``
next to the run ledger, and answers the commander tools
``list_specialist_traces``, ``search_specialist_traces`` and
``get_specialist_output``.

Rows are written off the event loop (``persist_async``) and never fail the
specialist: a database error is logged and dropped.

Idea borrowed from ARTEX's worker trace tools; independent implementation.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, Iterable, List, Optional

from app.services.agent import engine_store
from app.services.agent.engine_store import clip, iso, now

logger = logging.getLogger(__name__)

SUMMARY_CHARS = 8000
ARGS_CHARS = 1000
MAX_ROWS_PER_SESSION = 20000


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_PERSIST_SPECIALIST_TRACES", True))


def _model():
    from app.models.agent_engine_memory import AgentSpecialistTrace

    return AgentSpecialistTrace


def to_dict(row: Any, *, full: bool = False) -> Dict[str, Any]:
    out = {
        "id": row.id,
        "run_key": row.run_key,
        "specialist": row.specialist,
        "kind": row.kind,
        "tool": row.tool or "",
        "args": (row.args or "") if full else clip(row.args, 200),
        "success": bool(row.success),
        "summary": (row.summary or "") if full else clip(row.summary, 300),
        "error": (row.error or "") if full else clip(row.error, 200),
        "evidence_ids": list(row.evidence_ids or []),
        "created_at": iso(row.created_at),
    }
    if full:
        out["meta"] = dict(row.meta or {})
    return out


def persist_tool_results(organization_id: Optional[int], session_id: str, run_key: str,
                         specialist: str, results: Iterable[Any], db: Any = None) -> int:
    if not enabled() or not organization_id or not session_id:
        return 0
    model = _model()
    rows = []
    for r in results or []:
        rows.append(model(
            organization_id=int(organization_id), session_id=str(session_id),
            run_key=str(run_key)[:64], specialist=str(specialist)[:64], kind="tool",
            tool=str(getattr(r, "tool", "") or "")[:120],
            args=json.dumps(getattr(r, "args", None) or {}, default=str)[:ARGS_CHARS],
            success=bool(getattr(r, "success", False)),
            summary=str(getattr(r, "summary", "") or "")[:SUMMARY_CHARS],
            error=(str(getattr(r, "error", "") or "")[:1000] or None),
            evidence_ids=list(getattr(r, "evidence_ids", None) or [])[:12],
            created_at=now(),
        ))
    if not rows:
        return 0
    with engine_store.session(db) as s:
        s.add_all(rows)
        s.commit()
    return len(rows)


def persist_report(organization_id: Optional[int], session_id: str, report: Any,
                   db: Any = None) -> Optional[int]:
    if not enabled() or not organization_id or not session_id:
        return None
    model = _model()
    meta = {
        "verdict": getattr(report, "verdict", ""),
        "stop_reason": getattr(report, "stop_reason", ""),
        "hypothesis_ids": list(getattr(report, "hypothesis_ids", None) or [])[:12],
        "key_findings": [clip(x, 300) for x in (getattr(report, "key_findings", None) or [])][:10],
        "progress": clip(getattr(report, "progress", ""), 1000),
        "tool_calls": len(getattr(report, "tool_calls", None) or []),
        "duration_seconds": round(float(getattr(report, "duration_seconds", 0) or 0), 1),
        "model": getattr(report, "model", ""),
        "mission": clip(getattr(report, "mission", ""), 600),
    }
    row = model(
        organization_id=int(organization_id), session_id=str(session_id),
        run_key=str(getattr(report, "run_key", "") or "")[:64] or "unknown",
        specialist=str(getattr(report, "specialist", "") or "")[:64], kind="report",
        tool=None, args=None, success=not bool(getattr(report, "error", None)),
        summary=str(getattr(report, "summary", "") or "")[:SUMMARY_CHARS],
        error=(str(getattr(report, "error", "") or "")[:1000] or None),
        evidence_ids=None, meta=meta, created_at=now(),
    )
    with engine_store.session(db) as s:
        s.add(row)
        s.commit()
        return row.id


async def persist_async(organization_id: Optional[int], session_id: str, run_key: str,
                        specialist: str, results: Iterable[Any]) -> None:
    if not enabled() or not organization_id or not session_id:
        return
    try:
        await asyncio.to_thread(persist_tool_results, organization_id, session_id, run_key,
                                specialist, list(results or []))
    except Exception:
        logger.debug("specialist trace persist failed", exc_info=True)


def list_runs(organization_id: int, session_id: str, *, specialist: str = "", limit: int = 30,
              db: Any = None) -> List[Dict[str, Any]]:
    """One row per specialist run: its report when finished, else its tool count so far."""
    model = _model()
    with engine_store.session(db) as s:
        query = s.query(model).filter(model.organization_id == int(organization_id),
                                      model.session_id == str(session_id))
        if specialist:
            query = query.filter(model.specialist == specialist)
        rows = query.order_by(model.id.desc()).limit(4000).all()
    runs: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        run = runs.setdefault(row.run_key, {"run_key": row.run_key, "specialist": row.specialist,
                                            "tools": 0, "failed_tools": 0, "report_id": None,
                                            "verdict": "", "summary": "",
                                            "last_at": iso(row.created_at)})
        if row.kind == "report":
            run["report_id"] = row.id
            run["verdict"] = (row.meta or {}).get("verdict", "")
            run["summary"] = clip(row.summary, 240)
        else:
            run["tools"] += 1
            if not row.success:
                run["failed_tools"] += 1
    return list(runs.values())[: max(1, min(int(limit or 30), 200))]


def search(organization_id: int, session_id: str, q: str = "", *, specialist: str = "",
           tool: str = "", limit: int = 10, db: Any = None) -> List[Dict[str, Any]]:
    """Keyword search (all terms must match) over tool, args, summary and error."""
    model = _model()
    terms = [t for t in str(q or "").lower().split() if t][:8]
    with engine_store.session(db) as s:
        query = s.query(model).filter(model.organization_id == int(organization_id),
                                      model.session_id == str(session_id))
        if specialist:
            query = query.filter(model.specialist == specialist)
        if tool:
            query = query.filter(model.tool == tool)
        rows = query.order_by(model.id.desc()).limit(MAX_ROWS_PER_SESSION).all()
    hits = []
    for row in rows:
        text = " ".join(str(x or "") for x in (row.tool, row.args, row.summary, row.error))
        hay = text.lower()
        if terms and not all(t in hay for t in terms):
            continue
        body = row.summary or row.error or ""
        at = body.lower().find(terms[0]) if terms else 0
        start = max(0, at - 200) if at >= 0 else 0
        hit = to_dict(row)
        hit["excerpt"] = body[start:start + 600]
        hits.append(hit)
        if len(hits) >= max(1, min(int(limit or 10), 50)):
            break
    return hits


def get_output(organization_id: int, session_id: str, trace_id: Any, *, offset: int = 0,
               limit: int = 6000, db: Any = None) -> Optional[Dict[str, Any]]:
    model = _model()
    try:
        trace_id = int(trace_id)
    except (TypeError, ValueError):
        return None
    with engine_store.session(db) as s:
        row = (s.query(model).filter(model.organization_id == int(organization_id),
                                     model.session_id == str(session_id),
                                     model.id == trace_id).first())
        if row is None:
            return None
        out = to_dict(row, full=True)
    body = out["summary"]
    offset = max(0, int(offset or 0))
    limit = max(200, min(int(limit or 6000), 20000))
    out["summary"] = body[offset:offset + limit]
    out["offset"] = offset
    out["total_chars"] = len(body)
    out["next_offset"] = offset + limit if offset + limit < len(body) else None
    return out


__all__ = ["get_output", "list_runs", "persist_async", "persist_report",
           "persist_tool_results", "search"]
