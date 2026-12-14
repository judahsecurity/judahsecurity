"""The run outcome record: one structured account of what a run did.

Built when a run stops (and on demand). It answers what an operator or a
benchmark needs without reading the graph: findings by state and severity,
retest verdicts, spend, tool use, tools that failed or were missing (skill
gaps), wall time, coverage, and whether the run's silence means anything.

Tool gaps are counted from two places: calls refused because the tool is not
in the worker's kit (``note_tool_gap``), and recorded calls whose error says
the tool is unavailable.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models.david_exploration import DavidActivity
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S

_MISSING = re.compile(
    r"unknown tool|tool not found|not (?:installed|available)|command not found|no such tool|executable file not found",
    re.I,
)
GAP_KEEP = 30


def note_tool_gap(db: Session, run_id: str, tool: str) -> None:
    """A worker asked for a tool it does not have: a skill gap."""
    rc = gs.run_context(db, run_id)
    gaps: Dict[str, int] = {str(k): int(v) for k, v in (rc.get("tool_gaps") or {}).items()}
    name = str(tool)[:80]
    if name not in gaps and len(gaps) >= GAP_KEEP:
        return
    gaps[name] = gaps.get(name, 0) + 1
    gs.save_run_context(db, run_id, tool_gaps=gaps)


def _tools(db: Session, run_id: str) -> Dict[str, Any]:
    rows = db.query(DavidActivity.tool, DavidActivity.ok, DavidActivity.output).filter(
        DavidActivity.run_id == run_id).all()
    from app.services.agent.david.activity import PROBE_EXCHANGE_TOOL

    exchanges = sum(1 for r in rows if r[0] == PROBE_EXCHANGE_TOOL)
    rows = [r for r in rows if r[0] != PROBE_EXCHANGE_TOOL]
    calls: Dict[str, Dict[str, int]] = {}
    missing: Dict[str, int] = {}
    for tool, ok, output in rows:
        c = calls.setdefault(tool, {"calls": 0, "failed": 0})
        c["calls"] += 1
        if not ok:
            c["failed"] += 1
            if _MISSING.search((output or "")[:2000]):
                missing[tool] = missing.get(tool, 0) + 1
    return {"total": len(rows), "by_tool": calls,
            "failed": {t: c["failed"] for t, c in calls.items() if c["failed"]},
            "unavailable": missing, "probe_exchanges": exchanges}


def _approvals(rc: Dict[str, Any]) -> Dict[str, Any]:
    log = [e for e in rc.get("approval_log") or [] if isinstance(e, dict)]
    counts: Dict[str, int] = {}
    for e in log:
        st = str(e.get("status") or "pending")
        counts[st] = counts.get(st, 0) + 1
    return {"counts": counts, "log": log[-20:]}


def _findings(db: Session, run_id: str, bar: str) -> Dict[str, Any]:
    from app.services.agent.david.planner import meets_proof_bar

    by_state: Dict[str, int] = {}
    by_severity: Dict[str, int] = {}
    retests: Dict[str, int] = {}
    for f in gs.nodes_by_kind(db, run_id, S.KIND_FINDING):
        fp = f.payload or {}
        if f.state == "confirmed" and meets_proof_bar(fp, bar):
            state = "verified"
        elif f.state == "confirmed" and fp.get("verified"):
            state = "proven_unpublished"
        else:
            state = str(f.state or "candidate")
        by_state[state] = by_state.get(state, 0) + 1
        if state == "verified":
            sev = str(fp.get("severity") or "unknown").lower()
            by_severity[sev] = by_severity.get(sev, 0) + 1
        if fp.get("retest_status"):
            rs = str(fp["retest_status"])
            retests[rs] = retests.get(rs, 0) + 1
    return {"by_state": by_state, "by_severity": by_severity, "retests": retests}


def build(db: Session, run_id: str, *, status: str = "", reason: str = "", rounds: Optional[int] = None,
          meter: Any = None) -> Dict[str, Any]:
    from app.services.agent.david import coverage

    run = gs.get_run(db, run_id)
    rc = gs.run_context(db, run_id)
    status = status or (run.status if run else "")
    reason = reason or (run.reason if run else "")
    goals = gs.nodes_by_kind(db, run_id, S.KIND_GOAL)
    started = run.started_at if run else None
    ended = (run.ended_at if run and run.ended_at else None) or gs.utcnow()
    cost = float(rc.get("spent_cost_usd") or 0.0)
    if meter is not None:
        try:
            cost = round(cost + float(meter.cost_usd), 6)
        except Exception:
            pass
    try:
        complete = coverage.completeness(db, run_id, status, reason)
    except Exception:
        complete = {}
    return {
        "run_id": run_id,
        "status": status,
        "reason": reason[:500],
        "rounds": rounds if rounds is not None else (run.round_no if run else 0),
        "wall_seconds": int((ended - started).total_seconds()) if started else 0,
        "goals": {s: sum(1 for g in goals if g.state == s) for s in (S.GOAL_MET, S.GOAL_OPEN, S.GOAL_ABANDONED)},
        "findings": _findings(db, run_id, str(rc.get("proof_bar") or "")),
        "spend": {"tokens": int(rc.get("spent_tokens") or 0), "turns": int(rc.get("spent_turns") or 0),
                  "cost_usd": cost},
        "tools": _tools(db, run_id),
        "tool_gaps": dict(rc.get("tool_gaps") or {}),
        "approvals": _approvals(rc),
        "scope_added": [{k: a.get(k) for k in ("host", "by", "reason", "activity_id", "removed")}
                        for a in rc.get("scope_added") or [] if isinstance(a, dict)],
        "coverage": complete.get("coverage"),
        "complete": bool(complete.get("complete")),
    }


def save(db: Session, run_id: str, record: Dict[str, Any]) -> None:
    gs.save_run_context(db, run_id, outcome=record, spent_cost_usd=record["spend"]["cost_usd"])


def get(db: Session, run_id: str) -> Dict[str, Any]:
    """The saved record when the run has stopped; a live one otherwise."""
    run = gs.get_run(db, run_id)
    saved = gs.run_context(db, run_id).get("outcome")
    if saved and run is not None and run.status not in ("running", "settling"):
        return dict(saved)
    return build(db, run_id)
