"""What a Prowl run achieved and what it cost, for the API and the export script.

ARTEX serves this from ``GET /api/tasks/{id}/outcome`` and its skill gaps
from ``/api/skill-gaps`` (server/task_outcome.go, server/skill_gaps.go).
Prowl's figures come from the saved run snapshot (run_snapshot.py), read
exactly as written so restart recovery cannot change a finished run's state.
``scripts/export_agent_run.py`` uses the same functions.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Dict, List, Optional


def raw_snapshot(organization_id: int, session_id: str) -> Dict[str, Any]:
    """The saved snapshot exactly as written. load_run_snapshot() would run
    restart recovery, which reopens unfinished leases and can demote verdicts;
    a scorecard needs the run's final state, unchanged."""
    from app.services.agent import run_snapshot

    try:
        from app.db.database import SessionLocal
        from app.models.agent_autonomy_work import AgentRunSnapshot

        with SessionLocal() as db:
            row = db.get(AgentRunSnapshot, str(session_id))
            if row and row.organization_id == int(organization_id):
                return dict(row.payload or {})
    except Exception:
        pass
    path = run_snapshot._path(int(organization_id), session_id)
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def seconds_between(start: Any, end: Any) -> Optional[float]:
    """Seconds from ``start`` to ``end``; either may be a datetime or ISO text.
    Naive values are UTC (the run ledger stores naive UTC)."""
    from datetime import datetime, timezone

    def _parse(value: Any) -> Optional[datetime]:
        if isinstance(value, datetime):
            parsed = value
        else:
            try:
                parsed = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
            except ValueError:
                return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

    a, b = _parse(start), _parse(end)
    return round((b - a).total_seconds(), 1) if a and b else None


def cost_summary(snapshot: Dict[str, Any], brain: Dict[str, Any],
                  run_info: Dict[str, Any]) -> Dict[str, Any]:
    """Spend and time against what the run confirmed."""
    confirmed = [c for c in brain.get("candidates") or []
                 if isinstance(c, dict) and c.get("status") == "confirmed"]
    spend = snapshot.get("reported_cost_usd")
    try:
        spend = round(float(spend), 4) if spend is not None else None
    except (TypeError, ValueError):
        spend = None
    started = run_info.get("started_at")
    to_confirm = sorted(
        s for s in (seconds_between(started, c.get("verified_at")) for c in confirmed
                    if c.get("verified_at"))
        if s is not None and s >= 0
    ) if started else []
    requests = snapshot.get("target_requests") if isinstance(snapshot.get("target_requests"), dict) else {}
    used = requests.get("used")
    try:
        used = int(used) if used is not None else None
    except (TypeError, ValueError):
        used = None
    return {
        "spend_usd": spend,
        "confirmed": len(confirmed),
        "usd_per_confirmed": round(spend / len(confirmed), 4) if spend and confirmed else None,
        "seconds_to_first_confirmed": to_confirm[0] if to_confirm else None,
        # A ceiling counts every request; without one only in-process HTTP
        # clients are counted (a lower bound).
        "requests_used": used,
        "requests_counted": ("lower_bound" if requests.get("lower_bound")
                             else "ceiling" if used is not None else None),
        "requests_refused": requests.get("refused"),
        "requests_per_confirmed": round(used / len(confirmed), 1) if used and confirmed else None,
        # Share of each specialist's input tokens read from the prompt cache.
        "cache_read_ratio_by_agent": cache_ratios(snapshot.get("cache_by_agent")),
    }


def cache_ratios(by_agent: Any) -> Dict[str, float]:
    if not isinstance(by_agent, dict):
        return {}
    out: Dict[str, float] = {}
    for agent, row in sorted(by_agent.items()):
        if not isinstance(row, dict):
            continue
        total = int(row.get("input_tokens") or 0)
        if total > 0:
            out[str(agent)] = round(int(row.get("cache_read_tokens") or 0) / total, 3)
    return out


def gate_summary(brain: Dict[str, Any]) -> Dict[str, Any]:
    """How often each Prowl code gate fired, and what passive leads became."""
    events = brain.get("gate_events") if isinstance(brain.get("gate_events"), dict) else {}
    hypotheses = [h for h in brain.get("hypotheses") or [] if isinstance(h, dict)]
    passive = [h for h in hypotheses if h.get("source") == "passive_signal"]
    return {
        "events": {str(k): int(v or 0) for k, v in sorted(events.items())},
        "hypotheses": dict(Counter(str(h.get("status") or "open") for h in hypotheses)),
        "reopened": sum(1 for h in hypotheses if h.get("reopen_log")),
        "blindspots_open": sum(1 for h in hypotheses
                               if h.get("status") == "killed" and h.get("untested_dimensions")),
        "passive_leads": dict(Counter(str(h.get("status") or "open") for h in passive)),
        # specialist:tool -> calls refused because the profile lacks the tool.
        "tool_gaps": dict(sorted(
            ((str(k), int(v or 0)) for k, v in (brain.get("tool_gaps") or {}).items()),
            key=lambda item: -item[1])) if isinstance(brain.get("tool_gaps"), dict) else {},
    }




def outcome(organization_id: int, session_id: str) -> Dict[str, Any]:
    """Findings by disposition, cost, requests, gates and tool gaps for one
    session, from its saved snapshot. Empty fields when nothing was saved."""
    snapshot = raw_snapshot(organization_id, session_id)
    brain = snapshot.get("engagement_brain") or {}
    if not isinstance(brain, dict):
        brain = {}
    candidates = [c for c in brain.get("candidates") or [] if isinstance(c, dict)]
    run_info = _run_info(organization_id, session_id)
    return {
        "schema": "prowl-run-outcome/1",
        "session_id": session_id,
        "snapshot_found": bool(snapshot),
        "run": run_info,
        "findings": {
            "by_status": dict(Counter(str(c.get("status") or "unknown") for c in candidates)),
            "by_severity": dict(Counter(str(c.get("severity") or "unknown") for c in candidates
                                        if c.get("status") == "confirmed")),
            "total": len(candidates),
        },
        "cost": cost_summary(snapshot, brain, run_info),
        "gates": gate_summary(brain),
        "environment_blocked": int(((brain.get("gate_events") or {})
                                    .get("environment_blocked_tools")) or 0),
        "world_model": _world_model(brain),
        "context": _context(snapshot),
    }


def _context(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    from app.services.agent.context_telemetry import summary

    return summary(snapshot.get("context_by_kind"))


def _world_model(brain: Dict[str, Any]) -> Dict[str, Any]:
    from app.services.agent.jepa import calibration_summary

    return calibration_summary(brain)


def _run_info(organization_id: int, session_id: str) -> Dict[str, Any]:
    try:
        from app.db.database import SessionLocal
        from app.models.agent_run_ledger import AgentRunLedger

        with SessionLocal() as db:
            runs = (db.query(AgentRunLedger)
                    .filter(AgentRunLedger.session_id == session_id,
                            AgentRunLedger.organization_id == int(organization_id))
                    .order_by(AgentRunLedger.started_at).all())
    except Exception:
        return {}
    if not runs:
        return {}
    last = runs[-1]
    return {
        "runs": len(runs), "status": last.status, "reason": last.reason,
        "started_at": str(runs[0].started_at),
        "ended_at": str(last.ended_at) if last.ended_at else None,
        "duration_s": sum(((r.ended_at or r.started_at) - r.started_at).total_seconds()
                          for r in runs),
    }


def _recent_payloads(organization_id: int, limit: int) -> List[Dict[str, Any]]:
    try:
        from app.db.database import SessionLocal
        from app.models.agent_autonomy_work import AgentRunSnapshot

        with SessionLocal() as db:
            rows = (db.query(AgentRunSnapshot)
                    .filter(AgentRunSnapshot.organization_id == int(organization_id))
                    .order_by(AgentRunSnapshot.updated_at.desc()).limit(int(limit)).all())
            return [dict(r.payload or {}) for r in rows]
    except Exception:
        return []


def skill_gaps(organization_id: int, limit: int = 50) -> Dict[str, Any]:
    """Tools specialists asked for but lacked, and tools the environment could
    not run, summed over the organization's newest ``limit`` saved runs."""
    gaps: Counter = Counter()
    blocked = 0
    sessions = 0
    for payload in _recent_payloads(organization_id, limit):
        brain = payload.get("engagement_brain")
        if not isinstance(brain, dict) or not brain:
            continue
        sessions += 1
        for key, count in (brain.get("tool_gaps") or {}).items():
            try:
                gaps[str(key)] += int(count or 0)
            except (TypeError, ValueError):
                continue
        blocked += int(((brain.get("gate_events") or {}).get("environment_blocked_tools")) or 0)
    rows: List[Dict[str, Any]] = []
    for key, count in gaps.most_common(100):
        specialist, _, tool = key.partition(":")
        rows.append({"specialist": specialist, "tool": tool, "calls_refused": count})
    return {"schema": "prowl-skill-gaps/1", "sessions": sessions, "tool_gaps": rows,
            "environment_blocked_tools": blocked}
