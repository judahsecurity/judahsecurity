"""Run outcome card (E48): what one session produced and what it cost.

Read-only: nothing here changes agent behavior. Cost comes from the per-call
``llm_usage`` table (P6) when it has rows for the session, otherwise from the
conversation's ``token_usage`` / ``cost_usd`` totals.
"""

from __future__ import annotations

import logging
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import String, cast, func

logger = logging.getLogger(__name__)

SEVERITIES = ("critical", "high", "medium", "low", "info")
# q4: findings triaged as invalid (false positive, or marked a duplicate of
# another finding) are left out of the severity counts; they are counted
# under ``invalid`` instead. A severity outside SEVERITIES is "unrated".
INVALID_STATUSES = frozenset({"false_positive"})
UNRATED = "unrated"


def is_invalid(status: str, metadata: Any) -> bool:
    meta = metadata if isinstance(metadata, dict) else {}
    return status in INVALID_STATUSES or bool(meta.get("duplicate_of"))


def _enum(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


def is_confirmed(status: str, verification_level: str, poe_level: Optional[int]) -> bool:
    if status == "false_positive":
        return False
    return verification_level == "exploit_verified" or (poe_level or 0) >= 3


def session_findings(db: Any, organization_id: int, session_id: str) -> List[Any]:
    """Findings of the org whose metadata mentions the session (created or retested)."""
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability

    rows = (db.query(Vulnerability)
            .join(Asset, Asset.id == Vulnerability.asset_id)
            .filter(Asset.organization_id == int(organization_id),
                    cast(Vulnerability.metadata_, String).contains(str(session_id)))
            .limit(2000).all())
    # s5: the text match above is a substring match, so session "run-1" also
    # matched findings of "run-12" (or any text containing it). Keep rows
    # whose metadata holds the session id as a whole string value.
    return [row for row in rows if mentions_session(row.metadata_, str(session_id))]


def mentions_session(value: Any, session_id: str, _depth: int = 0) -> bool:
    """True when ``session_id`` is one of the string values in ``value`` (nested)."""
    if _depth > 8:
        return False
    if isinstance(value, str):
        return value == session_id
    if isinstance(value, dict):
        return any(mentions_session(v, session_id, _depth + 1) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(mentions_session(v, session_id, _depth + 1) for v in value)
    return False


def _usage(db: Any, organization_id: int, session_id: str, conv: Any) -> Dict[str, Any]:
    from app.models.llm_profile import LLMUsage

    rows = (db.query(LLMUsage.model,
                     func.count(LLMUsage.id),
                     func.coalesce(func.sum(LLMUsage.input_tokens), 0),
                     func.coalesce(func.sum(LLMUsage.output_tokens), 0),
                     func.coalesce(func.sum(LLMUsage.cache_read_tokens), 0),
                     func.coalesce(func.sum(LLMUsage.cache_write_tokens), 0),
                     func.coalesce(func.sum(LLMUsage.cost_usd), 0.0))
            .filter(LLMUsage.organization_id == int(organization_id),
                    LLMUsage.session_id == str(session_id))
            .group_by(LLMUsage.model).all())
    if rows:
        by_model = [{"model": m or "", "calls": int(c), "input_tokens": int(i),
                     "output_tokens": int(o), "cache_read_tokens": int(cr),
                     "cache_write_tokens": int(cw), "cost_usd": round(float(cost), 6)}
                    for m, c, i, o, cr, cw, cost in rows]
        return {
            "source": "llm_usage",
            "llm_calls": sum(r["calls"] for r in by_model),
            "input_tokens": sum(r["input_tokens"] for r in by_model),
            "output_tokens": sum(r["output_tokens"] for r in by_model),
            "cache_read_tokens": sum(r["cache_read_tokens"] for r in by_model),
            "cost_usd": round(sum(r["cost_usd"] for r in by_model), 6),
            "by_model": sorted(by_model, key=lambda r: -r["cost_usd"]),
        }
    usage = (getattr(conv, "token_usage", None) or {}) if conv is not None else {}
    usage = usage if isinstance(usage, dict) else {}
    cost = getattr(conv, "cost_usd", None) if conv is not None else None
    if cost is None:
        cost = usage.get("cost_usd")
    return {
        "source": "token_usage" if usage or cost is not None else "none",
        "llm_calls": int(usage.get("calls") or 0),
        "input_tokens": int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0),
        "output_tokens": int(usage.get("output_tokens") or usage.get("completion_tokens") or 0),
        "cache_read_tokens": int(usage.get("cache_read_tokens") or 0),
        "cost_usd": round(float(cost or 0.0), 6),
        "by_model": [],
    }


def build_outcome(db: Any, organization_id: int, session_id: str) -> Dict[str, Any]:
    from app.models.agent_conversation import AgentConversation
    from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage, AgentRunLedger

    conv = db.query(AgentConversation).filter(
        AgentConversation.session_id == session_id,
        AgentConversation.organization_id == int(organization_id)).first()

    # Findings created or retested by this session.
    created: List[Dict[str, Any]] = []
    retests: List[Dict[str, Any]] = []
    for row in session_findings(db, organization_id, session_id):
        meta = row.metadata_ if isinstance(row.metadata_, dict) else {}
        poe = meta.get("poe") if isinstance(meta.get("poe"), dict) else {}
        status = _enum(row.status)
        severity = _enum(row.severity).lower()
        level = str(row.verification_level or meta.get("verification_level") or "")
        item = {"id": row.id, "title": row.title, "severity": severity, "status": status,
                "poe_level": poe.get("level"), "verification_level": level or None,
                "confirmed": is_confirmed(status, level, poe.get("level")),
                "invalid": is_invalid(status, meta)}
        if str(meta.get("session_id") or "") == str(session_id):
            created.append(item)
        for retest in meta.get("retests") or []:
            if isinstance(retest, dict) and str(retest.get("session_id") or "") == str(session_id):
                retests.append({"finding_id": row.id, "title": row.title,
                                "verdict": retest.get("verdict"), "basis": retest.get("basis"),
                                "at": retest.get("at") or retest.get("recorded_at")})

    by_severity = {s: 0 for s in SEVERITIES + (UNRATED,)}
    by_verification: Counter = Counter()
    invalid = 0
    for f in created:
        if f["invalid"]:
            invalid += 1
            continue
        by_severity[f["severity"] if f["severity"] in SEVERITIES else UNRATED] += 1
        by_verification[f["verification_level"] or "none"] += 1
    by_status = dict(Counter(f["status"] for f in created))
    by_poe = dict(Counter(str(f["poe_level"]) if f["poe_level"] is not None else "unknown"
                          for f in created))
    confirmed = sum(1 for f in created if f["confirmed"])

    # Ledger: runs, wall time, tool calls, specialists.
    runs = (db.query(AgentRunLedger)
            .filter(AgentRunLedger.organization_id == int(organization_id),
                    AgentRunLedger.session_id == str(session_id))
            .order_by(AgentRunLedger.started_at).all())
    run_ids = [r.id for r in runs]
    now = datetime.utcnow()
    wall_seconds = 0.0
    for run in runs:
        end = run.ended_at or (now if run.status == "running" else run.started_at)
        if run.started_at and end:
            wall_seconds += max(0.0, (end - run.started_at).total_seconds())
    tool_counts: Counter = Counter()
    failed = 0
    planner_failures = 0
    specialists: set = set()
    hypothesis_status: Dict[str, int] = {}
    if run_ids:
        for tool, event, count in (db.query(AgentActionReceipt.tool_name, AgentActionReceipt.event,
                                            func.count(AgentActionReceipt.id))
                                   .filter(AgentActionReceipt.run_id.in_(run_ids))
                                   .group_by(AgentActionReceipt.tool_name, AgentActionReceipt.event)
                                   .all()):
            if event in ("completed", "failed", "interrupted"):
                tool_counts[tool] += int(count)
            if event == "failed":
                failed += int(count)
        # f3: hunt planner rounds that failed after retries (stop_reason
        # planner_failed), so a failed planner is not read as "nothing left".
        planner_failures = int(db.query(func.count(AgentActionReceipt.id)).filter(
            AgentActionReceipt.run_id.in_(run_ids),
            AgentActionReceipt.tool_name == "run_hunt_engine",
            AgentActionReceipt.event == "failed",
            AgentActionReceipt.detail.like("planner_failed%")).scalar() or 0)
        for (name,) in (db.query(AgentHypothesisCoverage.specialist)
                        .filter(AgentHypothesisCoverage.run_id.in_(run_ids)).distinct().all()):
            if name:
                specialists.add(name)
        # v1: the latest run's hypothesis rows by recorded status, so a proven
        # claim still waiting for the verifier is counted as such.
        for status, count in (db.query(AgentHypothesisCoverage.status,
                                       func.count(AgentHypothesisCoverage.hypothesis_id))
                              .filter(AgentHypothesisCoverage.run_id == run_ids[-1])
                              .group_by(AgentHypothesisCoverage.status).all()):
            hypothesis_status[str(status or "pending")] = int(count)
    usage = _usage(db, organization_id, session_id, conv)
    cost = usage["cost_usd"]

    goals = []
    try:
        from app.models.agent_run_objects import AgentRunGoal

        goals = [{"id": g.goal_key, "title": g.title, "status": g.status}
                 for g in db.query(AgentRunGoal).filter(
                     AgentRunGoal.organization_id == int(organization_id),
                     AgentRunGoal.session_id == str(session_id)).order_by(AgentRunGoal.id).all()]
    except Exception:
        goals = []

    return {
        "session_id": session_id,
        "title": getattr(conv, "title", None),
        "status": runs[-1].status if runs else ("running" if conv is not None and conv.is_active else None),
        "runs": len(runs),
        "started_at": runs[0].started_at.isoformat() if runs and runs[0].started_at else None,
        "ended_at": runs[-1].ended_at.isoformat() if runs and runs[-1].ended_at else None,
        "wall_seconds": int(wall_seconds),
        "findings": {
            "total": len(created),
            "confirmed": confirmed,
            "by_severity": by_severity,
            "invalid": invalid,
            "by_verification": dict(by_verification),
            "by_status": by_status,
            "by_poe": by_poe,
            "items": created[:100],
        },
        "retests": {"total": len(retests),
                    "by_verdict": dict(Counter(str(r["verdict"]) for r in retests)),
                    "items": retests[:100]},
        "usage": usage,
        "tool_calls": {"total": sum(tool_counts.values()), "failed": failed,
                       "top": [{"tool": t, "count": c} for t, c in tool_counts.most_common(12)]},
        "specialists": sorted(specialists),
        "hypotheses": {"by_status": dict(sorted(hypothesis_status.items())),
                       "awaiting_verification": hypothesis_status.get("awaiting_verification", 0)},
        "planner_failures": planner_failures,
        "cost_per_confirmed_finding_usd": round(cost / confirmed, 4) if confirmed else None,
        "goals": goals,
        "skill_misses": _skill_misses(db, organization_id, session_id),
    }


def _skill_misses(db: Any, organization_id: int, session_id: str) -> Optional[Dict[str, Any]]:
    """Skills and methodology procedures requested in this run that did not
    resolve (P8 ``agent_skill_events`` with ``kind='miss'``), grouped by name.
    ``None`` when the table is unavailable."""
    try:
        from app.models.agent_skill_library import AgentSkillEvent as E

        rows = (db.query(E.skill_name, E.category, func.count(E.id), func.max(E.created_at))
                .filter(E.organization_id == int(organization_id), E.session_id == str(session_id),
                        E.kind == "miss")
                .group_by(E.skill_name, E.category)
                .order_by(func.count(E.id).desc(), E.skill_name).limit(50).all())
        agents = {}
        for name, agent in (db.query(E.skill_name, E.agent)
                            .filter(E.organization_id == int(organization_id),
                                    E.session_id == str(session_id), E.kind == "miss")
                            .distinct().limit(500).all()):
            agents.setdefault(name, set()).add(agent)
    except Exception:
        logger.debug("skill misses unavailable for %s", session_id, exc_info=True)
        try:
            db.rollback()
        except Exception:
            pass
        return None
    items = [{"name": name, "category": category, "count": int(count),
              "agents": sorted(agents.get(name, ())),
              "last_at": last.isoformat() if last else None}
             for name, category, count, last in rows]
    return {"total": sum(i["count"] for i in items), "distinct": len(items), "items": items}
