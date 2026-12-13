"""Cross-run tool usage aggregates and command history from the action ledger.

Every agent tool call leaves receipts in ``agent_action_receipts``
(``started`` then ``completed`` / ``failed`` / ``interrupted`` / ``skipped``,
same ``action_id``). An *action* is one ``(run_id, action_id)``; its latency is
terminal minus start receipt time. Receipts hold no tool arguments or output
(``action_ledger`` keeps only an origin-level target and a redacted detail), so
command history shows tool, target origin, phase, outcome and timing.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

TERMINAL = ("completed", "failed", "interrupted", "skipped")
MAX_RECEIPTS = 250_000


def _percentile(values: List[float], pct: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    k = (len(ordered) - 1) * pct
    lo, hi = int(k), min(int(k) + 1, len(ordered) - 1)
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo), 1)


def _bucket(ts: datetime, period: str) -> str:
    if period == "week":
        start = ts.date() - timedelta(days=ts.weekday())
        return start.isoformat()
    if period == "hour":
        return ts.strftime("%Y-%m-%dT%H:00")
    return ts.date().isoformat()


def load_actions(db: Session, *, organization_id: Optional[int], since: datetime,
                 until: Optional[datetime] = None, tool: str = "",
                 session_id: str = "") -> Dict[tuple, Dict[str, Any]]:
    """Fold receipts into one dict per action (bounded by ``MAX_RECEIPTS``)."""
    from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger

    query = db.query(
        AgentActionReceipt.run_id, AgentActionReceipt.action_id, AgentActionReceipt.event,
        AgentActionReceipt.tool_name, AgentActionReceipt.target, AgentActionReceipt.phase,
        AgentActionReceipt.detail, AgentActionReceipt.created_at,
        AgentRunLedger.organization_id, AgentRunLedger.session_id, AgentRunLedger.user_id,
    ).join(AgentRunLedger, AgentRunLedger.id == AgentActionReceipt.run_id).filter(
        AgentActionReceipt.created_at >= since)
    if until is not None:
        query = query.filter(AgentActionReceipt.created_at < until)
    if organization_id is not None:
        query = query.filter(AgentRunLedger.organization_id == organization_id)
    if tool:
        query = query.filter(AgentActionReceipt.tool_name == tool)
    if session_id:
        query = query.filter(AgentRunLedger.session_id == session_id)
    rows = query.order_by(AgentActionReceipt.id.desc()).limit(MAX_RECEIPTS).all()

    actions: Dict[tuple, Dict[str, Any]] = {}
    for (run_id, action_id, event, tool_name, target, phase, detail, created_at,
         org_id, sess, user_id) in rows:
        key = (run_id, action_id)
        item = actions.get(key)
        if item is None:
            item = actions[key] = {
                "run_id": run_id, "action_id": action_id, "tool": tool_name, "target": target,
                "phase": phase, "organization_id": org_id, "session_id": sess, "user_id": user_id,
                "started_at": None, "ended_at": None, "status": "running", "detail": "",
            }
        if event == "started":
            item["started_at"] = created_at
        elif event in TERMINAL:
            # Rows are newest first: keep the latest terminal receipt.
            if item["ended_at"] is None:
                item["ended_at"], item["status"], item["detail"] = created_at, event, detail or ""
        else:
            if item["ended_at"] is None:
                item["ended_at"], item["status"] = created_at, event
        if target and not item["target"]:
            item["target"] = target
    for item in actions.values():
        start, end = item["started_at"], item["ended_at"]
        item["duration_ms"] = (int((end - start).total_seconds() * 1000)
                               if start is not None and end is not None and end >= start else None)
        item["at"] = start or end
    return actions


def tool_stats(db: Session, *, organization_id: Optional[int], since: datetime,
               until: Optional[datetime] = None, period: str = "day",
               by_org: bool = False) -> Dict[str, Any]:
    actions = load_actions(db, organization_id=organization_id, since=since, until=until)
    per_tool: Dict[str, Dict[str, Any]] = defaultdict(lambda: {
        "calls": 0, "errors": 0, "interrupted": 0, "skipped": 0, "running": 0, "latencies": []})
    timeline: Dict[str, Dict[str, Dict[str, int]]] = defaultdict(
        lambda: defaultdict(lambda: {"calls": 0, "errors": 0}))
    orgs: Dict[int, Dict[str, int]] = defaultdict(lambda: {"calls": 0, "errors": 0})
    runs = set()
    for item in actions.values():
        stat = per_tool[item["tool"]]
        stat["calls"] += 1
        runs.add(item["run_id"])
        status = item["status"]
        if status == "failed":
            stat["errors"] += 1
        elif status in ("interrupted", "skipped", "running"):
            stat[status] += 1
        if item["duration_ms"] is not None and status in ("completed", "failed"):
            stat["latencies"].append(item["duration_ms"])
        if item["at"] is not None:
            bucket = timeline[_bucket(item["at"], period)][item["tool"]]
            bucket["calls"] += 1
            bucket["errors"] += int(status == "failed")
        if by_org:
            orgs[item["organization_id"]]["calls"] += 1
            orgs[item["organization_id"]]["errors"] += int(status == "failed")
    tools = []
    for name, stat in per_tool.items():
        lat = stat.pop("latencies")
        tools.append({"tool": name, **stat,
                      "error_rate": round(stat["errors"] / stat["calls"], 4) if stat["calls"] else 0.0,
                      "p50_ms": _percentile(lat, 0.5), "p95_ms": _percentile(lat, 0.95),
                      "max_ms": max(lat) if lat else None})
    tools.sort(key=lambda t: (-t["calls"], t["tool"]))
    total_calls = sum(t["calls"] for t in tools)
    return {
        "since": since.isoformat(), "until": until.isoformat() if until else None,
        "period": period,
        "totals": {"calls": total_calls, "errors": sum(t["errors"] for t in tools),
                   "tools": len(tools), "runs": len(runs)},
        "tools": tools,
        "timeline": [{"period": p, "tools": {k: dict(v) for k, v in sorted(t.items())},
                      "calls": sum(v["calls"] for v in t.values()),
                      "errors": sum(v["errors"] for v in t.values())}
                     for p, t in sorted(timeline.items())],
        "organizations": ([{"organization_id": o, **v} for o, v in sorted(
            orgs.items(), key=lambda kv: -kv[1]["calls"])] if by_org else []),
    }


def command_history(db: Session, *, organization_id: Optional[int], since: datetime,
                    tool: str = "", status: str = "", session_id: str = "", target: str = "",
                    limit: int = 100, offset: int = 0) -> Dict[str, Any]:
    actions = load_actions(db, organization_id=organization_id, since=since, tool=tool,
                           session_id=session_id)
    items = list(actions.values())
    if status:
        items = [i for i in items if i["status"] == status]
    if target:
        needle = target.lower()
        items = [i for i in items if needle in (i["target"] or "").lower()]
    items.sort(key=lambda i: i["at"] or datetime.min, reverse=True)
    page = items[offset:offset + limit]
    out = []
    for i in page:
        out.append({k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in i.items()
                    if k != "at"})
    return {"total": len(items), "items": out,
            "tools": sorted({i["tool"] for i in actions.values()})}
