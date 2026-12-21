"""Export one finished Prowl run as JSON for scoring (read-only).

Run inside the backend container, where the run snapshot and database live:

  sudo docker exec asm_backend python -m scripts.export_agent_run --list ginandjuice.shop
  sudo docker exec asm_backend python -m scripts.export_agent_run --target ginandjuice.shop > run.json
  sudo docker exec asm_backend python -m scripts.export_agent_run --session-id <id> > run.json

``--target`` picks the most recent run whose objective names that host. The
output holds the candidates with the verifier's status, a summary of coverage,
which tools ran, and the run's status and duration. It carries no credentials:
the snapshot is already redacted and credentials are dropped from it.
Score it with ``harness``: ``python -m local_harness.benchmark.ginandjuice_scorecard run.json``.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from typing import Any, Dict, Optional

CANDIDATE_FIELDS = ("id", "title", "vulnerability_class", "severity", "target", "status",
                    "review_status", "reproduction", "proof_packet", "receipt", "specialist", "verifier_summary",
                    "parameter", "evidence_ids", "verified_at")


def _find_run(db: Any, session_id: Optional[str], target: Optional[str]):
    from app.models.agent_run_ledger import AgentRunLedger

    query = db.query(AgentRunLedger)
    if session_id:
        query = query.filter(AgentRunLedger.session_id == session_id)
    elif target:
        query = query.filter(AgentRunLedger.objective.ilike(f"%{target}%"))
    return query.order_by(AgentRunLedger.started_at.desc()).first()


def _raw_snapshot(organization_id: int, session_id: str) -> Dict[str, Any]:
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


def _session_runs(db: Any, session_id: str) -> list:
    from app.models.agent_run_ledger import AgentRunLedger

    return db.query(AgentRunLedger).filter(
        AgentRunLedger.session_id == session_id,
    ).order_by(AgentRunLedger.started_at).all()


def _candidate_counts(organization_id: int, session_id: str) -> Dict[str, int]:
    brain = (_raw_snapshot(organization_id, session_id).get("engagement_brain") or {})
    rows = [c for c in brain.get("candidates") or [] if isinstance(c, dict)]
    return {"candidates": len(rows),
            "confirmed": sum(1 for c in rows if c.get("status") == "confirmed"),
            "coverage_cells": len(brain.get("coverage_cells") or [])}


def list_sessions(target: str, limit: int = 10) -> list:
    """Recent sessions whose runs name ``target``, newest first."""
    from app.db.database import SessionLocal
    from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger

    rows: list = []
    with SessionLocal() as db:
        recent = db.query(AgentRunLedger).filter(
            AgentRunLedger.objective.ilike(f"%{target}%"),
        ).order_by(AgentRunLedger.started_at.desc()).limit(200).all()
        seen: list = []
        for run in recent:
            if run.session_id not in seen:
                seen.append(run.session_id)
        for sid in seen[:limit]:
            runs = _session_runs(db, sid)
            ended = [r.ended_at for r in runs if r.ended_at]
            seconds = sum(((r.ended_at or r.started_at) - r.started_at).total_seconds() for r in runs)
            actions = db.query(AgentActionReceipt).filter(
                AgentActionReceipt.run_id.in_([r.id for r in runs]),
                AgentActionReceipt.event == "started").count()
            rows.append({
                "session_id": sid, "runs": len(runs),
                "started_at": str(runs[0].started_at),
                "last_status": runs[-1].status, "last_reason": (runs[-1].reason or "")[:80],
                "minutes": round(seconds / 60, 1), "actions": actions,
                "ended": bool(ended) and len(ended) == len(runs),
                **_candidate_counts(runs[0].organization_id, sid),
            })
    return rows


def _graph_summary(cmap: Dict[str, Any], brain: Dict[str, Any], session_id: str) -> Dict[str, Any]:
    try:
        from app.services.app_graph import build_graph, graph_summary

        return graph_summary(build_graph(cmap, brain, session_id=session_id))
    except Exception as exc:  # the export must not fail on the graph
        return {"error": type(exc).__name__}


def _seconds_between(start: Any, end: Any) -> Optional[float]:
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


def _cost_summary(snapshot: Dict[str, Any], brain: Dict[str, Any],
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
        s for s in (_seconds_between(started, c.get("verified_at")) for c in confirmed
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
        "cache_read_ratio_by_agent": _cache_ratios(snapshot.get("cache_by_agent")),
    }


def _cache_ratios(by_agent: Any) -> Dict[str, float]:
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


def _gate_summary(brain: Dict[str, Any]) -> Dict[str, Any]:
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


def _exploration(brain: Dict[str, Any]) -> Dict[str, Any]:
    from app.services.agent import exploration_graph

    graph = exploration_graph.build(brain)
    return {"summary": exploration_graph.summary(graph), "graph": graph}


def _egress_summary(actions: list) -> Dict[str, Any]:
    from app.services.agent import egress_audit

    rows = [a for a in actions if a.phase == egress_audit.PHASE
            and a.event in (egress_audit.EVENT_ALLOW, egress_audit.EVENT_DENY)]
    by_run: Dict[str, list] = {}
    for a in sorted(rows, key=lambda a: a.id):
        by_run.setdefault(a.run_id, []).append({"detail": a.detail, "fingerprint": a.fingerprint})
    problems = [p for chain in by_run.values() for p in egress_audit.verify(chain)]
    denied = Counter(a.target for a in rows if a.event == egress_audit.EVENT_DENY)
    return {
        "allowed": sum(1 for a in rows if a.event == egress_audit.EVENT_ALLOW),
        "denied": sum(denied.values()),
        "by_source": dict(Counter(a.tool_name for a in rows)),
        "denied_targets": [{"target": t, "count": n} for t, n in denied.most_common(10)],
        "chain_intact": not problems,
        "chain_problems": problems[:20],
    }


def export_run(session_id: Optional[str] = None, target: Optional[str] = None) -> Dict[str, Any]:
    """Export a whole session: every run in it (continuations and resumes each
    get their own run record) and the session's saved assessment state."""
    from app.db.database import SessionLocal
    from app.models.agent_conversation import AgentConversation
    from app.models.agent_run_ledger import AgentActionReceipt

    with SessionLocal() as db:
        latest = _find_run(db, session_id, target)
        if latest is None and session_id:
            conversation = db.query(AgentConversation).filter(
                AgentConversation.session_id == session_id).one_or_none()
            if conversation is None:
                raise SystemExit(f"No run or conversation for session {session_id}")
            org_id, sid, runs = conversation.organization_id, session_id, []
        elif latest is None:
            raise SystemExit(f"No run whose objective mentions {target!r}")
        else:
            org_id, sid = latest.organization_id, latest.session_id
            runs = _session_runs(db, sid)
        run_ids = [r.id for r in runs]
        actions = (db.query(AgentActionReceipt).filter(AgentActionReceipt.run_id.in_(run_ids))
                   .order_by(AgentActionReceipt.created_at, AgentActionReceipt.id).all()
                   if run_ids else [])
        run_info: Dict[str, Any] = {}
        if runs:
            last = runs[-1]
            run_info = {
                "run_id": last.id, "run_ids": run_ids, "runs": len(runs),
                "status": last.status, "reason": last.reason, "objective": last.objective,
                "started_at": str(runs[0].started_at),
                "ended_at": str(last.ended_at) if last.ended_at else None,
                # Time spent running, summed over the session's runs (not wall clock).
                "duration_s": sum(((r.ended_at or r.started_at) - r.started_at).total_seconds()
                                  for r in runs),
                "segments": [{"status": r.status, "reason": (r.reason or "")[:120],
                              "started_at": str(r.started_at),
                              "minutes": round(((r.ended_at or r.started_at)
                                                - r.started_at).total_seconds() / 60, 1)}
                             for r in runs],
            }

    snapshot = _raw_snapshot(org_id, sid)
    brain = snapshot.get("engagement_brain") or {}
    cmap = snapshot.get("capability_map") or {}
    candidates = [{k: c.get(k) for k in CANDIDATE_FIELDS if k in c}
                  for c in brain.get("candidates") or [] if isinstance(c, dict)]
    cells = [c for c in brain.get("coverage_cells") or [] if isinstance(c, dict)]
    tool_runs = Counter(a.tool_name for a in actions if a.event == "started")
    tool_failures = Counter(a.tool_name for a in actions if a.event == "failed")
    first_tool_seconds: Dict[str, float] = {}
    if actions:
        start = actions[0].created_at
        for action in actions:
            if action.event == "started" and action.tool_name not in first_tool_seconds:
                first_tool_seconds[action.tool_name] = (action.created_at - start).total_seconds()
    return {
        "schema": "prowl-run-export/1",
        "session_id": sid,
        "snapshot_found": bool(snapshot),
        "run": run_info,
        "candidates": candidates,
        "coverage": {
            "cells": len(cells),
            "by_test_type": dict(Counter(str(c.get("test_type") or "") for c in cells)),
            "by_first_pass_outcome": dict(Counter(str(c.get("first_pass_outcome") or "untested")
                                                  for c in cells)),
            "tested_test_types": sorted({str(c.get("test_type") or "") for c in cells
                                         if c.get("first_pass_outcome")}),
        },
        "map": {
            "pages": len(cmap.get("pages_visited") or []),
            "api_endpoints": len(cmap.get("api_endpoints") or []),
            "forms": len(cmap.get("forms") or []),
            "value_flows": len(cmap.get("value_flows") or []),
        },
        "tools": {"runs": dict(tool_runs), "failures": dict(tool_failures),
                  "first_started_after_s": first_tool_seconds},
        # Every record the agent created or changed on the target.
        "created_records": [
            {"source": a.tool_name, "detail": a.detail, "target": a.target,
             "evidence_ids": list(a.evidence_ids or []),
             "after_s": round((a.created_at - actions[0].created_at).total_seconds(), 1)}
            for a in actions if a.event == "created_record"
        ][:500],
        # Application graph from the saved map and brain (app_graph.py).
        "app_graph": _graph_summary(cmap, brain, sid),
        # Why actions failed, from the ledger (already redacted, 300 chars).
        "failed_actions": [
            {"tool": a.tool_name, "event": a.event, "detail": a.detail,
             "after_s": round((a.created_at - actions[0].created_at).total_seconds(), 1)}
            for a in actions if a.event in ("failed", "interrupted")
        ][:60],
        "notes": [str(n)[:300] for n in (brain.get("notes") or [])[-20:]],
        "cost": _cost_summary(snapshot, brain, run_info),
        "gates": _gate_summary(brain),
        # Every egress allow/deny decision, hash-chained per run (egress_audit.py).
        "egress": _egress_summary(actions),
        # Run goals closed by verified, in-run proof (run_goals.py).
        "run_goals": brain.get("run_goals") or {},
        # Goal -> task -> fact -> finding lineage (exploration_graph.py).
        "exploration_graph": _exploration(brain),
    }


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--session-id")
    group.add_argument("--target", help="host named in the run objective, e.g. ginandjuice.shop")
    group.add_argument("--list", metavar="TARGET",
                       help="list recent sessions for a host instead of exporting one")
    args = parser.parse_args(argv)
    if args.list:
        rows = list_sessions(args.list)
        if not rows:
            print(f"No sessions whose runs mention {args.list!r}.")
        for row in rows:
            print(f"{row['session_id']}  {row['started_at'][:16]}  runs={row['runs']}  "
                  f"{row['minutes']}min  actions={row['actions']}  candidates={row['candidates']} "
                  f"(confirmed {row['confirmed']})  cells={row['coverage_cells']}  "
                  f"last={row['last_status']}: {row['last_reason']}")
        return 0
    json.dump(export_run(args.session_id, args.target), sys.stdout, indent=1, default=str)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
