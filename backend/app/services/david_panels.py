"""David's runs in the /agent page's panels: work record, attack graph, replay.

David reports each tool call and, whenever something changes, a snapshot of
what it set out to test and what came of it (``david/crates/david/src/panels.rs``).
This module writes both where the page already looks for the platform agent's
runs, so one set of panels shows either agent:

* tool calls and intents go to the run ledger (``action_ledger``);
* the snapshot is kept with the session (``agent_run_snapshots``), and the
  attack chain and the replay are read from it. Neo4j is not needed.

Nothing here may fail a run: a run without its panels is still a run.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from app.services.agent import action_ledger

logger = logging.getLogger(__name__)

MAX_INTENTS = 300
_KEY = "david_graph"
_LANE_PHASE = {"recon": "reconnaissance", "exposure": "enumeration"}


# --- run ledger -----------------------------------------------------------


def open_run(*, session_id: str, organization_id: int, user_id: int, target: str,
             budget_seconds: int) -> Optional[str]:
    try:
        return action_ledger.start_run(
            session_id=session_id, organization_id=organization_id, user_id=user_id,
            objective=target, mode="david", budget_seconds=budget_seconds,
        )
    except Exception:
        logger.warning("No work record for David run %s", session_id, exc_info=True)
        return None


def close_run(run_id: Optional[str], status: str, reason: str = "") -> None:
    try:
        action_ledger.finish_run(run_id, status, reason)
    except Exception:
        logger.warning("David's work record %s was not closed", run_id, exc_info=True)


def outcome(done: Dict[str, Any]) -> str:
    if done.get("stopped"):
        return "cancelled"
    return "completed" if done.get("task_complete") else "partial"


def _texts(raw: Any, limit: int = 16) -> List[str]:
    return [str(x) for x in raw[:limit]] if isinstance(raw, list) else []


def record_call(run_id: Optional[str], ev: Dict[str, Any]) -> None:
    """One ``tool_start`` or ``tool_complete`` event."""
    if not run_id or not ev.get("call_id"):
        return
    worker = str(ev.get("worker") or "")[:12]
    action_id = f"{worker}:{ev['call_id']}"[:64]
    tool = str(ev.get("tool_name") or "tool")
    if ev.get("type") == "tool_start":
        action_ledger.append_action(run_id, action_id, "started", tool,
                                    target=str(ev.get("host") or ""), phase=worker)
        return
    ok = bool(ev.get("success"))
    action_ledger.append_action(
        run_id, action_id, "completed" if ok else "failed", tool, phase=worker,
        # What a tool returned is the target's text; only a failure needs a reason.
        detail="" if ok else str(ev.get("output_summary") or ""),
        evidence_ids=_texts(ev.get("requests")),
    )


def record_findings(run_id: Optional[str], findings: List[Any]) -> None:
    """A receipt for each finding filed. Only one David proved counts as
    published, as only those pass the platform agent's publish gate."""
    for f in findings:
        proof = (f.raw_data or {}).get("verification") or {}
        action_ledger.append_action(
            run_id, str(f.id)[-64:], "completed", "create_finding", target=f.host or "",
            detail="finding_published" if proof.get("status") == "verified"
            else "filed as unverified",
        )


def _hypothesis(intent: Dict[str, Any]) -> Dict[str, Any]:
    status = intent.get("status")
    findings = [f for f in intent.get("findings") or [] if isinstance(f, dict)]
    proved = next((f for f in findings if f.get("verified")), None)
    dead = next((d for d in intent.get("dead_ends") or [] if isinstance(d, dict)), None)
    evidence: List[str] = []
    if findings:
        state = "proven"
        evidence = _texts(proved.get("requests")) if proved else []
    elif status == "done":
        state = "killed"
        evidence = _texts(dead.get("requests")) if dead else []
    else:
        state = {"queued": "ready", "running": "running", "failed": "blocked"}.get(status, "pending")
    return {
        "id": intent.get("id"), "title": intent.get("title"), "specialist": intent.get("specialist"),
        "status": state, "attempts": 0 if status in ("queued", "skipped") else 1,
        "blocked_reason": intent.get("outcome") if status in ("failed", "skipped") else "",
        "evidence_ids": evidence,
    }


# --- snapshot -------------------------------------------------------------


def _clean(graph: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    intents = graph.get("intents")
    if not isinstance(intents, list):
        return None
    from app.services.agent.observability import redact_value

    rows = [i for i in intents if isinstance(i, dict) and i.get("id")][-MAX_INTENTS:]
    return redact_value({
        "target": str(graph.get("target") or ""), "goal": str(graph.get("goal") or ""),
        "concluded": bool(graph.get("concluded")), "intents": rows,
    })


def save_graph(run_id: Optional[str], organization_id: int, session_id: str,
               raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Stores a snapshot. Returns what was kept, or None for a useless one."""
    from app.db.database import SessionLocal
    from app.models.agent_autonomy_work import AgentRunSnapshot

    graph = _clean(raw)
    if graph is None:
        return None
    if run_id:
        action_ledger.record_hypotheses(run_id, {"intents": [_hypothesis(i) for i in graph["intents"]]})
    with SessionLocal() as db:
        row = db.get(AgentRunSnapshot, session_id)
        if row is None:
            row = AgentRunSnapshot(session_id=session_id, organization_id=organization_id)
            db.add(row)
        elif row.organization_id != organization_id:
            return None
        row.payload = {"schema_version": 3, _KEY: graph}
        db.commit()
    return graph


def load_graph(organization_id: Optional[int], session_id: str) -> Optional[Dict[str, Any]]:
    if not organization_id or not session_id:
        return None
    try:
        from app.db.database import SessionLocal
        from app.models.agent_autonomy_work import AgentRunSnapshot

        with SessionLocal() as db:
            row = db.get(AgentRunSnapshot, session_id)
            if row is None or row.organization_id != int(organization_id):
                return None
            graph = (row.payload or {}).get(_KEY)
    except Exception:
        logger.debug("David snapshot of %s was not read", session_id, exc_info=True)
        return None
    return graph if isinstance(graph, dict) else None


# --- attack chain and replay ----------------------------------------------


def _url(intent: Dict[str, Any], finding: Optional[Dict[str, Any]] = None) -> str:
    if finding and finding.get("url"):
        return str(finding["url"])
    host = intent.get("host")
    return f"https://{host}{intent.get('endpoint') or ''}" if host else ""


def _ran(graph: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [i for i in graph["intents"] if i.get("status") in ("running", "done", "failed")]


def chain(graph: Dict[str, Any], session_id: str) -> Dict[str, Any]:
    """The snapshot in the shape of ``evograph.get_session_chain``: a step for
    each intent that ran, with the findings it produced."""
    root = f"chain-{session_id[:8]}"
    status = "completed" if graph.get("concluded") else "running"
    nodes: List[Dict[str, Any]] = [{
        "id": root, "label": (graph.get("goal") or "Session")[:60], "type": "chain",
        "properties": {"status": status, "mode": "david"},
    }]
    edges: List[Dict[str, Any]] = []
    previous = root
    steps = _ran(graph)
    for n, intent in enumerate(steps, 1):
        lane = str(intent.get("specialist") or "general")
        found = [f for f in intent.get("findings") or [] if isinstance(f, dict)]
        findings = [{
            "type": "vulnerability", "severity": f.get("severity") or "info",
            "description": str(f.get("title") or ""),
        } for f in found]
        failed = intent.get("status") == "failed"
        failures = [{"tool": lane, "error": intent.get("outcome") or "", "lesson": ""}] if failed else []
        kind = "failure" if failed else "step"
        if findings:
            severe = any(f["severity"] in ("critical", "high") for f in findings)
            kind = "finding_critical" if severe else "finding"
        step = f"step-{n}"
        nodes.append({"id": step, "label": str(intent.get("title") or lane)[:60], "type": kind, "properties": {
            "iteration": n, "phase": _LANE_PHASE.get(lane, "vulnerability_analysis"),
            "tool_name": lane, "tool_args": _url(intent, found[0] if found else None),
            "output_summary": intent.get("outcome") or "", "thought": intent.get("title") or "",
            "success": None if intent.get("status") == "running" else not failed,
            "findings": findings, "failures": failures,
        }})
        edges.append({"source": previous, "target": step,
                      "type": "HAS_STEP" if previous == root else "NEXT_STEP"})
        for i, f in enumerate(findings):
            nodes.append({"id": f"finding-{n}-{i}", "label": f"{f['severity']}: {f['description'][:50]}",
                          "type": f"finding_{f['severity']}", "properties": f})
            edges.append({"source": step, "target": f"finding-{n}-{i}", "type": "PRODUCED"})
        previous = step
    out = {"nodes": nodes, "edges": edges, "meta": {
        "session_id": session_id, "objective": graph.get("goal"), "status": status,
        "step_count": len(steps), "final_phase": None,
    }}
    from app.services.agent.attack_graph import build_attack_graph

    out["attack_graph"] = build_attack_graph(out)
    return out


def session_chain(session_id: str, organization_id: Optional[int]) -> Optional[Dict[str, Any]]:
    graph = load_graph(organization_id, session_id)
    return chain(graph, session_id) if graph else None


def replay(graph: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The run retold, one step for each intent that ran."""
    steps = []
    for n, intent in enumerate(_ran(graph) if graph else [], 1):
        found = [f for f in intent.get("findings") or [] if isinstance(f, dict)]
        evidence = _texts(intent.get("facts"), 6)
        evidence += [f"Ruled out: {d.get('claim')}" for d in intent.get("dead_ends") or []
                     if isinstance(d, dict)]
        if intent.get("outcome"):
            evidence.append(str(intent["outcome"]))
        if intent.get("requests_sent"):
            evidence.append(f"{intent['requests_sent']} requests, last: "
                            + ", ".join(_texts(intent.get("requests"))[-5:]))
        titles = [f"{f.get('title')} ({'confirmed' if f.get('verified') else 'unverified'})" for f in found]
        steps.append({
            "iteration": n, "agent": str(intent.get("specialist") or "general"),
            "thought": str(intent.get("title") or ""), "tool_name": None,
            "success": {"done": True, "failed": False}.get(intent.get("status")),
            "evidence": evidence, "finding_title": "; ".join(titles) or None,
        })
    return steps


def usage_totals(by_model: Any) -> Optional[Dict[str, int]]:
    """David counts tokens per model; the page shows the sum."""
    if not isinstance(by_model, dict):
        return None
    rows = [u for u in by_model.values() if isinstance(u, dict)]
    total = {
        "input_tokens": sum(int(u.get(k) or 0) for u in rows for k in ("input", "cache_read", "cache_write")),
        "output_tokens": sum(int(u.get("output") or 0) for u in rows),
    }
    return total if any(total.values()) else None
