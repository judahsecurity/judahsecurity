"""Goal -> intent -> fact -> finding graph of a run (ARTEX's exploration graph).

ARTEX shows each task as a graph: the goal spawns intents, intents yield
facts, facts spawn further intents, and findings prove goals, each finding
anchored to the asset it touched. Prowl kept the pieces apart: hunt facts
had lineage inside one hunt, the brain kept flat lists, and nothing tied a
task to the goal it served or to the findings it submitted.

Nodes: ``goal:<id>``, ``task:<hunt>:<id>``, ``fact:<hash>``, ``finding:<id>``,
``asset:<host>``. Edges (from, to, type):

* goal -spawns-> task      (the run goal the planner said the task serves)
* fact -spawns-> task      (the facts a task was planned from)
* task -yields-> fact      (what the task concluded, negatives included)
* task -yields-> finding   (candidates its worker submitted)
* finding -proves-> goal   (the candidate run_goals.py closed the goal with)
* finding -touches-> asset (the host the finding is on)

Hunt parts are merged into ``engagement_brain["exploration"]`` after each
hunt (``merge_hunt``). Facts are keyed by content, so one fact carried into a
later hunt stays one node. Goals and findings are read live from the brain
when the graph is built (``build``), so statuses are current.
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, Iterable, List, Mapping, Optional
from urllib.parse import urlsplit

MAX_NODES = 2000
MAX_EDGES = 4000


def fact_node_id(summary: str, target: str = "", parameter: str = "") -> str:
    key = "|".join([str(summary or "").strip().lower(), str(target or ""), str(parameter or "")])
    return "fact:" + hashlib.sha1(key.encode()).hexdigest()[:12]


def _host(url: str) -> str:
    try:
        return (urlsplit(str(url or "")).hostname or "").lower()
    except ValueError:
        return ""


def merge_hunt(stored: Optional[Mapping[str, Any]], hunt_id: str,
               facts: Iterable[Mapping[str, Any]], tasks: Iterable[Mapping[str, Any]]
               ) -> Dict[str, Any]:
    """Add one hunt's tasks and facts (``Fact.brief`` / ``Intent.brief`` rows)."""
    nodes: Dict[str, Dict[str, Any]] = {n["id"]: dict(n) for n in (stored or {}).get("nodes") or []
                                        if isinstance(n, Mapping) and n.get("id")}
    edges = {(e["from"], e["to"], e["type"]) for e in (stored or {}).get("edges") or []
             if isinstance(e, Mapping)}
    fact_ids: Dict[str, str] = {}
    for row in facts or []:
        if not isinstance(row, Mapping) or not row.get("summary"):
            continue
        node_id = fact_node_id(row["summary"], row.get("target", ""), row.get("parameter", ""))
        fact_ids[str(row.get("id") or "")] = node_id
        node = nodes.setdefault(node_id, {"id": node_id, "type": "fact"})
        node.update({"label": str(row["summary"])[:200],
                     "negative": bool(row.get("negative")),
                     "confidence": str(row.get("confidence") or ""),
                     "source": node.get("source") or str(row.get("source") or "")})
        if row.get("evidence_ids"):
            node["evidence_ids"] = list(row["evidence_ids"])[:4]
    for row in tasks or []:
        if not isinstance(row, Mapping) or not row.get("id"):
            continue
        task_id = f"task:{hunt_id}:{row['id']}"
        nodes[task_id] = {"id": task_id, "type": "task", "label": str(row.get("title") or "")[:200],
                          "specialist": str(row.get("specialist") or ""),
                          "status": str(row.get("status") or ""),
                          "verdict": str(row.get("verdict") or ""),
                          "target": str(row.get("target") or "")}
        if row.get("goal"):
            edges.add((f"goal:{row['goal']}", task_id, "spawns"))
        for parent in row.get("parents") or []:
            if parent in fact_ids:
                edges.add((fact_ids[parent], task_id, "spawns"))
        for child in row.get("yields") or []:
            if child in fact_ids:
                edges.add((task_id, fact_ids[child], "yields"))
        for cand in row.get("candidates") or []:
            edges.add((task_id, f"finding:{cand}", "yields"))
    # Facts a task produced but the task row did not list (from_task).
    for row in facts or []:
        if isinstance(row, Mapping) and row.get("from_task") and str(row.get("id")) in fact_ids:
            edges.add((f"task:{hunt_id}:{row['from_task']}", fact_ids[str(row['id'])], "yields"))
    node_list = list(nodes.values())[-MAX_NODES:]
    edge_list = [{"from": a, "to": b, "type": t} for a, b, t in sorted(edges)][-MAX_EDGES:]
    return {"nodes": node_list, "edges": edge_list}


def build(brain: Any) -> Dict[str, Any]:
    """The whole graph: stored hunt parts plus live goals, findings and assets."""
    brain = brain if isinstance(brain, Mapping) else {}
    stored = brain.get("exploration") if isinstance(brain.get("exploration"), Mapping) else {}
    nodes: Dict[str, Dict[str, Any]] = {n["id"]: dict(n) for n in stored.get("nodes") or []
                                        if isinstance(n, Mapping) and n.get("id")}
    edges = {(e["from"], e["to"], e["type"]) for e in stored.get("edges") or []
             if isinstance(e, Mapping)}
    goals = ((brain.get("run_goals") or {}).get("goals") or []) if isinstance(
        brain.get("run_goals"), Mapping) else []
    for goal in goals:
        if not isinstance(goal, Mapping) or not goal.get("id"):
            continue
        goal_id = f"goal:{goal['id']}"
        nodes[goal_id] = {"id": goal_id, "type": "goal", "label": str(goal.get("title") or ""),
                          "status": str(goal.get("status") or "open")}
        if goal.get("met_by"):
            edges.add((f"finding:{goal['met_by']}", goal_id, "proves"))
    for cand in brain.get("candidates") or []:
        if not isinstance(cand, Mapping) or not cand.get("id"):
            continue
        finding_id = f"finding:{cand['id']}"
        nodes[finding_id] = {"id": finding_id, "type": "finding",
                             "label": str(cand.get("title") or "")[:200],
                             "status": str(cand.get("status") or ""),
                             "class": str(cand.get("vulnerability_class") or ""),
                             "severity": str(cand.get("severity") or ""),
                             "target": str(cand.get("target") or "")}
        if cand.get("evidence_ids"):
            nodes[finding_id]["evidence_ids"] = list(cand["evidence_ids"])[:4]
        host = _host(cand.get("target") or "")
        if host:
            asset_id = f"asset:{host}"
            nodes.setdefault(asset_id, {"id": asset_id, "type": "asset", "label": host})
            edges.add((finding_id, asset_id, "touches"))
    # Keep only edges whose ends exist (a goal a task named that is gone, a
    # finding id from an older brain).
    edge_list = [{"from": a, "to": b, "type": t} for a, b, t in sorted(edges)
                 if a in nodes and b in nodes]
    counts: Dict[str, int] = {}
    for node in nodes.values():
        counts[node["type"]] = counts.get(node["type"], 0) + 1
    return {"nodes": list(nodes.values()), "edges": edge_list, "counts": counts}


def summary(graph: Mapping[str, Any]) -> Dict[str, Any]:
    """Counts and per-goal reach, for the export and the run card."""
    edges = graph.get("edges") or []
    by_type: Dict[str, int] = {}
    for edge in edges:
        by_type[edge["type"]] = by_type.get(edge["type"], 0) + 1
    goals: List[Dict[str, Any]] = []
    for node in graph.get("nodes") or []:
        if node.get("type") != "goal":
            continue
        tasks = [e["to"] for e in edges if e["from"] == node["id"] and e["type"] == "spawns"]
        proved_by = [e["from"] for e in edges if e["to"] == node["id"] and e["type"] == "proves"]
        goals.append({"id": node["id"], "status": node.get("status"), "tasks": len(tasks),
                      "proved_by": proved_by})
    return {"nodes": graph.get("counts") or {}, "edges": by_type, "goals": goals}
