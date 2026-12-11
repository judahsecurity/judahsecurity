"""Agent workflow plans: draft a step plan with the LLM, compile it to a graph.

A plan is what the Agent page shows as step cards before anything runs:

    {
      "title": "...", "summary": "...",
      "inputs": [{"name": "domain", "type": "STRING", "description": "..."}],
      "steps": [{
        "title": "...", "description": "...", "role": "Recon",
        "tool_id": "http_probe" | None,      # catalog tool, executable
        "tools": ["Jira MCP"],               # display labels for manual steps
        "inputs": ["hosts"], "outputs": ["urls"],
        "params": {}, "action": "..."
      }]
    }

Steps with a catalog ``tool_id`` compile to ``tool`` nodes. Every other step
compiles to a ``manual`` node: it is part of the saved graph and is marked
done by the executor, passing its inputs through, so the operator sees where
human or out-of-band work sits in the flow without anything faking it.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional, Tuple

from app.services.workflow.dag import validate_acyclic
from app.services.workflow.tool_catalog import TOOL_CATALOG, get_tool

logger = logging.getLogger(__name__)

PORT_TYPES = {"STRING", "BOOLEAN", "URL", "JSON", "FILE", "FILE_LIST"}
MAX_STEPS = 12
_NAME_RE = re.compile(r"[^a-z0-9_]+")


class PlanError(ValueError):
    """The plan cannot be used."""


def _clip(value: Any, limit: int) -> str:
    text = str(value or "").strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _port_name(value: Any) -> str:
    name = _NAME_RE.sub("_", str(value or "").strip().lower()).strip("_")
    return name[:64]


def _names(values: Any) -> List[str]:
    if isinstance(values, str):
        values = [values]
    out: List[str] = []
    for v in values or []:
        if isinstance(v, dict):
            v = v.get("name")
        n = _port_name(v)
        if n and n not in out:
            out.append(n)
    return out[:8]


def normalize_plan(raw: Any) -> Dict[str, Any]:
    """Validate and tidy a plan from the LLM or the browser.

    Unknown ``tool_id`` values are dropped (the step becomes manual) rather
    than trusted: the plan is model output and only catalog tools execute.
    """
    if not isinstance(raw, dict):
        raise PlanError("Plan must be an object")
    steps_raw = raw.get("steps")
    if not isinstance(steps_raw, list) or not steps_raw:
        raise PlanError("Plan has no steps")

    inputs: List[Dict[str, Any]] = []
    seen_inputs = set()
    for p in raw.get("inputs") or []:
        if not isinstance(p, dict):
            p = {"name": p}
        name = _port_name(p.get("name"))
        if not name or name in seen_inputs:
            continue
        seen_inputs.add(name)
        ptype = str(p.get("type") or "STRING").upper()
        inputs.append(
            {
                "name": name,
                "type": ptype if ptype in PORT_TYPES else "STRING",
                "description": _clip(p.get("description"), 200),
            }
        )

    steps: List[Dict[str, Any]] = []
    for i, s in enumerate(steps_raw[:MAX_STEPS]):
        if not isinstance(s, dict):
            continue
        tool_id = s.get("tool_id")
        tool = get_tool(tool_id) if isinstance(tool_id, str) else None
        title = _clip(s.get("title") or (tool or {}).get("name") or f"Step {i + 1}", 120)
        labels = [_clip(t, 40) for t in (s.get("tools") or []) if isinstance(t, str) and t.strip()][:6]
        if tool:
            step_inputs = [p["name"] for p in tool["input_ports"]]
            step_outputs = [p["name"] for p in tool["output_ports"]]
            if tool["name"] not in labels:
                labels.insert(0, tool["name"])
            allowed = {p["name"]: p for p in tool.get("params") or []}
            params = {k: v for k, v in (s.get("params") or {}).items() if k in allowed}
            if "dry_run" in allowed:
                # Side-effecting tools start as a dry run; only a person turns it
                # off, in the builder. Model output never does.
                params["dry_run"] = True
        else:
            step_inputs = _names(s.get("inputs"))
            step_outputs = _names(s.get("outputs"))
            params = {}
        steps.append(
            {
                "id": f"s{len(steps) + 1}",
                "title": title,
                "description": _clip(s.get("description"), 800),
                "role": _clip(s.get("role"), 40),
                "tool_id": tool["id"] if tool else None,
                "tools": labels,
                "inputs": step_inputs,
                "outputs": step_outputs,
                "params": params,
                "action": _clip(s.get("action"), 160),
            }
        )
    if not steps:
        raise PlanError("Plan has no usable steps")

    # Any name a step consumes that nothing upstream produces and no input
    # declares becomes a workflow input, so the saved graph can be run.
    produced = set(seen_inputs)
    for s in steps:
        for name in s["inputs"]:
            if name in produced:
                continue
            tool = get_tool(s["tool_id"]) if s["tool_id"] else None
            port = next((p for p in (tool or {}).get("input_ports", []) if p["name"] == name), None)
            if tool and not (port and port.get("required")):
                continue
            inputs.append({"name": name, "type": (port or {}).get("type", "STRING"), "description": ""})
            produced.add(name)
        produced.update(s["outputs"])

    return {
        "title": _clip(raw.get("title") or "Agent workflow", 120),
        "summary": _clip(raw.get("summary"), 600),
        "inputs": inputs,
        "steps": steps,
    }


def compile_plan(plan: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[str]]:
    """Plan → (graph, input_ports, warnings). ``plan`` must be normalized."""
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    warnings: List[str] = []
    # port name → (node id, output handle, port type) of its latest producer
    available: Dict[str, Tuple[str, str, str]] = {}

    input_ports = []
    for i, p in enumerate(plan["inputs"]):
        nid = f"in_{p['name']}"
        nodes.append(
            {
                "id": nid,
                "type": "primitive",
                "position": {"x": 60, "y": 80 + i * 140},
                "data": {
                    "label": p["name"].replace("_", " ").title(),
                    "port": {"name": p["name"], "type": p["type"], "required": True},
                    "value_key": p["name"],
                },
            }
        )
        available[p["name"]] = (nid, p["name"], p["type"])
        input_ports.append({"name": p["name"], "type": p["type"], "required": True, "description": p.get("description") or None})

    for idx, step in enumerate(plan["steps"]):
        nid = step["id"]
        tool = get_tool(step["tool_id"]) if step.get("tool_id") else None
        position = {"x": 340 + idx * 300, "y": 80 + (idx % 2) * 60}
        if tool:
            in_ports = tool["input_ports"]
            out_ports = tool["output_ports"]
            node = {
                "id": nid,
                "type": "tool",
                "position": position,
                "data": {
                    "label": step["title"],
                    "tool_id": tool["id"],
                    "params": step.get("params") or {},
                    "description": step.get("description"),
                    "role": step.get("role"),
                },
            }
        else:
            in_ports = [
                {"name": n, "type": available.get(n, (None, None, "JSON"))[2]} for n in step["inputs"]
            ]
            out_ports = [{"name": n, "type": "JSON"} for n in step["outputs"]]
            node = {
                "id": nid,
                "type": "manual",
                "position": position,
                "data": {
                    "label": step["title"],
                    "description": step.get("description"),
                    "role": step.get("role"),
                    "tools": step.get("tools") or [],
                    "action": step.get("action"),
                    "inputPorts": in_ports,
                    "outputPorts": out_ports,
                },
            }
            warnings.append(
                f"Step {idx + 1} “{step['title']}” has no built-in tool; saved as a manual step."
            )
        nodes.append(node)

        for port in in_ports:
            src = available.get(port["name"])
            if not src:
                if port.get("required"):
                    warnings.append(
                        f"Step {idx + 1} “{step['title']}” needs “{port['name']}” and nothing provides it; wire it in the builder."
                    )
                continue
            edges.append(
                {
                    "id": f"e_{src[0]}_{nid}_{port['name']}",
                    "source": src[0],
                    "sourceHandle": src[1],
                    "target": nid,
                    "targetHandle": port["name"],
                }
            )
        for port in out_ports:
            available[port["name"]] = (nid, port["name"], port.get("type", "JSON"))

    graph = {"nodes": nodes, "edges": edges, "viewport": {"x": 0, "y": 0, "zoom": 0.8}}
    validate_acyclic(graph)
    return graph, input_ports, warnings


# ── Drafting ────────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """You plan security automation workflows for an attack-surface management platform.
Return one JSON object and nothing else:
{"title": str, "summary": str,
 "inputs": [{"name": snake_case, "type": "STRING|FILE_LIST|JSON|URL|BOOLEAN", "description": str}],
 "steps": [{"title": str, "description": str (what the step does and why, 1-3 sentences),
            "role": short agent role such as "Recon", "Scanner", "Triage", "The Fixer",
            "tool_id": one of the catalog ids below, or null when no catalog tool fits,
            "tools": [display names of systems used, e.g. "Jira MCP"],
            "inputs": [snake_case data names], "outputs": [snake_case data names],
            "params": {catalog param: value}, "action": short side-effect summary or ""}]}
Rules:
- Use catalog tools wherever one fits; their inputs/outputs are fixed by the catalog.
- Name data so a step's input matches an earlier step's output or a workflow input.
- Ticketing in Jira uses the jira_tickets tool fed by a scan's findings; leave its dry_run at true.
- Steps that need a person or another outside system (approval, notification, other ticketing) get tool_id null.
- 2 to 8 steps. No step may attack anything outside the organization's own assets.
Catalog:
"""


def _catalog_brief() -> str:
    lines = []
    for t in TOOL_CATALOG.values():
        ins = ", ".join(f"{p['name']}{'*' if p.get('required') else ''}" for p in t["input_ports"])
        outs = ", ".join(p["name"] for p in t["output_ports"])
        params = ", ".join(p["name"] for p in t.get("params") or [])
        lines.append(f"- {t['id']}: {t['description']} in[{ins}] out[{outs}] params[{params}]")
    return "\n".join(lines)


def _extract_json(text: str) -> Dict[str, Any]:
    match = re.search(r"\{.*\}", text or "", re.S)
    if not match:
        raise PlanError("The model did not return a plan")
    try:
        return json.loads(match.group(0))
    except json.JSONDecodeError as e:
        raise PlanError("The model returned malformed plan JSON") from e


def draft_plan(db, organization_id: Optional[int], goal: str, *, llm: Any = None) -> Dict[str, Any]:
    """Ask the LLM for a plan toward ``goal`` and return it normalized."""
    goal = _clip(goal, 2000)
    if not goal:
        raise PlanError("Describe what the workflow should do")
    if llm is None:
        from app.services.agent.model_router import LLMTask, get_llm_for_task

        llm = get_llm_for_task(db, organization_id, LLMTask.REASONING, temperature=0, max_tokens=2500, timeout=120)

    from langchain_core.messages import HumanMessage, SystemMessage

    reply = llm.invoke(
        [
            SystemMessage(content=SYSTEM_PROMPT + _catalog_brief()),
            HumanMessage(content=f"Goal: {goal}"),
        ]
    )
    content = getattr(reply, "content", reply)
    if isinstance(content, list):  # content blocks
        content = "".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in content)
    return normalize_plan(_extract_json(str(content)))


# ── Chat history ────────────────────────────────────────────────────────────

def upsert_plan_message(
    messages: List[Dict[str, Any]],
    *,
    plan_id: str,
    goal: str,
    plan: Dict[str, Any],
    warnings: List[str],
    organization_id: int,
    saved_workflow_id: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Return a new message list with the plan card stored or updated.

    The first save also records the operator's request before the card.
    ``content`` stays readable text, since other readers of chat history
    (hunt briefs, memory) only look at role and content.
    """
    entry = {
        "role": "agent",
        "content": f"Workflow plan: {plan['title']} ({len(plan['steps'])} steps)",
        "plan_id": plan_id,
        "workflow_plan": {
            "plan": plan,
            "warnings": list(warnings or [])[:20],
            "organization_id": organization_id,
            "saved_workflow_id": saved_workflow_id,
        },
    }
    out = list(messages or [])
    for i, m in enumerate(out):
        if isinstance(m, dict) and m.get("plan_id") == plan_id:
            out[i] = entry
            return out
    out.append({"role": "user", "content": f"Plan a workflow: {_clip(goal, 2000)}"})
    out.append(entry)
    return out
