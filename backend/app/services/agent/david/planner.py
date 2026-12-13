"""David planner: prove goals from the graph, then propose the next intents.

Each round does two things, in order:

1. **Prove goals deterministically.** For every open goal, look for a node
   already in the graph that meets the proof bar (``goal_gate``). If one does,
   link a ``proves`` edge and mark the goal met. No model call decides this —
   the gate does.
2. **Propose intents.** For goals still open, ask the model for a small batch
   of new intents, given the current graph, the operator constraints and the
   open work (so it does not re-queue what is already running). Only the
   planner creates intents.

The planner is the only writer of intents and the only closer of goals.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.services.agent.david import goal_gate, graph_store as gs, state as S
from app.services.agent.david.budget import Budget
from app.services.agent.tools import extract_seed_target

MAX_INTENTS_PER_ROUND = 4


@dataclass
class PlanResult:
    goals_proven: int = 0
    intents_created: int = 0
    graph_changed: bool = False
    note: str = ""


def goal_signature(db: Session, run_id: str) -> str:
    """Fingerprint the open-goal set, for quiet mode.

    Includes each open goal's id and whether it has any claimable/running work,
    so the signature changes when a goal is proven or newly worked.
    """
    goals = gs.open_goals(db, run_id)
    parts = []
    for g in goals:
        kids = gs.edges_from(db, run_id, g.id)
        parts.append(f"{g.id}:{len(kids)}")
    raw = "|".join(sorted(parts))
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _host(text: str) -> str:
    url = extract_seed_target(text or "")
    if not url:
        return ""
    from urllib.parse import urlparse

    return (urlparse(url).hostname or "").lower()


def meets_proof_bar(fp: Dict[str, Any], bar: str) -> bool:
    """Whether a finding node's proof meets the run's bar.

    ``platform``: independently verified and filed (has a finding id).
    ``bound_traffic``: core-verified against recorded exchanges, or better.
    No bar recorded (older runs): the node's ``verified`` flag alone.
    """
    if not fp.get("verified"):
        return False
    if bar == S.PROOF_PLATFORM:
        return bool(fp.get("finding_id"))
    if bar == S.PROOF_BOUND_TRAFFIC:
        return fp.get("proof") in (S.PROOF_BOUND_TRAFFIC, S.PROOF_PLATFORM) or bool(fp.get("finding_id"))
    return True


def prove_open_goals(db: Session, run_id: str) -> int:
    """Close every open goal that some graph node already proves. Returns count."""
    proven = 0
    bar = str(gs.run_context(db, run_id).get("proof_bar") or "")
    findings = [
        f for f in gs.nodes_by_kind(db, run_id, S.KIND_FINDING, ["confirmed"])
        if meets_proof_bar(f.payload or {}, bar)
    ]
    for goal in gs.open_goals(db, run_id):
        gpayload = goal.payload or {}
        goal_class = (gpayload.get("vuln_class") or goal.vuln_class or "").strip()
        goal_host = _host(gpayload.get("statement", ""))
        for f in findings:
            fp = f.payload or {}
            f_class = (fp.get("vuln_class") or f.vuln_class or "").strip()
            if goal_class and f_class and goal_class != f_class:
                continue
            verdict = goal_gate.finding_proves(
                fp,
                finding_status="confirmed",
                verified=bool(fp.get("verified")),
                has_bound_proof=bool(fp.get("verified")),
                target_host=goal_host,
                finding_host=_host(fp.get("target", "")) or _host(fp.get("title", "")) or goal_host,
            )
            if verdict:
                gs.add_edge(db, run_id, f.id, goal.id, S.EDGE_PROVES)
                gs.update_node_state(
                    db, run_id, goal.id, S.GOAL_MET,
                    payload_updates={"proven_by_node_id": f.id},
                )
                proven += 1
                break
    return proven


_PLAN_SYSTEM = """You are the PLANNER for an authorized penetration test.

You turn open goals into INTENTS. An intent is one concrete, testable unit of
work for a single worker: a hypothesis to probe on a named asset. Do NOT
restate a goal as an intent, and do NOT queue work already open or running.

Reply with ONLY JSON:
{"intents": [{"goal_id": "<id>", "summary": "...", "specialist": "<name from the list>",
              "hypothesis": "...", "vuln_class": "<optional>", "priority": 1-10}]}

Keep the batch small and sharp. Prefer the cheapest probe that would move a
goal forward. If nothing new is worth doing, return {"intents": []}."""


def _parse_intents(text: str) -> List[Dict[str, Any]]:
    if not text:
        return []
    t = text.strip()
    if t.startswith("```"):
        t = t.strip("`")
        nl = t.find("\n")
        if nl >= 0:
            t = t[nl + 1 :]
        if t.endswith("```"):
            t = t[:-3]
    a, b = t.find("{"), t.rfind("}")
    if a < 0 or b <= a:
        return []
    try:
        obj = json.loads(t[a : b + 1])
    except Exception:
        return []
    items = obj.get("intents")
    return items if isinstance(items, list) else []


def _planner_context(db: Session, run_id: str) -> str:
    goals = gs.open_goals(db, run_id)
    open_intents = gs.nodes_by_kind(
        db, run_id, S.KIND_INTENT, [S.INTENT_OPEN, S.INTENT_RUNNING]
    )
    facts = gs.nodes_by_kind(db, run_id, S.KIND_FACT, ["confirmed"])[:15]
    ctx = {
        "open_goals": [
            {"id": g.id, "statement": (g.payload or {}).get("statement", ""),
             "vuln_class": (g.payload or {}).get("vuln_class", "")}
            for g in goals
        ],
        "work_in_flight": [
            {"id": i.id, "summary": (i.payload or {}).get("summary", ""), "state": i.state}
            for i in open_intents
        ],
    }
    # Worker summaries and facts are paraphrases of target content, so a page
    # can plant instructions in them (second-order injection). The planner
    # reads them only inside a nonce-tagged untrusted-data frame, and a fact
    # that looks like an injection is flagged in the frame and on its node.
    facts_text = _untrusted_facts(db, run_id, facts)
    tried_text = _untrusted_tried(db, run_id)
    surface_text = _untrusted_surface(db, run_id)
    out = json.dumps(ctx, indent=2)
    if surface_text:
        out += "\n\nMapped surface (parameter checks; plan intents against these):\n" + surface_text
    if tried_text:
        out += "\n\nAlready tried (do not repeat; try something different):\n" + tried_text
    if facts_text:
        out += "\n\nRecent facts:\n" + facts_text
    return out


def _untrusted_tried(db: Session, run_id: str) -> str:
    from app.services.agent.content_shield import frame_untrusted

    done = gs.nodes_by_kind(
        db, run_id, S.KIND_INTENT, [S.INTENT_DONE, S.INTENT_EXHAUSTED, S.INTENT_BLOCKED]
    )[-15:]
    lines = []
    for n in done:
        p = n.payload or {}
        o = p.get("outcome") or {}
        lines.append(
            f"- [{n.state}] {o.get('specialist') or p.get('specialist') or '?'}: "
            f"{p.get('summary', '')[:160]} -> {o.get('verdict') or '?'}: {str(o.get('summary') or '')[:200]}"
        )
    return frame_untrusted("\n".join(lines)) if lines else ""


def _untrusted_surface(db: Session, run_id: str) -> str:
    """Parameter checks from Prowl's mapping (names are target-derived: framed)."""
    from app.services.agent.content_shield import frame_untrusted

    cells = (gs.run_context(db, run_id).get("surface") or [])[:40]
    lines = [
        f"- {c.get('test_type')} {c.get('method', 'GET')} {c.get('path')} "
        f"{c.get('parameter')} [{c.get('status')}]"
        for c in cells if isinstance(c, dict)
    ]
    return frame_untrusted("\n".join(lines)) if lines else ""


def _untrusted_facts(db: Session, run_id: str, facts: List[Any]) -> str:
    from app.services.agent.content_shield import frame_untrusted, scan_injection

    lines = []
    for f in facts:
        summary = str((f.payload or {}).get("summary", "") or "")
        if not summary:
            continue
        report = scan_injection(summary)
        if report.injection:
            lines.append(f"- [SUSPECTED INJECTION: {','.join(report.categories)}] {summary}")
            if not (f.payload or {}).get("injection"):
                f.payload = {**(f.payload or {}), "injection": report.to_dict()}
                db.commit()
        else:
            lines.append(f"- {summary}")
    return frame_untrusted("\n".join(lines)) if lines else ""


async def propose_intents(
    db: Session,
    run_id: str,
    llm: Any,
    budget: Budget,
    round_no: int,
    *,
    constraints_block: str = "",
    max_intents: int = MAX_INTENTS_PER_ROUND,
) -> int:
    """Ask the model for new intents and add them to the graph. Returns count."""
    goals = gs.open_goals(db, run_id)
    if not goals or llm is None:
        return 0
    goal_ids = {g.id for g in goals}

    from langchain_core.messages import HumanMessage, SystemMessage

    from app.services.agent.orchestrator import _ledger_llm_call

    from app.services.agent.david.roster import planner_menu

    sys = _PLAN_SYSTEM + "\n\n" + planner_menu()
    if constraints_block:
        sys = constraints_block + "\n\n" + sys
    messages = [
        SystemMessage(content=sys),
        HumanMessage(content=_planner_context(db, run_id)),
    ]
    try:
        response = await _ledger_llm_call(
            llm, messages, kind="david_planner", phase=f"round:{round_no}"
        )
    except Exception:
        return 0
    from app.services.agent.david.usage import record_response

    record_response(response, task="david_planner", llm=llm)
    budget.spend(turns=1)

    from app.services.agent.david.roster import choose_specialist

    existing = gs.nodes_by_kind(db, run_id, S.KIND_INTENT)
    created = 0
    for item in _parse_intents(getattr(response, "content", "") or "")[:max_intents]:
        if not isinstance(item, dict):
            continue
        summary = str(item.get("summary") or "").strip()
        if not summary:
            continue
        goal_id = str(item.get("goal_id") or "").strip()
        parent = goal_id if goal_id in goal_ids else next(iter(goal_ids))
        try:
            priority = int(item.get("priority") or 5)
        except (TypeError, ValueError):
            priority = 5
        vuln_class = str(item.get("vuln_class") or "").strip()
        payload = S.IntentPayload(
            summary=summary,
            specialist=str(item.get("specialist") or "").strip(),
            hypothesis=str(item.get("hypothesis") or "").strip(),
        ).to_dict()
        # The specialist chooser reads the class from the payload.
        payload["vuln_class"] = vuln_class
        payload["goal_id"] = parent
        if _is_repeat(payload, choose_specialist(payload), existing):
            continue
        node = gs.add_node(
            db, run_id,
            kind=S.KIND_INTENT,
            state=S.INTENT_OPEN,
            payload=payload,
            priority=max(0, min(10, priority)),
            origin="planner",
            vuln_class=vuln_class,
            parents=[parent],
            parent_edge=S.EDGE_SPAWNS,
            round_no=round_no,
        )
        existing.append(node)
        created += 1
    return created


# An identical intent (same specialist, same work) is tried at most this many
# times; a model that keeps proposing it is not making progress.
MAX_SAME_INTENT_ATTEMPTS = 2


def _intent_key(payload: Dict[str, Any], specialist: str) -> tuple:
    words = re.findall(r"[a-z0-9]+", str(payload.get("summary") or "").lower())
    return (specialist, " ".join(words))


def _is_repeat(payload: Dict[str, Any], specialist: str, existing: List[Any]) -> bool:
    from app.services.agent.david.roster import choose_specialist

    key = _intent_key(payload, specialist)
    same = [
        n for n in existing
        if _intent_key(n.payload or {}, choose_specialist(n.payload or {})) == key
    ]
    if any(n.state in (S.INTENT_OPEN, S.INTENT_RUNNING) for n in same):
        return True
    return len(same) >= MAX_SAME_INTENT_ATTEMPTS


async def plan_round(
    db: Session,
    run_id: str,
    llm: Any,
    budget: Budget,
    round_no: int,
    *,
    constraints_block: str = "",
) -> PlanResult:
    """One planner round: prove what is proven, then propose new intents."""
    proven = prove_open_goals(db, run_id)
    created = 0
    if gs.open_goals(db, run_id):
        created = await propose_intents(
            db, run_id, llm, budget, round_no, constraints_block=constraints_block
        )
    return PlanResult(
        goals_proven=proven,
        intents_created=created,
        graph_changed=bool(proven or created),
        note=f"proved {proven}, queued {created}",
    )
