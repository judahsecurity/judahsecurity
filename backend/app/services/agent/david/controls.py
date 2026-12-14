"""Operator controls for a David run (ARTEX's operator surface, our design).

Every control acts on the graph only: it never calls a tool or a model. The
engine and workers notice the change at their next step:

* **answer** a paused intent: the answer is stored on the intent, which goes
  back to ``open``; the generic worker resumes from its transcript with the
  answer as a trusted message.
* **steer** an intent: a message queued on the intent; the generic worker
  reads it at the start of its next turn.
* **kill** an intent: ``stopped`` with a named cause. Its lease token is
  cleared, so the running worker's later write-back is rejected, and the
  generic worker stops at its next turn.
* **rerun** a finished intent: a fresh copy, its hypothesis reopened (the
  operator is trusted; the planner would need new evidence).
* **deepen** a finding: an intent to push its impact further.
* **retest** a finding: an intent to reproduce it from scratch; its verdict is
  recorded on the finding.
* **pause / resume / cancel** the run.

A control that adds work to a run that is not running marks the run
``interrupted``, so the session's next "continue" resumes it (the result
says ``resume_required``). Each control is recorded as an operator hint node
for the audit trail; the planner sees those hints as trusted notes.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models.david_exploration import DavidNode
from app.services.agent.david import graph_store as gs
from app.services.agent.david import ledger
from app.services.agent.david import state as S

TEXT_MAX = 2000
STEER_KEEP = 10

# Named reasons a piece of work was stopped.
CANCEL_OPERATOR_KILL = "operator_kill"
CANCEL_OPERATOR_CANCEL = "operator_cancel"

LIVE_INTENT_STATES = (S.INTENT_OPEN, S.INTENT_RUNNING, S.INTENT_PAUSED)

logger = logging.getLogger(__name__)


@dataclass
class ControlResult:
    ok: bool
    message: str
    resume_required: bool = False
    node_id: str = ""

    def to_dict(self, run_status: str = "") -> Dict[str, Any]:
        return {"ok": self.ok, "message": self.message, "resume_required": self.resume_required,
                "node_id": self.node_id, "run_status": run_status}


def _clean(text: Any) -> str:
    return str(text or "").strip()[:TEXT_MAX]


def _audit(db: Session, run_id: str, action: str, target_id: str, text: str = "") -> None:
    gs.add_node(
        db, run_id, kind=S.KIND_HINT, state="active", origin="operator",
        payload={"text": f"operator {action}" + (f": {text}" if text else ""),
                 "action": action, "target_id": target_id, "operator_text": text},
    )


def _node(db: Session, run_id: str, node_id: str, kind: str) -> Optional[DavidNode]:
    node = gs.get_node(db, run_id, node_id)
    return node if node is not None and node.kind == kind else None


def _wake(db: Session, run_id: str, why: str) -> bool:
    """Make a stopped run resumable for new work. Returns True if it must be resumed."""
    run = gs.get_run(db, run_id)
    if run is None or run.status == "running":
        return False
    if run.status in ("stopped", "error"):
        return False
    run.status = "interrupted"
    run.reason = why[:300]
    run.ended_at = None
    db.commit()
    return True


def _set_intent(db: Session, node: DavidNode, **values: Any) -> None:
    for k, v in values.items():
        setattr(node, k, v)
    node.updated_at = gs.utcnow()
    db.commit()


# --- intents ------------------------------------------------------------------


def answer_intent(db: Session, run_id: str, intent_id: str, answer: str) -> ControlResult:
    node = _node(db, run_id, intent_id, S.KIND_INTENT)
    text = _clean(answer)
    if node is None:
        return ControlResult(False, f"no intent {intent_id!r} in this run")
    if node.state != S.INTENT_PAUSED:
        return ControlResult(False, f"intent is {node.state}, not waiting for an answer")
    if not text:
        return ControlResult(False, "the answer is empty")
    payload = dict(node.payload or {})
    payload["operator_answer"] = text
    # Resume now (the engine gives it an extra slot), not after other work.
    from app.services.agent.david.engine import ANSWERED_RESUME_FLAG

    payload[ANSWERED_RESUME_FLAG] = True
    _set_intent(db, node, payload=payload, state=S.INTENT_OPEN, owner="", unclaim_token="", heartbeat=None)
    _audit(db, run_id, "answered", intent_id, text)
    resume = _wake(db, run_id, "operator answered a question")
    return ControlResult(True, "answer sent; the worker resumes with it now", resume, intent_id)


def steer_intent(db: Session, run_id: str, intent_id: str, message: str) -> ControlResult:
    node = _node(db, run_id, intent_id, S.KIND_INTENT)
    text = _clean(message)
    if node is None:
        return ControlResult(False, f"no intent {intent_id!r} in this run")
    if node.state not in LIVE_INTENT_STATES:
        return ControlResult(False, f"intent is {node.state}; rerun it to give new direction")
    if not text:
        return ControlResult(False, "the steering message is empty")
    payload = dict(node.payload or {})
    queued: List[str] = [str(m) for m in payload.get("steer") or []]
    payload["steer"] = (queued + [text])[-STEER_KEEP:]
    _set_intent(db, node, payload=payload)
    _audit(db, run_id, "steered", intent_id, text)
    return ControlResult(True, "steering queued for the worker's next turn", False, intent_id)


def kill_intent(db: Session, run_id: str, intent_id: str, reason: str = "") -> ControlResult:
    node = _node(db, run_id, intent_id, S.KIND_INTENT)
    if node is None:
        return ControlResult(False, f"no intent {intent_id!r} in this run")
    if node.state not in LIVE_INTENT_STATES:
        return ControlResult(False, f"intent is already {node.state}")
    why = _clean(reason) or "killed by the operator"
    payload = dict(node.payload or {})
    payload["cancel_cause"] = CANCEL_OPERATOR_KILL
    _set_intent(db, node, state=S.INTENT_STOPPED, unclaim_token="", heartbeat=None,
                blocked_reason=why[:300], payload=payload)
    _audit(db, run_id, "killed", intent_id, why)
    return ControlResult(True, "intent stopped", False, intent_id)


def _clone_intent(
    db: Session, run_id: str, source: Dict[str, Any], *, summary: str, origin: str,
    parent_goal: str, parent_ids: List[str], hypothesis: str, priority: int,
    extra: Optional[Dict[str, Any]] = None,
) -> DavidNode:
    hyp, _ = ledger.open_hypothesis(db, run_id, hypothesis or summary,
                                    vuln_class=str(source.get("vuln_class") or ""))
    if hyp is None:  # a settled hypothesis: the operator may reopen it
        variant = ledger.find_variant(db, run_id, hypothesis or summary)
        if variant is not None:
            gs.update_node_state(db, run_id, variant.id, S.HYP_OPEN, payload_updates={
                "reopen_reason": f"operator {origin}", "close_reason": "", "closed_at": "",
                "reopened": int((variant.payload or {}).get("reopened") or 0) + 1,
            })
            hyp = variant
    payload = S.IntentPayload(
        summary=summary[:900], specialist=str(source.get("specialist") or ""),
        hypothesis=hypothesis[:500], goal_id=parent_goal, parent_ids=parent_ids,
        hypothesis_id=hyp.id if hyp is not None else "",
        vuln_class=str(source.get("vuln_class") or ""),
        consumes=list(source.get("consumes") or []), gains=list(source.get("gains") or []),
    ).to_dict()
    payload.update(extra or {})
    node = gs.add_node(
        db, run_id, kind=S.KIND_INTENT, state=S.INTENT_OPEN, payload=payload,
        priority=priority, origin=origin, vuln_class=payload["vuln_class"],
        parents=[parent_goal] if parent_goal else None, parent_edge=S.EDGE_SPAWNS,
    )
    if hyp is not None:
        gs.add_edge(db, run_id, node.id, hyp.id, S.EDGE_TESTS)
    for pid in parent_ids:
        gs.add_edge(db, run_id, node.id, pid, S.EDGE_DERIVED_FROM)
    return node


def _any_goal(db: Session, run_id: str) -> str:
    goals = gs.nodes_by_kind(db, run_id, S.KIND_GOAL)
    open_goals = [g for g in goals if g.state == S.GOAL_OPEN]
    pick = open_goals or goals
    return pick[0].id if pick else ""


def rerun_intent(db: Session, run_id: str, intent_id: str) -> ControlResult:
    node = _node(db, run_id, intent_id, S.KIND_INTENT)
    if node is None:
        return ControlResult(False, f"no intent {intent_id!r} in this run")
    if node.state not in S.INTENT_TERMINAL:
        return ControlResult(False, f"intent is {node.state}; only finished work can be rerun")
    src: Dict[str, Any] = dict(node.payload or {})
    goal = str(src.get("goal_id") or "") or _any_goal(db, run_id)
    new = _clone_intent(
        db, run_id, src, summary=str(src.get("summary") or ""), origin="operator_rerun",
        parent_goal=goal, parent_ids=[str(p) for p in src.get("parent_ids") or []],
        hypothesis=str(src.get("hypothesis") or src.get("summary") or ""), priority=max(node.priority, 8),
        extra={"rerun_of": node.id},
    )
    _audit(db, run_id, "reran", intent_id)
    resume = _wake(db, run_id, "operator reran an intent")
    return ControlResult(True, f"queued a rerun as {new.id}", resume, new.id)


def pause_intent(db: Session, run_id: str, intent_id: str, reason: str = "") -> ControlResult:
    """Hold one intent: an open one is not claimed, a running one stops after
    its current turn (its transcript is kept, so resume continues it)."""
    node = _node(db, run_id, intent_id, S.KIND_INTENT)
    if node is None:
        return ControlResult(False, f"no intent {intent_id!r} in this run")
    if node.state not in (S.INTENT_OPEN, S.INTENT_RUNNING):
        return ControlResult(False, f"intent is {node.state}; only open or running work can be paused")
    payload = dict(node.payload or {})
    payload["paused_by"] = "operator"
    payload["question"] = ""
    _set_intent(db, node, payload=payload, state=S.INTENT_PAUSED, unclaim_token="", heartbeat=None)
    _audit(db, run_id, "paused", intent_id, _clean(reason))
    return ControlResult(True, "intent paused; resume it to continue", False, intent_id)


def resume_intent(db: Session, run_id: str, intent_id: str) -> ControlResult:
    node = _node(db, run_id, intent_id, S.KIND_INTENT)
    if node is None:
        return ControlResult(False, f"no intent {intent_id!r} in this run")
    payload = dict(node.payload or {})
    if node.state != S.INTENT_PAUSED or payload.get("paused_by") != "operator":
        return ControlResult(False, "intent is not paused by the operator (answer a question instead)")
    payload["paused_by"] = ""
    _set_intent(db, node, payload=payload, state=S.INTENT_OPEN, owner="", unclaim_token="", heartbeat=None)
    _audit(db, run_id, "resumed", intent_id)
    resume = _wake(db, run_id, "operator resumed an intent")
    return ControlResult(True, "intent resumed", resume, intent_id)


RERUN_BLOCKED_MAX = 10


def rerun_blocked(db: Session, run_id: str) -> ControlResult:
    """Queue a fresh copy of every blocked intent not already rerun (ARTEX rerunBlocked)."""
    rerun_of = {str((n.payload or {}).get("rerun_of") or "") for n in gs.nodes_by_kind(db, run_id, S.KIND_INTENT)}
    blocked = [n for n in gs.nodes_by_kind(db, run_id, S.KIND_INTENT, [S.INTENT_BLOCKED]) if n.id not in rerun_of]
    if not blocked:
        return ControlResult(False, "no blocked intents to rerun")
    made: List[str] = []
    for n in blocked[:RERUN_BLOCKED_MAX]:
        res = rerun_intent(db, run_id, n.id)
        if res.ok and res.node_id:
            made.append(res.node_id)
    resume = _wake(db, run_id, "operator reran blocked intents")
    more = len(blocked) - len(made)
    return ControlResult(True, f"queued {len(made)} rerun(s)" + (f"; {more} more left" if more > 0 else ""),
                         resume, ",".join(made))


# --- goals, constraints and hints mid-run (ARTEX set_goals / constraints / add_hint) ---

CONSTRAINTS_KEEP = 20


def _urls_in(text: str) -> List[str]:
    import re

    return re.findall(r"https?://[^\s\"'<>]+", text or "")


def add_goal(db: Session, run_id: str, statement: str, vuln_class: str = "") -> ControlResult:
    """A new goal for the running run, on its existing scope (retarget to move)."""
    from app.services.agent.david import coverage
    from app.services.agent.david.lessons import scope_host
    from app.services.agent.david.vocab import normalize_class

    text = _clean(statement)[:1000]
    if len(text) < 10:
        return ControlResult(False, "state the goal in a sentence: what to prove, and where")
    hosts = coverage.scope_hosts(db, run_id)
    outside = [u for u in _urls_in(text) if scope_host(u) not in hosts]
    if outside:
        return ControlResult(False, f"{outside[0]} is outside this run's scope; retarget the run to test it")
    cls = normalize_class(vuln_class) or _clean(vuln_class)[:40]
    goal = gs.add_node(db, run_id, kind=S.KIND_GOAL, origin="operator", priority=7, vuln_class=cls,
                       payload={"statement": text, "vuln_class": cls, "added_by": "operator"})
    if cls and coverage.mode(db, run_id) != "off":
        classes = list(gs.run_context(db, run_id).get("coverage_classes") or [])
        if cls not in classes:
            gs.save_run_context(db, run_id, coverage_classes=classes + [cls])
            coverage.seed(db, run_id, gs.run_context(db, run_id).get("scope_targets") or [], [cls])
    _audit(db, run_id, "added a goal", goal.id, text)
    resume = _wake(db, run_id, "operator added a goal")
    return ControlResult(True, f"goal {goal.id} added", resume, goal.id)


def update_goal(db: Session, run_id: str, goal_id: str, action: str, text: str = "") -> ControlResult:
    """abandon (with a reason), reopen, or reword an open goal."""
    node = _node(db, run_id, goal_id, S.KIND_GOAL)
    if node is None:
        return ControlResult(False, f"no goal {goal_id!r} in this run")
    reason = _clean(text)
    payload = dict(node.payload or {})
    if action == "abandon":
        if node.state != S.GOAL_OPEN:
            return ControlResult(False, f"goal is {node.state}, not open")
        if not reason:
            return ControlResult(False, "give a reason for abandoning the goal")
        payload["abandon_reason"] = reason[:300]
        _set_intent(db, node, state=S.GOAL_ABANDONED, payload=payload)
        _audit(db, run_id, "abandoned a goal", goal_id, reason)
        return ControlResult(True, "goal abandoned", False, goal_id)
    if action == "reopen":
        if node.state != S.GOAL_ABANDONED:
            return ControlResult(False, f"goal is {node.state}; only an abandoned goal can be reopened")
        _set_intent(db, node, state=S.GOAL_OPEN, payload=payload)
        _audit(db, run_id, "reopened a goal", goal_id, reason)
        return ControlResult(True, "goal reopened", _wake(db, run_id, "operator reopened a goal"), goal_id)
    if action == "edit":
        if node.state != S.GOAL_OPEN:
            return ControlResult(False, "only an open goal can be reworded")
        if len(reason) < 10:
            return ControlResult(False, "give the new wording")
        from app.services.agent.david import coverage
        from app.services.agent.david.lessons import scope_host

        hosts = coverage.scope_hosts(db, run_id)
        if any(scope_host(u) not in hosts for u in _urls_in(reason)):
            return ControlResult(False, "the new wording names a target outside this run's scope")
        payload.setdefault("original_statement", payload.get("statement", ""))
        payload["statement"] = reason[:1000]
        _set_intent(db, node, payload=payload)
        _audit(db, run_id, "reworded a goal", goal_id, reason)
        return ControlResult(True, "goal reworded", False, goal_id)
    return ControlResult(False, f"unknown goal action {action!r}")


def add_constraint(db: Session, run_id: str, text: str) -> ControlResult:
    """A rule the planner and every worker follow from their next round or turn."""
    rule = _clean(text)[:500]
    if not rule:
        return ControlResult(False, "the constraint is empty")
    rules = [str(r) for r in gs.run_context(db, run_id).get("operator_constraints") or []]
    gs.save_run_context(db, run_id, operator_constraints=(rules + [rule])[-CONSTRAINTS_KEEP:])
    _audit(db, run_id, "added a constraint", run_id, rule)
    return ControlResult(True, "constraint added; it applies from the next planner round and worker turn")


def remove_constraint(db: Session, run_id: str, index: int) -> ControlResult:
    rules = [str(r) for r in gs.run_context(db, run_id).get("operator_constraints") or []]
    if not 0 <= index < len(rules):
        return ControlResult(False, "no such constraint")
    gone = rules.pop(index)
    gs.save_run_context(db, run_id, operator_constraints=rules)
    _audit(db, run_id, "removed a constraint", run_id, gone)
    return ControlResult(True, "constraint removed")


def add_hint(db: Session, run_id: str, text: str) -> ControlResult:
    """Information for the planner (a lead, a credential location, a known endpoint)."""
    hint = _clean(text)[:1000]
    if not hint:
        return ControlResult(False, "the hint is empty")
    _audit(db, run_id, "added a hint", run_id, hint)
    resume = _wake(db, run_id, "operator added a hint")
    return ControlResult(True, "hint added for the planner", resume)


def constraints_text(db: Session, run_id: str) -> str:
    rules = [str(r) for r in gs.run_context(db, run_id).get("operator_constraints") or []]
    if not rules:
        return ""
    return ("Operator constraints added during the run (trusted; follow them):\n"
            + "\n".join(f"- {r}" for r in rules))


# --- findings -----------------------------------------------------------------


def _finding_goal(db: Session, run_id: str, finding_id: str) -> str:
    for e in gs.edges_from(db, run_id, finding_id):
        if e.type == S.EDGE_PROVES:
            return e.dst_id
    return _any_goal(db, run_id)


def deepen_finding(db: Session, run_id: str, finding_id: str, note: str = "") -> ControlResult:
    node = _node(db, run_id, finding_id, S.KIND_FINDING)
    if node is None:
        return ControlResult(False, f"no finding {finding_id!r} in this run")
    p: Dict[str, Any] = dict(node.payload or {})
    title, target = str(p.get("title") or "finding"), str(p.get("target") or "")
    direction = _clean(note)
    summary = (f"Deepen finding: {title} at {target}. Starting from its recorded exchanges, "
               f"demonstrate further impact (data reached, privilege gained, what an attacker "
               f"could chain next) without leaving scope." + (f" Operator direction: {direction}" if direction else ""))
    new = _clone_intent(
        db, run_id, p, summary=summary, origin="operator_deepen",
        parent_goal=_finding_goal(db, run_id, finding_id), parent_ids=[finding_id],
        hypothesis=f"The impact of {title} goes beyond its initial proof", priority=9,
        extra={"deepen_of": finding_id},
    )
    _audit(db, run_id, "deepened", finding_id, direction)
    resume = _wake(db, run_id, "operator asked to deepen a finding")
    return ControlResult(True, f"queued {new.id} to deepen the finding", resume, new.id)


def retest_finding(db: Session, run_id: str, finding_id: str) -> ControlResult:
    node = _node(db, run_id, finding_id, S.KIND_FINDING)
    if node is None:
        return ControlResult(False, f"no finding {finding_id!r} in this run")
    p: Dict[str, Any] = dict(node.payload or {})
    title, target = str(p.get("title") or "finding"), str(p.get("target") or "")
    summary = (f"Retest independently: {title} at {target}. Check whether it still reproduces "
               f"using fresh requests, not earlier responses. Finish proven only if it reproduces, "
               f"killed if it does not. Also send the equivalent benign request as a negative "
               f"control and cite it when you finish; a killed retest counts as fixed only "
               f"with that control showing the normal request still works.")
    new = _clone_intent(
        db, run_id, p, summary=summary, origin="operator_retest",
        parent_goal=_finding_goal(db, run_id, finding_id), parent_ids=[finding_id],
        hypothesis=f"{title} still reproduces on {target}", priority=9,
        extra={"retest_of": finding_id},
    )
    _audit(db, run_id, "retested", finding_id)
    resume = _wake(db, run_id, "operator asked to retest a finding")
    return ControlResult(True, f"queued {new.id} to retest the finding", resume, new.id)


RETEST_REPRODUCED = "reproduced"
RETEST_FIXED = "fixed"
RETEST_INCONCLUSIVE = "inconclusive"


def _mark_platform_fixed(db: Session, fp: Dict[str, Any], intent_id: str) -> str:
    """Write a fixed retest back to the platform finding: status resolved.

    Only an open or in-progress finding moves; a human disposition (accepted,
    false positive, mitigated) is never overwritten. Returns what happened.
    """
    fid = str(fp.get("finding_id") or "")
    if not fid.isdigit():
        return "no platform finding"
    try:
        from app.models.vulnerability import Vulnerability, VulnerabilityStatus

        vuln = db.query(Vulnerability).filter(Vulnerability.id == int(fid)).one_or_none()
        if vuln is None:
            return "platform finding not found"
        if vuln.status not in (VulnerabilityStatus.OPEN, VulnerabilityStatus.IN_PROGRESS, None):
            return f"left as {vuln.status.value}"
        setattr(vuln, "status", VulnerabilityStatus.RESOLVED)
        setattr(vuln, "resolved_at", gs.utcnow())
        logger.info("david: retest %s marked platform finding %s resolved", intent_id, fid)
        return "resolved"
    except Exception:
        logger.warning("david: fixed write-back failed for %s", fid, exc_info=True)
        db.rollback()
        return "write-back failed"


def sync_retests(db: Session, run_id: str) -> int:
    """Record each finished retest's verdict on the finding it retested."""
    changed = 0
    for n in gs.nodes_by_kind(db, run_id, S.KIND_INTENT, list(S.INTENT_TERMINAL)):
        p: Dict[str, Any] = dict(n.payload or {})
        fid = str(p.get("retest_of") or "")
        if not fid or p.get("retest_synced"):
            continue
        finding = _node(db, run_id, fid, S.KIND_FINDING)
        if finding is not None:
            verdict = str((p.get("outcome") or {}).get("verdict") or n.state)
            fp = dict(finding.payload or {})
            fp["retest"] = {"verdict": verdict, "intent_id": n.id, "at": gs.utcnow().isoformat(),
                            "negative_control": p.get("negative_control") or None}
            # Both conclusive verdicts need a recorded negative control:
            # reproduced (the bug is there and the benign request differs),
            # fixed (the trigger no longer works and the benign request still
            # does). Anything else is inconclusive and changes nothing.
            control = bool(p.get("negative_control"))
            if verdict == S.Verdict.PROVEN.value and control:
                fp["retest_status"] = RETEST_REPRODUCED
            elif verdict == S.Verdict.KILLED.value and control:
                fp["retest_status"] = RETEST_FIXED
            else:
                fp["retest_status"] = RETEST_INCONCLUSIVE
            if fp["retest_status"] != RETEST_INCONCLUSIVE and not fp.get("verified"):
                # A conclusive retest is an independent proof: it upgrades an
                # unverified finding, and never downgrades a verified one.
                fp["verified"] = True
                fp["proof"] = S.PROOF_BOUND_TRAFFIC
                fp["verify_reason"] = f"retest {n.id}: {fp['retest_status']}"
            if fp["retest_status"] == RETEST_FIXED:
                fp["status"] = "fixed"
                fp["platform_status"] = _mark_platform_fixed(db, fp, n.id)
            finding.payload = fp
        p["retest_synced"] = True
        n.payload = p
        db.commit()
        changed += 1
    return changed


# --- the run ------------------------------------------------------------------


def pause_run(db: Session, run_id: str) -> ControlResult:
    run = gs.get_run(db, run_id)
    if run is None or run.status != "running":
        return ControlResult(False, f"run is {run.status if run else 'missing'}, not running")
    run.status, run.reason = "paused", "paused by the operator"
    db.commit()
    _audit(db, run_id, "paused", run_id)
    return ControlResult(True, "run pauses after its running workers finish")


def resume_run(db: Session, run_id: str) -> ControlResult:
    run = gs.get_run(db, run_id)
    if run is None:
        return ControlResult(False, "run missing")
    if run.status == "running":
        return ControlResult(True, "run is already running")
    if run.status in ("stopped", "error"):
        return ControlResult(False, f"run is {run.status}; start a new goal instead")
    run.status, run.reason, run.ended_at = "interrupted", "resumed by the operator", None
    db.commit()
    _audit(db, run_id, "resumed", run_id)
    return ControlResult(True, "send \"continue\" to resume the run", True)


def cancel_run(db: Session, run_id: str) -> ControlResult:
    run = gs.get_run(db, run_id)
    if run is None:
        return ControlResult(False, "run missing")
    if run.status in ("stopped", "done", "error"):
        return ControlResult(False, f"run is already {run.status}")
    for n in gs.nodes_by_kind(db, run_id, S.KIND_INTENT, list(LIVE_INTENT_STATES)):
        p = dict(n.payload or {})
        p["cancel_cause"] = CANCEL_OPERATOR_CANCEL
        _set_intent(db, n, state=S.INTENT_STOPPED, unclaim_token="", heartbeat=None, payload=p)
    gs.set_run_status(db, run_id, "stopped", "cancelled by the operator")
    _audit(db, run_id, "cancelled", run_id)
    return ControlResult(True, "run cancelled")


# --- retarget -----------------------------------------------------------------

CANCEL_OPERATOR_RETARGET = "operator_retarget"


def retarget_run(db: Session, run_id: str, new_target: str, reason: str = "") -> ControlResult:
    """Point the run at a new target the operator named.

    The scope becomes the new target only; open goals that named the old
    host(s) are rewritten to the new one (the original is kept); live
    intents aimed at an old host are stopped; the coverage ledger is seeded
    for the new target; the run is woken so a resume plans against it.
    """
    from app.services.agent.david import activity as act
    from app.services.agent.david import coverage

    run = gs.get_run(db, run_id)
    if run is None:
        return ControlResult(False, "run missing")
    new_target = (new_target or "").strip()
    new_host = act.host_of(new_target)
    if not new_host or "://" not in new_target:
        return ControlResult(False, "give the new target as an absolute http(s) URL")
    ctx = gs.run_context(db, run_id)
    old_targets = [str(t) for t in ctx.get("scope_targets") or []]
    old_hosts = {act.host_of(t) for t in old_targets} - {"", new_host}
    rewritten = 0
    for g in gs.open_goals(db, run_id):
        p: Dict[str, Any] = dict(g.payload or {})
        statement = str(p.get("statement") or "")
        new_statement = statement
        for t in old_targets:
            if act.host_of(t) in old_hosts:
                new_statement = new_statement.replace(t.rstrip("/"), new_target.rstrip("/"))
        for h in old_hosts:
            new_statement = new_statement.replace(h, new_host)
        if new_statement != statement:
            p.setdefault("original_statement", statement)
            p["statement"] = new_statement
            g.payload = p
            rewritten += 1
    db.commit()
    stopped = 0
    for n in gs.nodes_by_kind(db, run_id, S.KIND_INTENT, list(LIVE_INTENT_STATES)):
        p = dict(n.payload or {})
        blob = " ".join([str(p.get("summary") or ""), str(p.get("target") or ""),
                         " ".join(str(t) for t in p.get("targets") or [])]).lower()
        if old_hosts and any(h in blob for h in old_hosts) and new_host not in blob:
            p["cancel_cause"] = CANCEL_OPERATOR_RETARGET
            _set_intent(db, n, state=S.INTENT_STOPPED, unclaim_token="", heartbeat=None, payload=p)
            stopped += 1
    history = list(ctx.get("retargets") or []) + [
        {"from": old_targets, "to": new_target, "reason": reason[:500], "at": gs.utcnow().isoformat()}]
    gs.save_run_context(db, run_id, scope_targets=[new_target], retargets=history[-10:])
    if coverage.mode(db, run_id) != "off":
        for c in coverage.open_cells(db, run_id):
            if c.surface.split("/", 1)[0].rsplit(":", 1)[0] in old_hosts:
                coverage.waive(db, run_id, c.surface, c.risk_class,
                               f"operator retargeted the run to {new_target}")
        coverage.seed(db, run_id, [new_target],
                      list(gs.run_context(db, run_id).get("coverage_classes") or coverage.DEFAULT_CLASSES))
    _audit(db, run_id, "retargeted", run_id, f"{new_target}" + (f" ({reason[:300]})" if reason else ""))
    resume = _wake(db, run_id, "retargeted by the operator")
    return ControlResult(True, f"retargeted to {new_target}: {rewritten} goal(s) rewritten, "
                               f"{stopped} intent(s) on the old host stopped", resume)


def add_scope(db: Session, run_id: str, url: str, reason: str = "") -> ControlResult:
    """The operator adds a host to the run's scope (any host they are authorized for)."""
    from app.services.agent.david import scope

    if gs.get_run(db, run_id) is None:
        return ControlResult(False, "run missing")
    ok, msg = scope.operator_add(db, run_id, url, _clean(reason))
    if not ok:
        return ControlResult(False, msg)
    return ControlResult(True, msg, _wake(db, run_id, "the operator added a host to scope"))


def remove_scope(db: Session, run_id: str, host: str, reason: str = "") -> ControlResult:
    """The operator takes a host added during the run back out of scope."""
    from app.services.agent.david import scope

    if gs.get_run(db, run_id) is None:
        return ControlResult(False, "run missing")
    ok, msg = scope.operator_remove(db, run_id, host, _clean(reason))
    return ControlResult(ok, msg)


def scope_view(db: Session, run_id: str) -> Dict[str, Any]:
    from app.services.agent.david import scope

    rc = gs.run_context(db, run_id)
    return {
        "targets": [str(t) for t in rc.get("scope_targets") or []],
        "added": [a for a in rc.get("scope_added") or [] if isinstance(a, dict)],
        "untested": scope.untested(db, run_id),
        "growth": scope.mode(),
        "growth_parents": scope.growth_parents(scope.scope_hosts(db, run_id)),
        "growth_max": scope.SCOPE_GROWTH_MAX,
    }


def browser_audit(db: Session, run_id: str, action: str) -> None:
    """Record that the operator took over or handed back the run browser (never what they typed)."""
    _audit(db, run_id, f"browser_{action}", run_id)
