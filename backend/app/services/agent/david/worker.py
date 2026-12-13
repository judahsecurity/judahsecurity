"""David worker: run one leased intent, write results back into the graph.

A worker claims a single intent (the engine does the claiming), runs it as a
fireteam specialist through the shared ``ASMToolsManager`` — so every Prowl
guard, the scope gate, the egress governor and the finding pipeline apply
unchanged — then writes back what it learned as graph nodes and closes the
intent. It never creates new directions; only the planner does.

Write-back rules that keep proofs honest:

* facts drawn from a worker's narrative are recorded as *inferred* context for
  the planner, never as goal-proving observations;
* a finding becomes a graph ``finding`` node marked ``verified`` only when the
  independent verifier confirmed it with bound proof — the same bar the
  platform uses before publishing.
"""

from __future__ import annotations

import logging

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional, assert_never

from sqlalchemy.orm import Session

from app.services.agent.david import graph_store as gs
from app.services.agent.david import roster
from app.services.agent.david import state as S
from app.services.agent.david.budget import Budget

# A specialist runner: (profile, mission, targets, llm, tools_manager) -> report.
SpecialistRunner = Callable[..., Awaitable[Any]]
# David's generic worker: (db, run_id, intent, budget, targets, constraints_block) -> WorkerReport.
GenericRunner = Callable[..., Awaitable[S.WorkerReport]]
# A verifier: (tools_manager) -> list of confirmed finding dicts.
Verifier = Callable[..., Awaitable[List[Dict[str, Any]]]]

logger = logging.getLogger(__name__)


@dataclass
class WorkerDeps:
    llm: Any
    tools_manager: Any
    specialist_runner: SpecialistRunner
    verify_candidates: Verifier
    # Validates the planner's specialist pick, else picks one by vuln class.
    choose_specialist: Callable[[Dict[str, Any]], str] = roster.choose_specialist
    # David's own worker (core). When set it runs intents instead of the
    # specialist runner: (db, run_id, intent, budget, targets, constraints).
    generic_runner: Optional[GenericRunner] = None


@dataclass
class IntentOutcome:
    intent_id: str
    state: str
    facts_written: int = 0
    findings_written: int = 0
    summary: str = ""
    blocked_reason: str = ""
    graph_changed: bool = False
    paused_question: str = ""
    spent_tokens: int = 0
    spent_turns: int = 0


def _specialist_profile(name: str):
    """Resolve a named fireteam specialist, falling back to a generic probe."""
    from app.services.agent.fireteam_service import SpecialistProfile, get_specialist

    prof = get_specialist(name)
    if prof is not None:
        return prof
    return SpecialistProfile(
        name=name or "recon",
        role="probe one hypothesis and report with evidence",
        allowed_tools=["scoped_http_get"],
        max_iterations=6,
        llm_task="offensive",
    )


def _report_verdict_to_state(report: Any) -> str:
    """How an intent ended, as the planner should read it.

    ``done`` means the hypothesis got an answer (proven or killed). An
    inconclusive or retry verdict is ``exhausted``: the planner must not read
    it as success and should try something different, not the same thing.
    """
    stop = getattr(report, "stop_reason", "") or ""
    if stop == S.StopReason.BLOCKED or getattr(report, "error", None):
        return S.INTENT_BLOCKED
    if stop == S.StopReason.OPERATOR and getattr(report, "question", ""):
        return S.INTENT_PAUSED
    verdict = S.Verdict.parse(getattr(report, "verdict", ""))
    match verdict:
        case S.Verdict.BLOCKED:
            return S.INTENT_BLOCKED
        case S.Verdict.PROVEN | S.Verdict.KILLED:
            return S.INTENT_DONE
        case S.Verdict.RETRY | S.Verdict.INCONCLUSIVE:
            return S.INTENT_EXHAUSTED
        case _:
            assert_never(verdict)


def _record_finding(db: Session, run_id: str, intent_id: str, f: dict) -> bool:
    """Write (or upgrade) the finding node for one published candidate.

    The same candidate is reported by every later verify pass, so nodes are
    keyed by candidate id: a repeat only upgrades an unpublished node once a
    platform finding exists. A published finding is anchored to its asset.
    Returns True when the graph changed.
    """
    candidate_id = str(f.get("candidate_id", ""))
    finding_id = str(f.get("finding_id", ""))
    verified = bool(f.get("verified")) and bool(finding_id)
    payload = S.FindingPayload(
        title=str(f.get("title", ""))[:300],
        severity=str(f.get("severity", "medium")),
        vuln_class=str(f.get("vuln_class", "")),
        finding_id=finding_id,
        candidate_id=candidate_id,
        target=str(f.get("target", ""))[:500],
        verified=verified,
        proof=S.PROOF_PLATFORM if verified else "",
        verify_reason="independently verified and published" if verified else "",
    ).to_dict()

    existing = gs.finding_node_for_candidate(db, run_id, candidate_id) if candidate_id else None
    if existing is not None:
        # Upgrade once: a node that already carries a platform finding is
        # final. A core-verified node (bound traffic, no finding id yet) keeps
        # its citations and gains the platform proof.
        if (existing.payload or {}).get("finding_id") or not verified:
            return False
        merged = dict(existing.payload or {})
        merged.update({k: payload[k] for k in ("finding_id", "verified", "proof", "verify_reason", "severity")})
        existing.payload = merged
        db.commit()
        node = existing
    else:
        node = gs.add_node(
            db, run_id,
            kind=S.KIND_FINDING,
            state="confirmed",
            payload=payload,
            origin="worker",
            vuln_class=payload["vuln_class"],
            priority=8,
            parents=[intent_id],
            parent_edge=S.EDGE_YIELDS,
        )
    if verified:
        # Anchoring is bookkeeping: a failed lookup must not fail the intent
        # whose finding is already recorded.
        try:
            asset_id = gs.asset_id_for_finding(db, run_id, finding_id)
            if asset_id is not None:
                gs.anchor_node(db, run_id, node.id, asset_id)
        except Exception:
            db.rollback()
            logger.warning("david: could not anchor finding %s", finding_id, exc_info=True)
    return True


async def run_intent(
    db: Session,
    run_id: str,
    intent: Any,
    deps: WorkerDeps,
    budget: Budget,
    *,
    targets: Optional[List[str]] = None,
    constraints_block: str = "",
) -> IntentOutcome:
    """Run one leased intent and write its results back. ``intent`` is leased."""
    token = intent.unclaim_token
    payload = dict(intent.payload or {})
    # choose_specialist validates the planner's pick against the roster.
    specialist = deps.choose_specialist(payload)
    mission_parts = [payload.get("summary", "")]
    if payload.get("hypothesis"):
        mission_parts.append(f"Hypothesis: {payload['hypothesis']}")
    if constraints_block:
        mission_parts.append(constraints_block)
    mission = "\n\n".join(p for p in mission_parts if p)

    profile = _specialist_profile(specialist)
    outcome = IntentOutcome(intent_id=intent.id, state=S.INTENT_DONE)

    try:
        if deps.generic_runner is not None:
            specialist = "david"
            report: Any = await deps.generic_runner(
                db, run_id, intent, budget, list(targets or []), constraints_block,
            )
        else:
            report = await deps.specialist_runner(
                profile=profile,
                mission=mission,
                targets=list(targets or []),
                llm=deps.llm,
                tools_manager=deps.tools_manager,
            )
    except Exception as exc:  # a crashed worker must free its lease, not hang
        gs.finish_intent(
            db, run_id, intent.id, token, state=S.INTENT_BLOCKED,
            blocked_reason=f"worker raised {type(exc).__name__}: {exc}"[:300],
        )
        outcome.state = S.INTENT_BLOCKED
        outcome.blocked_reason = str(exc)[:300]
        return outcome

    # Account spend for the nested budget (best-effort from the report).
    tu = getattr(report, "token_usage", None) or {}
    outcome.spent_tokens = int(tu.get("total_tokens") or 0)
    generic = deps.generic_runner is not None
    if generic:
        # The generic worker spends its own budget turn by turn.
        outcome.spent_turns = int(getattr(report, "turns", 0) or 0)
        outcome.facts_written = int(getattr(report, "facts_written", 0) or 0)
        outcome.findings_written = int(getattr(report, "findings_written", 0) or 0)
        outcome.graph_changed = bool(outcome.facts_written or outcome.findings_written)
        outcome.paused_question = str(getattr(report, "question", "") or "")
    else:
        outcome.spent_turns = len(getattr(report, "tool_calls", []) or []) or 1
        budget.spend(tokens=outcome.spent_tokens, turns=outcome.spent_turns)

    outcome.summary = (getattr(report, "summary", "") or "")[:2000]

    # Record narrative key findings as *inferred* facts: planner context only,
    # never enough to prove a goal (see goal_gate.fact_proves). The generic
    # worker writes its own facts and findings with citations.
    for kf in ([] if generic else (getattr(report, "key_findings", []) or [])[:20]):
        gs.add_node(
            db, run_id,
            kind=S.KIND_FACT,
            state="confirmed",
            payload=S.FactPayload(
                summary=str(kf)[:500],
                source=S.SOURCE_TOOL_OUTPUT,
                confidence=S.CONFIDENCE_INFERRED,
                provenance=S.PROVENANCE_UNVERIFIED,
            ).to_dict(),
            origin="worker",
            parents=[intent.id],
            parent_edge=S.EDGE_YIELDS,
        )
        outcome.facts_written += 1
        outcome.graph_changed = True

    # Verify any candidates this run produced and surface confirmed ones as
    # finding nodes. This reuses the platform's independent verifier.
    try:
        confirmed = await deps.verify_candidates(deps.tools_manager)
    except Exception:
        confirmed = []
    for f in confirmed or []:
        if _record_finding(db, run_id, intent.id, f):
            outcome.findings_written += 1
            outcome.graph_changed = True

    if getattr(report, "key_findings", None) or confirmed:
        outcome.graph_changed = True

    final_state = _report_verdict_to_state(report)
    gs.finish_intent(
        db, run_id, intent.id, token,
        state=final_state,
        blocked_reason=(getattr(report, "rewrite_hint", "") or getattr(report, "error", "") or "")[:300]
        if final_state == S.INTENT_BLOCKED else "",
        outcome={
            "specialist": specialist,
            "verdict": str(getattr(report, "verdict", "") or ""),
            "summary": outcome.summary[:400],
            "findings": outcome.findings_written,
            "hint": str(getattr(report, "rewrite_hint", "") or "")[:200],
        },
    )
    outcome.state = final_state
    return outcome
