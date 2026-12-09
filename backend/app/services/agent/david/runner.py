"""DavidRunner: the production entry point for a ``david``-mode run.

``invoke`` matches ``AgentOrchestrator.invoke``'s shape and returns an
``InvokeResponse``, so the existing ``/agent`` route, ``_save_conversation``
and the run ledger keep working unchanged. It sets up the same run context the
orchestrator does (tenant context, autonomous mode, run ledger, assessment
depth), builds its own ``ASMToolsManager`` so every tool call goes through the
one guarded chokepoint, resolves planner and worker models through
``model_router``, runs the goal intake, and then hands the exploration graph
to the engine loop.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, List, Optional

from app.core.config import settings
from app.db.database import SessionLocal
from app.services.agent.david import goals as goals_mod
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S
from app.services.agent.david.budget import Budget, RunBudget
from app.services.agent.david.engine import EngineControl, run_engine
from app.services.agent.david.worker import WorkerDeps
from app.services.agent.state import InvokeResponse

logger = logging.getLogger(__name__)

# Minimal vuln_class → fireteam specialist routing for intents that do not
# name one. Unknown classes fall back to a general recon probe.
_CLASS_SPECIALIST = {
    "authorization": "auth_logic",
    "sql_injection": "injection",
    "xss": "xss",
    "ssrf": "ssrf",
    "xxe": "api_logic",
    "command_injection": "injection",
    "path_traversal": "injection",
    "csrf": "auth_logic",
    "exposure": "recon",
    "known_cve": "recon",
    "account_enumeration": "auth_logic",
}


def _choose_specialist(payload: dict) -> str:
    vc = (payload.get("vuln_class") or "").strip()
    return _CLASS_SPECIALIST.get(vc, "recon")


async def _default_specialist_runner(*, profile, mission, targets, llm, tools_manager):
    """Run one intent as a fireteam specialist (the real, guarded path)."""
    from app.services.agent.fireteam_service import _run_specialist

    return await _run_specialist(
        profile=profile,
        mission=mission,
        targets=targets,
        llm=llm,
        tools_manager=tools_manager,
    )


async def _default_verify(tools_manager: Any) -> List[dict]:
    """Verify pending candidates and return the confirmed ones as finding dicts.

    Reuses the platform's independent verifier through the tool chokepoint.
    Best-effort: with no pending candidates, or on any error, returns nothing
    so the worker simply records no verified finding this round.
    """
    brain = getattr(tools_manager, "_engagement_brain", None) or {}
    candidates = brain.get("candidates") if isinstance(brain, dict) else None
    if not candidates or not any(
        (c or {}).get("status") == "pending" for c in candidates
    ):
        return []
    try:
        raw = await tools_manager.independent_verify()
        data = json.loads(raw)
    except Exception:
        logger.debug("david: independent_verify failed", exc_info=True)
        return []
    out: List[dict] = []
    post = (data.get("engagement_brain") or {}).get("candidates") or []
    for c in post:
        if (c or {}).get("status") != "confirmed":
            continue
        out.append(
            {
                "title": c.get("title", ""),
                "severity": c.get("severity", "medium"),
                "vuln_class": c.get("vulnerability_class", ""),
                "finding_id": c.get("finding_id", ""),
                "candidate_id": c.get("id", ""),
                "verified": True,
            }
        )
    return out


class DavidRunner:
    """Goal-driven planner/worker runner, selectable as ``david`` mode."""

    def __init__(self) -> None:
        from app.services.agent.tools import ASMToolsManager

        self.tool_manager = ASMToolsManager()

    async def invoke(
        self,
        question: str,
        user_id: str,
        organization_id: int,
        session_id: str,
        *,
        mode: str = "david",
        status_callback: Any = None,
        assessment_policy: Optional[dict] = None,
        assessment_mode: Optional[str] = None,
        **_ignored: Any,
    ) -> InvokeResponse:
        from app.services.agent.action_ledger import active_run_id, finish_run, start_run
        from app.services.agent.assessment_depth import (
            resolve_org_default_mode,
            set_assessment_depth,
        )
        from app.services.agent.run_control import (
            clear_stop,
            is_stop_requested,
            register_run,
            unregister_run,
        )
        from app.services.agent.confirmation_service import set_autonomous_mode
        from app.services.agent.tools import extract_seed_target, set_tenant_context

        clear_stop(session_id)
        this_task = asyncio.current_task()
        ledger_run_id = start_run(
            session_id=session_id,
            organization_id=organization_id,
            user_id=int(user_id),
            objective=extract_seed_target(question) or "",
            mode=mode,
            budget_seconds=max(
                int(getattr(settings, "AGENT_REQUEST_TIMEOUT_SECONDS", 3600)), 3600
            ),
        )
        run_token = active_run_id.set(ledger_run_id)
        depth_token = set_assessment_depth(
            assessment_mode or resolve_org_default_mode(organization_id)
        )
        register_run(session_id, this_task)
        set_tenant_context(int(user_id), organization_id, session_id)
        self.tool_manager.set_scoped_assessment_policy(assessment_policy or {})
        set_autonomous_mode(True)

        ledger_status, ledger_reason = "completed", ""
        try:
            return await self._run(
                question=question,
                user_id=int(user_id),
                organization_id=organization_id,
                session_id=session_id,
                stop_requested=lambda: is_stop_requested(session_id),
            )
        except Exception as exc:
            logger.exception("david run failed session=%s", session_id)
            ledger_status, ledger_reason = "error", str(exc)
            return InvokeResponse(error=f"David run failed: {exc}")
        finally:
            finish_run(ledger_run_id, ledger_status, ledger_reason)
            unregister_run(session_id, this_task)
            try:
                active_run_id.reset(run_token)
            except Exception:
                pass
            try:
                from app.services.agent.assessment_depth import current_assessment_depth

                current_assessment_depth.reset(depth_token)
            except Exception:
                pass

    async def _run(
        self,
        *,
        question: str,
        user_id: int,
        organization_id: int,
        session_id: str,
        stop_requested,
    ) -> InvokeResponse:
        from app.services.agent.model_router import LLMTask, get_llm_for_task

        db = SessionLocal()
        try:
            planner_llm = get_llm_for_task(db, organization_id, LLMTask.REASONING)
            worker_llm = get_llm_for_task(db, organization_id, LLMTask.OFFENSIVE)
        finally:
            db.close()

        # Goal intake. A vague request is rejected before any run is created.
        intake = await goals_mod.derive_goals(planner_llm, question)
        if not intake.ok:
            return InvokeResponse(
                answer=(
                    "David needs a concrete goal to start. "
                    + (intake.ambiguity_reason or "No testable goal was found.")
                    + "\n\nState what you want proven and on which asset, e.g. "
                    "\"Prove whether /api/orders on https://shop.example is "
                    "vulnerable to IDOR.\""
                ),
                task_complete=False,
            )

        crdb = SessionLocal()
        try:
            run = gs.create_run(
                crdb,
                session_id=session_id,
                organization_id=organization_id,
                user_id=user_id,
                objective=intake.target or question[:200],
            )
            run_id = run.id
        finally:
            crdb.close()
        db = SessionLocal()
        try:
            for g in intake.goals:
                gs.add_node(
                    db, run_id,
                    kind=S.KIND_GOAL,
                    payload=S.GoalPayload(statement=g.statement, vuln_class=g.vuln_class).to_dict(),
                    vuln_class=g.vuln_class,
                    origin="goals",
                    priority=6,
                )
            # Record constraints as hint nodes for the audit trail; they are
            # also rendered into every prompt.
            for c in intake.constraints:
                gs.add_node(
                    db, run_id,
                    kind=S.KIND_HINT,
                    state="active",
                    payload={"constraint_kind": c.kind, "text": c.text},
                    origin="operator" if c.origin == "operator" else "goals",
                )
        finally:
            db.close()

        constraints_block = goals_mod.constraints_prompt_block(intake.constraints)

        run_budget = RunBudget(
            run=Budget(
                tokens=int(getattr(settings, "AGENT_DAVID_RUN_TOKEN_BUDGET", 1_500_000)),
                turns=int(getattr(settings, "AGENT_DAVID_RUN_TURN_BUDGET", 120)),
            )
        )
        control = EngineControl(
            max_rounds=int(getattr(settings, "AGENT_DAVID_MAX_ROUNDS", 40)),
            max_concurrency=int(getattr(settings, "AGENT_DAVID_MAX_CONCURRENCY", 3)),
            stop_requested=stop_requested,
        )
        worker_deps = WorkerDeps(
            llm=worker_llm,
            tools_manager=self.tool_manager,
            specialist_runner=_default_specialist_runner,
            verify_candidates=_default_verify,
            choose_specialist=_choose_specialist,
        )

        result = await run_engine(
            SessionLocal,
            run_id,
            planner_llm=planner_llm,
            worker_deps=worker_deps,
            run_budget=run_budget,
            control=control,
            constraints_block=constraints_block,
            targets=[intake.target] if intake.target else [],
        )

        return self._answer(run_id, result)

    def _answer(self, run_id: str, result) -> InvokeResponse:
        db = SessionLocal()
        try:
            goals = gs.nodes_by_kind(db, run_id, S.KIND_GOAL)
            findings = gs.nodes_by_kind(db, run_id, S.KIND_FINDING, ["confirmed"])
            lines = [
                f"David run {result.status} after {result.rounds} rounds — "
                f"{result.goals_met}/{result.goals_total} goals met, "
                f"{result.findings} verified finding(s).",
                "",
            ]
            for g in goals:
                mark = {S.GOAL_MET: "✓", S.GOAL_ABANDONED: "✗"}.get(g.state, "·")
                lines.append(f"  {mark} {(g.payload or {}).get('statement', '')[:160]}")
            if findings:
                lines.append("")
                lines.append("Verified findings:")
                for f in findings:
                    fp = f.payload or {}
                    lines.append(f"  • [{fp.get('severity', '?')}] {fp.get('title', '')[:160]}")
            if result.status == "needs_attention":
                lines.append("")
                lines.append(f"Stopped for attention: {result.reason}")
            return InvokeResponse(
                answer="\n".join(lines),
                task_complete=result.status == "done",
                current_phase="exploitation",
            )
        finally:
            db.close()


_david_runner: Optional[DavidRunner] = None


def get_david_runner() -> DavidRunner:
    global _david_runner
    if _david_runner is None:
        _david_runner = DavidRunner()
    return _david_runner
