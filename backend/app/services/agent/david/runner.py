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
import re
import logging
from typing import Any, Callable, List, Optional

from app.core.config import settings
from app.db.database import SessionLocal
from app.services.agent.david import agent_worker
from app.services.agent.david import goals as goals_mod
from app.services.agent.david import hostlock
from app.services.agent.david import coverage
from app.services.agent.david import credentials
from app.services.agent.david import fingerprint
from app.services.agent.david import ledger
from app.services.agent.david import lessons
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S
from app.services.agent.david.budget import Budget, RunBudget
from app.services.agent.david.engine import EngineControl, EngineResult, run_engine
from app.services.agent.david.planner import meets_proof_bar
from app.services.agent.david.progress import Progress
from app.services.agent.david.worker import WorkerDeps
from app.services.agent.state import InvokeResponse

logger = logging.getLogger(__name__)

from app.services.agent.david.roster import choose_specialist as _choose_specialist
from app.services.agent.david.judah import (  # Judah layer; re-exported for callers
    JudahLayer as JudahLayer,
    _default_specialist_runner as _default_specialist_runner,
    _specialist_runner as _specialist_runner,
    dispatch_report as dispatch_report,
    dispatch_specialist_runner as dispatch_specialist_runner,
    make_verify_and_publish as make_verify_and_publish,
    no_publish as no_publish,
    submit_generic_candidate as submit_generic_candidate,
)
from app.services.agent.david.usage import UsageMeter


_RESUME = re.compile(r"^\s*(?:please\s+)?(?:continue|resume)\b[\s\w.,!]{0,40}$", re.I)


def is_resume_request(question: str) -> bool:
    """A short "continue" / "resume" message, not a new goal that starts so."""
    return bool(_RESUME.match(question or ""))


def _host(value: str) -> str:
    from urllib.parse import urlparse

    v = (value or "").strip()
    if not v:
        return ""
    if "://" not in v:
        v = "https://" + v
    return (urlparse(v).hostname or "").lower()


def _origin(value: str) -> str:
    from urllib.parse import urlparse

    v = (value or "").strip()
    if not v:
        return ""
    if "://" not in v:
        v = "https://" + v
    p = urlparse(v)
    return f"{p.scheme}://{p.netloc}/" if p.netloc else ""


def operator_scope_targets(question: str, intake: Any) -> List[str]:
    """The hosts David may touch: only ones the operator actually named.

    The intake target always counts. A host found in a derived goal statement
    counts only if it also appears in the operator's own text, so an LLM goal
    can never widen scope to a host nobody asked about.
    """
    from app.services.agent.tools import extract_seed_target

    out: List[str] = []
    seen: set = set()
    q = (question or "").lower()
    candidates = [getattr(intake, "target", "") or ""]
    for g in getattr(intake, "goals", []) or []:
        candidates.append(extract_seed_target(getattr(g, "statement", "") or ""))
    for i, t in enumerate(candidates):
        h = _host(t)
        if not h or h in seen:
            continue
        if i > 0 and h not in q:
            continue
        seen.add(h)
        out.append(t)
    return out


def seed_scope(tool_manager: Any, targets: List[str]) -> set:
    """Register the run's targets so scoped tools may reach them.

    Without this, ``assessment_scope.allowed_hosts`` is empty and every
    worker request fails closed with "No assessment network scope".
    """
    from app.services.agent.assessment_scope import register_scope
    from app.services.agent.tools import set_seed_target

    if not targets:
        return set()
    set_seed_target(targets[0])
    tool_manager._fallback_target = targets[0]
    return register_scope(tool_manager, *targets)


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
        price_limit_usd: Optional[float] = None,
        **_ignored: Any,
    ) -> InvokeResponse:
        from app.services.agent.action_ledger import active_run_id, finish_run, start_run
        from app.services.agent.assessment_depth import (
            resolve_org_default_mode,
            set_assessment_depth,
        )
        from app.services.agent.run_control import (
            clear_stop,
            get_price_limit,
            is_stop_requested,
            register_run,
            set_price_limit,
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
        # Same opt-ins as the orchestrator: OOB callbacks (blind CMDi / SSRF /
        # SQLi via interactsh) and credential testing stay off unless the
        # operator's text or policy grants them for this run.
        from app.services.agent.run_permissions import (
            credential_testing_allowed,
            oob_callbacks_allowed,
        )

        self.tool_manager._credential_testing_allowed = credential_testing_allowed(
            question, assessment_policy,
        )
        self.tool_manager._oob_callbacks_allowed = oob_callbacks_allowed(
            question, assessment_policy,
        )
        set_autonomous_mode(True)
        if price_limit_usd is not None:
            set_price_limit(session_id, float(price_limit_usd))
        limit = get_price_limit(session_id)

        ledger_status, ledger_reason = "completed", ""
        from app.services.agent import egress_guard

        # Connect-time DNS checks and per-redirect-hop scope checks for this run.
        guard_token = egress_guard.activate(self.tool_manager)
        try:
            return await self._run(
                question=question,
                user_id=int(user_id),
                organization_id=organization_id,
                session_id=session_id,
                stop_requested=lambda: is_stop_requested(session_id),
                price_limit_usd=limit,
                status_callback=status_callback,
            )
        except Exception as exc:
            logger.exception("david run failed session=%s", session_id)
            ledger_status, ledger_reason = "error", str(exc)
            return InvokeResponse(error=f"David run failed: {exc}")
        finally:
            if ledger_status == "completed":
                ledger_status, ledger_reason = _ledger_outcome(session_id, organization_id)
            finish_run(ledger_run_id, ledger_status, ledger_reason)
            unregister_run(session_id, this_task)
            try:
                egress_guard.deactivate(guard_token)
            except Exception:
                pass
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
        stop_requested: Callable[[], bool],
        price_limit_usd: Optional[float] = None,
        status_callback: Any = None,
    ) -> InvokeResponse:
        from app.services.agent.david.usage import UsageMeter, reset_current, set_current

        from app.services.agent.david import approvals
        from app.services.agent.orchestrator import _status_callback_var  # type: ignore[attr-defined]

        meter = UsageMeter(price_limit_usd=price_limit_usd)
        # Per invoke, never on self: the runner is shared by every session.
        progress = Progress(status_callback)
        token = set_current(meter)
        # Approval-gated tool calls announce themselves on this callback: it
        # reaches the agent page's approve/deny dialog and the run's audit log.
        cb_token = _status_callback_var.set(approvals.make_callback(status_callback, SessionLocal))
        try:
            response = await self._run_metered(
                question=question, user_id=user_id, organization_id=organization_id,
                session_id=session_id, stop_requested=stop_requested, meter=meter,
                progress=progress,
            )
        finally:
            _status_callback_var.reset(cb_token)
            reset_current(token)
        meter.drain(self.tool_manager)
        response.token_usage = meter.token_usage
        response.cost_usd = meter.cost_usd
        return response

    async def _run_metered(
        self,
        *,
        question: str,
        user_id: int,
        organization_id: int,
        session_id: str,
        stop_requested: Callable[[], bool],
        meter: Optional[UsageMeter],
        progress: Optional[Progress] = None,
    ) -> InvokeResponse:
        from app.services.agent.model_router import LLMTask, get_llm_for_task

        db = SessionLocal()
        try:
            planner_llm = get_llm_for_task(db, organization_id, LLMTask.REASONING)
            worker_llm = get_llm_for_task(db, organization_id, LLMTask.OFFENSIVE)
        finally:
            db.close()

        # "continue" / "resume" picks up this session's interrupted run.
        if is_resume_request(question):
            return await self._resume(
                session_id=session_id, organization_id=organization_id,
                planner_llm=planner_llm, worker_llm=worker_llm,
                stop_requested=stop_requested, meter=meter, progress=progress,
            )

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

        # Scope: only operator-named hosts. Must run before any worker call.
        scope_targets = operator_scope_targets(question, intake)
        db = SessionLocal()
        try:
            gs.save_run_context(
                db, run_id,
                scope_targets=scope_targets,
                constraints_block=constraints_block,
            )
        finally:
            db.close()

        return await self._drive(
            run_id,
            scope_targets=scope_targets,
            constraints_block=constraints_block,
            planner_llm=planner_llm,
            worker_llm=worker_llm,
            stop_requested=stop_requested,
            meter=meter,
            progress=progress,
        )

    async def _resume(
        self, *, session_id: str, organization_id: int, planner_llm: Any, worker_llm: Any,
        stop_requested: Callable[[], bool], meter: Optional[UsageMeter],
        progress: Optional[Progress] = None,
    ) -> InvokeResponse:
        """Continue an interrupted run from its graph: same goals, scope, spend."""
        db = SessionLocal()
        try:
            run = gs.resumable_run_for_session(db, session_id, organization_id)
            if run is None:
                return InvokeResponse(
                    answer=(
                        "There is no interrupted David run in this session to resume. "
                        "State a goal to start one."
                    ),
                    task_complete=False,
                )
            run_id = run.id
            ctx = gs.run_context(db, run_id)
            released = gs.release_orphaned_intents(db, run_id)
            gs.set_run_status(db, run_id, "running", "resumed")
        finally:
            db.close()
        logger.info("david: resuming run %s (%d intents released)", run_id, released)
        return await self._drive(
            run_id,
            scope_targets=list(ctx.get("scope_targets") or []),
            constraints_block=str(ctx.get("constraints_block") or ""),
            planner_llm=planner_llm,
            worker_llm=worker_llm,
            stop_requested=stop_requested,
            meter=meter,
            already_spent=(int(ctx.get("spent_tokens") or 0), int(ctx.get("spent_turns") or 0)),
            progress=progress,
        )

    def _mapper(self, run_id: str, scope_targets: List[str], layer: "JudahLayer"):
        if not scope_targets or not layer.map_surface:
            return None
        from app.services.agent.david.mapping import SurfaceMapper

        db = SessionLocal()
        try:
            run = gs.get_run(db, run_id)
            objective = run.objective if run else ""
        finally:
            db.close()
        return SurfaceMapper(
            self.tool_manager,
            # Crawl from the host's origin: links into a named path (with
            # their parameters) are found from the pages that point at it.
            target=_origin(scope_targets[0]) or scope_targets[0],
            objective=objective,
            max_steps_per_run=int(getattr(settings, "AGENT_DAVID_MAP_MAX_STEPS", 30)),
        )

    async def _drive(
        self,
        run_id: str,
        *,
        scope_targets: List[str],
        constraints_block: str,
        planner_llm: Any,
        worker_llm: Any,
        stop_requested: Callable[[], bool],
        meter: Optional[UsageMeter],
        already_spent: tuple = (0, 0),
        progress: Optional[Progress] = None,
    ) -> InvokeResponse:
        seed_scope(self.tool_manager, scope_targets)
        layer = JudahLayer.from_settings()
        hostlock.MutationGuard.install(self.tool_manager, SessionLocal, run_id)
        pdb = SessionLocal()
        try:
            # What counts as a verified finding for goal proof: a platform
            # finding when publishing is on, the core's bound traffic otherwise.
            gs.save_run_context(
                pdb, run_id,
                proof_bar=S.PROOF_PLATFORM if layer.publish else S.PROOF_BOUND_TRAFFIC,
            )
            # Cross-run lessons: recorded in shadow mode, shown in inject
            # mode. The block is appended here (code-owned, not saved into
            # the run's constraints), so changing the mode affects resumes.
            try:
                coverage.start(
                    pdb, run_id,
                    _choice(getattr(settings, "AGENT_DAVID_COVERAGE", "track"), coverage.COVERAGE_MODES, "track"),
                    scope_targets,
                )
            except Exception:
                logger.warning("david: coverage seeding failed", exc_info=True)
                pdb.rollback()
            try:
                from app.services.agent.david import related

                related.prepare(pdb, run_id)
            except Exception:
                logger.warning("david: related-run overview failed", exc_info=True)
                pdb.rollback()
            lesson_block = ""
            try:
                lesson_block = lessons.prepare(
                    pdb, run_id,
                    _choice(getattr(settings, "AGENT_DAVID_LESSONS", "shadow"), lessons.LESSON_MODES, "shadow"),
                    scope_targets,
                )
            except Exception:
                logger.warning("david: lesson selection failed", exc_info=True)
                pdb.rollback()
        finally:
            pdb.close()
        if lesson_block:
            constraints_block = (constraints_block + "\n\n" + lesson_block).strip()

        run_budget = RunBudget(
            run=Budget(
                tokens=int(getattr(settings, "AGENT_DAVID_RUN_TOKEN_BUDGET", 1_500_000)),
                turns=int(getattr(settings, "AGENT_DAVID_RUN_TURN_BUDGET", 120)),
            )
        )
        # A resumed run continues on its remaining budget, not a fresh one.
        run_budget.run.spend(tokens=already_spent[0], turns=already_spent[1])
        if meter is not None:
            meter.baseline_tokens = already_spent[0]
        control = EngineControl(
            max_rounds=int(getattr(settings, "AGENT_DAVID_MAX_ROUNDS", 40)),
            max_concurrency=int(getattr(settings, "AGENT_DAVID_MAX_CONCURRENCY", 3)),
            stop_requested=stop_requested,
            meter=meter,
            progress=progress or Progress(),
            mapper=self._mapper(run_id, scope_targets, layer),
            time_limit_seconds=float(getattr(settings, "AGENT_DAVID_TIME_LIMIT_SECONDS", 0) or 0),
            scheduler=_choice(getattr(settings, "AGENT_DAVID_SCHEDULER", "waves"), ("waves", "events"), "waves"),
            planner_heartbeat_seconds=float(getattr(settings, "AGENT_DAVID_PLANNER_HEARTBEAT_SECONDS", 600) or 600),
            # Without Prowl's mapping, David's core seeds a fingerprint intent
            # and gates "nothing left to test" on its discovery checklist.
            seed=not layer.map_surface,
            discovery_gate=not layer.map_surface,
            capability_mode=_choice(getattr(settings, "AGENT_DAVID_CAPABILITY_MODE", "shadow"),
                                    ledger.CAPABILITY_MODES, "shadow"),
            digest_mode=_choice(getattr(settings, "AGENT_DAVID_DIGESTS", "llm"), ("llm", "deterministic"), "llm"),
        )
        worker_deps = WorkerDeps(
            llm=worker_llm,
            tools_manager=self.tool_manager,
            specialist_runner=_specialist_runner(),
            verify_candidates=make_verify_and_publish() if layer.publish else no_publish,
            choose_specialist=_choose_specialist,
            generic_runner=None if layer.uses_specialists else self._generic_runner(worker_llm, layer),
        )

        cdb = SessionLocal()
        try:
            # Identities live per run (encrypted); the tool manager is per request.
            await credentials.load_into(cdb, run_id, self.tool_manager)
        except Exception:
            logger.warning("david: loading test identities failed", exc_info=True)
        finally:
            cdb.close()
        if bool(getattr(settings, "AGENT_DAVID_FINGERPRINT", True)):
            fdb = SessionLocal()
            try:
                await fingerprint.fingerprint_targets(fdb, run_id, self.tool_manager, scope_targets)
            except Exception:
                logger.warning("david: target fingerprint failed", exc_info=True)
                fdb.rollback()
            finally:
                fdb.close()

        from app.services.agent.david import browser as run_browser

        try:
            result = await run_engine(
                SessionLocal,
                run_id,
                planner_llm=planner_llm,
                worker_deps=worker_deps,
                run_budget=run_budget,
                control=control,
                constraints_block=constraints_block,
                targets=scope_targets,
            )
        finally:
            # Closed now, or kept while a worker waits on the operator.
            try:
                await run_browser.release_run(run_id)
            except Exception:
                logger.warning("david: closing the run browser failed", exc_info=True)
        self._extract_lessons(run_id)
        self._save_outcome(run_id, result, meter)
        return self._answer(run_id, result)

    @staticmethod
    def _save_outcome(run_id: str, result: EngineResult, meter: Optional[UsageMeter]) -> None:
        from app.services.agent.david import outcome

        db = SessionLocal()
        try:
            outcome.save(db, run_id, outcome.build(db, run_id, status=result.status, reason=result.reason,
                                                   rounds=result.rounds, meter=meter))
        except Exception:
            logger.warning("david: outcome record failed", exc_info=True)
            db.rollback()
        finally:
            db.close()

    @staticmethod
    def _extract_lessons(run_id: str) -> None:
        """Idempotent: a resumed run re-extracts without double counting."""
        if _choice(getattr(settings, "AGENT_DAVID_LESSONS", "shadow"), lessons.LESSON_MODES, "shadow") == "off":
            return
        db = SessionLocal()
        try:
            lessons.extract_run(db, run_id)
        except Exception:
            logger.warning("david: lesson extraction failed", exc_info=True)
            db.rollback()
        finally:
            db.close()

    def _generic_runner(self, worker_llm: Any, layer: JudahLayer) -> Callable[..., Any]:
        """David's own worker, with the platform candidate hook when publishing."""
        config = agent_worker.GenericWorkerConfig(
            max_turns=int(getattr(settings, "AGENT_DAVID_WORKER_MAX_TURNS", 12)),
            submit_candidate=submit_generic_candidate if layer.publish else None,
        )
        tools_manager = self.tool_manager

        async def run(db: Any, run_id: str, intent: Any, budget: Budget,
                      targets: List[str], constraints_block: str) -> S.WorkerReport:
            return await agent_worker.run_generic_intent(
                db, run_id, intent, llm=worker_llm, tools_manager=tools_manager,
                budget=budget, targets=targets, constraints_block=constraints_block,
                config=config,
            )

        return run

    def _answer(self, run_id: str, result: EngineResult) -> InvokeResponse:
        db = SessionLocal()
        try:
            goals = gs.nodes_by_kind(db, run_id, S.KIND_GOAL)
            bar = str(gs.run_context(db, run_id).get("proof_bar") or "")
            confirmed = gs.nodes_by_kind(db, run_id, S.KIND_FINDING, ["confirmed"])
            findings = [f for f in confirmed if meets_proof_bar(f.payload or {}, bar)]
            pending = [f for f in confirmed if f not in findings and (f.payload or {}).get("verified")]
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
            if pending:
                lines.append("")
                lines.append("Proven against recorded traffic, not yet published (awaiting platform verification):")
                for f in pending:
                    fp = f.payload or {}
                    lines.append(f"  • [{fp.get('severity', '?')}] {fp.get('title', '')[:160]}")
            if result.status == "needs_attention":
                lines.append("")
                lines.append(f"Stopped for attention: {result.reason}")
            lines += _coverage_lines(db, run_id, result)
            return InvokeResponse(
                answer="\n".join(lines),
                task_complete=result.status == "done",
                current_phase="exploitation",
            )
        finally:
            db.close()


def _coverage_lines(db: Any, run_id: str, result: EngineResult) -> List[str]:
    """Coverage and completeness: what the run's silence is worth."""
    try:
        info = coverage.completeness(db, run_id, result.status, result.reason)
    except Exception:
        logger.warning("david: coverage summary failed", exc_info=True)
        return []
    lines: List[str] = [""]
    cov = info.get("coverage")
    if cov:
        lines.append(f"Coverage: {cov['covered']}/{cov['total']} surface x class cells examined"
                     f" ({cov['counts'].get('reported', 0)} reported, "
                     f"{cov['counts'].get('no_issue_found', 0)} no issue found, {cov['open']} open).")
    if info["complete"]:
        lines.append("Complete: the run ended on its own with nothing left uncovered.")
    else:
        lines.append("Incomplete run: the absence of a finding is not a clean result.")
        if cov and cov["open"]:
            open_cells = coverage.open_cells(db, run_id)[:10]
            lines.append("Not yet examined:")
            lines += [f"  · {c.surface} {c.risk_class}" + (" (needs follow-up)" if c.status else "")
                      for c in open_cells]
    return lines


_LEDGER_STATUS = {"done": "completed", "needs_attention": "needs_attention", "stopped": "cancelled",
                  "error": "error", "running": "interrupted", "settling": "interrupted"}


def _ledger_outcome(session_id: str, organization_id: int) -> tuple[str, str]:
    """The platform run status from how David's run actually ended.

    "completed" only when the run finished on its own; a run that stopped for
    the operator (a question, no progress) is reported as needing attention.
    """
    from app.models.david_exploration import DavidRun

    db = SessionLocal()
    try:
        run = (db.query(DavidRun)
               .filter(DavidRun.session_id == session_id, DavidRun.organization_id == organization_id)
               .order_by(DavidRun.started_at.desc()).first())
        if run is None:
            return "completed", ""
        return _LEDGER_STATUS.get(run.status, "completed"), (run.reason or "")[:500]
    except Exception:
        logger.debug("david: ledger outcome lookup failed", exc_info=True)
        return "completed", ""
    finally:
        db.close()


def _choice(value: Any, allowed: tuple[str, ...], default: str) -> str:
    v = str(value or "").strip().lower()
    if v not in allowed:
        logger.warning("david: %r is not one of %s; using %r", value, allowed, default)
        return default
    return v


def get_david_runner() -> DavidRunner:
    """A fresh runner (and tool manager) per request.

    The tool manager holds per-run state: the registered scope, the
    mutation guard bound to one run, the test-identity registry and the
    spend counters. Sharing one across sessions would let one run's scope,
    identities or host leases leak into another's, so it is never shared.
    """
    return DavidRunner()
