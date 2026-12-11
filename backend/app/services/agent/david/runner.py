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
import re
import logging
from types import SimpleNamespace
from typing import Any, List, Optional

from app.core.config import settings
from app.db.database import SessionLocal
from app.services.agent.david import goals as goals_mod
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S
from app.services.agent.david.budget import Budget, RunBudget
from app.services.agent.david.engine import EngineControl, run_engine
from app.services.agent.david.progress import Progress
from app.services.agent.david.worker import WorkerDeps
from app.services.agent.state import InvokeResponse

logger = logging.getLogger(__name__)

from app.services.agent.david.roster import choose_specialist as _choose_specialist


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


async def dispatch_specialist_runner(*, profile, mission, targets, llm, tools_manager):
    """Run one intent through ``fireteam_dispatch``, Prowl's own scheduler.

    Dispatch leases a mapped coverage cell to the specialist and hands it an
    operation directive, so the assigned probes
    (``scoped_injection_probe_assigned`` and friends) can prove the cell. It
    also lifts the specialist's candidates and runs the independent verifier
    on them. Calling ``_run_specialist`` directly skips all of that, and a
    specialist without a leased cell has nothing it can prove.

    Spend is not read from the report: the specialists record their own
    usage, which the run's meter drains.
    """
    res = await tools_manager.execute("fireteam_dispatch", {
        "specialists": [profile.name],
        "mode": "attack",
        "targets": list(targets or []),
        "mission": mission,
        "max_parallel": 1,
    })
    return dispatch_report(profile.name, res)


def _specialist_runner():
    """The worker path: ``dispatch`` (default) or ``direct`` (no cell leases).

    Dispatch waves share the tool manager's engagement brain, so one run sends
    them one at a time; direct specialists may still run concurrently.
    """
    path = str(getattr(settings, "AGENT_DAVID_WORKER_PATH", "dispatch") or "dispatch").lower()
    if path == "direct":
        return _default_specialist_runner
    lock = asyncio.Lock()

    async def run(**kwargs):
        async with lock:
            return await dispatch_specialist_runner(**kwargs)

    return run


def dispatch_report(specialist: str, res: Any) -> SimpleNamespace:
    """Turn a ``fireteam_dispatch`` result into the report the worker reads."""
    ok = isinstance(res, dict) and bool(res.get("success"))
    raw = res.get("output") if isinstance(res, dict) else res
    try:
        data = raw if isinstance(raw, dict) else json.loads(raw or "{}")
    except Exception:
        data = {}
    if not ok or not isinstance(data, dict):
        reason = (str(res.get("error") or raw) if isinstance(res, dict) else str(raw))[:300]
        return SimpleNamespace(
            summary=f"dispatch failed: {reason}", key_findings=[], verdict="blocked",
            stop_reason="error", error=reason, rewrite_hint=reason, tool_calls=[], token_usage={},
        )
    reports = [r for r in data.get("reports") or [] if isinstance(r, dict)]
    rows = [r for r in (data.get("wave_changes") or {}).get("specialists") or [] if isinstance(r, dict)]
    mine = [r for r in reports if r.get("specialist") == specialist] or reports
    if mine:
        r = mine[0]
        return SimpleNamespace(
            summary=str(r.get("summary") or "")[:2000],
            key_findings=list(r.get("key_findings") or [])[:20],
            verdict=str(r.get("verdict") or "inconclusive"),
            stop_reason="",
            error=str(r.get("error") or ""),
            rewrite_hint="",
            tool_calls=list(r.get("tool_calls") or []) or [1],
            token_usage={},
        )
    mine = [r for r in rows if r.get("specialist") == specialist] or rows
    if mine:
        r = mine[0]
        return SimpleNamespace(
            summary=str(r.get("result") or r.get("progress") or "")[:2000],
            key_findings=[], verdict=str(r.get("verdict") or "inconclusive"),
            stop_reason=str(r.get("stop_reason") or ""), error="", rewrite_hint="",
            tool_calls=[1], token_usage={},
        )
    # Nothing ran: the scheduler had no new work for this specialist (for
    # example the hypothesis revision was already dispatched).
    source = str(data.get("selection_source") or "nothing to dispatch")
    return SimpleNamespace(
        summary=f"no {specialist} work was dispatched ({source})", key_findings=[],
        verdict="inconclusive", stop_reason="exhausted", error="", rewrite_hint="",
        tool_calls=[], token_usage={},
    )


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


def _brain_candidates(tools_manager: Any) -> List[dict]:
    brain = getattr(tools_manager, "_engagement_brain", None) or {}
    cands = brain.get("candidates") if isinstance(brain, dict) else None
    return [c for c in (cands or []) if isinstance(c, dict)]


def _publish_severity(candidate: dict) -> str:
    try:
        from app.services.agent.independent_verify import (
            candidate_from_dict,
            publication_severity,
        )

        fc = candidate_from_dict(candidate)
        if fc is not None:
            return publication_severity(fc)
    except Exception:
        logger.debug("david: publication_severity failed", exc_info=True)
    return str(candidate.get("severity") or "medium")


_DUPLICATE_FINDING = re.compile(r"^DUPLICATE FINDING: finding #(\d+) \(open\)")


def make_verify_and_publish():
    """Build the worker's verify step: verify, then file confirmed findings.

    1. ``independent_verify`` re-tests pending candidates in a fresh context.
    2. Each confirmed candidate not yet filed goes to ``create_finding`` with
       its exact title and target, so the verifier's receipt matches.
    3. The brain is re-read: a candidate counts as verified only once
       ``create_finding`` recorded a platform finding id for it. A gate
       rejection leaves it unverified, so it can never prove a goal.
       One exception: when the platform reports that an open finding already
       covers the same class, host, endpoint and parameter, this run's
       independently verified candidate is linked to that finding instead.

    Both steps go through ``tools_manager.execute`` (scope, guards, ledger).
    One lock per runner: parallel workers share a session's brain, and two
    concurrent verify passes would race on the same candidates.
    """
    lock = asyncio.Lock()
    existing: dict = {}  # candidate id -> id of the open finding that covers it

    async def verify_and_publish(tools_manager: Any) -> List[dict]:
        async with lock:
            if any(c.get("status") == "pending" for c in _brain_candidates(tools_manager)):
                try:
                    await tools_manager.execute("independent_verify", {})
                except Exception:
                    logger.debug("david: independent_verify failed", exc_info=True)

            for c in _brain_candidates(tools_manager):
                if c.get("status") != "confirmed" or c.get("finding_id") or c.get("id") in existing:
                    continue
                args = {
                    "title": c.get("title", ""),
                    "target": c.get("target", ""),
                    "description": c.get("description") or c.get("verifier_summary") or c.get("title", ""),
                    "severity": _publish_severity(c),
                }
                if c.get("vulnerability_class"):
                    args["vulnerability_class"] = c["vulnerability_class"]
                try:
                    res = await tools_manager.execute("create_finding", args)
                except Exception:
                    logger.debug("david: create_finding failed", exc_info=True)
                    continue
                out = (res or {}).get("output", "") if isinstance(res, dict) else str(res)
                dup = _DUPLICATE_FINDING.match(str(out))
                if dup and c.get("id"):
                    existing[c["id"]] = dup.group(1)
                elif not str(out).startswith("Finding created"):
                    logger.info("david: create_finding refused %r: %s", args["title"][:80], str(out)[:200])

            confirmed: List[dict] = []
            for c in _brain_candidates(tools_manager):
                if c.get("status") != "confirmed":
                    continue
                fid = str(c.get("finding_id") or existing.get(c.get("id"), ""))
                confirmed.append(
                    {
                        "title": c.get("title", ""),
                        "severity": c.get("severity", "medium"),
                        "vuln_class": c.get("vulnerability_class", ""),
                        "finding_id": fid,
                        "candidate_id": c.get("id", ""),
                        "target": c.get("target", ""),
                        "verified": bool(fid),
                    }
                )
            return confirmed

    return verify_and_publish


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
        price_limit_usd: Optional[float] = None,
        status_callback: Any = None,
    ) -> InvokeResponse:
        from app.services.agent.david.usage import UsageMeter, reset_current, set_current

        meter = UsageMeter(price_limit_usd=price_limit_usd)
        # Per invoke, never on self: the runner is shared by every session.
        progress = Progress(status_callback)
        token = set_current(meter)
        try:
            response = await self._run_metered(
                question=question, user_id=user_id, organization_id=organization_id,
                session_id=session_id, stop_requested=stop_requested, meter=meter,
                progress=progress,
            )
        finally:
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
        stop_requested,
        meter,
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
        self, *, session_id, organization_id, planner_llm, worker_llm, stop_requested, meter,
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

    def _mapper(self, run_id: str, scope_targets: List[str]):
        if not scope_targets or not bool(getattr(settings, "AGENT_DAVID_MAP_SURFACE", True)):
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
        planner_llm,
        worker_llm,
        stop_requested,
        meter,
        already_spent: tuple = (0, 0),
        progress: Optional[Progress] = None,
    ) -> InvokeResponse:
        seed_scope(self.tool_manager, scope_targets)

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
            mapper=self._mapper(run_id, scope_targets),
        )
        worker_deps = WorkerDeps(
            llm=worker_llm,
            tools_manager=self.tool_manager,
            specialist_runner=_specialist_runner(),
            verify_candidates=make_verify_and_publish(),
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
            targets=scope_targets,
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
