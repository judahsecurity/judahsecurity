"""David engine: the planner/worker loop over one run's exploration graph.

The loop advances a run until every goal is met or abandoned, the budget is
spent, or it stalls:

1. If no goal is open and the intent frontier has drained, the run is **done**.
2. Near the budget limit, take one forced wrap-up planning pass (to prove what
   the last workers produced), then stop; an unmet run ends **needs_attention**.
3. Otherwise plan a round. **Quiet mode** skips the planning call when the open
   goals are unchanged and work is still in flight — the planner has nothing
   new to say until a worker reports.
4. Claim up to ``max_concurrency`` intents and run them concurrently, each with
   its own database session.
5. Track progress. After ``no_progress_limit`` rounds that change nothing, with
   no work left in flight, the run ends **needs_attention** rather than
   spinning.

The loop takes a ``db_factory`` (a callable returning a fresh ``Session``) and
injected deps, so a test can drive it with a fake specialist runner and a fake
planner model without any live target or provider.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable, List, Optional

from app.services.agent.david import goal_gate, graph_store as gs, hostlock, planner as planner_mod, state as S
from app.services.agent.david.budget import RunBudget
from app.services.agent.david.progress import Progress
from app.services.agent.david.usage import UsageMeter
from app.services.agent.david.worker import IntentOutcome, WorkerDeps, run_intent

logger = logging.getLogger(__name__)

DbFactory = Callable[[], Any]


@dataclass
class EngineControl:
    max_rounds: int = 40
    max_concurrency: int = 3
    no_progress_limit: int = 3
    stop_requested: Callable[[], bool] = field(default=lambda: False)
    # Measured spend. When set, the run budget is charged real tokens from it
    # (not report estimates) and the run stops at its price limit.
    meter: Optional[UsageMeter] = None
    heartbeat_seconds: float = gs.HEARTBEAT_SECONDS
    # Live events for the chat UI (no-op without a status callback).
    progress: Progress = field(default_factory=Progress)
    # Optional surface mapper (david.mapping.SurfaceMapper): runs Prowl's
    # deterministic mapping steps before each planning pass.
    mapper: Optional[Any] = None
    # Wall-clock limit for the run (0 = none). The deadline is stored in the
    # run context, so an extend (or a restart) moves it without a new run.
    time_limit_seconds: float = 0.0
    # How long a wave may overrun the deadline before its workers are cancelled.
    settle_grace_seconds: float = 60.0
    clock: Callable[[], float] = field(default=time.time)


@dataclass
class EngineResult:
    status: str                 # done | needs_attention | stopped
    rounds: int = 0
    goals_total: int = 0
    goals_met: int = 0
    findings: int = 0
    reason: str = ""


CUTOFF_POLL_SECONDS = 5.0


async def _await_wave(gathered: "asyncio.Future[Any]", cutoff: Optional[Callable[[], Optional[float]]]) -> Any:
    """Wait for a wave; cancel it once ``cutoff()`` seconds-left reaches zero.

    ``cutoff`` is re-read while waiting, so extending the run's time limit
    also extends a wave that is already running.
    """
    if cutoff is None:
        return await gathered
    while True:
        left = cutoff()
        if left is None:
            return await gathered
        if left <= 0:
            gathered.cancel()
            try:
                await gathered
            except asyncio.CancelledError:
                pass
            raise asyncio.TimeoutError
        done, _ = await asyncio.wait({gathered}, timeout=min(left, CUTOFF_POLL_SECONDS))
        if done:
            return gathered.result()


async def _keepalive(
    db_factory: DbFactory, run_id: str, leases: List[tuple], interval: float
) -> None:
    """Heartbeat the run and this wave's leases while its workers run.

    A specialist can take minutes; without this its lease would expire after
    ``LEASE_TTL_SECONDS`` and the run would look dead to the stale sweep.
    """
    while True:
        await asyncio.sleep(interval)
        db = db_factory()
        try:
            gs.touch_run(db, run_id)
            for node_id, token in leases:
                gs.heartbeat_intent(db, run_id, node_id, token)
        except Exception:
            logger.debug("david: keepalive failed", exc_info=True)
        finally:
            db.close()


async def _run_wave(
    db_factory: DbFactory,
    run_id: str,
    worker_deps: WorkerDeps,
    run_budget: RunBudget,
    control: EngineControl,
    *,
    targets: List[str],
    constraints_block: str,
    cutoff: Optional[Callable[[], Optional[float]]] = None,
) -> List[IntentOutcome]:
    """Claim and run up to ``max_concurrency`` intents concurrently."""
    claim_db = db_factory()
    claimed = []
    try:
        for n in range(control.max_concurrency):
            if not run_budget.can_start_worker():
                break
            intent = gs.claim_next_intent(claim_db, run_id, owner=f"david-w{n}")
            if intent is None:
                break
            claimed.append(intent)
    finally:
        claim_db.close()
    if not claimed:
        return []

    leases = [(i.id, i.unclaim_token) for i in claimed]
    keepalive = asyncio.create_task(
        _keepalive(db_factory, run_id, leases, control.heartbeat_seconds)
    )

    async def _one(intent: Any) -> IntentOutcome:
        payload = dict(intent.payload or {})
        specialist = "worker" if worker_deps.generic_runner is not None else worker_deps.choose_specialist(payload)
        await control.progress.intent_started(
            intent_id=intent.id, specialist=specialist, summary=payload.get("summary", ""),
        )
        db = db_factory()
        lease = hostlock.current_intent.set((intent.id, intent.unclaim_token or ""))
        try:
            outcome = await run_intent(
                db, run_id, intent, worker_deps, run_budget.worker_budget(),
                targets=targets, constraints_block=constraints_block,
            )
        finally:
            hostlock.current_intent.reset(lease)
            _release_host_leases(db_factory, run_id, intent.id)
            db.close()
        await control.progress.intent_finished(
            specialist=specialist, state=outcome.state, summary=outcome.summary,
            findings=outcome.findings_written,
        )
        return outcome

    gathered = asyncio.gather(*(_one(i) for i in claimed), return_exceptions=True)
    try:
        outcomes = await _await_wave(gathered, cutoff)
    except asyncio.TimeoutError:
        # Past the deadline and its grace: the cancelled workers' intents go
        # back to open (their transcripts are saved) for an extended run.
        logger.info("david: wave cancelled at the time limit")
        outcomes = []
        rdb = db_factory()
        try:
            gs.release_orphaned_intents(rdb, run_id)
        finally:
            rdb.close()
    finally:
        keepalive.cancel()
    results: List[IntentOutcome] = []
    for o in outcomes:
        if isinstance(o, IntentOutcome):
            results.append(o)
            run_budget.run.spend(
                tokens=0 if control.meter is not None else o.spent_tokens,
                turns=o.spent_turns,
            )
    return results


def _release_host_leases(db_factory: DbFactory, run_id: str, intent_id: str) -> None:
    db = db_factory()
    try:
        hostlock.release_for_intent(db, run_id, intent_id)
    except Exception:
        db.rollback()
        logger.debug("david: host lease release failed", exc_info=True)
    finally:
        db.close()


def _deadline(db_factory: DbFactory, run_id: str, control: EngineControl) -> Optional[float]:
    """The run's wall-clock deadline (epoch seconds), set on first read."""
    db = db_factory()
    try:
        ctx = gs.run_context(db, run_id)
        stored = ctx.get("deadline")
        if stored:
            return float(stored)
        if control.time_limit_seconds <= 0:
            return None
        deadline = control.clock() + control.time_limit_seconds
        gs.save_run_context(db, run_id, deadline=deadline)
        return deadline
    finally:
        db.close()


def _settle(db_factory: DbFactory, run_id: str, rounds: int, reason: str) -> EngineResult:
    """Ordered stop: no more claims, final deterministic proof pass, terminal state."""
    db = db_factory()
    try:
        gs.release_orphaned_intents(db, run_id)
        planner_mod.prove_open_goals(db, run_id)
    finally:
        db.close()
    remaining = _open_goal_count(db_factory, run_id)
    status = "done" if remaining == 0 else "needs_attention"
    _set(db_factory, run_id, status, reason)
    return _result(db_factory, run_id, status, rounds, reason)


def _checkpoint_spend(db_factory: DbFactory, run_id: str, run_budget: RunBudget) -> None:
    """Persist spend each round so a resumed run does not get a fresh budget."""
    db = db_factory()
    try:
        gs.save_run_context(
            db, run_id,
            spent_tokens=run_budget.run.spent_tokens,
            spent_turns=run_budget.run.spent_turns,
        )
    except Exception:
        logger.debug("david: spend checkpoint failed", exc_info=True)
    finally:
        db.close()


def _sync_spend(run_budget: RunBudget, control: EngineControl, tools_manager: Any) -> None:
    """Charge the run budget with measured tokens (planner + every specialist)."""
    meter = control.meter
    if meter is None:
        return
    meter.drain(tools_manager)
    run_budget.run.spent_tokens = max(
        run_budget.run.spent_tokens, meter.baseline_tokens + meter.total_tokens
    )


async def run_engine(
    db_factory: DbFactory,
    run_id: str,
    *,
    planner_llm: Any,
    worker_deps: WorkerDeps,
    run_budget: RunBudget,
    control: EngineControl,
    constraints_block: str = "",
    targets: Optional[List[str]] = None,
) -> EngineResult:
    targets = targets or []
    rounds = 0

    while True:
        if control.stop_requested():
            _set(db_factory, run_id, "stopped", "operator stopped the run")
            return _result(db_factory, run_id, "stopped", rounds, "operator stopped the run")

        db = db_factory()
        try:
            run = gs.get_run(db, run_id)
            if run is None or run.status not in ("running",):
                status = run.status if run else "error"
                return _result(db_factory, run_id, status, rounds, run.reason if run else "run missing")
            open_goal_count = len(gs.open_goals(db, run_id))
            wif = gs.work_in_flight(db, run_id)
            prev_sig = run.goal_signature
            no_progress = run.no_progress_rounds
        finally:
            db.close()

        if goal_gate.run_is_complete(open_goal_count, wif):
            _set(db_factory, run_id, "done", "all goals met or abandoned")
            return _result(db_factory, run_id, "done", rounds, "all goals met or abandoned")

        deadline = _deadline(db_factory, run_id, control)
        if deadline is not None and control.clock() >= deadline:
            return _settle(db_factory, run_id, rounds, gs.TIME_LIMIT_REASON)

        _sync_spend(run_budget, control, worker_deps.tools_manager)
        if control.meter is not None and control.meter.over_price_limit():
            wdb = db_factory()
            try:
                planner_mod.prove_open_goals(wdb, run_id)  # deterministic, no model call
            finally:
                wdb.close()
            remaining = _open_goal_count(db_factory, run_id)
            status = "done" if remaining == 0 else "needs_attention"
            reason = (f"spend cap reached (${control.meter.cost_usd:.4f} of "
                      f"${control.meter.price_limit_usd:.2f})")
            _set(db_factory, run_id, status, reason)
            return _result(db_factory, run_id, status, rounds, reason)

        # Near the budget limit: one wrap-up planning pass, then stop.
        if run_budget.near_limit():
            if run_budget.take_wrapup():
                wdb = db_factory()
                try:
                    planner_mod.prove_open_goals(wdb, run_id)
                finally:
                    wdb.close()
            remaining = _open_goal_count(db_factory, run_id)
            status = "done" if remaining == 0 else "needs_attention"
            reason = "budget spent; " + ("all goals met" if remaining == 0 else "goals remain unproven")
            _set(db_factory, run_id, status, reason)
            return _result(db_factory, run_id, status, rounds, reason)

        rounds += 1
        round_no = _bump(db_factory, run_id)

        mapped = await _map_surface(db_factory, run_id, control, round_no)

        sig = _goal_signature(db_factory, run_id)
        quiet = sig == prev_sig and wif and not mapped
        plan = planner_mod.PlanResult()
        if not quiet and run_budget.can_plan():
            pdb = db_factory()
            round_budget = run_budget.round_budget()
            try:
                plan = await planner_mod.plan_round(
                    pdb, run_id, planner_llm, round_budget, round_no,
                    constraints_block=constraints_block,
                )
            finally:
                pdb.close()
            # The round budget is a child: fold what planning spent back in.
            run_budget.run.spend(
                tokens=0 if control.meter is not None else round_budget.spent_tokens,
                turns=round_budget.spent_turns,
            )
            _store_signature(db_factory, run_id, _goal_signature(db_factory, run_id))
        await control.progress.round(
            round_no,
            open_goals=_open_goal_count(db_factory, run_id),
            planned=plan.intents_created,
            proven=plan.goals_proven,
        )

        def _seconds_left() -> Optional[float]:
            d = _deadline(db_factory, run_id, control)
            return None if d is None else d - control.clock() + control.settle_grace_seconds

        wave = await _run_wave(
            db_factory, run_id, worker_deps, run_budget, control,
            targets=targets, constraints_block=constraints_block, cutoff=_seconds_left,
        )
        worker_changed = any(o.graph_changed for o in wave)
        _sync_spend(run_budget, control, worker_deps.tools_manager)
        _checkpoint_spend(db_factory, run_id, run_budget)
        if control.meter is not None:
            await control.progress.cost(
                cost_usd=control.meter.cost_usd,
                limit_usd=control.meter.price_limit_usd,
                capped=control.meter.over_price_limit(),
            )

        progressed = plan.graph_changed or worker_changed or mapped
        no_progress = 0 if progressed else no_progress + 1
        _store_no_progress(db_factory, run_id, no_progress)

        if no_progress >= control.no_progress_limit and not _work_in_flight(db_factory, run_id):
            _set(db_factory, run_id, "needs_attention",
                 f"no progress for {no_progress} rounds")
            return _result(db_factory, run_id, "needs_attention", rounds,
                           f"no progress for {no_progress} rounds")

        if round_no >= control.max_rounds:
            remaining = _open_goal_count(db_factory, run_id)
            status = "done" if remaining == 0 else "needs_attention"
            _set(db_factory, run_id, status, f"round cap {control.max_rounds} reached")
            return _result(db_factory, run_id, status, rounds, f"round cap reached")


async def _map_surface(
    db_factory: DbFactory, run_id: str, control: EngineControl, round_no: int
) -> bool:
    """Run the mapper's steps for this round; record them and the surface.

    Each step becomes a fact (tool output, unverified: planner context only,
    never proof). The value-free coverage cells go into the run context,
    where the planner reads them as the mapped surface.
    """
    mapper = control.mapper
    if mapper is None:
        return False
    try:
        steps = await mapper.map_round()
    except Exception:
        logger.warning("david: surface mapping failed", exc_info=True)
        return False
    if not steps:
        return False
    db = db_factory()
    try:
        begin = gs._begin_node(db, run_id)
        for step in steps:
            gs.add_node(
                db, run_id,
                kind=S.KIND_FACT,
                state="confirmed",
                payload=S.FactPayload(
                    summary=f"mapping: {step.get('tool')}: {step.get('summary', '')}"[:500],
                    source=S.SOURCE_TOOL_OUTPUT,
                    confidence=S.CONFIDENCE_INFERRED,
                    provenance=S.PROVENANCE_UNVERIFIED,
                ).to_dict(),
                origin="mapper",
                parents=[begin.id] if begin is not None else None,
                parent_edge=S.EDGE_YIELDS,
                round_no=round_no,
            )
        gs.save_run_context(db, run_id, surface=mapper.surface())
    except Exception:
        logger.warning("david: recording mapping failed", exc_info=True)
        db.rollback()
    finally:
        db.close()
    for step in steps:
        await control.progress.mapped(
            tool=str(step.get("tool")), success=bool(step.get("success")),
            summary=str(step.get("summary", "")),
        )
    return True


# --- small session-scoped helpers (each opens and closes its own session) ---


def _set(db_factory: DbFactory, run_id: str, status: str, reason: str) -> None:
    db = db_factory()
    try:
        gs.set_run_status(db, run_id, status, reason)
    finally:
        db.close()


def _bump(db_factory: DbFactory, run_id: str) -> int:
    db = db_factory()
    try:
        return gs.bump_round(db, run_id)
    finally:
        db.close()


def _goal_signature(db_factory: DbFactory, run_id: str) -> str:
    db = db_factory()
    try:
        return planner_mod.goal_signature(db, run_id)
    finally:
        db.close()


def _store_signature(db_factory: DbFactory, run_id: str, sig: str) -> None:
    db = db_factory()
    try:
        run = gs.get_run(db, run_id)
        if run:
            run.goal_signature = sig
            db.commit()
    finally:
        db.close()


def _store_no_progress(db_factory: DbFactory, run_id: str, n: int) -> None:
    db = db_factory()
    try:
        run = gs.get_run(db, run_id)
        if run:
            run.no_progress_rounds = n
            db.commit()
    finally:
        db.close()


def _open_goal_count(db_factory: DbFactory, run_id: str) -> int:
    db = db_factory()
    try:
        return len(gs.open_goals(db, run_id))
    finally:
        db.close()


def _work_in_flight(db_factory: DbFactory, run_id: str) -> bool:
    db = db_factory()
    try:
        return gs.work_in_flight(db, run_id)
    finally:
        db.close()


def _result(db_factory: DbFactory, run_id: str, status: str, rounds: int, reason: str) -> EngineResult:
    db = db_factory()
    try:
        goals = gs.nodes_by_kind(db, run_id, S.KIND_GOAL)
        met = sum(1 for g in goals if g.state == S.GOAL_MET)
        bar = str(gs.run_context(db, run_id).get("proof_bar") or "")
        findings = sum(
            1 for f in gs.nodes_by_kind(db, run_id, S.KIND_FINDING, ["confirmed"])
            if planner_mod.meets_proof_bar(f.payload or {}, bar)
        )
        return EngineResult(
            status=status, rounds=rounds, goals_total=len(goals),
            goals_met=met, findings=findings, reason=reason,
        )
    finally:
        db.close()
