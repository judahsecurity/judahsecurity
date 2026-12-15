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
from typing import Any, Callable, Coroutine, Dict, List, Optional, Set

from app.services.agent.david import goal_gate, graph_store as gs, hostlock, ledger, planner as planner_mod, state as S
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
    # "waves": plan, run a wave to completion, repeat. "events": workers run
    # continuously; the planner wakes on a graph change (debounced) or a
    # heartbeat, as ARTEX's does.
    scheduler: str = "waves"
    planner_debounce_seconds: float = 2.0
    planner_heartbeat_seconds: float = 600.0
    # David's core without Prowl mapping: queue a fingerprint seed intent
    # first, and gate "nothing left" on the discovery checklist.
    seed: bool = False
    discovery_gate: bool = False
    # Capability ledger: "shadow" records gaps; "enforce" holds an intent
    # until what it consumes is held; "off" ignores capabilities.
    capability_mode: str = "shadow"
    # Digest bodies: "llm" (a background model call writes each, as in ARTEX)
    # or "deterministic" (the rule-based summary only).
    digest_mode: str = "llm"


@dataclass
class EngineResult:
    status: str                 # done | needs_attention | stopped
    rounds: int = 0
    goals_total: int = 0
    goals_met: int = 0
    findings: int = 0
    reason: str = ""


CUTOFF_POLL_SECONDS = 5.0


async def _await_tasks(
    tasks: Set["asyncio.Future[Any]"],
    cutoff: Optional[Callable[[], Optional[float]]],
    add: Optional[Callable[[], List["asyncio.Future[Any]"]]] = None,
) -> List[Any]:
    """Wait for a wave of tasks; results (or exceptions) in no fixed order.

    ``cutoff`` is re-read while waiting, so extending the run's time limit
    also extends a wave that is already running; at zero the wave is
    cancelled and TimeoutError raised. ``add`` is polled too: work that must
    start now (an intent the operator just answered) joins the running wave
    instead of waiting for the next one.
    """
    while True:
        pending = {t for t in tasks if not t.done()}
        if not pending:
            out: List[Any] = []
            for t in tasks:
                if t.cancelled():
                    out.append(asyncio.CancelledError())
                else:
                    exc = t.exception()
                    out.append(exc if exc is not None else t.result())
            return out
        left = cutoff() if cutoff is not None else None
        if left is not None and left <= 0:
            for t in pending:
                t.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            raise asyncio.TimeoutError
        wait = CUTOFF_POLL_SECONDS if left is None else min(left, CUTOFF_POLL_SECONDS)
        await asyncio.wait(pending, timeout=wait, return_when=asyncio.FIRST_COMPLETED)
        if add is not None:
            tasks |= set(add())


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


SEED_BUDGET_FRACTION = 0.2
# An intent the operator just answered resumes at once, as in ARTEX where the
# reply resumes the paused conversation: it takes an extra worker slot (at
# most this many) instead of waiting for a free one.
ANSWERED_RESUME_FLAG = "resume_now"
ANSWER_EXTRA_SLOTS = 2


def _answered_slots(running: int, control: EngineControl) -> int:
    return max(0, control.max_concurrency + ANSWER_EXTRA_SLOTS - running)


def _claim_skip(db: Any, run_id: str, control: EngineControl) -> Callable[[Dict[str, Any]], bool]:
    """Intents not to claim yet: waiting on a host lease, or (enforce) a capability."""
    held = ledger.held_capabilities(db, run_id) if control.capability_mode == "enforce" else set()

    def skip(payload: Dict[str, Any]) -> bool:
        host = str(payload.get("wait_for_lease") or "")
        if host and hostlock.holder(db, run_id, host):
            return True
        if control.capability_mode == "enforce":
            consumes = [str(c) for c in payload.get("consumes") or []]
            if ledger.capability_gaps(consumes, held):
                return True
        return False

    return skip


def _claim(
    db_factory: DbFactory, run_id: str, control: EngineControl, run_budget: RunBudget, slots: int, start: int = 0,
    *, answered_only: bool = False,
) -> List[Any]:
    claim_db = db_factory()
    claimed: List[Any] = []
    try:
        base_skip = _claim_skip(claim_db, run_id, control)

        def _answered_skip(payload: Dict[str, Any]) -> bool:
            return not payload.get(ANSWERED_RESUME_FLAG) or base_skip(payload)

        skip: Callable[[Dict[str, Any]], bool] = _answered_skip if answered_only else base_skip
        for n in range(slots):
            if not run_budget.can_start_worker():
                break
            intent = gs.claim_next_intent(claim_db, run_id, owner=f"david-w{start + n}", skip=skip)
            if intent is None:
                break
            if answered_only:
                # One immediate start per answer; a later retry queues normally.
                gs.patch_payload(claim_db, run_id, intent.id, {ANSWERED_RESUME_FLAG: False})
            # Detach with its columns loaded: the next claim's commit would
            # otherwise expire it, and the session closes before it runs.
            claim_db.refresh(intent)
            claim_db.expunge(intent)
            claimed.append(intent)
    finally:
        claim_db.close()
    return claimed


def _intent_runner(
    db_factory: DbFactory,
    run_id: str,
    worker_deps: WorkerDeps,
    run_budget: RunBudget,
    control: EngineControl,
    *,
    targets: List[str],
    constraints_block: str,
) -> Callable[[Any], Coroutine[Any, Any, IntentOutcome]]:
    """Run one claimed intent: host-lease context, its budget, progress events."""

    async def _one(intent: Any) -> IntentOutcome:
        payload = dict(intent.payload or {})
        specialist = "worker" if worker_deps.generic_runner is not None else worker_deps.choose_specialist(payload)
        await control.progress.intent_started(
            intent_id=intent.id, specialist=specialist, summary=payload.get("summary", ""),
        )
        db = db_factory()
        lease = hostlock.current_intent.set((intent.id, intent.unclaim_token or ""))
        try:
            fraction = float(payload.get("budget_fraction") or 0.0)
            outcome = await run_intent(
                db, run_id, intent, worker_deps, run_budget.worker_budget(fraction),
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

    return _one


def _charge(run_budget: RunBudget, control: EngineControl, o: IntentOutcome) -> None:
    run_budget.run.spend(
        tokens=0 if control.meter is not None else o.spent_tokens,
        turns=o.spent_turns,
    )
    run_budget.observe_worker(o.spent_tokens, o.spent_turns)


FOCUS_FRACTION = 0.25


def _save_clock(db_factory: DbFactory, run_id: str, run_budget: RunBudget, control: EngineControl) -> None:
    """What is left of the run (time, tokens, turns, money), for the planner."""
    db = db_factory()
    try:
        b = run_budget.run
        clock: Dict[str, Any] = {
            "tokens_left": b.tokens_left, "tokens": b.tokens,
            "turns_left": b.turns_left, "turns": b.turns,
        }
        fractions = [b.tokens_left / b.tokens if b.tokens else 1.0, b.turns_left / b.turns if b.turns else 1.0]
        deadline = gs.run_context(db, run_id).get("deadline")
        if deadline and control.time_limit_seconds > 0:
            left = max(0.0, float(deadline) - control.clock())
            clock.update(seconds_left=int(left), seconds=int(control.time_limit_seconds))
            fractions.append(left / control.time_limit_seconds)
        meter = control.meter
        raw_limit = getattr(meter, "price_limit_usd", None) if meter is not None else None
        if raw_limit:
            limit = float(raw_limit)
            spent = float(getattr(meter, "cost_usd", 0.0) or 0.0)
            clock.update(cost_usd=round(spent, 4), limit_usd=limit)
            fractions.append(max(0.0, limit - spent) / limit if limit else 1.0)
        clock["fraction_left"] = round(max(0.0, min(fractions)), 3)
        clock["focus"] = clock["fraction_left"] < FOCUS_FRACTION
        gs.save_run_context(db, run_id, clock=clock)
    except Exception:
        logger.debug("david: clock save failed", exc_info=True)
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
    claimed = _claim(db_factory, run_id, control, run_budget, control.max_concurrency)
    if not claimed:
        return []

    leases = [(i.id, i.unclaim_token) for i in claimed]
    keepalive = asyncio.create_task(
        _keepalive(db_factory, run_id, leases, control.heartbeat_seconds)
    )
    _one = _intent_runner(db_factory, run_id, worker_deps, run_budget, control,
                          targets=targets, constraints_block=constraints_block)

    tasks: Set["asyncio.Future[Any]"] = {asyncio.ensure_future(_one(i)) for i in claimed}

    def _answered() -> List["asyncio.Future[Any]"]:
        live = sum(1 for t in tasks if not t.done())
        extra = _claim(db_factory, run_id, control, run_budget, _answered_slots(live, control),
                       start=len(tasks), answered_only=True)
        leases.extend((i.id, i.unclaim_token) for i in extra)
        return [asyncio.ensure_future(_one(i)) for i in extra]

    try:
        outcomes = await _await_tasks(tasks, cutoff, _answered)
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
            _charge(run_budget, control, o)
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


@dataclass
class _Loop:
    """State shared by both schedulers between planning passes."""

    rounds: int = 0
    no_progress: int = 0
    prev_sig: str = ""


def _stop_check(
    db_factory: DbFactory, run_id: str, control: EngineControl, run_budget: RunBudget,
    worker_deps: WorkerDeps, loop: _Loop,
) -> Optional[EngineResult]:
    """Every reason to stop now, in order; None to keep going."""
    rounds = loop.rounds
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
        loop.prev_sig = run.goal_signature
        loop.no_progress = run.no_progress_rounds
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
        reason = (f"spend cap reached (${control.meter.cost_usd:.4f} of "
                  f"${control.meter.price_limit_usd:.2f})")
        return _settle(db_factory, run_id, rounds, reason)

    # Near the budget limit: one wrap-up proof pass, then stop.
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
    return None


async def _plan_step(
    db_factory: DbFactory, run_id: str, planner_llm: Any, run_budget: RunBudget,
    control: EngineControl, loop: _Loop, *, constraints_block: str, wif: bool,
) -> tuple[int, planner_mod.PlanResult, bool]:
    """One planner wake: seed, map, prove, propose. Returns (round, plan, mapped)."""
    loop.rounds += 1
    round_no = _bump(db_factory, run_id)
    seeded = _seed_intent(db_factory, run_id, control, round_no)
    mapped = await _map_surface(db_factory, run_id, control, round_no)

    _save_clock(db_factory, run_id, run_budget, control)
    sig = _goal_signature(db_factory, run_id)
    quiet = sig == loop.prev_sig and wif and not mapped
    plan = planner_mod.PlanResult(graph_changed=seeded, intents_created=int(seeded))
    if not quiet and run_budget.can_plan():
        pdb = db_factory()
        round_budget = run_budget.round_budget()
        try:
            plan = await planner_mod.plan_round(
                pdb, run_id, planner_llm, round_budget, round_no,
                constraints_block=constraints_block, discovery_gate=control.discovery_gate,
            )
        finally:
            pdb.close()
        if seeded:
            plan.graph_changed, plan.intents_created = True, plan.intents_created + 1
        # The round budget is a child: fold what planning spent back in.
        run_budget.run.spend(
            tokens=0 if control.meter is not None else round_budget.spent_tokens,
            turns=round_budget.spent_turns,
        )
        _store_signature(db_factory, run_id, _goal_signature(db_factory, run_id))
    if control.digest_mode == "llm":
        from app.services.agent.david import memory

        try:
            memory.schedule_digest_bodies(db_factory, run_id, planner_llm)
        except Exception:
            logger.debug("david: digest scheduling failed", exc_info=True)
    await control.progress.round(
        round_no,
        open_goals=_open_goal_count(db_factory, run_id),
        planned=plan.intents_created,
        proven=plan.goals_proven,
    )
    return round_no, plan, mapped


def _seed_intent(db_factory: DbFactory, run_id: str, control: EngineControl, round_no: int) -> bool:
    """Queue one fingerprint intent before anything else (core mode, once)."""
    if not control.seed:
        return False
    db = db_factory()
    try:
        if gs.nodes_by_kind(db, run_id, S.KIND_INTENT) or gs.run_context(db, run_id).get("seeded"):
            return False
        goals = gs.open_goals(db, run_id)
        if not goals:
            return False
        targets = [str(t) for t in gs.run_context(db, run_id).get("scope_targets") or []][:5]
        where = ", ".join(targets) or "the in-scope targets"
        statement = f"Fingerprint {where}: what runs there and where its entry points are"
        hyp, _ = ledger.open_hypothesis(db, run_id, statement)
        node = gs.add_node(
            db, run_id, kind=S.KIND_INTENT, state=S.INTENT_OPEN, priority=10, origin="seed",
            payload=S.IntentPayload(
                summary=(f"Seed: fingerprint {where}. Identify the server stack and frameworks, "
                         f"authentication, the main pages and API endpoints, API docs and JavaScript "
                         f"bundles, and the inputs each endpoint takes. Record what you observe as facts."),
                specialist="recon", hypothesis=statement, goal_id=goals[0].id,
                hypothesis_id=hyp.id if hyp is not None else "",
                budget_fraction=SEED_BUDGET_FRACTION,
            ).to_dict(),
            parents=[goals[0].id], parent_edge=S.EDGE_SPAWNS, round_no=round_no,
        )
        if hyp is not None:
            gs.add_edge(db, run_id, node.id, hyp.id, S.EDGE_TESTS)
        gs.save_run_context(db, run_id, seeded=True)
        return True
    finally:
        db.close()


async def run_engine(
    db_factory: DbFactory,
    run_id: str,
    **kwargs: Any,
) -> EngineResult:
    from app.services.agent.david import memory

    try:
        return await _run_engine(db_factory, run_id, **kwargs)
    finally:
        memory.cancel_digest_bodies(run_id)


async def _run_engine(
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
    if control.scheduler == "events":
        return await _run_events(
            db_factory, run_id, planner_llm=planner_llm, worker_deps=worker_deps,
            run_budget=run_budget, control=control, constraints_block=constraints_block,
            targets=targets or [],
        )
    targets = targets or []
    loop = _Loop()

    while True:
        stop = _stop_check(db_factory, run_id, control, run_budget, worker_deps, loop)
        if stop is not None:
            return stop

        round_no, plan, mapped = await _plan_step(
            db_factory, run_id, planner_llm, run_budget, control, loop,
            constraints_block=constraints_block, wif=_work_in_flight(db_factory, run_id),
        )

        def _seconds_left() -> Optional[float]:
            d = _deadline(db_factory, run_id, control)
            return None if d is None else d - control.clock() + control.settle_grace_seconds

        wave = await _run_wave(
            db_factory, run_id, worker_deps, run_budget, control,
            targets=targets, constraints_block=constraints_block, cutoff=_seconds_left,
        )
        worker_changed = any(o.graph_changed for o in wave)
        await _after_work(db_factory, run_id, run_budget, control, worker_deps)

        # A valid wait counts as progress only while the work it cites runs.
        progressed = plan.graph_changed or worker_changed or mapped or (plan.waiting and bool(wave))
        result = _progress_or_stop(db_factory, run_id, control, loop, progressed, ran=bool(wave),
                                   round_no=round_no)
        if result is not None:
            return result


async def _after_work(
    db_factory: DbFactory, run_id: str, run_budget: RunBudget, control: EngineControl, worker_deps: WorkerDeps,
) -> None:
    _sync_spend(run_budget, control, worker_deps.tools_manager)
    _checkpoint_spend(db_factory, run_id, run_budget)
    if control.meter is not None:
        await control.progress.cost(
            cost_usd=control.meter.cost_usd,
            limit_usd=control.meter.price_limit_usd,
            capped=control.meter.over_price_limit(),
        )


def _progress_or_stop(
    db_factory: DbFactory, run_id: str, control: EngineControl, loop: _Loop,
    progressed: bool, *, ran: bool, round_no: int,
) -> Optional[EngineResult]:
    """Count a stalled round; stop on the stall limit or the round cap."""
    loop.no_progress = 0 if progressed else loop.no_progress + 1
    _store_no_progress(db_factory, run_id, loop.no_progress)
    # Stalled with nothing runnable: open intents that cannot be claimed
    # (waiting on a lease or a capability) count as stuck, not in flight.
    if loop.no_progress >= control.no_progress_limit and (not ran or not _work_in_flight(db_factory, run_id)):
        reason = _waiting_reason(db_factory, run_id) or f"no progress for {loop.no_progress} rounds"
        _set(db_factory, run_id, "needs_attention", reason)
        return _result(db_factory, run_id, "needs_attention", loop.rounds, reason)
    if round_no >= control.max_rounds:
        remaining = _open_goal_count(db_factory, run_id)
        status = "done" if remaining == 0 else "needs_attention"
        _set(db_factory, run_id, status, f"round cap {control.max_rounds} reached")
        return _result(db_factory, run_id, status, loop.rounds, "round cap reached")
    return None


async def _run_events(
    db_factory: DbFactory,
    run_id: str,
    *,
    planner_llm: Any,
    worker_deps: WorkerDeps,
    run_budget: RunBudget,
    control: EngineControl,
    constraints_block: str,
    targets: List[str],
) -> EngineResult:
    """Event-driven scheduler: workers run continuously, the planner wakes on events.

    A worker finishing is an event. The planner wakes on the first event after
    ``planner_debounce_seconds`` (so a burst of completions is one wake), or on
    its heartbeat if nothing happens. Free worker slots are filled as soon as
    they open, without waiting for the slowest worker of a wave.
    """
    loop = _Loop()
    running: Dict["asyncio.Task[IntentOutcome]", str] = {}
    leases: List[tuple] = []
    keepalive = asyncio.create_task(_keepalive(db_factory, run_id, leases, control.heartbeat_seconds))
    _one = _intent_runner(db_factory, run_id, worker_deps, run_budget, control,
                          targets=targets, constraints_block=constraints_block)
    dirty = True               # plan on the first pass
    last_plan = control.clock()
    changed_since_plan = False
    try:
        while True:
            stop = _stop_check(db_factory, run_id, control, run_budget, worker_deps, loop)
            if stop is not None:
                await _drain(db_factory, run_id, running, control)
                return stop

            now = control.clock()
            if dirty or now - last_plan >= control.planner_heartbeat_seconds:
                round_no, plan, mapped = await _plan_step(
                    db_factory, run_id, planner_llm, run_budget, control, loop,
                    constraints_block=constraints_block, wif=_work_in_flight(db_factory, run_id),
                )
                last_plan, dirty = control.clock(), False
                progressed = (plan.graph_changed or mapped or changed_since_plan
                              or (plan.waiting and bool(running)))
                changed_since_plan = False
                result = _progress_or_stop(
                    db_factory, run_id, control, loop, progressed,
                    ran=bool(running) or _claimable(db_factory, run_id, control), round_no=round_no,
                )
                if result is not None:
                    await _drain(db_factory, run_id, running, control)
                    return result

            free = control.max_concurrency - len(running)
            if free > 0:
                for intent in _claim(db_factory, run_id, control, run_budget, free, start=len(running)):
                    task = asyncio.create_task(_one(intent))
                    running[task] = intent.id
                    leases.append((intent.id, intent.unclaim_token))
            # Answered intents resume now, in an extra slot if all are busy.
            for intent in _claim(db_factory, run_id, control, run_budget,
                                 _answered_slots(len(running), control), start=len(running),
                                 answered_only=True):
                task = asyncio.create_task(_one(intent))
                running[task] = intent.id
                leases.append((intent.id, intent.unclaim_token))

            if not running:
                # Nothing to run: only planning can change anything now.
                dirty = True
                continue

            timeout = max(0.05, control.planner_heartbeat_seconds - (control.clock() - last_plan))
            deadline = _deadline(db_factory, run_id, control)
            if deadline is not None:
                timeout = min(timeout, max(0.05, deadline - control.clock() + control.settle_grace_seconds))
            done, _ = await asyncio.wait(set(running), timeout=min(timeout, CUTOFF_POLL_SECONDS),
                                         return_when=asyncio.FIRST_COMPLETED)
            if deadline is not None and control.clock() >= deadline + control.settle_grace_seconds:
                await _drain(db_factory, run_id, running, control, grace=0.0)
                continue
            if not done:
                continue
            # Debounce: let near-simultaneous completions land in one wake.
            await asyncio.sleep(control.planner_debounce_seconds)
            done = {t for t in running if t.done()}
            for task in done:
                intent_id = running.pop(task)
                leases[:] = [lt for lt in leases if lt[0] != intent_id]
                try:
                    outcome = task.result()
                except Exception:
                    logger.warning("david: worker task failed", exc_info=True)
                    continue
                _charge(run_budget, control, outcome)
                changed_since_plan = changed_since_plan or outcome.graph_changed
            await _after_work(db_factory, run_id, run_budget, control, worker_deps)
            dirty = True
    finally:
        keepalive.cancel()


def _waiting_reason(db_factory: DbFactory, run_id: str) -> str:
    """'waiting for the operator: ...' when a paused intent is all that is left."""
    db = db_factory()
    try:
        paused = gs.nodes_by_kind(db, run_id, S.KIND_INTENT, [S.INTENT_PAUSED])
        if not paused:
            return ""
        q = str((paused[0].payload or {}).get("question") or "")[:200]
        return f"waiting for the operator ({len(paused)} question(s)): {q}"
    finally:
        db.close()


def _claimable(db_factory: DbFactory, run_id: str, control: EngineControl) -> bool:
    """Whether any open intent could be claimed now (without claiming it)."""
    db = db_factory()
    try:
        skip = _claim_skip(db, run_id, control)
        return any(not skip(dict(n.payload or {}))
                   for n in gs.nodes_by_kind(db, run_id, S.KIND_INTENT, [S.INTENT_OPEN]))
    finally:
        db.close()


async def _drain(
    db_factory: DbFactory, run_id: str, running: Dict["asyncio.Task[IntentOutcome]", str],
    control: EngineControl, grace: Optional[float] = None,
) -> None:
    """Let running workers finish within the grace period, then cancel the rest."""
    if not running:
        return
    tasks = set(running)
    wait_for = control.settle_grace_seconds if grace is None else grace
    if wait_for > 0:
        await asyncio.wait(tasks, timeout=wait_for)
    for t in tasks:
        if not t.done():
            t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    running.clear()
    db = db_factory()
    try:
        gs.release_orphaned_intents(db, run_id)
    finally:
        db.close()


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
        try:
            from app.services.agent.david import leads, scope

            leads.import_leads(db, run_id, mapper.tools_manager, set(scope.scope_hosts(db, run_id)))
        except Exception:
            logger.warning("david: importing Prowl leads failed", exc_info=True)
            db.rollback()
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
