"""Postgres-backed continuation for opted-in scheduled tester assessments.

One claimed work item performs one agent turn. The next turn is committed as
queued work before it is run, so a process restart can continue from a stable
boundary. Expired in-flight turns are blocked for ledger reconciliation because
their spend and target-side effects cannot safely be guessed.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import math
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from app.db.database import SessionLocal
from app.models.agent_autonomy_work import AgentAutonomyWork, AgentRunSnapshot
from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger
from app.models.scan_schedule import ScanSchedule
from app.models.user import User, UserRole
from app.services.agent.scheduled_hunt import continuation_plan, notify_emails

logger = logging.getLogger(__name__)
_LEASE_SECONDS = 120
# Renewal cadence. A turn stops one interval before its lease (as last
# renewed, measured from when that renewal was sent) could lapse, so
# recover_expired on another worker never sees a lapsed lease while the turn
# still runs.
_HEARTBEAT_SECONDS = 30.0
_RECOVERY_READ_ONLY = {
    "assessment_kickoff", "execute_subfinder", "execute_dnsx", "execute_httpx",
    "execute_wafw00f", "execute_whatweb", "spawn_recon_workers",
    "get_engagement_brain", "get_coverage", "get_methodology_progress",
    "recon_worker:subdomain_enum", "recon_worker:dns_cname", "recon_worker:httpx_tech",
    "recon_worker:waf_probe", "recon_worker:whatweb",
}


# Seconds kept back from a turn's budget for the final report and snapshot,
# and how far past the budget the hard cancel sits.
SETTLE_RESERVE_SECONDS = 180.0
SETTLE_HARD_GRACE_SECONDS = 60.0


def settle_reserve_seconds(remaining_seconds: float) -> float:
    """Reserve for wrap-up: up to SETTLE_RESERVE_SECONDS, at most a quarter of what is left."""
    return min(SETTLE_RESERVE_SECONDS, max(0.0, remaining_seconds) / 4)


def _recovery_read_only(tool: str) -> bool:
    return tool in _RECOVERY_READ_ONLY


def work_identity(schedule_id: int, due_at: datetime, target: str, organization_id: int) -> tuple[str, str]:
    seed = f"{schedule_id}:{due_at.isoformat()}"
    digest = hashlib.sha256(f"{seed}:{target}".encode()).hexdigest()
    return digest[:40], f"sched-{organization_id}-{digest[:24]}"


def enqueue_scheduled_hunts(
    db: Any, schedule: ScanSchedule, targets: list[str], *, user_id: int,
) -> int:
    """Create at-most-once work items for one schedule tick."""
    from app.services.agent.playbooks import build_initial_objective
    from app.services.agent.autonomy_limits import limits_from_config

    config = schedule.config or {}
    due_at = schedule.next_run_at or datetime.utcnow()
    created = 0
    for target in targets:
        active = db.query(AgentAutonomyWork.id).filter(
            AgentAutonomyWork.schedule_id == schedule.id,
            AgentAutonomyWork.target == target,
            AgentAutonomyWork.status.in_(("queued", "running")),
        ).first()
        if active:
            continue
        work_id, session_id = work_identity(
            schedule.id, due_at, target, schedule.organization_id,
        )
        if db.get(AgentAutonomyWork, work_id) is not None:
            continue
        objective, _ = build_initial_objective("tester_process", target)
        db.add(AgentAutonomyWork(
            id=work_id,
            schedule_id=schedule.id,
            organization_id=schedule.organization_id,
            user_id=int(user_id),
            target=target,
            session_id=session_id,
            status="queued",
            prompt=objective or f"Run tester-process on {target}",
            revisions=[],
            max_turns=max(1, min(int(config.get("max_turns") or 3), 4)),
            price_limit_usd=max(0.01, float(config.get("price_limit_usd") or 8.0)),
            max_total_seconds=max(300, min(int(config.get("max_total_seconds") or 3600), 7200)),
            limits=limits_from_config(config, target=target).__dict__,
        ))
        created += 1
    return created


def recover_expired(db: Any, *, now: datetime | None = None) -> int:
    """Reconcile a dead turn; only receipt-complete read-only work can resume."""
    from app.services.agent.run_snapshot import _validated_snapshot

    now = now or datetime.utcnow()
    rows = db.query(AgentAutonomyWork).filter(
        AgentAutonomyWork.status == "running",
        AgentAutonomyWork.lease_until < now,
    ).with_for_update(skip_locked=True).all()
    for row in rows:
        reason = "Execution lease expired; reconcile the action ledger and spend before retrying"
        run = db.query(AgentRunLedger).filter(
            AgentRunLedger.session_id == row.session_id,
            AgentRunLedger.organization_id == row.organization_id,
            AgentRunLedger.user_id == row.user_id,
            AgentRunLedger.started_at >= (row.turn_started_at or now),
        ).order_by(AgentRunLedger.started_at.desc()).first()
        snapshot = db.get(AgentRunSnapshot, row.session_id)
        actions = db.query(AgentActionReceipt).filter(
            AgentActionReceipt.run_id == run.id,
        ).order_by(AgentActionReceipt.id).all() if run else []
        terminal = {action.action_id for action in actions if action.event != "started"}
        unresolved = [action for action in actions if action.event == "started" and action.action_id not in terminal]
        unsafe = [action for action in actions if not _recovery_read_only(action.tool_name)]
        payload = snapshot.payload if snapshot and snapshot.organization_id == row.organization_id else {}
        try:
            saved_at = float(payload.get("saved_at") or 0)
            cost = float(payload.get("reported_cost_usd"))
            fresh = (
                row.turn_started_at is not None
                and saved_at >= row.turn_started_at.replace(tzinfo=timezone.utc).timestamp()
                and saved_at >= max((
                    action.created_at.replace(tzinfo=timezone.utc).timestamp()
                    for action in actions
                ), default=0)
                and math.isfinite(cost) and cost >= 0
            )
        except (TypeError, ValueError, AttributeError):
            fresh, cost = False, 0.0
        if run and not unresolved and not unsafe and fresh:
            recovered = _validated_snapshot(dict(payload))
            plan = continuation_plan(recovered, {"status": "partial"}, row.target) if recovered else None
            if not recovered:
                reason = "Execution lease expired with an invalid restart snapshot"
            elif (plan and plan[0] not in set(row.revisions or [])
                  and row.turns + 1 < row.max_turns
                  and row.spent_usd + cost < row.price_limit_usd
                  and (now - row.created_at).total_seconds() < row.max_total_seconds):
                row.status = "queued"
                row.prompt = plan[1]
                row.revisions = [*(row.revisions or []), plan[0]][-10:]
                row.stop_reason = ""
            elif run.status == "completed" and not plan:
                row.status = "completed"
                row.stop_reason = "Turn completed before worker restart"
            else:
                reason = "Recovered turn has no new safe continuation or remaining budget"
            if row.status in {"queued", "completed"}:
                row.turns += 1
                row.spent_usd = round(float(row.spent_usd or 0) + cost, 6)
                if run.ended_at is None:
                    run.status = "partial" if row.status == "queued" else "completed"
                    run.reason = "Reconciled after worker restart"
                    run.ended_at = now
        elif unresolved:
            reason = "Execution lease expired with an in-flight action; manual reconciliation required"
        elif unsafe:
            reason = "Execution lease expired after an actionful tool; manual reconciliation required"
        elif not fresh:
            reason = "Execution lease expired without a fresh costed database snapshot"
        if row.status == "running":
            row.status = "blocked"
            row.stop_reason = reason
        row.lease_owner = ""
        row.lease_until = None
        if row.status != "queued":
            row.finished_at = now
    if rows:
        db.commit()
    return len(rows)


def claim_next(db: Any, *, owner: str, now: datetime | None = None) -> str | None:
    """Atomically claim one queued turn across worker replicas."""
    now = now or datetime.utcnow()
    row = db.query(AgentAutonomyWork).filter(
        AgentAutonomyWork.status == "queued",
    ).order_by(AgentAutonomyWork.created_at, AgentAutonomyWork.id).with_for_update(
        skip_locked=True,
    ).first()
    if row is None:
        return None
    row.status = "running"
    row.lease_owner = owner
    row.lease_until = now + timedelta(seconds=_LEASE_SECONDS)
    row.turn_started_at = now
    row.updated_at = now
    work_id = row.id
    db.commit()
    return work_id


def _authorized(db: Any, row: AgentAutonomyWork) -> tuple[bool, str]:
    schedule = db.get(ScanSchedule, row.schedule_id)
    user = db.get(User, row.user_id)
    if not schedule or not schedule.is_enabled or schedule.scan_type != "tester_process":
        return False, "Schedule was disabled or removed"
    if (schedule.config or {}).get("autonomous_followup") is not True:
        return False, "Autonomous follow-up was disabled"
    if schedule.organization_id != row.organization_id:
        return False, "Schedule organization changed"
    if (not user or not user.is_active or user.role not in {UserRole.ADMIN, UserRole.ANALYST}
            or not (user.is_superuser or user.organization_id == row.organization_id)):
        return False, "Schedule creator no longer has analyst access"
    try:
        from app.services.scan_guardrails import validate_rules_of_engagement
        scope_targets = [row.target, *(row.limits or {}).get("allowed_hosts", [])]
        validate_rules_of_engagement(db, row.organization_id, scope_targets, "tester_process")
    except Exception as exc:
        return False, f"Rules of engagement no longer permit this target: {str(exc)[:180]}"
    return True, ""


def _update_owned(work_id: str, owner: str, **values: Any) -> bool:
    with SessionLocal() as db:
        row = db.get(AgentAutonomyWork, work_id)
        if not row or row.status != "running" or row.lease_owner != owner:
            return False
        for key, value in values.items():
            setattr(row, key, value)
        row.updated_at = datetime.utcnow()
        db.commit()
        return True


def _lease_deadline(sent_at: float) -> float:
    """Monotonic time by which a turn renewed at ``sent_at`` must have stopped."""
    margin = min(_HEARTBEAT_SECONDS, _LEASE_SECONDS / 2)
    return sent_at + _LEASE_SECONDS - margin


async def _heartbeat(work_id: str, owner: str, stop: asyncio.Event, on_lost: Any,
                     *, deadline: float) -> None:
    """Renew the lease until ``stop``; call ``on_lost(reason)`` and return when
    a renewal fails, times out or finds the lease gone, or the local deadline
    (lease as last renewed, from its send time, minus one interval) passes.

    The DB call runs off the event loop with a timeout, so a stalled database
    cannot stall the deadline."""
    while not stop.is_set():
        now = time.monotonic()
        if now >= deadline:
            on_lost("lease deadline passed without a confirmed renewal")
            return
        try:
            await asyncio.wait_for(stop.wait(), timeout=min(_HEARTBEAT_SECONDS, deadline - now))
            return
        except asyncio.TimeoutError:
            pass
        now = time.monotonic()
        if now >= deadline:
            on_lost("lease deadline passed without a confirmed renewal")
            return
        sent_at = now
        try:
            renewed = await asyncio.wait_for(asyncio.to_thread(
                _update_owned, work_id, owner,
                lease_until=datetime.utcnow() + timedelta(seconds=_LEASE_SECONDS),
            ), timeout=max(0.01, min(_HEARTBEAT_SECONDS, deadline - now)))
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            logger.warning("Autonomy lease renewal timed out for %s", work_id)
            on_lost("lease renewal timed out")
            return
        except Exception:
            logger.exception("Autonomy lease heartbeat failed for %s", work_id)
            on_lost("lease renewal failed")
            return
        if not renewed:
            on_lost("lease is no longer owned by this worker")
            return
        deadline = _lease_deadline(sent_at)


def _finish(work_id: str, owner: str, *, status: str, reason: str, answer: str = "",
            cost_usd: float = 0.0, revision: str = "", prompt: str = "",
            count_turn: bool = True) -> dict[str, Any]:
    with SessionLocal() as db:
        row = db.query(AgentAutonomyWork).filter(
            AgentAutonomyWork.id == work_id,
        ).with_for_update().first()
        if not row or row.status != "running" or row.lease_owner != owner:
            return {"id": work_id, "status": "lost_lease"}
        if count_turn:
            row.turns += 1
        row.spent_usd = round(float(row.spent_usd or 0) + cost_usd, 6)
        row.status = status
        row.stop_reason = reason[:500]
        row.answer = answer[:800]
        row.lease_owner = ""
        row.lease_until = None
        if status == "queued":
            row.prompt = prompt
            row.revisions = [*(row.revisions or []), revision][-10:]
        else:
            row.finished_at = datetime.utcnow()
        db.commit()
        return {
            "id": work_id, "status": status, "turns": row.turns,
            "spent_usd": row.spent_usd, "stop_reason": row.stop_reason,
        }


async def process_claimed(work_id: str, owner: str) -> dict[str, Any]:
    """Run one bounded turn and persist the next safe continuation."""
    from app.services.agent.action_ledger import latest_run
    from app.services.agent.orchestrator import get_agent_orchestrator
    from app.services.agent.playbooks import build_initial_objective
    from app.services.agent.run_snapshot import load_run_snapshot

    with SessionLocal() as db:
        row = db.get(AgentAutonomyWork, work_id)
        if not row or row.status != "running" or row.lease_owner != owner:
            return {"id": work_id, "status": "lost_lease"}
        authorized, reason = _authorized(db, row)
        remaining_seconds = row.max_total_seconds - (datetime.utcnow() - row.created_at).total_seconds()
        remaining_usd = row.price_limit_usd - row.spent_usd
        # The claim's lease runs from before this read; measure the local
        # deadline from the lease the database holds.
        lease_left = ((row.lease_until - datetime.utcnow()).total_seconds()
                      if row.lease_until else 0.0)
        claim_sent_at = time.monotonic() + min(lease_left, _LEASE_SECONDS) - _LEASE_SECONDS
        target, prompt, session_id = row.target, row.prompt, row.session_id
        organization_id, user_id, turns = row.organization_id, row.user_id, row.turns
        max_turns = row.max_turns
        limits_config = dict(row.limits or {})
    if not authorized:
        return _finish(work_id, owner, status="blocked", reason=reason, count_turn=False)
    if remaining_seconds <= 0 or remaining_usd <= 0 or turns >= max_turns:
        return _finish(
            work_id, owner, status="blocked", reason="Assessment budget exhausted",
            count_turn=False,
        )

    _, todos = build_initial_objective("tester_process", target)
    stop = asyncio.Event()
    lost: dict[str, Any] = {"reason": "", "turn": None}

    def on_lost(why: str) -> None:
        # Stop the turn: another worker may reclaim this work once the lease
        # lapses, and a worker without the lease must not keep acting.
        lost["reason"] = why
        turn_task = lost["turn"]
        if turn_task is not None and not turn_task.done():
            turn_task.cancel()

    heartbeat = asyncio.create_task(_heartbeat(
        work_id, owner, stop, on_lost, deadline=_lease_deadline(claim_sent_at)))
    try:
        orchestrator = await get_agent_orchestrator()
        from app.services.agent.autonomy_limits import (
            AutonomyRequestGate, current_autonomy_limits, current_autonomy_recon_gate,
            limits_from_config,
        )

        limits = limits_from_config(limits_config, target=target)
        token = current_autonomy_limits.set(limits)
        gate_token = current_autonomy_recon_gate.set(AutonomyRequestGate(
            limits.max_recon_tool_starts, limits.specialist_interval_ms,
        ))
        # Stop picking tools early enough for the final report and snapshot
        # to finish inside the work item's budget; the hard timeout is only a
        # backstop for a hung step.
        soft_budget = max(1.0, remaining_seconds - settle_reserve_seconds(remaining_seconds))
        try:
            turn_started_at = time.time()
            if lost["reason"]:
                return {"id": work_id, "status": "lost_lease", "stop_reason": lost["reason"]}
            turn = asyncio.ensure_future(asyncio.wait_for(orchestrator.invoke(
                question=prompt,
                user_id=str(user_id),
                organization_id=int(organization_id),
                session_id=session_id,
                initial_todos=todos if turns == 0 else None,
                mode="agent",
                max_iterations=30,
                price_limit_usd=remaining_usd,
                turn_budget_seconds=soft_budget,
            ), timeout=max(1.0, remaining_seconds + SETTLE_HARD_GRACE_SECONDS)))
            lost["turn"] = turn
            try:
                response = await turn
            except asyncio.CancelledError:
                if lost["reason"] and turn.cancelled():
                    # The heartbeat stopped the turn; this worker no longer
                    # owns the item, so it records nothing (recover_expired
                    # reconciles it once the lease lapses).
                    logger.warning("Durable turn %s stopped: %s", work_id, lost["reason"])
                    return {"id": work_id, "status": "lost_lease", "stop_reason": lost["reason"]}
                raise
        finally:
            current_autonomy_recon_gate.reset(gate_token)
            current_autonomy_limits.reset(token)
        if response.error or getattr(response, "awaiting_question", False) or getattr(response, "awaiting_approval", False):
            return _finish(
                work_id, owner, status="blocked", reason="Agent error or operator input required",
                answer=str(getattr(response, "answer", "") or ""),
            )
        raw_cost = getattr(response, "cost_usd", None)
        if not isinstance(raw_cost, (int, float)) or not math.isfinite(raw_cost) or raw_cost < 0:
            return _finish(work_id, owner, status="blocked", reason="Agent spend could not be measured")
        cost = float(raw_cost)
        with SessionLocal() as db:
            run = latest_run(
                db, session_id=session_id, organization_id=int(organization_id), user_id=int(user_id),
            )
            row = db.get(AgentAutonomyWork, work_id)
            prior_revisions = set(row.revisions or []) if row else set()
            saved = db.get(AgentRunSnapshot, session_id)
            fresh_snapshot = bool(
                saved and saved.organization_id == int(organization_id)
                and isinstance(saved.payload, dict)
                and float(saved.payload.get("saved_at") or 0) >= turn_started_at
            )
        if not fresh_snapshot:
            return _finish(
                work_id, owner, status="blocked",
                reason="This turn has no durable database snapshot; reconcile before resuming",
                answer=str(response.answer or ""), cost_usd=cost,
            )
        plan = continuation_plan(load_run_snapshot(organization_id, session_id), run, target)
        if plan and turns + 1 < max_turns and cost < remaining_usd:
            revision, next_prompt = plan
            if revision not in prior_revisions:
                return _finish(
                    work_id, owner, status="queued", reason="", answer=str(response.answer or ""),
                    cost_usd=cost, revision=revision, prompt=next_prompt,
                )
        complete = bool(response.task_complete and run and run.get("status") == "completed")
        reason = "" if complete else (
            "No new hypothesis or coverage progress" if plan and plan[0] in prior_revisions else
            "Assessment turn or spend budget reached" if plan else
            "No schedulable work in the saved assessment"
        )
        return _finish(
            work_id, owner, status="completed" if complete else "blocked",
            reason=reason, answer=str(response.answer or ""), cost_usd=cost,
        )
    except asyncio.TimeoutError:
        return _finish(work_id, owner, status="blocked", reason="Assessment time budget reached")
    except asyncio.CancelledError:
        raise  # The lease expires and the next worker quarantines this turn.
    except Exception as exc:
        logger.exception("Durable scheduled assessment %s failed", work_id)
        return _finish(work_id, owner, status="blocked", reason=f"Agent failed: {str(exc)[:300]}")
    finally:
        stop.set()
        await heartbeat


def send_terminal_notification(work_id: str) -> None:
    """Claim one terminal digest at most once, even across worker restarts."""
    with SessionLocal() as db:
        row = db.query(AgentAutonomyWork).filter(
            AgentAutonomyWork.id == work_id,
        ).with_for_update(skip_locked=True).first()
        if not row or row.status not in {"completed", "blocked"} or row.notification_sent:
            return
        schedule = db.get(ScanSchedule, row.schedule_id)
        if not schedule or not (schedule.notify_on_completion or schedule.notify_on_findings):
            row.notification_sent = True
            db.commit()
            return
        addresses = list(schedule.notification_emails or [])
        subject = f"[Judah] tester-process: {schedule.name}"
        body = (
            f"Scheduled assessment: {row.target}\n"
            f"status={row.status} turns={row.turns} cost_usd={row.spent_usd:.4f}\n"
            f"reason={row.stop_reason or '-'}\n{row.answer[:500]}"
        )
        row.notification_sent = True
        db.commit()
    notify_emails(addresses, subject, body)


async def run_worker_once() -> dict[str, Any] | None:
    owner = uuid.uuid4().hex
    with SessionLocal() as db:
        recover_expired(db)
        terminal_ids = [row.id for row in db.query(AgentAutonomyWork).filter(
            AgentAutonomyWork.status.in_(("completed", "blocked")),
            AgentAutonomyWork.notification_sent == False,
        ).limit(20).all()]
        work_id = claim_next(db, owner=owner)
    for terminal_id in terminal_ids:
        send_terminal_notification(terminal_id)
    if not work_id:
        return None
    result = await process_claimed(work_id, owner)
    if result.get("status") in {"completed", "blocked"}:
        send_terminal_notification(work_id)
    return result


# ---------------------------------------------------------------------------
# Operator rerun of blocked work (parity E65)
# ---------------------------------------------------------------------------

RERUN_MAX_EXTRA_TURNS = 4
# A turn that died mid-flight, or whose spend or snapshot is unknown, may have
# left target-side effects: rerunning it needs the operator to say they
# reconciled the action ledger first.
_RECONCILE_MARKERS = ("reconcil", "snapshot", "could not be measured")


class RerunRefused(ValueError):
    """The work item cannot be rerun; the message says why."""


def needs_reconciliation(row: AgentAutonomyWork) -> bool:
    reason = str(row.stop_reason or "").lower()
    return any(marker in reason for marker in _RECONCILE_MARKERS)


def rerun_blocked(db: Any, row: AgentAutonomyWork, *, acknowledge_reconciliation: bool = False,
                  extra_turns: int = 1, now: datetime | None = None) -> dict[str, Any]:
    """Queue a blocked work item again, with a fresh allowance.

    The item keeps its session, prompt and history. It gets ``extra_turns``
    more turns, the schedule's per-item spend and time allowance on top of
    what it already used, and is claimed by the next worker like any queued
    item (which checks authorization and RoE again). Refused (``RerunRefused``)
    when the item is not blocked, when another item for the same target is
    queued or running, when the schedule no longer authorizes it, or when
    the block needs ledger reconciliation and that was not acknowledged.
    """
    from sqlalchemy import update

    now = now or datetime.utcnow()
    if row.status != "blocked":
        raise RerunRefused(f"work item is {row.status}; only blocked work can be rerun")
    if needs_reconciliation(row) and not acknowledge_reconciliation:
        raise RerunRefused(
            "this turn was blocked for reconciliation (" + str(row.stop_reason or "")[:200]
            + "); check its action ledger and spend, then rerun with acknowledge_reconciliation")
    active = db.query(AgentAutonomyWork.id).filter(
        AgentAutonomyWork.schedule_id == row.schedule_id,
        AgentAutonomyWork.target == row.target,
        AgentAutonomyWork.status.in_(("queued", "running")),
        AgentAutonomyWork.id != row.id,
    ).first()
    if active:
        raise RerunRefused(f"another work item for {row.target} is already queued or running")
    authorized, reason = _authorized(db, row)
    if not authorized:
        raise RerunRefused(reason)
    schedule = db.get(ScanSchedule, row.schedule_id)
    config = (schedule.config or {}) if schedule else {}
    extra = max(1, min(int(extra_turns or 1), RERUN_MAX_EXTRA_TURNS))
    price_allowance = max(0.01, float(config.get("price_limit_usd") or 8.0))
    window = max(300, min(int(config.get("max_total_seconds") or 3600), 7200))
    elapsed = max(0, int((now - (row.created_at or now)).total_seconds()))
    spent = float(row.spent_usd or 0)
    values = {
        "status": "queued",
        "max_turns": max(int(row.max_turns or 0), int(row.turns or 0) + extra),
        "price_limit_usd": round(max(float(row.price_limit_usd or 0), spent + price_allowance), 6),
        "max_total_seconds": max(int(row.max_total_seconds or 0), elapsed + window),
        "stop_reason": "",
        "answer": "",
        "lease_owner": "",
        "lease_until": None,
        "finished_at": None,
        "notification_sent": False,
        "updated_at": now,
    }
    previous = {"stop_reason": row.stop_reason, "turns": row.turns, "max_turns": row.max_turns,
                "spent_usd": row.spent_usd, "price_limit_usd": row.price_limit_usd}
    result = db.execute(update(AgentAutonomyWork)
                        .where(AgentAutonomyWork.id == row.id, AgentAutonomyWork.status == "blocked")
                        .values(**values)
                        .execution_options(synchronize_session=False))
    db.commit()
    db.refresh(row)
    if not result.rowcount:
        raise RerunRefused(f"work item is {row.status}; only blocked work can be rerun")
    return {"id": row.id, "target": row.target, "status": row.status, "turns": row.turns,
            "max_turns": row.max_turns, "spent_usd": row.spent_usd,
            "price_limit_usd": row.price_limit_usd, "max_total_seconds": row.max_total_seconds,
            "previous": previous}
