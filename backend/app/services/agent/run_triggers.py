"""Event triggers (P34): start an agent run from a template when something happens.

Events come from the notification emission points (P7): ``finding.created``,
``run.finished``, ``retest.verdict``, plus ``asset.added`` (asset creation
routes). ``notification_service.emit`` hands every event to :func:`on_event`,
which never blocks the caller: matching runs on a small thread pool.

Per trigger: disabled when created; minimum severity (finding and retest
events); cooldown between fires; a daily cap; a maximum of concurrent runs it
started. The target comes from the event (the finding's asset, the new asset,
the finished run's seed target) and must be an in-scope asset of the
organization. The run starts through ``POST /agent/query`` as the trigger's
``run_as`` user, so RoE, scope, the ambiguity gate, tool gates and human
approvals all apply. Every match is written to ``agent_run_trigger_fires``
(pending, started, skipped, refused or failed) and fires are audited.
"""

from __future__ import annotations

import asyncio
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any, Awaitable, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)

EVENT_KINDS = ("finding.created", "run.finished", "asset.added", "retest.verdict")
SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
SEVERITY_KINDS = {"finding.created", "retest.verdict"}
PENDING_MAX_AGE = timedelta(hours=1)
CLAIM_BATCH = 10

_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="run-triggers")
_wake: Optional[asyncio.Event] = None
_loop: Optional[asyncio.AbstractEventLoop] = None


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def _models():
    from app.models.agent_run_objects import AgentRunTrigger, AgentRunTriggerFire

    return AgentRunTrigger, AgentRunTriggerFire


def view(row: Any) -> Dict[str, Any]:
    return {
        "id": row.id, "name": row.name, "event_kind": row.event_kind,
        "min_severity": row.min_severity or "", "template_id": row.template_id,
        "enabled": bool(row.enabled), "cooldown_seconds": row.cooldown_seconds,
        "max_concurrent": row.max_concurrent, "max_per_day": row.max_per_day,
        "run_as_user_id": row.run_as_user_id,
        "last_fired_at": row.last_fired_at.isoformat() if row.last_fired_at else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def fire_view(row: Any) -> Dict[str, Any]:
    return {
        "id": row.id, "trigger_id": row.trigger_id, "event_kind": row.event_kind,
        "event": row.event_data or {}, "status": row.status, "reason": row.reason or "",
        "target": row.target or "", "session_id": row.session_id,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "started_at": row.started_at.isoformat() if row.started_at else None,
    }


def validate(data: Dict[str, Any], *, partial: bool = False) -> Dict[str, Any]:
    clean: Dict[str, Any] = {}
    if "name" in data or not partial:
        name = str(data.get("name") or "").strip()
        if not name or len(name) > 120:
            raise ValueError("name must be 1 to 120 characters")
        clean["name"] = name
    if "event_kind" in data or not partial:
        if data.get("event_kind") not in EVENT_KINDS:
            raise ValueError("event_kind must be one of: " + ", ".join(EVENT_KINDS))
        clean["event_kind"] = data["event_kind"]
    if "min_severity" in data:
        sev = str(data.get("min_severity") or "").lower()
        if sev and sev not in SEVERITY_RANK:
            raise ValueError("min_severity must be one of: " + ", ".join(SEVERITIES))
        clean["min_severity"] = sev
    if "template_id" in data or not partial:
        try:
            clean["template_id"] = int(data.get("template_id"))
        except (TypeError, ValueError):
            raise ValueError("template_id is required") from None
    for key, low, high in (("cooldown_seconds", 60, 7 * 86400), ("max_concurrent", 1, 10),
                           ("max_per_day", 1, 200)):
        if key in data and data[key] is not None:
            value = int(data[key])
            if not low <= value <= high:
                raise ValueError(f"{key} must be between {low} and {high}")
            clean[key] = value
    if "enabled" in data:
        clean["enabled"] = bool(data["enabled"])
    return clean


# ---------------------------------------------------------------------------
# Matching (runs on the pool; never raises into the emitter)
# ---------------------------------------------------------------------------


def on_event(organization_id: Optional[int], kind: str, event: Dict[str, Any]) -> None:
    from app.core.config import settings

    if not organization_id or kind not in EVENT_KINDS:
        return
    if not getattr(settings, "AGENT_RUN_TRIGGERS_ENABLED", True):
        return
    try:
        _pool.submit(_match_safely, int(organization_id), kind, dict(event or {}))
    except RuntimeError:
        pass


def _match_safely(organization_id: int, kind: str, event: Dict[str, Any]) -> None:
    try:
        if match_event(organization_id, kind, event):
            wake()
    except Exception:
        logger.debug("trigger matching failed for %s", kind, exc_info=True)


def _finding_context(db: Any, organization_id: int, finding_id: Any) -> Dict[str, Any]:
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability

    try:
        fid = int(finding_id)
    except (TypeError, ValueError):
        return {}
    row = (db.query(Vulnerability.id, Vulnerability.title, Vulnerability.metadata_, Asset.value)
           .join(Asset, Asset.id == Vulnerability.asset_id)
           .filter(Asset.organization_id == organization_id, Vulnerability.id == fid).first())
    if not row:
        return {}
    meta = row[2] if isinstance(row[2], dict) else {}
    return {"finding_id": row[0], "title": row[1], "target": row[3] or "",
            "session_id": str(meta.get("session_id") or "") or None}


def _run_context(db: Any, organization_id: int, session_id: str) -> Dict[str, Any]:
    from app.models.agent_run_ledger import AgentRunLedger

    row = (db.query(AgentRunLedger.objective)
           .filter(AgentRunLedger.organization_id == organization_id,
                   AgentRunLedger.session_id == session_id)
           .order_by(AgentRunLedger.started_at.desc()).first())
    return {"target": (row[0] if row else "") or "", "session_id": session_id}


def resolve_context(db: Any, organization_id: int, kind: str, event: Dict[str, Any]) -> Dict[str, Any]:
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    if kind in ("finding.created", "retest.verdict"):
        return _finding_context(db, organization_id, data.get("finding_id"))
    if kind == "run.finished":
        sid = str(data.get("session_id") or "")
        return _run_context(db, organization_id, sid) if sid else {}
    if kind == "asset.added":
        return {"target": str(data.get("asset") or ""), "asset_id": data.get("asset_id")}
    return {}


def match_event(organization_id: int, kind: str, event: Dict[str, Any], *,
                now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """Record a fire row for every enabled trigger of the org on this event."""
    from app.services.mcp_platform_server import in_scope_host

    Trigger, Fire = _models()
    now = now or datetime.utcnow()
    out: List[Dict[str, Any]] = []
    with _session() as db:
        triggers = (db.query(Trigger)
                    .filter(Trigger.organization_id == organization_id, Trigger.event_kind == kind,
                            Trigger.enabled.is_(True))
                    .order_by(Trigger.id).with_for_update().all())
        if not triggers:
            return []
        context = resolve_context(db, organization_id, kind, event)
        severity = str(event.get("severity") or "").lower()
        data = event.get("data") if isinstance(event.get("data"), dict) else {}
        for trigger in triggers:
            fire = Fire(organization_id=organization_id, trigger_id=trigger.id, event_kind=kind,
                        event_data={"title": str(event.get("title") or "")[:300],
                                    "severity": severity, "data": data, **{
                                        k: v for k, v in context.items() if k != "target"}},
                        target=str(context.get("target") or "")[:512], status="pending",
                        created_at=now)
            status, reason = _decide(db, trigger, kind, severity, context, now, in_scope_host)
            fire.status, fire.reason = status, reason
            if status == "pending":
                trigger.last_fired_at = now  # reserve the cooldown now
            db.add(fire)
            db.flush()
            out.append(fire_view(fire))
        db.commit()
    return [f for f in out if f["status"] == "pending"]


def _decide(db: Any, trigger: Any, kind: str, severity: str, context: Dict[str, Any],
            now: datetime, in_scope_host: Callable) -> tuple:
    _Trigger, Fire = _models()
    if kind in SEVERITY_KINDS and trigger.min_severity:
        if SEVERITY_RANK.get(severity, -1) < SEVERITY_RANK.get(trigger.min_severity, 0):
            return "skipped", f"severity {severity or 'unknown'} is below {trigger.min_severity}"
    target = str(context.get("target") or "").strip()
    if not target:
        return "skipped", "the event has no target to test"
    if kind == "run.finished" and context.get("session_id"):
        started_here = db.query(Fire.id).filter(Fire.trigger_id == trigger.id,
                                                Fire.session_id == context["session_id"]).first()
        if started_here:
            return "skipped", "loop guard: this run was started by the same trigger"
    if not in_scope_host(db, trigger.organization_id, target):
        return "refused", f"{target[:200]} is not an in-scope asset"
    if trigger.last_fired_at and now - trigger.last_fired_at < timedelta(seconds=trigger.cooldown_seconds):
        left = trigger.cooldown_seconds - int((now - trigger.last_fired_at).total_seconds())
        return "skipped", f"cooldown: {left}s left"
    day_ago = now - timedelta(days=1)
    recent = db.query(Fire.id).filter(Fire.trigger_id == trigger.id,
                                      Fire.status.in_(("pending", "started")),
                                      Fire.created_at >= day_ago).count()
    if recent >= trigger.max_per_day:
        return "skipped", f"daily cap of {trigger.max_per_day} runs reached"
    return "pending", ""


# ---------------------------------------------------------------------------
# Launch (async worker)
# ---------------------------------------------------------------------------

StartRun = Callable[[Any, Any, Any], Awaitable[Any]]


async def _default_start(request: Any, user: Any, db: Any) -> Any:
    from app.api.routes.agent import query_agent

    return await query_agent(request, current_user=user, db=db)


def _running_count(db: Any, trigger_id: int) -> int:
    from app.services.agent.run_control import has_running_task

    _Trigger, Fire = _models()
    sessions = [sid for (sid,) in db.query(Fire.session_id).filter(
        Fire.trigger_id == trigger_id, Fire.status == "started", Fire.session_id.isnot(None))
        .order_by(Fire.id.desc()).limit(50).all()]
    return sum(1 for sid in sessions if has_running_task(sid))


def _objective(template: Any, fire: Any) -> str:
    from app.services.agent.run_templates import render_objective

    base = render_objective(template, fire.target) or f"Assess {fire.target}"
    data = fire.event_data or {}
    reason = {
        "finding.created": f"New finding #{data.get('finding_id')}: {data.get('title', '')}",
        "retest.verdict": f"Retest verdict on finding #{data.get('finding_id')}",
        "run.finished": f"Run {data.get('session_id', '')} finished",
        "asset.added": f"New asset {fire.target}",
    }.get(fire.event_kind, fire.event_kind)
    return f"{base}\n\nTriggered automatically: {str(reason)[:300]}"


async def process_pending(*, start_run: Optional[StartRun] = None,
                          now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """Launch due pending fires. Returns their final views."""
    from fastapi import HTTPException

    from app.api.routes.agent import AgentQueryRequest
    from app.models.user import User, UserRole
    from app.services import platform_audit
    from app.services.agent import run_templates

    Trigger, Fire = _models()
    start_run = start_run or _default_start
    now = now or datetime.utcnow()
    results: List[Dict[str, Any]] = []
    db = await asyncio.to_thread(_session)
    try:
        pending = await asyncio.to_thread(
            lambda: db.query(Fire).filter(Fire.status == "pending").order_by(Fire.id)
            .limit(CLAIM_BATCH).all())
        for fire in pending:
            trigger = await asyncio.to_thread(db.get, Trigger, fire.trigger_id)
            if trigger is None or not trigger.enabled:
                fire.status, fire.reason = "skipped", "trigger disabled or deleted"
            elif await asyncio.to_thread(_running_count, db, trigger.id) >= trigger.max_concurrent:
                if now - fire.created_at > PENDING_MAX_AGE:
                    fire.status, fire.reason = "skipped", "max concurrent runs; waited too long"
                else:
                    continue  # stays pending until a slot frees
            else:
                await _launch(db, fire, trigger, start_run, AgentQueryRequest, User, UserRole,
                              run_templates, HTTPException)
            await asyncio.to_thread(db.commit)
            platform_audit.record(
                "agent.trigger.fire", organization_id=fire.organization_id,
                actor=f"trigger:{fire.trigger_id}", target=fire.target or "",
                outcome="success" if fire.status == "started" else fire.status,
                detail={"fire_id": fire.id, "event": fire.event_kind, "status": fire.status,
                        "reason": fire.reason, "session_id": fire.session_id})
            results.append(fire_view(fire))
    finally:
        await asyncio.to_thread(db.close)
    return results


async def _launch(db, fire, trigger, start_run, AgentQueryRequest, User, UserRole,
                  run_templates, HTTPException) -> None:
    template = await asyncio.to_thread(run_templates.get, db, trigger.organization_id, trigger.template_id)
    user = await asyncio.to_thread(db.get, User, trigger.run_as_user_id)
    if template is None:
        fire.status, fire.reason = "failed", "template not found"
        return
    if (user is None or not user.is_active or user.organization_id != trigger.organization_id
            or not (user.is_superuser or user.role in (UserRole.ADMIN, UserRole.ANALYST))):
        fire.status, fire.reason = "refused", "run-as user is not an active analyst or admin of the org"
        return
    fields = run_templates.request_fields(template, target=fire.target)
    fields["question"] = _objective(template, fire)
    fields["target"] = fire.target
    if fields.get("mode") not in ("assist", "agent"):
        fields["mode"] = "agent"
    data = fire.event_data or {}
    parent = data.get("session_id")
    if fire.event_kind == "run.finished" and parent:
        fields.update(parent_session_id=parent, relation_kind="triggered_by")
    elif fire.event_kind in ("finding.created", "retest.verdict") and parent:
        fields.update(parent_session_id=parent, relation_kind="spawned_from_finding",
                      relation_finding_id=data.get("finding_id"))
    try:
        request = AgentQueryRequest(**{k: v for k, v in fields.items() if v is not None})
        response = await start_run(request, user, db)
    except HTTPException as exc:
        detail = exc.detail.get("message") if isinstance(exc.detail, dict) else exc.detail
        fire.status, fire.reason = "refused", str(detail)[:500]
        return
    except Exception as exc:
        fire.status, fire.reason = "failed", f"{type(exc).__name__}: {str(exc)[:400]}"
        return
    fire.status = "started"
    fire.session_id = getattr(response, "session_id", None)
    fire.started_at = datetime.utcnow()


def wake() -> None:
    loop, event = _loop, _wake
    if loop is not None and event is not None:
        try:
            loop.call_soon_threadsafe(event.set)
        except RuntimeError:
            pass


async def trigger_loop(interval: float = 10.0) -> None:
    global _wake, _loop
    _loop = asyncio.get_running_loop()
    _wake = asyncio.Event()
    while True:
        try:
            await process_pending()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("trigger worker pass failed")
        try:
            await asyncio.wait_for(_wake.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass
        _wake.clear()
