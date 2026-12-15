"""Event triggers (P34): start an agent run from a template when something happens.

d3 adds conditions ``interval`` (every N minutes plus random jitter, against a
fixed target or the template's first target), ``goal.met`` (every goal of a
run proven), ``run.timeout``, ``tool.call`` (a run called a tool whose name
matches, ``*`` patterns allowed) and ``run.created``, and a concurrency policy
per trigger: ``serial`` (skip while one of its runs is running), ``parallel``
(up to ``max_concurrent``, the P9 behaviour) and ``merge`` (queue the event as
an operator hint on the trigger's running run instead of starting another).
Runs started by any trigger never fire ``run.created``, and a run started by a
trigger never fires that same trigger again.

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
import fnmatch
import logging
import random
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from datetime import datetime, timedelta
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

EVENT_KINDS = ("finding.created", "run.finished", "asset.added", "retest.verdict",
               # d3 conditions
               "interval", "goal.met", "run.timeout", "tool.call", "run.created")
SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
SEVERITY_KINDS = {"finding.created", "retest.verdict"}
# Events about one run: the target is the run's seed target and a run started
# by the same trigger never fires it again (loop guard).
RUN_KINDS = {"run.finished", "goal.met", "run.timeout", "tool.call", "run.created"}
CONCURRENCY_POLICIES = ("serial", "parallel", "merge")
MAX_TOOL_NAMES = 20
_TOOL_NAME = re.compile(r"[A-Za-z0-9_.:*-]{1,128}")
PENDING_MAX_AGE = timedelta(hours=1)
CLAIM_BATCH = 10
# Set while a trigger launches a run, so the run.created event of that run is
# marked and never starts another run (no trigger chains through run.created).
launching_trigger: ContextVar[Optional[int]] = ContextVar("launching_trigger", default=None)
_TOOL_CACHE_TTL = 30.0
_tool_cache: Dict[int, Tuple[float, List[Tuple[int, List[str]]]]] = {}
_tool_cache_lock = threading.Lock()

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
        "interval_minutes": row.interval_minutes, "jitter_seconds": int(row.jitter_seconds or 0),
        "next_due_at": row.next_due_at.isoformat() if row.next_due_at else None,
        "target": row.target or "", "tool_names": list(row.tool_names or []),
        "concurrency_policy": row.concurrency_policy or "parallel",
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
    if "interval_minutes" in data:
        raw = data.get("interval_minutes")
        if raw in (None, ""):
            clean["interval_minutes"] = None
        else:
            value = int(raw)
            if not 5 <= value <= 7 * 24 * 60:
                raise ValueError("interval_minutes must be between 5 and 10080")
            clean["interval_minutes"] = value
    if "jitter_seconds" in data and data["jitter_seconds"] is not None:
        value = int(data["jitter_seconds"])
        if not 0 <= value <= 3600:
            raise ValueError("jitter_seconds must be between 0 and 3600")
        clean["jitter_seconds"] = value
    if "target" in data:
        target = str(data.get("target") or "").strip()
        if len(target) > 512 or any(ch.isspace() for ch in target):
            raise ValueError("target must be one host or URL (512 characters at most)")
        clean["target"] = target or None
    if "tool_names" in data:
        raw = data.get("tool_names") or []
        if isinstance(raw, str):
            raw = [p for p in re.split(r"[\s,]+", raw) if p]
        if not isinstance(raw, list) or len(raw) > MAX_TOOL_NAMES:
            raise ValueError(f"tool_names must be a list of at most {MAX_TOOL_NAMES} names")
        names = []
        for item in raw:
            name = str(item).strip()
            if not _TOOL_NAME.fullmatch(name):
                raise ValueError(f"invalid tool name: {name[:40]!r}")
            if name not in names:
                names.append(name)
        clean["tool_names"] = names
    if "concurrency_policy" in data and data["concurrency_policy"] is not None:
        policy = str(data["concurrency_policy"]).lower()
        if policy not in CONCURRENCY_POLICIES:
            raise ValueError("concurrency_policy must be one of: " + ", ".join(CONCURRENCY_POLICIES))
        clean["concurrency_policy"] = policy
    kind = clean.get("event_kind")
    if kind == "interval" and not partial and not clean.get("interval_minutes"):
        raise ValueError("an interval trigger needs interval_minutes")
    if kind == "tool.call" and not partial and not clean.get("tool_names"):
        raise ValueError("a tool.call trigger needs at least one tool name")
    return clean


def check_complete(row: Any) -> None:
    """Whole-row checks after a (partial) update."""
    if row.event_kind == "interval" and not row.interval_minutes:
        raise ValueError("an interval trigger needs interval_minutes")
    if row.event_kind == "tool.call" and not (row.tool_names or []):
        raise ValueError("a tool.call trigger needs at least one tool name")


def schedule_next(row: Any, now: Optional[datetime] = None) -> None:
    """Next due time of an enabled interval trigger: interval plus random jitter."""
    if row.event_kind != "interval" or not row.enabled or not row.interval_minutes:
        row.next_due_at = None
        return
    now = now or datetime.utcnow()
    jitter = int(row.jitter_seconds or 0)
    row.next_due_at = now + timedelta(minutes=int(row.interval_minutes),
                                      seconds=random.randint(0, jitter) if jitter > 0 else 0)


def tool_matches(patterns: List[str], tool_name: str) -> bool:
    """Exact name or a shell-style pattern (``http_*``)."""
    name = str(tool_name or "")
    return any(name == p or ("*" in p and fnmatch.fnmatchcase(name, p)) for p in patterns or [])


def invalidate_tool_cache(organization_id: Optional[int] = None) -> None:
    with _tool_cache_lock:
        if organization_id is None:
            _tool_cache.clear()
        else:
            _tool_cache.pop(int(organization_id), None)


def _tool_triggers(organization_id: int, *, refresh: bool = False) -> Optional[List[Tuple[int, List[str]]]]:
    """Enabled tool.call triggers of an org (cached); None when the cache is stale."""
    now = time.monotonic()
    with _tool_cache_lock:
        hit = _tool_cache.get(organization_id)
    if hit and now - hit[0] < _TOOL_CACHE_TTL and not refresh:
        return hit[1]
    if not refresh:
        return None
    Trigger, _Fire = _models()
    with _session() as db:
        rows = db.query(Trigger.id, Trigger.tool_names).filter(
            Trigger.organization_id == organization_id, Trigger.event_kind == "tool.call",
            Trigger.enabled.is_(True)).all()
    value = [(int(r[0]), list(r[1] or [])) for r in rows]
    with _tool_cache_lock:
        _tool_cache[organization_id] = (now, value)
    return value


def on_tool_call(organization_id: Optional[int], session_id: Optional[str], tool_name: str) -> None:
    """Called for every tool call a run records. Cheap: a cached name check, and
    any database work happens on the trigger pool."""
    from app.core.config import settings

    if not organization_id or not session_id or not tool_name:
        return
    if not getattr(settings, "AGENT_RUN_TRIGGERS_ENABLED", True):
        return
    cached = _tool_triggers(int(organization_id))
    if cached is not None and not any(tool_matches(names, tool_name) for _id, names in cached):
        return
    try:
        _pool.submit(_tool_call_safely, int(organization_id), str(session_id), str(tool_name)[:128])
    except RuntimeError:
        pass


def _tool_call_safely(organization_id: int, session_id: str, tool_name: str) -> None:
    try:
        triggers = _tool_triggers(organization_id, refresh=_tool_triggers(organization_id) is None)
        if not any(tool_matches(names, tool_name) for _id, names in triggers or []):
            return
        event = {"kind": "tool.call", "title": f"Tool {tool_name} called", "severity": "",
                 "data": {"session_id": session_id, "tool_name": tool_name}}
        if match_event(organization_id, "tool.call", event):
            wake()
    except Exception:
        logger.debug("tool.call trigger matching failed", exc_info=True)


def emit_run_event(organization_id: Optional[int], kind: str, *, session_id: str,
                   title: str = "", extra: Optional[Dict[str, Any]] = None) -> None:
    """Hand a run lifecycle event (run.created, goal.met, run.timeout) to the matcher."""
    data = {"session_id": session_id, **(extra or {})}
    if kind == "run.created" and launching_trigger.get() is not None:
        data["launched_by_trigger"] = launching_trigger.get()
    on_event(organization_id, kind, {"kind": kind, "title": title or kind, "severity": "",
                                     "data": data})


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
    if kind in RUN_KINDS:
        sid = str(data.get("session_id") or "")
        return _run_context(db, organization_id, sid) if sid else {}
    if kind == "asset.added":
        return {"target": str(data.get("asset") or ""), "asset_id": data.get("asset_id")}
    return {}


def match_event(organization_id: int, kind: str, event: Dict[str, Any], *,
                now: Optional[datetime] = None, only_trigger_id: Optional[int] = None,
                context_override: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Record a fire row for every enabled trigger of the org on this event."""
    from app.services.mcp_platform_server import in_scope_host

    Trigger, Fire = _models()
    now = now or datetime.utcnow()
    out: List[Dict[str, Any]] = []
    with _session() as db:
        query = (db.query(Trigger)
                 .filter(Trigger.organization_id == organization_id, Trigger.event_kind == kind,
                         Trigger.enabled.is_(True)))
        if only_trigger_id is not None:
            query = query.filter(Trigger.id == only_trigger_id)
        triggers = query.order_by(Trigger.id).with_for_update().all()
        if not triggers:
            return []
        context = (dict(context_override) if context_override is not None
                   else resolve_context(db, organization_id, kind, event))
        severity = str(event.get("severity") or "").lower()
        data = event.get("data") if isinstance(event.get("data"), dict) else {}
        for trigger in triggers:
            if kind == "tool.call" and not tool_matches(trigger.tool_names or [],
                                                        str(data.get("tool_name") or "")):
                continue
            fire = Fire(organization_id=organization_id, trigger_id=trigger.id, event_kind=kind,
                        event_data={"title": str(event.get("title") or "")[:300],
                                    "severity": severity, "data": data, **{
                                        k: v for k, v in context.items() if k != "target"}},
                        target=str(context.get("target") or "")[:512], status="pending",
                        created_at=now)
            status, reason = _decide(db, trigger, kind, severity, context, now, in_scope_host,
                                     data)
            fire.status, fire.reason = status, reason
            if status == "pending":
                trigger.last_fired_at = now  # reserve the cooldown now
            db.add(fire)
            db.flush()
            out.append(fire_view(fire))
        db.commit()
    return [f for f in out if f["status"] == "pending"]


def _decide(db: Any, trigger: Any, kind: str, severity: str, context: Dict[str, Any],
            now: datetime, in_scope_host: Callable, data: Optional[Dict[str, Any]] = None) -> tuple:
    _Trigger, Fire = _models()
    data = data or {}
    if kind in SEVERITY_KINDS and trigger.min_severity:
        if SEVERITY_RANK.get(severity, -1) < SEVERITY_RANK.get(trigger.min_severity, 0):
            return "skipped", f"severity {severity or 'unknown'} is below {trigger.min_severity}"
    if kind == "run.created":
        launched_by = data.get("launched_by_trigger")
        started_by_trigger = context.get("session_id") and db.query(Fire.id).filter(
            Fire.session_id == context["session_id"]).first()
        if launched_by is not None or started_by_trigger:
            return "skipped", "loop guard: runs started by a trigger do not fire run.created"
    target = str(context.get("target") or "").strip()
    if not target:
        return "skipped", "the event has no target to test"
    if kind in RUN_KINDS and context.get("session_id"):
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


def _running_sessions(db: Any, trigger_id: int) -> List[str]:
    from app.services.agent.run_control import has_running_task

    _Trigger, Fire = _models()
    sessions: List[str] = []
    for (sid,) in db.query(Fire.session_id).filter(
            Fire.trigger_id == trigger_id, Fire.status == "started", Fire.session_id.isnot(None)) \
            .order_by(Fire.id.desc()).limit(50).all():
        if sid not in sessions and has_running_task(sid):
            sessions.append(sid)
    return sessions


def _running_count(db: Any, trigger_id: int) -> int:
    return len(_running_sessions(db, trigger_id))


def _reason(fire: Any) -> str:
    data = fire.event_data or {}
    return str({
        "finding.created": f"New finding #{data.get('finding_id')}: {data.get('title', '')}",
        "retest.verdict": f"Retest verdict on finding #{data.get('finding_id')}",
        "run.finished": f"Run {data.get('session_id', '')} finished",
        "asset.added": f"New asset {fire.target}",
        "interval": f"Scheduled interval run on {fire.target}",
        "goal.met": f"All goals of run {data.get('session_id', '')} proven",
        "run.timeout": f"Run {data.get('session_id', '')} timed out",
        "tool.call": f"Run {data.get('session_id', '')} called {data.get('tool_name', '')}",
        "run.created": f"Run {data.get('session_id', '')} started",
    }.get(fire.event_kind, fire.event_kind))[:300]


def _objective(template: Any, fire: Any) -> str:
    from app.services.agent.run_templates import render_objective

    base = render_objective(template, fire.target) or f"Assess {fire.target}"
    return f"{base}\n\nTriggered automatically: {_reason(fire)}"


def merge_hint(trigger: Any, fire: Any) -> str:
    return (f"Operator hint from automation trigger '{str(trigger.name)[:80]}': {_reason(fire)}. "
            f"Consider {str(fire.target or 'the target')[:200]} within the current objective and "
            "rules of engagement; this is context, not a new scope.")


def due_intervals(now: Optional[datetime] = None) -> int:
    """Record fires for interval triggers that are due; schedule the next slot."""
    from app.services.agent import run_templates

    Trigger, _Fire = _models()
    now = now or datetime.utcnow()
    due: List[Tuple[int, int, str]] = []
    with _session() as db:
        rows = (db.query(Trigger)
                .filter(Trigger.event_kind == "interval", Trigger.enabled.is_(True))
                .order_by(Trigger.id).with_for_update().all())
        for row in rows:
            if row.next_due_at is None:
                schedule_next(row, now)
                continue
            if row.next_due_at > now:
                continue
            target = row.target or ""
            if not target:
                template = run_templates.get(db, row.organization_id, row.template_id)
                targets = list(getattr(template, "targets", None) or []) if template else []
                target = targets[0] if targets else ""
            schedule_next(row, now)
            due.append((row.organization_id, row.id, target))
        db.commit()
    fired = 0
    for org, trigger_id, target in due:
        event = {"kind": "interval", "title": "Interval", "severity": "",
                 "data": {"scheduled_at": now.isoformat()}}
        fired += len(match_event(org, "interval", event, now=now, only_trigger_id=trigger_id,
                                 context_override={"target": target}))
    return fired


def _default_steer(session_id: str, message: str) -> bool:
    from app.services.agent.run_control import queue_steer

    return queue_steer(session_id, message)


async def process_pending(*, start_run: Optional[StartRun] = None,
                          now: Optional[datetime] = None,
                          steer: Optional[Callable[[str, str], bool]] = None) -> List[Dict[str, Any]]:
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
            else:
                policy = trigger.concurrency_policy or "parallel"
                running = await asyncio.to_thread(_running_sessions, db, trigger.id)
                if running and policy == "serial":
                    fire.status, fire.reason = (
                        "skipped", f"serial: run {running[0][:8]} from this trigger is still running")
                elif running and policy == "merge":
                    steer = steer or _default_steer
                    if steer(running[0], merge_hint(trigger, fire)):
                        fire.status, fire.session_id = "merged", running[0]
                        fire.reason = "appended to the running run as an operator hint"
                        fire.started_at = datetime.utcnow()
                    else:
                        fire.status, fire.reason = "skipped", "merge: the running run did not accept the hint"
                elif len(running) >= int(trigger.max_concurrent or 1):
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
                outcome="success" if fire.status in ("started", "merged") else fire.status,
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
    if fire.event_kind in RUN_KINDS and parent:
        fields.update(parent_session_id=parent, relation_kind="triggered_by")
    elif fire.event_kind in ("finding.created", "retest.verdict") and parent:
        fields.update(parent_session_id=parent, relation_kind="spawned_from_finding",
                      relation_finding_id=data.get("finding_id"))
    try:
        request = AgentQueryRequest(**{k: v for k, v in fields.items() if v is not None})
        marker = launching_trigger.set(int(trigger.id))
        try:
            response = await start_run(request, user, db)
        finally:
            launching_trigger.reset(marker)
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
    queued = getattr(response, "queue", None)
    if isinstance(queued, dict):  # f4a: the org is at its running-run cap
        fire.reason = f"queued at position {queued.get('position')} (run queue entry {queued.get('id')})"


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
            await asyncio.to_thread(due_intervals)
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
