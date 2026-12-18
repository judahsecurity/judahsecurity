"""Scheduled run archiving (P38).

Off twice by default: the worker starts only with
``AGENT_RUN_ARCHIVE_SCHEDULER``, and an organization is processed only when
an admin enabled its row in ``agent_run_archive_schedules``
(``PUT /agent/archives/schedule``).

A pass, for each due organization:

1. takes the org's lease with a conditional UPDATE (enabled, due, lease free
   or expired). Only the process whose UPDATE changed the row continues, so
   several backend workers never archive the same org at once;
2. runs ``run_archive.batch_archive`` for finished runs idle longer than
   ``older_than_days``. Each package is written, read back and verified
   before the conversation is trimmed (the existing verify-before-trim rule);
   a live run is skipped;
3. records the result, sets ``next_run_at`` and releases the lease (only if
   it still holds it);
4. writes ``agent.run.archive_scheduled`` to the platform audit log.

Retention (f4a): ``retention_days`` (0 = off, the default) deletes the org's
archives older than N days in the same lease-guarded pass, package first and
then the row (``run_archive.purge_expired``). Archives under legal hold are
never purged. An org with retention on but archiving off is still due, and
only purges.

q5: while the pass runs, a :class:`~app.services.lease_keeper.LeaseKeeper`
renews the lease every ``HEARTBEAT_SECONDS`` (a DB call in its own thread,
with a timeout). The pass checks the lease before each run it archives and
each archive it purges; once a renewal fails, times out or finds the lease
taken, or the local deadline passes, the pass stops, writes no result and
gives the lease back only if it still holds it.
"""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import time
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

LEASE_SECONDS = 3600
HEARTBEAT_SECONDS = 60.0
WORKER_ID = f"{socket.gethostname()[:32]}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
LIMITS = {"older_than_days": (1, 3650), "interval_hours": (1, 24 * 30), "max_per_pass": (1, 200),
          "retention_days": (0, 36500)}
DEFAULTS = {"enabled": False, "older_than_days": 30, "trim": False, "interval_hours": 24,
            "max_per_pass": 25, "retention_days": 0}


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def _model():
    from app.models.agent_run_objects import AgentRunArchiveSchedule

    return AgentRunArchiveSchedule


def _iso(value: Any) -> Any:
    return value.isoformat() if isinstance(value, datetime) else value


def view(row: Any, organization_id: Optional[int] = None) -> Dict[str, Any]:
    from app.core.config import settings

    worker = bool(getattr(settings, "AGENT_RUN_ARCHIVE_SCHEDULER", False))
    if row is None:
        return {"organization_id": organization_id, **DEFAULTS, "next_run_at": None,
                "last_run_at": None, "last_result": None, "running": False,
                "worker_enabled": worker}
    now = datetime.utcnow()
    return {
        "organization_id": row.organization_id, "enabled": bool(row.enabled),
        "older_than_days": row.older_than_days, "trim": bool(row.trim),
        "interval_hours": row.interval_hours, "max_per_pass": row.max_per_pass,
        "retention_days": int(getattr(row, "retention_days", 0) or 0),
        "next_run_at": _iso(row.next_run_at), "last_run_at": _iso(row.last_run_at),
        "last_result": row.last_result,
        "running": bool(row.lease_until and row.lease_until > now),
        "updated_by": row.updated_by, "updated_at": _iso(row.updated_at),
        "worker_enabled": worker,
    }


def get(db: Any, organization_id: int) -> Dict[str, Any]:
    return view(db.get(_model(), int(organization_id)), int(organization_id))


def save(db: Any, organization_id: int, data: Dict[str, Any], *, by: str) -> Dict[str, Any]:
    model = _model()
    row = db.get(model, int(organization_id))
    if row is None:
        row = model(organization_id=int(organization_id), **DEFAULTS)
        db.add(row)
    retention_before = int(getattr(row, "retention_days", 0) or 0)
    for key, (low, high) in LIMITS.items():
        if key in data and data[key] is not None:
            try:
                value = int(data[key])
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{key} must be an integer") from exc
            if not low <= value <= high:
                raise ValueError(f"{key} must be between {low} and {high}")
            setattr(row, key, value)
    if "trim" in data and data["trim"] is not None:
        row.trim = bool(data["trim"])
    if "enabled" in data and data["enabled"] is not None:
        enabling = bool(data["enabled"]) and not row.enabled
        row.enabled = bool(data["enabled"])
        if enabling:
            row.next_run_at = datetime.utcnow()  # first pass at the next worker tick
    if retention_before <= 0 < int(row.retention_days or 0):
        row.next_run_at = datetime.utcnow()
    row.updated_by = str(by)[:64]
    row.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(row)
    return view(row)


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------


def due_organizations(now: Optional[datetime] = None) -> List[int]:
    model = _model()
    now = now or datetime.utcnow()
    with _session() as db:
        rows = db.query(model.organization_id).filter(
            (model.enabled.is_(True)) | (model.retention_days > 0),
            (model.next_run_at.is_(None)) | (model.next_run_at <= now),
            (model.lease_until.is_(None)) | (model.lease_until < now)).all()
    return [int(r[0]) for r in rows]


def acquire(organization_id: int, now: Optional[datetime] = None,
            worker_id: str = WORKER_ID) -> Optional[Dict[str, Any]]:
    """Take the org's lease when it is enabled and due; None if someone else has it."""
    model = _model()
    now = now or datetime.utcnow()
    with _session() as db:
        changed = (db.query(model)
                   .filter(model.organization_id == int(organization_id),
                           (model.enabled.is_(True)) | (model.retention_days > 0),
                           (model.next_run_at.is_(None)) | (model.next_run_at <= now),
                           (model.lease_until.is_(None)) | (model.lease_until < now))
                   .update({"lease_owner": worker_id,
                            "lease_until": now + timedelta(seconds=LEASE_SECONDS)},
                           synchronize_session=False))
        db.commit()
        if changed != 1:
            return None
        row = db.get(model, int(organization_id))
        return {"organization_id": row.organization_id, "older_than_days": row.older_than_days,
                "trim": bool(row.trim), "interval_hours": row.interval_hours,
                "max_per_pass": row.max_per_pass, "enabled": bool(row.enabled),
                "retention_days": int(row.retention_days or 0)}


def renew(organization_id: int, worker_id: str = WORKER_ID) -> bool:
    """Extend this worker's lease (blocking). False when it is no longer ours."""
    model = _model()
    with _session() as db:
        changed = (db.query(model).filter(model.organization_id == int(organization_id),
                                          model.lease_owner == worker_id)
                   .update({"lease_until": datetime.utcnow() + timedelta(seconds=LEASE_SECONDS)},
                           synchronize_session=False))
        db.commit()
        return changed == 1


def abandon(organization_id: int, *, worker_id: str = WORKER_ID) -> bool:
    """Drop a lease this worker still holds after it stopped early (no reschedule)."""
    model = _model()
    with _session() as db:
        changed = (db.query(model).filter(model.organization_id == int(organization_id),
                                          model.lease_owner == worker_id)
                   .update({"lease_owner": None, "lease_until": None}, synchronize_session=False))
        db.commit()
        return changed == 1


def release(organization_id: int, result: Dict[str, Any], *, interval_hours: int,
            now: Optional[datetime] = None, worker_id: str = WORKER_ID) -> bool:
    model = _model()
    now = now or datetime.utcnow()
    with _session() as db:
        row = db.get(model, int(organization_id))
        if row is None or row.lease_owner != worker_id:
            return False
        row.last_run_at = now
        row.next_run_at = now + timedelta(hours=max(1, int(interval_hours)))
        row.last_result = result
        row.lease_owner = None
        row.lease_until = None
        db.commit()
        return True


def _summary(batch: Dict[str, Any]) -> Dict[str, Any]:
    return {"archived": len(batch.get("archived") or []), "skipped": len(batch.get("skipped") or []),
            "failed": len(batch.get("failed") or []),
            "archived_sessions": [a.get("session_id") for a in batch.get("archived") or []][:50],
            "errors": (batch.get("failed") or [])[:10], "cutoff": batch.get("cutoff")}


def run_org(organization_id: int, *, now: Optional[datetime] = None,
            worker_id: str = WORKER_ID) -> Optional[Dict[str, Any]]:
    """One lease-guarded pass for one org (blocking). None when not taken."""
    from app.services import platform_audit
    from app.services.agent import run_archive
    from app.services.lease_keeper import LeaseKeeper, LeaseLost

    granted_at = time.monotonic()
    lease = acquire(organization_id, now, worker_id)
    if lease is None:
        return None
    keeper = LeaseKeeper(lambda: renew(organization_id, worker_id), lease_seconds=LEASE_SECONDS,
                         interval=HEARTBEAT_SECONDS, granted_at=granted_at,
                         name=f"archive-schedule-{organization_id}")
    lost = None
    with keeper:
        try:
            if lease.get("enabled", True):
                batch = run_archive.batch_archive(
                    organization_id, older_than_days=lease["older_than_days"], trim=lease["trim"],
                    created_by="system:archive-scheduler", limit=lease["max_per_pass"],
                    checkpoint=keeper.check)
            else:
                batch = {}
            summary = _summary(batch)
            outcome = "success" if not summary["failed"] else "partial"
        except LeaseLost as exc:
            lost = str(exc)
            summary = {"archived": 0, "skipped": 0, "failed": 0}
            outcome = "failure"
        except Exception as exc:
            logger.exception("scheduled archive pass failed for org %s", organization_id)
            summary = {"archived": 0, "skipped": 0, "failed": 0, "error": str(exc)[:300]}
            outcome = "failure"
        if lease.get("retention_days") and not lost:
            try:
                purged = run_archive.purge_expired(organization_id, lease["retention_days"],
                                                   checkpoint=keeper.check)
                summary["purged"] = len(purged["deleted"])
                summary["purge_refused"] = purged["refused"][:10]
                if purged["refused"]:
                    outcome = "partial" if outcome == "success" else outcome
            except LeaseLost as exc:
                lost = str(exc)
                outcome = "failure"
            except Exception as exc:
                logger.exception("archive retention purge failed for org %s", organization_id)
                summary["purge_error"] = str(exc)[:300]
                outcome = "partial" if outcome == "success" else outcome
    if lost:
        # Another worker may own the org now: write no result, reschedule nothing.
        logger.warning("scheduled archive pass stopped for org %s: %s", organization_id, lost)
        summary["error"] = f"stopped: the lease was lost ({lost})"[:300]
        summary["lease_lost"] = True
        abandon(organization_id, worker_id=worker_id)
    else:
        release(organization_id, summary, interval_hours=lease["interval_hours"], now=now,
                worker_id=worker_id)
    try:
        platform_audit.record(
            "agent.run.archive_scheduled", organization_id=organization_id,
            actor="system:archive-scheduler", target=f"older than {lease['older_than_days']}d",
            outcome=outcome, detail={**summary, "trim": lease["trim"], "worker": worker_id,
                    "retention_days": lease.get("retention_days", 0)})
    except Exception:
        logger.debug("archive schedule audit failed", exc_info=True)
    return summary


async def process_due() -> List[Dict[str, Any]]:
    results = []
    for organization_id in await asyncio.to_thread(due_organizations):
        summary = await asyncio.to_thread(run_org, organization_id)
        if summary is not None:
            results.append({"organization_id": organization_id, **summary})
    return results


async def schedule_loop(interval: float = 300.0) -> None:
    interval = max(30.0, float(interval or 300))
    while True:
        try:
            await process_due()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("archive schedule pass failed")
        await asyncio.sleep(interval)


__all__ = ["get", "save", "view", "acquire", "renew", "abandon", "release", "run_org", "process_due",
           "schedule_loop", "due_organizations"]
