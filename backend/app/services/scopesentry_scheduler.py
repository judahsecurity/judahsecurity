"""Scheduled ScopeSentry sync (G3, follows P13b's on-demand sync).

Off twice by default: the worker starts only with
``SCOPESENTRY_SCHEDULED_SYNC``, and a connection is synced only when it has a
``sync_interval_minutes`` (NULL means on demand only).

Each tick, for every due connection:

1. take the connection's lease with a conditional UPDATE (active, interval
   set, due, lease free or expired). Only the worker whose UPDATE changed the
   row continues, so two backend processes never sync one connection at once;
2. run ``scopesentry_service.sync_integration`` (same scope rule, merge
   helpers, SSRF checks and limits as the manual sync);
3. set ``next_sync_at`` and release the lease, only if this worker still
   holds it;
4. write ``integration.scopesentry.scheduled_sync`` to the platform audit log.
"""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import uuid
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)

LEASE_SECONDS = 1800
MIN_INTERVAL, MAX_INTERVAL = 15, 10080
WORKER_ID = f"{socket.gethostname()[:32]}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def _model():
    from app.models.scopesentry_integration import ScopeSentryIntegration

    return ScopeSentryIntegration


def worker_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "SCOPESENTRY_SCHEDULED_SYNC", False))


def normalize_interval(value: Any) -> Optional[int]:
    """None/0 disables the schedule; otherwise minutes within the limits."""
    if value in (None, "", 0):
        return None
    try:
        minutes = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("sync_interval_minutes must be an integer") from exc
    if not MIN_INTERVAL <= minutes <= MAX_INTERVAL:
        raise ValueError(f"sync_interval_minutes must be between {MIN_INTERVAL} and {MAX_INTERVAL} "
                         "(or 0 to sync on demand only)")
    return minutes


def apply_interval(row: Any, value: Any, now: Optional[datetime] = None) -> None:
    """Set the interval; a new or changed interval schedules the first pass one interval out."""
    minutes = normalize_interval(value)
    if minutes == row.sync_interval_minutes:
        return
    row.sync_interval_minutes = minutes
    row.next_sync_at = ((now or datetime.utcnow()) + timedelta(minutes=minutes)) if minutes else None


def _due_filter(model, now: datetime):
    return (model.is_active.is_(True), model.sync_interval_minutes.isnot(None),
            (model.next_sync_at.is_(None)) | (model.next_sync_at <= now),
            (model.sync_lease_until.is_(None)) | (model.sync_lease_until < now))


def due_ids(now: Optional[datetime] = None) -> List[int]:
    model = _model()
    now = now or datetime.utcnow()
    with _session() as db:
        return [int(r[0]) for r in db.query(model.id).filter(*_due_filter(model, now))
                .order_by(model.next_sync_at).limit(50).all()]


def acquire(integration_id: int, now: Optional[datetime] = None, worker_id: str = WORKER_ID) -> bool:
    model = _model()
    now = now or datetime.utcnow()
    with _session() as db:
        changed = (db.query(model).filter(model.id == int(integration_id), *_due_filter(model, now))
                   .update({"sync_lease_owner": worker_id,
                            "sync_lease_until": now + timedelta(seconds=LEASE_SECONDS)},
                           synchronize_session=False))
        db.commit()
        return changed == 1


def release(integration_id: int, *, now: Optional[datetime] = None, worker_id: str = WORKER_ID) -> bool:
    model = _model()
    now = now or datetime.utcnow()
    with _session() as db:
        row = db.get(model, int(integration_id))
        if row is None or row.sync_lease_owner != worker_id:
            return False
        minutes = row.sync_interval_minutes
        row.next_sync_at = now + timedelta(minutes=minutes) if minutes else None
        row.sync_lease_owner = None
        row.sync_lease_until = None
        db.commit()
        return True


def run_one(integration_id: int, *, now: Optional[datetime] = None, worker_id: str = WORKER_ID,
            client_factory: Optional[Callable[[Any], Any]] = None) -> Optional[Dict[str, Any]]:
    """One lease-guarded sync (blocking). None when the lease was not taken."""
    from app.services import platform_audit
    from app.services import scopesentry_service as svc

    if not acquire(integration_id, now, worker_id):
        return None
    org_id, name, report = None, "", {"ok": False, "error": "connection disappeared"}
    try:
        with _session() as db:
            row = db.get(_model(), int(integration_id))
            if row is not None:
                org_id, name = row.organization_id, row.name
                client = client_factory(row) if client_factory else None
                report = svc.sync_integration(db, row, client=client)
    except Exception as exc:  # sync_integration already catches; this is a last guard
        logger.exception("scheduled ScopeSentry sync failed for %s", integration_id)
        report = {"ok": False, "error": f"Sync failed: {type(exc).__name__}"}
    finally:
        release(integration_id, now=now, worker_id=worker_id)
    try:
        platform_audit.record(
            "integration.scopesentry.scheduled_sync", organization_id=org_id,
            actor="system:scopesentry-scheduler", target=name,
            outcome="success" if report.get("ok") else "failure",
            detail={**{k: report.get(k) for k in ("imported", "out_of_scope_count", "assets_created",
                                                   "error")},
                    "integration_id": integration_id, "worker": worker_id})
    except Exception:
        logger.debug("scheduled sync audit failed", exc_info=True)
    return report


async def process_due() -> List[Dict[str, Any]]:
    results = []
    for integration_id in await asyncio.to_thread(due_ids):
        report = await asyncio.to_thread(run_one, integration_id)
        if report is not None:
            results.append({"integration_id": integration_id, "ok": bool(report.get("ok"))})
    return results


async def sync_loop(interval: float = 60.0) -> None:
    interval = max(15.0, float(interval or 60))
    while True:
        try:
            await process_due()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("ScopeSentry scheduled sync pass failed")
        await asyncio.sleep(interval)


__all__ = ["apply_interval", "normalize_interval", "acquire", "release", "run_one", "process_due",
           "sync_loop", "due_ids", "worker_enabled"]
