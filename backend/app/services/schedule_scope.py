"""Scan schedules stay inside the organization's approved scope (m3).

s3 checked schedule targets when a schedule is created, updated or run by
hand. The schedule worker only ran the RoE check when a schedule fired, and
schedules created before s3 were never re-checked. This module closes both:

* **At fire time** (``filter_targets``): every target the schedule resolved
  (explicit, from labels, or every in-scope asset and netblock) goes through
  the shared check (``target_scope.OrgTargetScope``) before anything is
  queued. Refused targets are skipped, each with an audit row
  ``scan_schedule.target_refused`` (actor ``scheduler``), and listed on the
  schedule (``scope_refusals``, ``scope_status`` = ``partial``) and on the
  scans it queues (``config.scope_refused_targets``). When every target is
  refused, nothing runs: the schedule records ``failed_scope`` and its
  ``last_error``, and a failed scan row names the refused targets. When the
  scope cannot be read, every target is refused (fail closed).
* **Once at startup** (``flag_existing_schedules``): schedules with explicit
  targets are re-checked; one with out-of-scope targets is marked
  ``scope_status`` = ``flagged`` with the refusals (and an audit row
  ``scan_schedule.scope_flagged`` when the flag is new). Nothing is deleted
  or disabled; the targets are skipped when the schedule fires.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

STATUS_OK = "ok"
STATUS_PARTIAL = "partial"
STATUS_FAILED = "failed_scope"
STATUS_FLAGGED = "flagged"
MAX_AUDIT_ROWS = 50
MAX_LISTED = 200


def _now() -> datetime:
    return datetime.now(timezone.utc)


def check_targets(db, organization_id: int, targets: Iterable[Any]) -> Tuple[List[str], List[Dict[str, str]]]:
    """``(kept, refused)``: every target through the shared org-scope check.
    ``refused`` items are ``{"target", "reason"}``. Fails closed."""
    from app.services.target_scope import OrgTargetScope

    items = [str(t).strip() for t in targets or [] if str(t or "").strip()]
    try:
        scope = OrgTargetScope.load(db, int(organization_id))
    except Exception as exc:
        reason = f"the organization's scope could not be checked ({type(exc).__name__})"
        return [], [{"target": t[:300], "reason": reason} for t in items]
    kept: List[str] = []
    refused: List[Dict[str, str]] = []
    for target in items:
        ok, reason = scope.check(target)
        if ok:
            kept.append(target)
        else:
            refused.append({"target": target[:300], "reason": str(reason)[:300]})
    return kept, refused


def _audit(action: str, schedule, refused: List[Dict[str, str]], detail_extra: Optional[dict] = None) -> None:
    from app.services.platform_audit import record

    for item in refused[:MAX_AUDIT_ROWS]:
        record(action, organization_id=schedule.organization_id, target=item["target"][:500],
               outcome="refused", actor="scheduler",
               detail={"schedule_id": schedule.id, "schedule_name": schedule.name,
                       "reason": item["reason"], **(detail_extra or {})})
    if len(refused) > MAX_AUDIT_ROWS:
        record(action, organization_id=schedule.organization_id,
               target=f"{len(refused) - MAX_AUDIT_ROWS} more targets", outcome="refused",
               actor="scheduler",
               detail={"schedule_id": schedule.id, "more": len(refused) - MAX_AUDIT_ROWS,
                       **(detail_extra or {})})


def summary(refused: List[Dict[str, str]], total: int) -> str:
    shown = "; ".join(f"{r['target']} ({r['reason']})" for r in refused[:5])
    more = f"; and {len(refused) - 5} more" if len(refused) > 5 else ""
    if len(refused) >= total:
        return (f"All {total} target(s) are outside the organization's approved scope, "
                f"nothing was run: {shown}{more}")[:2000]
    return (f"{len(refused)} of {total} target(s) skipped as outside the organization's "
            f"approved scope: {shown}{more}")[:2000]


def filter_targets(db, schedule, targets: List[str]) -> Tuple[List[str], List[Dict[str, str]]]:
    """Fire-time check: kept targets, refused targets (audited, recorded on
    the schedule). The caller stops when nothing is kept."""
    kept, refused = check_targets(db, schedule.organization_id, targets)
    schedule.scope_checked_at = _now()
    schedule.scope_refusals = refused[:MAX_LISTED]
    if not refused:
        schedule.scope_status = STATUS_OK
        return kept, refused
    _audit("scan_schedule.target_refused", schedule, refused, {"phase": "fire"})
    schedule.scope_status = STATUS_PARTIAL if kept else STATUS_FAILED
    logger.warning("Schedule %s: %s", schedule.id, summary(refused, len(targets)))
    return kept, refused


def record_failed_run(db, schedule, refused: List[Dict[str, str]], total: int) -> Optional[Any]:
    """Every target refused: the schedule and a failed scan row say why."""
    from app.models.scan import Scan, ScanStatus
    from app.services.scan_registry import resolve_scan_type

    message = summary(refused, total)
    schedule.last_error = message
    schedule.scope_status = STATUS_FAILED
    schedule.consecutive_failures = (schedule.consecutive_failures or 0) + 1
    schedule.last_run_at = _now()
    try:
        scan_type = resolve_scan_type(schedule.scan_type)
    except Exception:
        return None
    now = datetime.utcnow()
    scan = Scan(
        name=f"[Scheduled] {schedule.name} (refused: out of scope)",
        scan_type=scan_type,
        organization_id=schedule.organization_id,
        targets=[],
        config={"triggered_by_schedule": schedule.id, "schedule_name": schedule.name,
                "schedule_scan_type": schedule.scan_type, "scope_status": STATUS_FAILED,
                "scope_refused_targets": refused[:MAX_LISTED]},
        started_by="scheduler",
        status=ScanStatus.FAILED,
        error_message=message,
        started_at=now,
        completed_at=now,
    )
    db.add(scan)
    db.flush()
    schedule.last_scan_id = scan.id
    return scan


def note_on_config(config: dict, refused: List[Dict[str, str]]) -> dict:
    """Scan config with the refused targets listed (visible on the run)."""
    if not refused:
        return config
    return {**config, "scope_status": STATUS_PARTIAL,
            "scope_refused_targets": refused[:MAX_LISTED]}


def clear_after_update(schedule) -> None:
    """A create / update passed the route check: the static targets are in scope."""
    schedule.scope_status = STATUS_OK
    schedule.scope_refusals = []
    schedule.scope_checked_at = _now()


def flag_existing_schedules(db) -> Dict[str, int]:
    """One pass over schedules with explicit targets; flag (never delete) the
    ones with out-of-scope targets. Label / auto-targeted schedules resolve
    their targets when they fire and are checked then."""
    from app.models.scan_schedule import ScanSchedule

    stats = {"checked": 0, "flagged": 0, "cleared": 0}
    schedules = db.query(ScanSchedule).all()
    for schedule in schedules:
        targets = [t for t in (schedule.targets or []) if str(t or "").strip()]
        if not targets:
            continue
        stats["checked"] += 1
        _kept, refused = check_targets(db, schedule.organization_id, targets)
        previous = {r.get("target") for r in (schedule.scope_refusals or []) if isinstance(r, dict)}
        if refused:
            was_flagged = schedule.scope_status in (STATUS_FLAGGED, STATUS_PARTIAL, STATUS_FAILED)
            new_targets = {r["target"] for r in refused} - previous
            schedule.scope_status = STATUS_FLAGGED
            schedule.scope_refusals = refused[:MAX_LISTED]
            schedule.scope_checked_at = _now()
            if not was_flagged or new_targets:
                _audit("scan_schedule.scope_flagged", schedule,
                       [r for r in refused if r["target"] in new_targets] or refused,
                       {"phase": "startup_check"})
                stats["flagged"] += 1
        elif schedule.scope_status == STATUS_FLAGGED:
            clear_after_update(schedule)
            stats["cleared"] += 1
    db.commit()
    return stats


def run_startup_check() -> Dict[str, int]:
    """Blocking: own session; logs and swallows errors (startup must go on)."""
    from app.db.database import SessionLocal

    db = SessionLocal()
    try:
        stats = flag_existing_schedules(db)
        if stats["flagged"]:
            logger.warning("Scan schedules with targets outside their organization's scope: %s "
                           "(flagged, not deleted; the targets are skipped when they fire)", stats)
        return stats
    except Exception:
        logger.exception("scan schedule scope check failed")
        db.rollback()
        return {"checked": 0, "flagged": 0, "cleared": 0}
    finally:
        db.close()


__all__ = [
    "STATUS_FAILED", "STATUS_FLAGGED", "STATUS_OK", "STATUS_PARTIAL", "check_targets",
    "clear_after_update", "filter_targets", "flag_existing_schedules", "note_on_config",
    "record_failed_run", "run_startup_check", "summary",
]
