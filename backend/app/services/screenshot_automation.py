"""
Automatic screenshots: capture new web assets, refresh old captures weekly.

The schedule worker calls ``run_screenshot_sweep`` about once an hour. For
each active organization with the ``screenshots`` settings module enabled it
picks, in order:

1. new:     live web assets that have never had a successful screenshot
2. refresh: live web assets whose latest screenshot is older than
            ``refresh_days`` (default 7; 0 turns refresh off)

and queues one SCREENSHOT scan for at most ``max_per_run`` of them. An asset
attempted in the last ``RETRY_AFTER`` is skipped, so a site that is down is
retried daily rather than every sweep. No customer setup is needed: new
assets from any discovery source are picked up by the next sweep.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, List, Optional, Tuple

from sqlalchemy import func, or_, text
from sqlalchemy.orm import Session

from app.models.asset import Asset, AssetStatus, AssetType
from app.models.project_settings import MODULE_SCREENSHOTS, ProjectSettings
from app.models.scan import Scan, ScanStatus, ScanType
from app.models.screenshot import Screenshot, ScreenshotStatus
from app.services.screenshot_storage import normalize_capture_url

logger = logging.getLogger(__name__)

WEB_ASSET_TYPES = (AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP_ADDRESS, AssetType.URL)
RETRY_AFTER = timedelta(hours=24)
TRIGGERED_BY = "auto_screenshots"
_LOCK_NAMESPACE = 0x5C4EE7  # advisory-lock namespace for the screenshot sweep


@dataclass
class SweepPlan:
    new: List[str] = field(default_factory=list)
    refresh: List[str] = field(default_factory=list)
    out_of_scope: int = 0

    @property
    def targets(self) -> List[str]:
        return self.new + self.refresh


def _url_for(asset: Asset) -> str:
    return normalize_capture_url(asset.live_url or asset.value)


def plan_sweep(db: Session, organization_id: int, config: dict, now: Optional[datetime] = None) -> SweepPlan:
    """Choose which of an organization's assets to capture on this sweep."""
    now = now or datetime.utcnow()
    max_per_run = int(config.get("max_per_run") or 200)
    refresh_days = int(config.get("refresh_days") or 0)

    last_attempt = (
        db.query(Screenshot.asset_id, func.max(Screenshot.captured_at).label("at"))
        .group_by(Screenshot.asset_id)
        .subquery()
    )
    latest_success = db.query(Screenshot.id, Screenshot.captured_at).filter(
        Screenshot.status == ScreenshotStatus.SUCCESS
    ).subquery()

    base = (
        db.query(Asset)
        .outerjoin(last_attempt, last_attempt.c.asset_id == Asset.id)
        .filter(
            Asset.organization_id == organization_id,
            Asset.is_live == True,  # noqa: E712
            Asset.in_scope == True,  # noqa: E712
            or_(Asset.status.is_(None), Asset.status != AssetStatus.ARCHIVED),
            Asset.asset_type.in_(WEB_ASSET_TYPES),
            or_(last_attempt.c.at.is_(None), last_attempt.c.at < now - RETRY_AFTER),
        )
    )

    plan = SweepPlan()
    seen = set()

    def take(assets, bucket: List[str]) -> None:
        for asset in assets:
            if len(plan.targets) >= max_per_run:
                return
            url = _url_for(asset)
            if url not in seen:
                seen.add(url)
                bucket.append(url)

    new_assets = (
        base.filter(Asset.latest_screenshot_id.is_(None))
        .order_by(Asset.id.desc())  # newest discoveries first
        .limit(max_per_run)
        .all()
    )
    take(new_assets, plan.new)

    if refresh_days > 0 and len(plan.targets) < max_per_run:
        stale_assets = (
            base.join(latest_success, latest_success.c.id == Asset.latest_screenshot_id)
            .filter(latest_success.c.captured_at < now - timedelta(days=refresh_days))
            .order_by(latest_success.c.captured_at.asc())  # oldest captures first
            .limit(max_per_run)
            .all()
        )
        take(stale_assets, plan.refresh)
    return plan


def _drop_out_of_scope(db: Session, organization_id: int, plan: SweepPlan) -> None:
    """Remove targets the org's Rules of Engagement exclude (no-op when RoE is off)."""
    from app.services import roe_service

    allowed, _reason, rejected = roe_service.check_targets(
        db, organization_id, plan.targets, scan_type="screenshot"
    )
    if allowed or not rejected:
        return
    blocked = set(rejected)
    plan.new = [u for u in plan.new if u not in blocked]
    plan.refresh = [u for u in plan.refresh if u not in blocked]
    plan.out_of_scope = len(blocked)


def queue_org_sweep(
    db: Session,
    organization,
    send: Callable[[Scan], bool],
    now: Optional[datetime] = None,
) -> Optional[Scan]:
    """Queue one automatic screenshot scan for an organization, or None if nothing is due."""
    config = ProjectSettings.get_config(db, organization.id, MODULE_SCREENSHOTS)
    if not config.get("enabled", True):
        return None

    # Competing schedule workers: only one may plan this org at a time. The
    # transaction-scoped lock is released by the commit that stores the scan.
    if db.get_bind().dialect.name == "postgresql":
        got_lock = db.execute(
            text("SELECT pg_try_advisory_xact_lock(:ns, :org)"),
            {"ns": _LOCK_NAMESPACE, "org": int(organization.id)},
        ).scalar()
        if not got_lock:
            return None

    # One automatic run at a time per org: a slow run must not pile up behind itself.
    active = db.query(Scan.id).filter(
        Scan.organization_id == organization.id,
        Scan.scan_type == ScanType.SCREENSHOT,
        Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING]),
    ).first()
    if active:
        return None

    plan = plan_sweep(db, organization.id, config, now)
    if plan.targets:
        _drop_out_of_scope(db, organization.id, plan)
    if not plan.targets:
        return None

    scan = Scan(
        name=f"[Auto] Screenshots: {len(plan.new)} new, {len(plan.refresh)} refresh - {organization.name}",
        scan_type=ScanType.SCREENSHOT,
        organization_id=organization.id,
        targets=plan.targets,
        config={
            "max_hosts": len(plan.targets),
            "timeout": 30,
            "triggered_by": TRIGGERED_BY,
            "new_assets": len(plan.new),
            "refresh_assets": len(plan.refresh),
            "out_of_scope_skipped": plan.out_of_scope,
        },
        started_by="scheduler",
        status=ScanStatus.PENDING,
    )
    db.add(scan)
    db.commit()  # commit before queueing so the scanner can always load the row
    send(scan)
    return scan


def run_screenshot_sweep(db: Session, send: Callable[[Scan], bool],
                         now: Optional[datetime] = None) -> Tuple[int, int]:
    """Sweep every active organization. Returns (orgs_queued, urls_queued)."""
    from app.models.organization import Organization

    orgs_queued = urls_queued = 0
    for org in db.query(Organization).filter(Organization.is_active == True).all():  # noqa: E712
        try:
            scan = queue_org_sweep(db, org, send, now)
        except Exception as exc:  # one org's failure must not stop the others
            db.rollback()
            logger.error("Screenshot sweep failed for org %s: %s", org.id, exc, exc_info=True)
            continue
        if scan is not None:
            orgs_queued += 1
            urls_queued += len(scan.targets or [])
            logger.info("Queued %s (scan %s)", scan.name, scan.id)
    return orgs_queued, urls_queued
