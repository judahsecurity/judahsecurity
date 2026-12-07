"""
Screenshot Scheduler Worker

This worker runs scheduled screenshot jobs for all organizations.
Can be triggered via cron job or as a background task.

Usage:
    # Run as a standalone script
    python -m app.workers.screenshot_scheduler
    
    # Or schedule via cron (daily at 2 AM UTC)
    0 2 * * * cd /app && python -m app.workers.screenshot_scheduler
"""

import asyncio
import logging
from datetime import datetime, timedelta
from typing import List

from sqlalchemy.orm import Session

from app.db.database import SessionLocal
from app.models.asset import Asset, AssetType, AssetStatus
from app.models.screenshot import ScreenshotSchedule
from app.models.organization import Organization
from app.services.screenshot_service import (
    ScreenshotCaptureConfig,
    capture_urls,
    get_engine_status,
    record_screenshot,
)
from app.services.screenshot_storage import normalize_capture_url

logger = logging.getLogger(__name__)


class ScreenshotScheduler:
    """
    Scheduler for running automated screenshot jobs.
    """
    
    # Default web-accessible asset types
    WEB_ASSET_TYPES = [AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.URL]
    
    async def _capture_for_assets(self, db: Session, organization_id: int, assets: List[Asset],
                                  config: ScreenshotCaptureConfig) -> dict:
        """Capture every asset's URL in one engine run and store the results."""
        urls: List[str] = []
        asset_url_map = {}
        for asset in assets:
            url = normalize_capture_url(getattr(asset, "live_url", None) or asset.value)
            if url not in asset_url_map:
                urls.append(url)
                asset_url_map[url] = asset

        results = await capture_urls(urls, organization_id, config)
        successful = failed = 0
        for result in results:
            asset = asset_url_map.get(result.url)
            if not asset:
                continue
            record_screenshot(db, asset, result)
            if result.success:
                successful += 1
            else:
                failed += 1
        db.commit()
        return {"total": len(results), "successful": successful, "failed": failed}
    
    async def run_scheduled_jobs(self) -> dict:
        """
        Run all due scheduled screenshot jobs.
        
        Returns:
            Summary of jobs run and results
        """
        db = SessionLocal()
        results = {
            "jobs_run": 0,
            "successful": 0,
            "failed": 0,
            "total_screenshots": 0,
            "errors": []
        }
        
        try:
            status = get_engine_status()
            if not status["capture_available"]:
                logger.error(f"Screenshot capture unavailable: {status.get('error')}")
                results["errors"].append(f"Screenshot capture unavailable: {status.get('error')}")
                return results
            
            # Get all active schedules that are due
            now = datetime.utcnow()
            schedules = db.query(ScreenshotSchedule).filter(
                ScreenshotSchedule.is_active == True,
                ScreenshotSchedule.next_run <= now
            ).all()
            
            if not schedules:
                logger.info("No scheduled screenshot jobs due at this time")
                # Also run default daily screenshots for orgs without schedules
                await self._run_default_screenshots(db, results)
                return results
            
            for schedule in schedules:
                try:
                    logger.info(f"Running scheduled job: {schedule.name} for org {schedule.organization_id}")
                    job_result = await self._run_schedule(db, schedule)
                    
                    results["jobs_run"] += 1
                    results["total_screenshots"] += job_result["total"]
                    results["successful"] += job_result["successful"]
                    results["failed"] += job_result["failed"]
                    
                    # Update schedule
                    schedule.last_run = now
                    schedule.total_runs += 1
                    schedule.successful_captures += job_result["successful"]
                    schedule.failed_captures += job_result["failed"]
                    
                    # Calculate next run
                    schedule.next_run = self._calculate_next_run(schedule)
                    
                    db.commit()
                    
                except Exception as e:
                    logger.error(f"Error running schedule {schedule.id}: {e}")
                    results["errors"].append(f"Schedule {schedule.id}: {str(e)}")
            
        except Exception as e:
            logger.error(f"Error in scheduled jobs: {e}")
            results["errors"].append(str(e))
        finally:
            db.close()
        
        return results
    
    async def _run_schedule(self, db: Session, schedule: ScreenshotSchedule) -> dict:
        """
        Run a specific schedule.
        
        Args:
            db: Database session
            schedule: The schedule to run
            
        Returns:
            Results dictionary
        """
        # Build asset query
        query = db.query(Asset).filter(
            Asset.organization_id == schedule.organization_id,
            Asset.status != AssetStatus.ARCHIVED,
            Asset.is_monitored == True
        )
        
        # Filter by asset types
        if schedule.asset_types:
            type_enums = [AssetType(t) for t in schedule.asset_types if t in [e.value for e in AssetType]]
            query = query.filter(Asset.asset_type.in_(type_enums))
        else:
            query = query.filter(Asset.asset_type.in_(self.WEB_ASSET_TYPES))
        
        # Filter by tags
        if schedule.include_tags:
            from sqlalchemy import or_
            tag_conditions = [Asset.tags.contains([tag]) for tag in schedule.include_tags]
            query = query.filter(or_(*tag_conditions))
        
        if schedule.exclude_tags:
            for tag in schedule.exclude_tags:
                query = query.filter(~Asset.tags.contains([tag]))
        
        assets = query.all()
        
        if not assets:
            logger.info(f"No assets found for schedule {schedule.id}")
            return {"total": 0, "successful": 0, "failed": 0}
        
        config = ScreenshotCaptureConfig(
            timeout=schedule.timeout or 30,
            threads=schedule.threads or ScreenshotCaptureConfig.threads,
            delay=schedule.delay or ScreenshotCaptureConfig.delay,
        )
        return await self._capture_for_assets(db, schedule.organization_id, assets, config)
    
    async def _run_default_screenshots(self, db: Session, results: dict):
        """
        Run default daily screenshots for organizations without schedules.
        """
        # Get organizations without active schedules
        orgs_with_schedules = db.query(ScreenshotSchedule.organization_id).filter(
            ScreenshotSchedule.is_active == True
        ).distinct().all()
        orgs_with_schedules_ids = [o[0] for o in orgs_with_schedules]
        
        # Get all organizations
        all_orgs = db.query(Organization).filter(
            ~Organization.id.in_(orgs_with_schedules_ids) if orgs_with_schedules_ids else True
        ).all()
        
        for org in all_orgs:
            # Get web assets for this org
            assets = db.query(Asset).filter(
                Asset.organization_id == org.id,
                Asset.status != AssetStatus.ARCHIVED,
                Asset.is_monitored == True,
                Asset.asset_type.in_(self.WEB_ASSET_TYPES)
            ).all()
            
            if not assets:
                continue
            
            logger.info(f"Running default screenshots for org {org.id}: {len(assets)} assets")
            
            job = await self._capture_for_assets(db, org.id, assets, ScreenshotCaptureConfig())
            results["successful"] += job["successful"]
            results["failed"] += job["failed"]
            results["total_screenshots"] += job["total"]
    
    def _calculate_next_run(self, schedule: ScreenshotSchedule) -> datetime:
        """Calculate the next run time based on frequency."""
        now = datetime.utcnow()
        
        if schedule.frequency == "daily":
            # Next day at 2 AM UTC
            next_run = now.replace(hour=2, minute=0, second=0, microsecond=0)
            if next_run <= now:
                next_run += timedelta(days=1)
            return next_run
        
        elif schedule.frequency == "weekly":
            # Next week, same day at 2 AM UTC
            next_run = now.replace(hour=2, minute=0, second=0, microsecond=0)
            next_run += timedelta(days=7)
            return next_run
        
        elif schedule.frequency == "monthly":
            # Next month, same day at 2 AM UTC
            next_run = now.replace(hour=2, minute=0, second=0, microsecond=0)
            if now.month == 12:
                next_run = next_run.replace(year=now.year + 1, month=1)
            else:
                next_run = next_run.replace(month=now.month + 1)
            return next_run
        
        else:
            # Default to daily
            return now + timedelta(days=1)


async def main():
    """Main entry point for the scheduler."""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    logger.info("Starting Screenshot Scheduler")
    
    scheduler = ScreenshotScheduler()
    results = await scheduler.run_scheduled_jobs()
    
    logger.info("Screenshot Scheduler completed:")
    logger.info(f"  Jobs run: {results['jobs_run']}")
    logger.info(f"  Total screenshots: {results['total_screenshots']}")
    logger.info(f"  Successful: {results['successful']}")
    logger.info(f"  Failed: {results['failed']}")
    
    if results['errors']:
        logger.warning(f"  Errors: {results['errors']}")


if __name__ == "__main__":
    asyncio.run(main())















