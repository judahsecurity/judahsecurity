"""
Screenshot Service: one entry point for every screenshot capture on the platform.

Engine order:
  1. gowitness  (parallel, records status/headers/title/tech + perceptual hash)
  2. Playwright (fallback when gowitness or its browser is unavailable)

Both engines write into the shared SCREENSHOTS_DIR volume via
``screenshot_storage`` so the API container can always serve the files.
"""

import logging
import os
import asyncio
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.db.database import SessionLocal
from app.models.asset import Asset, AssetType
from app.models.screenshot import Screenshot, ScreenshotStatus
from app.services.screenshot_storage import (
    ScreenshotResult,
    is_changed,
    normalize_capture_url,
    screenshots_root,
)

logger = logging.getLogger(__name__)

SCREENSHOTS_DIR = os.environ.get("SCREENSHOTS_DIR", "/app/data/screenshots")
DEFAULT_THREADS = int(os.environ.get("SCREENSHOT_THREADS", "8"))
# Comma-separated engine order; e.g. "playwright" to force the fallback.
ENGINE_ORDER = [
    e.strip().lower()
    for e in os.environ.get("SCREENSHOT_ENGINES", "gowitness,playwright").split(",")
    if e.strip()
]


@dataclass
class ScreenshotCaptureConfig:
    timeout: int = 30
    threads: int = DEFAULT_THREADS
    delay: int = 2
    user_agent: Optional[str] = None
    proxy: Optional[str] = None


class ScreenshotEngineUnavailable(RuntimeError):
    pass


def get_engine_status() -> Dict[str, Any]:
    """Which engines can run here, and which one captures will use."""
    from app.services import gowitness_service
    from app.services.playwright_screenshot import _check_playwright_available

    gw = gowitness_service.check_installation()
    playwright_ok = _check_playwright_available()
    available = {"gowitness": bool(gw.get("installed")), "playwright": playwright_ok}
    preferred = next((e for e in ENGINE_ORDER if available.get(e)), None)

    root = screenshots_root()
    try:
        os.makedirs(root, exist_ok=True)
        writable = os.access(root, os.W_OK)
    except OSError:
        writable = False

    return {
        "installed": bool(preferred),
        "capture_available": bool(preferred),
        "preferred_engine": preferred,
        "engine_order": ENGINE_ORDER,
        "gowitness_installed": available["gowitness"],
        "gowitness_version": gw.get("version"),
        "gowitness_path": gw.get("path"),
        "chrome_path": gw.get("chrome_path"),
        "playwright_available": playwright_ok,
        "version": gw.get("version"),
        "path": gw.get("path"),
        "screenshots_dir": root,
        "screenshots_dir_writable": writable,
        "error": None if preferred else (
            gw.get("error") or "No screenshot engine available (install gowitness or Playwright)"
        ),
    }


async def capture_urls(
    urls: List[str],
    organization_id: int,
    config: Optional[ScreenshotCaptureConfig] = None,
) -> List[ScreenshotResult]:
    """Capture URLs with the first engine that can run.

    Returns one result per distinct normalized URL (``result.url`` is the
    normalized URL). Raises ScreenshotEngineUnavailable when no engine runs.
    """
    config = config or ScreenshotCaptureConfig()
    targets = list(dict.fromkeys(normalize_capture_url(u) for u in urls if u and u.strip()))
    if not targets:
        return []

    errors: List[str] = []
    for engine in ENGINE_ORDER:
        if engine == "gowitness":
            from app.services.gowitness_service import (
                GowitnessConfig,
                GowitnessUnavailable,
                capture_screenshots_gowitness,
            )
            try:
                return await capture_screenshots_gowitness(
                    targets,
                    organization_id,
                    GowitnessConfig(
                        timeout=config.timeout,
                        threads=config.threads,
                        delay=config.delay,
                        user_agent=config.user_agent,
                        proxy=config.proxy,
                    ),
                )
            except GowitnessUnavailable as exc:
                logger.warning("gowitness unavailable, trying next engine: %s", exc)
                errors.append(f"gowitness: {exc}")
        elif engine == "playwright":
            from app.services.playwright_screenshot import (
                _check_playwright_available,
                capture_screenshots_playwright,
            )
            if not _check_playwright_available():
                errors.append("playwright: not installed")
                continue
            try:
                return await capture_screenshots_playwright(
                    targets,
                    organization_id,
                    timeout_ms=config.timeout * 1000,
                    concurrency=config.threads,
                )
            except Exception as exc:  # browser failed to launch
                logger.warning("Playwright unavailable: %s", exc)
                errors.append(f"playwright: {exc}")
    raise ScreenshotEngineUnavailable("; ".join(errors) or "No screenshot engine configured")


def record_screenshot(
    db: Session,
    asset: Asset,
    result: ScreenshotResult,
    *,
    scan_id: Optional[int] = None,
    category_override: Optional[str] = None,
) -> Screenshot:
    """Persist one capture for an asset (flushes, does not commit)."""
    previous = db.query(Screenshot).filter(
        Screenshot.asset_id == asset.id,
        Screenshot.status == ScreenshotStatus.SUCCESS,
    ).order_by(Screenshot.captured_at.desc()).first()

    screenshot = Screenshot(
        asset_id=asset.id,
        url=result.url,
        status=ScreenshotStatus.SUCCESS if result.success else ScreenshotStatus.FAILED,
        file_path=result.file_path,
        thumbnail_path=result.thumbnail_path,
        source_path=result.source_path,
        http_status=result.http_status,
        page_title=result.page_title,
        server_header=result.server_header,
        response_headers=result.response_headers,
        category=category_override or result.category,
        default_creds_detected=bool(result.default_creds),
        default_creds_info=result.default_creds,
        width=result.width,
        height=result.height,
        file_size=result.file_size,
        image_hash=result.image_hash,
        error_message=result.error_message,
        captured_at=datetime.utcnow(),
        scan_id=scan_id,
    )
    if result.success and previous is not None:
        changed, pct = is_changed(previous.image_hash, result.image_hash)
        screenshot.change_percentage = pct
        if changed:
            screenshot.has_changed = True
            screenshot.previous_screenshot_id = previous.id
    db.add(screenshot)
    db.flush()

    if result.success and screenshot.file_path:
        asset.latest_screenshot_id = screenshot.id
        try:
            from app.services.sitemap_service import link_screenshot
            link_screenshot(
                db, asset, result.url,
                screenshot_id=screenshot.id,
                http_status=result.http_status,
                response_title=result.page_title,
            )
        except Exception:
            pass
        # Saved HTML becomes an evidence file: login-form analysis and
        # web-secret rules for the page this screenshot shows.
        try:
            from app.services.sitemap_evidence_service import record_screenshot_evidence
            record_screenshot_evidence(db, asset, screenshot)
        except Exception:
            pass
    return screenshot


def _extract_hostname_from_url(url_or_host: str) -> str:
    """'https://example.com:8443/path' -> 'example.com'; bare hosts pass through lowercased."""
    url_or_host = url_or_host.strip()
    if url_or_host.startswith(("http://", "https://")):
        parsed = urlparse(url_or_host)
        return (parsed.hostname or url_or_host).lower()
    return url_or_host.lower()


def _normalize_url(url_or_host: str) -> str:
    return normalize_capture_url(url_or_host)


def _find_asset(db: Session, organization_id: int, url: str, original: Optional[str]) -> Optional[Asset]:
    hostname = _extract_hostname_from_url(url)
    asset = db.query(Asset).filter(
        Asset.organization_id == organization_id,
        Asset.value == hostname,
        Asset.asset_type.in_([AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP_ADDRESS]),
    ).first()
    if not asset:
        candidates = [c for c in (original, url) if c]
        asset = db.query(Asset).filter(
            Asset.organization_id == organization_id,
            Asset.live_url.in_(candidates),
        ).first()
    if not asset:
        asset = db.query(Asset).filter(
            Asset.organization_id == organization_id,
            Asset.value.in_([c for c in (original, url) if c]),
        ).first()
    if not asset:
        asset = db.query(Asset).filter(
            Asset.organization_id == organization_id,
            Asset.ip_address == hostname,
        ).first()
    if not asset:
        asset = db.query(Asset).filter(
            Asset.organization_id == organization_id,
            Asset.ip_addresses.contains([hostname]),
        ).first()
    return asset


def _process_capture_results(
    db: Session,
    results: List[ScreenshotResult],
    organization_id: int,
    url_to_original: dict,
    *,
    category_override: Optional[str] = None,
    scan_id: Optional[int] = None,
) -> tuple:
    """Match results to assets and store them; returns (captured, failed, assets_updated)."""
    total_captured = total_failed = assets_updated = 0
    for result in results:
        asset = _find_asset(db, organization_id, result.url, url_to_original.get(result.url))
        if not asset:
            logger.debug("No matching asset for %s", result.url)
            total_failed += 1
            continue
        shot = record_screenshot(db, asset, result, scan_id=scan_id, category_override=category_override)
        if result.success:
            total_captured += 1
            if shot.file_path:
                assets_updated += 1
        else:
            total_failed += 1
    return total_captured, total_failed, assets_updated


async def _capture_screenshots_async(
    db: Session,
    *,
    organization_id: int,
    hosts: List[str],
    max_hosts: int = 200,
    timeout: int = 30,
    threads: Optional[int] = None,
    category_override: Optional[str] = None,
    scan_id: Optional[int] = None,
) -> dict:
    """Capture screenshots for hosts/URLs and link them to the org's assets."""
    hosts_to_scan = [h.strip() for h in hosts[:max_hosts] if h and h.strip()]
    total_hosts = len(hosts_to_scan)
    if not hosts_to_scan:
        return {"hosts_requested": 0, "screenshots_captured": 0, "screenshots_failed": 0, "assets_updated": 0}

    url_to_original: Dict[str, str] = {}
    for host in hosts_to_scan:
        url_to_original.setdefault(normalize_capture_url(host), host)

    config = ScreenshotCaptureConfig(timeout=timeout, threads=threads or DEFAULT_THREADS)
    try:
        results = await capture_urls(list(url_to_original), organization_id, config)
    except ScreenshotEngineUnavailable as exc:
        logger.warning("Screenshot capture unavailable: %s", exc)
        return {
            "error": f"Screenshot capture unavailable: {exc}",
            "hosts_requested": total_hosts,
            "screenshots_captured": 0,
            "screenshots_failed": total_hosts,
            "assets_updated": 0,
        }

    engine = next((r.engine for r in results if r.engine), None)
    try:
        captured, failed, updated = _process_capture_results(
            db, results, organization_id, url_to_original,
            category_override=category_override, scan_id=scan_id,
        )
        db.commit()
    except Exception as exc:
        logger.error("Screenshot DB error: %s", exc, exc_info=True)
        db.rollback()
        return {
            "error": f"Failed to save screenshots: {exc}",
            "engine": engine,
            "hosts_requested": total_hosts,
            "screenshots_captured": 0,
            "screenshots_failed": total_hosts,
            "assets_updated": 0,
        }

    logger.info("Screenshot capture complete (%s): %d captured, %d failed", engine, captured, failed)
    return {
        "engine": engine,
        "hosts_requested": total_hosts,
        "screenshots_captured": captured,
        "screenshots_failed": failed,
        "assets_updated": updated,
    }


def run_screenshots_for_hosts(
    *,
    organization_id: int,
    hosts: Iterable[str],
    max_hosts: int = 200,
    timeout: int = 30,
) -> dict:
    """
    Synchronous entrypoint (FastAPI BackgroundTasks-friendly).
    Creates its own DB session and runs the async screenshot capture.
    
    Args:
        organization_id: Organization ID
        hosts: Iterable of hostnames to screenshot
        max_hosts: Maximum hosts to screenshot
        timeout: Timeout per screenshot
        
    Returns:
        Summary dict with capture statistics
    """
    db = SessionLocal()
    try:
        logger.info(f"Starting background screenshot capture for organization {organization_id}")
        result = asyncio.run(
            _capture_screenshots_async(
                db,
                organization_id=organization_id,
                hosts=list(hosts),
                max_hosts=max_hosts,
                timeout=timeout,
            )
        )
        logger.info(f"Background screenshot capture complete: {result}")
        return result
    except Exception as e:
        logger.error(f"Screenshot capture failed: {e}")
        return {"error": str(e)}
    finally:
        db.close()


async def capture_all_org_screenshots(
    organization_id: int,
    max_hosts: int = 500,
    timeout: int = 30,
    live_only: bool = True,
) -> dict:
    """
    Capture screenshots for all web assets in an organization.
    
    Includes domains, subdomains, and IP addresses. Prefers using the live_url
    (from HTTP probe) when available for accurate screenshots of the actual
    responding endpoint.
    
    Args:
        organization_id: Organization ID
        max_hosts: Maximum hosts to screenshot
        timeout: Timeout per screenshot
        live_only: Only include assets marked as live (recommended)
        
    Returns:
        Summary dict with capture statistics
    """
    db = SessionLocal()
    try:
        # Get all web assets for the organization
        # Include DOMAIN, SUBDOMAIN, and IP_ADDRESS types
        query = db.query(Asset).filter(
            Asset.organization_id == organization_id,
            Asset.asset_type.in_([AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP_ADDRESS]),
        )
        
        # Optionally filter to live assets only
        if live_only:
            query = query.filter(Asset.is_live == True)
        
        assets = query.limit(max_hosts).all()
        
        if not assets:
            return {
                "total_hosts": 0, 
                "message": "No assets found" + (" (try with live_only=False)" if live_only else "")
            }
        
        # Build URL list - prefer live_url (from HTTP probe) when available
        # This ensures we screenshot the actual responding endpoint
        # e.g., https://131.200.250.120/global-protect/login.esp instead of just https://131.200.250.120
        url_list = []
        for asset in assets:
            if asset.live_url:
                # Use the actual live URL from HTTP probe
                url_list.append(asset.live_url)
            elif asset.asset_type == AssetType.IP_ADDRESS:
                # For IP assets without live_url, try both HTTP and HTTPS
                url_list.append(f"https://{asset.value}")
            else:
                # For domains/subdomains without live_url
                url_list.append(f"https://{asset.value}")
        
        logger.info(f"Capturing screenshots for {len(url_list)} assets in organization {organization_id}")
        
        return await _capture_screenshots_async(
            db,
            organization_id=organization_id,
            hosts=url_list,
            max_hosts=max_hosts,
            timeout=timeout,
        )
    finally:
        db.close()
