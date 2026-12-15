"""Enrichment of assets the agent inserts (f6, parity P41).

An in-scope asset added by ``add_asset`` is queued for a DNS resolution and
an HTTP probe through the existing scanner jobs (``Scan`` rows of type
``dns_resolution`` and ``http_probe``, picked up by the scanner worker like
any other scan, and sent to SQS when configured). Nothing here touches the
network itself.

Gates, all fail closed:

* ``AGENT_ASSET_ENRICHMENT`` (global, default off) and the organization's
  ``asset_enrichment`` switch (``on``/``off``, default ``on``). An unreadable
  setting means off.
* scope: the caller passes only hosts classified in scope; the asset rules
  are checked again here and an unreadable rule set means no enrichment.
* dedupe: an asset queued within ``AGENT_ASSET_ENRICHMENT_DEDUPE_HOURS`` is
  not queued again (marker in the asset's metadata).
* rate: at most ``AGENT_ASSET_ENRICHMENT_PER_HOUR`` hosts per organization per
  rolling hour, counted from the scan rows themselves (shared by every
  process). IP literals get the HTTP probe only.

Blocking (database); call off the event loop.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

STARTED_BY = "agent:enrichment"


def _settings():
    from app.core.config import settings

    per_hour = max(0, int(getattr(settings, "AGENT_ASSET_ENRICHMENT_PER_HOUR", 30) or 0))
    dedupe = max(0.0, float(getattr(settings, "AGENT_ASSET_ENRICHMENT_DEDUPE_HOURS", 24) or 0))
    return per_hour, dedupe


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def enqueue(organization_id: int, asset_id: int, host: str, *, session_id: Optional[str] = None,
            db: Any = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Queue DNS + HTTP enrichment for one in-scope asset. Never raises."""
    from app.services.agent.integration_settings import enrichment_enabled

    if not enrichment_enabled(organization_id):
        return {"queued": False, "reason": "enrichment is off"}
    own = db is None
    if own:
        from app.db.database import SessionLocal

        db = SessionLocal()
    try:
        return _enqueue(db, int(organization_id), int(asset_id), host, session_id,
                        now or datetime.utcnow())
    except Exception as exc:
        db.rollback()
        logger.warning("Asset enrichment of %s not queued (%s)", host, type(exc).__name__)
        return {"queued": False, "reason": f"not queued ({type(exc).__name__})"}
    finally:
        if own:
            db.close()


def _enqueue(db: Any, org: int, asset_id: int, host: str, session_id: Optional[str],
             now: datetime) -> Dict[str, Any]:
    from app.models.asset import Asset
    from app.models.scan import Scan, ScanStatus, ScanType
    from app.services.asset_scope_rules import AssetRulesUnavailable, load_rules

    per_hour, dedupe_hours = _settings()
    if per_hour <= 0:
        return {"queued": False, "reason": "enrichment rate is 0"}
    asset = db.query(Asset).filter(Asset.id == asset_id, Asset.organization_id == org).first()
    if asset is None:
        return {"queued": False, "reason": "asset not found"}
    if asset.in_scope is False:
        return {"queued": False, "reason": "asset is out of scope"}
    try:
        if not load_rules(db, org, session_id).allows(host):
            return {"queued": False, "reason": "refused by an asset rule"}
    except AssetRulesUnavailable:
        return {"queued": False, "reason": "asset rules unavailable"}
    meta = dict(asset.metadata_ or {})
    marker = meta.get("enrichment") if isinstance(meta.get("enrichment"), dict) else {}
    queued_at = marker.get("queued_at")
    if queued_at and dedupe_hours:
        try:
            if now - datetime.fromisoformat(str(queued_at)) < timedelta(hours=dedupe_hours):
                return {"queued": False, "reason": "already queued recently",
                        "scan_ids": marker.get("scan_ids") or []}
        except ValueError:
            pass
    since = now - timedelta(hours=1)
    used = (db.query(Scan.id)
            .filter(Scan.organization_id == org, Scan.started_by == STARTED_BY,
                    Scan.created_at >= since)
            .count())
    jobs = [ScanType.HTTP_PROBE] if _is_ip(host) else [ScanType.DNS_RESOLUTION, ScanType.HTTP_PROBE]
    # Each host costs up to two scan rows; the limit is in hosts.
    if used + len(jobs) > per_hour * 2:
        return {"queued": False, "reason": f"organization enrichment limit reached ({per_hour}/hour)"}
    rows = []
    for kind in jobs:
        row = Scan(name=f"Agent enrichment: {kind.value} {host}"[:255], scan_type=kind,
                   organization_id=org, targets=[host],
                   config={"created_by": "agent_enrichment", "asset_id": asset_id,
                           "session_id": session_id or "", "limit": 1},
                   status=ScanStatus.PENDING, started_by=STARTED_BY, created_at=now)
        db.add(row)
        rows.append(row)
    db.flush()
    meta["enrichment"] = {"queued_at": now.isoformat(), "scan_ids": [r.id for r in rows],
                          "session_id": session_id or ""}
    asset.metadata_ = meta
    db.commit()
    for row in rows:
        try:
            from app.api.routes.scans import send_scan_to_sqs

            send_scan_to_sqs(row)
        except Exception:
            logger.debug("enrichment scan %s not sent to SQS", row.id, exc_info=True)
    return {"queued": True, "scan_ids": [r.id for r in rows],
            "jobs": [k.value for k in jobs]}


__all__ = ["STARTED_BY", "enqueue"]
