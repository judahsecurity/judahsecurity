"""Dedupe-aware writes shared by third-party asset imports (bbot, ScopeSentry).

Callers decide scope first (``import_scope.ImportScope``); these helpers only
merge. Every free-text value from an import is stored as inert plain text:
control characters are dropped and lengths capped. Nothing here executes,
evaluates or marks up imported text, and the UI renders it as text.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Dict, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.asset import Asset, AssetStatus, AssetType
from app.services.import_scope import is_ip, normalize_host, root_domain

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SLUG = re.compile(r"[^a-z0-9]+")

HOST_TYPES = (AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP_ADDRESS)


def inert_text(value, limit: int = 2000) -> str:
    """Plain text safe to store: no control characters, bounded length."""
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return _CONTROL.sub("", value).strip()[:limit]


class MergeStats:
    KEYS = ("assets_created", "assets_updated", "ports_created", "ports_updated",
            "technologies_linked", "urls_created", "urls_updated",
            "findings_created", "findings_duplicate")

    def __init__(self) -> None:
        self.counts: Dict[str, int] = {k: 0 for k in self.KEYS}

    def bump(self, key: str, n: int = 1) -> None:
        self.counts[key] = self.counts.get(key, 0) + n


def host_asset_type(host: str) -> AssetType:
    if is_ip(host):
        return AssetType.IP_ADDRESS
    return AssetType.SUBDOMAIN if host.count(".") > 1 else AssetType.DOMAIN


def find_host_asset(db: Session, org_id: int, host: str) -> Optional[Asset]:
    return db.query(Asset).filter(
        Asset.organization_id == org_id, Asset.value == host,
        Asset.asset_type.in_(HOST_TYPES)).first()


def upsert_host(db: Session, org_id: int, host: str, *, source: str, stats: MergeStats,
                reason: str = "", ips: Optional[list] = None) -> Optional[Asset]:
    host = normalize_host(host)
    if not host:
        return None
    now = datetime.utcnow()
    asset = find_host_asset(db, org_id, host)
    if asset is not None:
        asset.last_seen = now
        stats.bump("assets_updated")
    else:
        asset = Asset(
            name=host[:255], value=host[:500], asset_type=host_asset_type(host),
            status=AssetStatus.DISCOVERED, organization_id=org_id,
            root_domain=root_domain(host), discovery_source=source[:100],
            association_reason=inert_text(reason, 500) or None,
            first_seen=now, last_seen=now, in_scope=True,
            tags=[], metadata_={}, ip_addresses=[], ip_history=[],
        )
        if is_ip(host):
            asset.ip_address = host
        db.add(asset)
        db.flush()
        stats.bump("assets_created")
    for ip in ips or []:
        ip = normalize_host(ip)
        if ip and is_ip(ip) and ip != host:
            asset.add_ip_address(ip)
    return asset


def upsert_port(db: Session, asset: Asset, port: int, *, source: str, stats: MergeStats,
                protocol: str = "tcp", service: str = "", product: str = "") -> None:
    from app.models.port_service import PortService, PortState, Protocol

    try:
        port = int(port)
    except (TypeError, ValueError):
        return
    if not 0 < port < 65536:
        return
    proto = Protocol.UDP if str(protocol).lower() == "udp" else Protocol.TCP
    now = datetime.utcnow()
    row = db.query(PortService).filter(PortService.asset_id == asset.id,
                                       PortService.port == port,
                                       PortService.protocol == proto).first()
    if row is not None:
        if service and not row.service_name:
            row.service_name = inert_text(service, 100)
        if product and not row.service_product:
            row.service_product = inert_text(product, 255)
        row.last_seen = now
        stats.bump("ports_updated")
        return
    db.add(PortService(
        asset_id=asset.id, port=port, protocol=proto, state=PortState.OPEN,
        service_name=inert_text(service, 100) or None,
        service_product=inert_text(product, 255) or None,
        discovered_by=source[:100], first_seen=now, last_seen=now,
    ))
    db.flush()
    stats.bump("ports_created")


def link_technology(db: Session, asset: Asset, name: str, *, stats: MergeStats,
                    version: str = "") -> None:
    from app.models.technology import Technology, asset_technologies

    name = inert_text(name, 200)
    slug = _SLUG.sub("-", name.lower()).strip("-")[:255]
    if not slug:
        return
    tech = db.query(Technology).filter(Technology.slug == slug).first()
    if tech is None:
        tech = Technology(name=name, slug=slug, categories=[])
        db.add(tech)
        db.flush()
    exists = db.execute(asset_technologies.select().where(
        asset_technologies.c.asset_id == asset.id,
        asset_technologies.c.technology_id == tech.id)).first()
    if exists:
        return
    db.execute(asset_technologies.insert().values(
        asset_id=asset.id, technology_id=tech.id, confidence=100,
        version=inert_text(version, 50) or None, detected_at=datetime.utcnow()))
    stats.bump("technologies_linked")


def upsert_url(db: Session, org_id: int, url: str, *, source: str, stats: MergeStats,
               parent: Optional[Asset] = None, status: Optional[int] = None,
               title: str = "") -> Optional[Asset]:
    url = inert_text(url, 500)
    if not url.lower().startswith(("http://", "https://")):
        return None
    now = datetime.utcnow()
    asset = db.query(Asset).filter(Asset.organization_id == org_id, Asset.value == url,
                                   Asset.asset_type == AssetType.URL).first()
    if asset is not None:
        asset.last_seen = now
        stats.bump("urls_updated")
    else:
        asset = Asset(
            name=url[:255], value=url, asset_type=AssetType.URL, status=AssetStatus.DISCOVERED,
            organization_id=org_id, parent_id=parent.id if parent is not None else None,
            root_domain=parent.root_domain if parent is not None else None,
            discovery_source=source[:100], first_seen=now, last_seen=now, in_scope=True,
            tags=[], metadata_={}, ip_addresses=[], ip_history=[],
        )
        db.add(asset)
        db.flush()
        stats.bump("urls_created")
    if status is not None:
        try:
            asset.http_status = int(status)
            asset.is_live = True
        except (TypeError, ValueError):
            pass
    if title:
        asset.http_title = inert_text(title, 500)
    if parent is not None and not parent.live_url:
        parent.live_url = url
    return asset


_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def upsert_finding(db: Session, asset: Asset, *, title: str, severity: str, description: str,
                   source: str, stats: MergeStats, evidence: str = "",
                   tags: Optional[list] = None) -> Tuple[Optional[object], str]:
    """Imported findings are leads: created OPEN with the import as detector.

    Deduped on (asset, title, detector). Never reactivates or changes the
    status of an existing finding.
    """
    from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus

    title = inert_text(title, 480) or "Imported finding"
    sev = str(severity or "info").strip().lower()
    sev = sev if sev in _SEVERITIES else "info"
    existing = db.query(Vulnerability).filter(
        Vulnerability.asset_id == asset.id, Vulnerability.title == title,
        Vulnerability.detected_by == source[:100]).first()
    now = datetime.utcnow()
    if existing is not None:
        existing.last_detected = now
        stats.bump("findings_duplicate")
        return existing, "duplicate"
    vuln = Vulnerability(
        title=title, description=inert_text(description, 8000) or None,
        severity=Severity(sev), asset_id=asset.id, detected_by=source[:100],
        status=VulnerabilityStatus.OPEN, tags=list(tags or []),
        evidence=inert_text(evidence, 2000) or None,
        first_detected=now, last_detected=now,
    )
    db.add(vuln)
    db.flush()
    stats.bump("findings_created")
    return vuln, "created"
