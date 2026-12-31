"""Saves what a David run found out about its hosts to Judah's inventory.

David reports hosts that answered him, with their web ports, endpoints,
products and login pages, and names of other hosts that their answers gave
away. The organization is the session's and never one David names, and every
host is checked against the run's scope again.

Nothing is removed, and what a person decided stays: hosts marked out of scope
are left alone. A name nobody contacted is only added below a domain that the
organization already has, as unverified.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.asset import Asset, AssetStatus, AssetType
from app.models.port_service import PortService, PortState, Protocol
from app.models.technology import Technology, asset_technologies
from app.services.david_bridge import target_host
from app.services.david_inventory import GONE, _names, _text, _url, covers
from app.services.ingestion_service import _extract_root_domain
from app.services.sitemap_service import ingest_urls_for_asset

logger = logging.getLogger(__name__)

SOURCE = "david"
MAX_HOSTS = 100
MAX_NAMES = 100
MAX_ENDPOINTS = 400  # for each host
MAX_PER_HOST = 40  # origins, technologies, login pages
HOST_TYPES = (AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP_ADDRESS)
# Products that Judah's own detection knows by another name.
SAME_PRODUCT = {"Apache httpd": "Apache", "Nuxt": "Nuxt.js"}


def _rows(value: Any, limit: int, kind: type = dict) -> list:
    return [v for v in value if isinstance(v, kind)][:limit] if isinstance(value, list) else []


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _host_assets(db: Session, organization_id: int, hosts: List[str]) -> List[Asset]:
    return (
        db.query(Asset)
        .filter(Asset.organization_id == organization_id, Asset.asset_type.in_(HOST_TYPES),
                func.lower(Asset.value).in_(hosts))
        .order_by(Asset.id)
        .all()
    )


def _new_asset(organization_id: int, host: str, **extra: Any) -> Asset:
    now = datetime.utcnow()
    kind = AssetType.IP_ADDRESS if _is_ip(host) else (
        AssetType.SUBDOMAIN if host.count(".") > 1 else AssetType.DOMAIN)
    values = {
        "name": host, "value": host, "asset_type": kind, "organization_id": organization_id,
        "root_domain": None if kind == AssetType.IP_ADDRESS else _extract_root_domain(host),
        "discovery_source": SOURCE, "first_seen": now, "last_seen": now, **extra,
    }
    return Asset(**values)


def _save_ports(db: Session, asset: Asset, origins: List[str]) -> None:
    now = datetime.utcnow()
    for origin in origins:
        u = urlsplit(origin)
        port = u.port or (443 if u.scheme == "https" else 80)
        row = (
            db.query(PortService)
            .filter(PortService.asset_id == asset.id, PortService.port == port,
                    PortService.protocol == Protocol.TCP)
            .first()
        )
        if row is None:
            row = PortService(asset_id=asset.id, port=port, protocol=Protocol.TCP,
                              discovered_by=SOURCE, first_seen=now)
            db.add(row)
        row.state = PortState.OPEN
        row.last_seen = now
        row.service_name = row.service_name or u.scheme
        row.is_ssl = bool(row.is_ssl or u.scheme == "https")
        db.flush()


def _save_technologies(db: Session, asset: Asset, found: List[dict]) -> int:
    from app.services.wappalyzer_service import slugify

    new = 0
    for t in found:
        name = _text(t.get("name"), 100)
        name = SAME_PRODUCT.get(name, name)
        slug = slugify(name)
        if not slug:
            continue
        version = _text(t.get("version"), 50) or None
        tech = db.query(Technology).filter((Technology.slug == slug) | (Technology.name == name)).first()
        if tech is None:
            tech = Technology(name=name, slug=slug, categories=[])
            db.add(tech)
            db.flush()
        link = (asset_technologies.c.asset_id == asset.id) & (asset_technologies.c.technology_id == tech.id)
        if db.query(asset_technologies.c.asset_id).filter(link).first() is None:
            db.execute(asset_technologies.insert().values(
                asset_id=asset.id, technology_id=tech.id, version=version))
            new += 1
        elif version:
            db.execute(asset_technologies.update().where(link).values(
                version=version, detected_at=datetime.utcnow()))
    return new


def _save_endpoints(db: Session, asset: Asset, host: str, found: List[dict]) -> int:
    items = []
    for e in found:
        url, _ = _url(e.get("url"))
        if not url or target_host(url) != host:
            continue
        u = urlsplit(url)
        status = e.get("status")
        items.append({
            "url": url,
            "method": _text(e.get("method"), 10),
            "parameters": _names(e.get("params")),
            "status": status if isinstance(status, int) and 100 <= status <= 599 else None,
            # The sitemap leaves the port out of its URLs.
            "extra": {"origin": f"{u.scheme}://{u.netloc}"},
        })
    return ingest_urls_for_asset(db, asset.organization_id, asset, items, source=SOURCE,
                                 asset_host_override=host)


def _save_logins(asset: Asset, host: str, found: List[str]) -> None:
    portals = [p for p in (asset.login_portals or []) if isinstance(p, dict)]
    known = {p.get("url") for p in portals}
    for raw in found:
        url, _ = _url(raw)
        if url and target_host(url) == host and url not in known:
            known.add(url)
            portals.append({"url": url, "type": "login", "status": 200, "title": None, "verified": True})
    if portals:
        # A new list: a change inside the old one would not be saved.
        asset.login_portals = portals
        asset.has_login_portal = True


def _save_host(db: Session, organization_id: int, host: str, found: dict, asset: Optional[Asset]) -> Dict[str, int]:
    origins = []
    for o in _rows(found.get("origins"), MAX_PER_HOST, str):
        url, _ = _url(o)
        if url and target_host(url) == host:
            u = urlsplit(url)
            origins.append(f"{u.scheme}://{u.netloc}")
    new = asset is None
    if asset is None:
        asset = _new_asset(
            organization_id, host, status=AssetStatus.VERIFIED,
            association_reason="Answered a David run that had it in scope",
        )
        db.add(asset)
    asset.last_seen = datetime.utcnow()
    asset.is_live = True
    if origins and not asset.live_url:
        # https on its own port first
        asset.live_url = min(origins, key=lambda o: (urlsplit(o).port is not None, not o.startswith("https")))
    db.flush()
    _save_ports(db, asset, origins)
    _save_logins(asset, host, _rows(found.get("login_pages"), MAX_PER_HOST, str))
    counts = {
        "hosts": int(new),
        "technologies": _save_technologies(db, asset, _rows(found.get("technologies"), MAX_PER_HOST)),
        "endpoints": _save_endpoints(db, asset, host, _rows(found.get("endpoints"), MAX_ENDPOINTS)),
    }
    db.flush()
    return counts


def _save_names(db: Session, organization_id: int, names: List[str]) -> int:
    """Host names under the organization's own domains."""
    names = list(dict.fromkeys(n for n in map(target_host, names) if n and len(n) <= 253 and not _is_ip(n)))
    above = {n: [".".join(n.split(".")[i:]) for i in range(n.count(".") + 1)] for n in names}
    wanted = sorted({v for vs in above.values() for v in vs})
    if not wanted:
        return 0
    known: Dict[str, List[Asset]] = {}
    for a in _host_assets(db, organization_id, wanted):
        known.setdefault(a.value.lower(), []).append(a)
    new = 0
    for name, parents in above.items():
        assets = [a for v in parents for a in known.get(v, [])]
        if name in known or any(a.in_scope is False for a in assets):
            continue
        root = next((a for a in assets if a.asset_type == AssetType.DOMAIN and a.status not in GONE), None)
        if root is None:
            continue
        db.add(_new_asset(
            organization_id, name, asset_type=AssetType.SUBDOMAIN, root_domain=root.value.lower(),
            status=AssetStatus.UNVERIFIED,
            association_reason=f"Named in an answer from a host under {root.value} during a David run; not contacted",
        ))
        new += 1
    db.flush()
    return new


def save(db: Session, organization_id: int, scope: List[str], found: Any) -> Dict[str, int]:
    """Adds ``found`` to the organization's inventory, one host at a time.
    Returns how much of it is new. A host that cannot be saved does not stop the
    others."""
    total = {"hosts": 0, "endpoints": 0, "technologies": 0, "named": 0, "failed": 0}
    found = found if isinstance(found, dict) else {}
    hosts: Dict[str, dict] = {}
    for h in _rows(found.get("hosts"), MAX_HOSTS):
        host = target_host(str(h.get("host") or ""))
        if host and len(host) <= 253 and covers(scope, host):
            hosts.setdefault(host, h)
    known: Dict[str, List[Asset]] = {}
    for a in _host_assets(db, organization_id, list(hosts)):
        known.setdefault(a.value.lower(), []).append(a)
    for host, h in hosts.items():
        assets = known.get(host, [])
        if any(a.in_scope is False for a in assets):
            continue
        try:
            counts = _save_host(db, organization_id, host, h, assets[0] if assets else None)
            db.commit()
            for k, n in counts.items():
                total[k] += n
        except Exception:
            db.rollback()
            logger.exception("discoveries of a David run about one host could not be saved")
            total["failed"] += 1
    try:
        total["named"] = _save_names(db, organization_id, _rows(found.get("named_hosts"), MAX_NAMES, str))
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("host names found by a David run could not be saved")
        total["failed"] += 1
        total["named"] = 0
    return total


def summary(saved: Dict[str, int]) -> str:
    """One line for the end of the run's answer; empty if there is nothing to say."""
    def some(n: int, one: str) -> str:
        return f"{n} new {one}{'' if n == 1 else 's'}"

    parts = [some(saved[k], one) for k, one in (
        ("hosts", "host"), ("endpoints", "endpoint"), ("technologies", "product")) if saved[k]]
    if saved["named"]:
        parts.append(f"{some(saved['named'], 'host name')} seen but not contacted")
    line = f"Added to Judah's inventory: {', '.join(parts)}." if parts else ""
    if saved["failed"]:
        line = f"{line} Some of what was discovered could not be saved to Judah's inventory.".strip()
    return line


def store(organization_id: int, scope: List[str], found: Any) -> str:
    """``save`` on a session of its own. A run does not fail for want of it."""
    from app.db.database import SessionLocal

    try:
        db = SessionLocal()
        try:
            return summary(save(db, organization_id, scope, found))
        finally:
            db.close()
    except Exception:
        logger.exception("discoveries of a David run could not be saved")
        return "What was discovered could not be saved to Judah's inventory."
