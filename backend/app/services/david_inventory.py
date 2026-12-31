"""What Judah already knows about the hosts of a David run.

A David run is black box unless the user picks a pentest. A pentest gets the organization's own
inventory for the hosts in scope: products, open ports, endpoints, login pages
and known findings, so that David can prove those and build on them.

It never widens a run: only assets of the session's organization whose host
the run's scope covers are read, and David checks each one against its scope
once more. Assets marked out of scope are left out. Query strings are cut to
parameter names, since recorded URLs can hold tokens.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.models.asset import Asset, AssetStatus, AssetType
from app.models.port_service import PortService, PortState
from app.models.sitemap_entry import KIND_API, KIND_SITEMAP, SitemapEntry
from app.models.technology import Technology, asset_technologies
from app.models.vulnerability import Vulnerability
from app.services.david_bridge import target_host

logger = logging.getLogger(__name__)

MAX_HOSTS = 100
MAX_ASSETS = 1_000
MAX_ENDPOINTS = 800  # in all; David keeps 1,000 and finds more itself
MAX_ENDPOINTS_PER_HOST = 300
MAX_PER_HOST = 40  # technologies, ports, findings
MAX_URL = 1_000
# Types whose value is a host or a URL. An IP range is not a host.
HOST_TYPES = (AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP_ADDRESS, AssetType.URL,
              AssetType.API_ENDPOINT)
GONE = (AssetStatus.INACTIVE, AssetStatus.ARCHIVED)
_SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]$]{1,60}$")


def _enum(value: Any) -> str:
    return str(getattr(value, "value", value) or "").lower()


def _text(value: Any, limit: int = 200) -> str:
    return " ".join(str(value or "").split())[:limit]


def covers(scope: Iterable[str], host: str) -> bool:
    """David's rule: an exact host, or ``*.example.com`` for its subdomains."""
    for rule in scope:
        if rule.startswith("*."):
            if host.endswith(rule[1:]) and len(host) > len(rule) - 1:
                return True
        elif host == rule:
            return True
    return False


def _url(raw: Any) -> Tuple[str, List[str]]:
    """A URL without its query, and the names of its parameters."""
    text = str(raw or "").strip()
    try:
        u = urlsplit(text)
        host, port = u.hostname, u.port
    except ValueError:
        return "", []
    if u.scheme not in ("http", "https") or not host:
        return "", []
    host = f"[{host}]" if ":" in host else host
    at = f"{host}:{port}" if port else host  # without any user:password@
    names = [k for k, _ in parse_qsl(u.query, keep_blank_values=True)]
    url = f"{u.scheme}://{at}{u.path or '/'}"
    return (url, _names(names)) if len(url) <= MAX_URL else ("", [])


def _names(raw: Any) -> List[str]:
    names = []
    for p in raw if isinstance(raw, list) else []:
        name = p.get("name") if isinstance(p, dict) else p
        if isinstance(name, str) and _NAME.match(name) and name not in names:
            names.append(name)
    return names[:40]


def _assets(db: Session, organization_id: int, scope: List[str]) -> List[Tuple[str, Asset]]:
    value = func.lower(Asset.value)
    match = [value.in_([r for r in scope if not r.startswith("*.")])]
    for rule in scope:
        tail = f"%{rule[1:]}" if rule.startswith("*.") else rule
        match += [value.like(tail), value.like(f"http://{tail}%"), value.like(f"https://{tail}%")]
    rows = (
        db.query(Asset)
        .filter(Asset.organization_id == organization_id, Asset.asset_type.in_(HOST_TYPES),
                or_(Asset.status.is_(None), Asset.status.notin_(GONE)), or_(*match))
        .order_by(Asset.is_live.desc(), Asset.last_seen.desc(), Asset.id)
        .limit(MAX_ASSETS)
        .all()
    )
    # LIKE only narrows the search; this decides.
    found = [(target_host(a.value), a) for a in rows]
    out = {h for h, a in found if a.in_scope is False and a.asset_type != AssetType.URL}
    return [(h, a) for h, a in found if a.in_scope is not False and h not in out and covers(scope, h)]


def _base(host: str, assets: List[Asset]) -> str:
    for a in assets:
        url, _ = _url(a.live_url)
        if url and target_host(url) == host:
            u = urlsplit(url)
            return f"{u.scheme}://{u.netloc}"
    try:
        host = f"[{host}]" if ipaddress.ip_address(host).version == 6 else host
    except ValueError:
        pass
    return f"https://{host}"


def _endpoints(host: str, base: str, assets: List[Asset], entries: List[SitemapEntry]) -> List[dict]:
    """API rows first, then pages: David's list is limited."""
    seen: Dict[Tuple[str, str], dict] = {}

    def add(method: Any, url: str, params: Any) -> None:
        clean, in_query = _url(url if "://" in url else base + "/" + url.lstrip("/"))
        if not clean or target_host(clean) != host:
            return
        method = str(method or "").upper()
        method = method if re.fullmatch(r"[A-Z]{3,10}", method) else ""
        row = seen.setdefault((method, clean), {"method": method or None, "url": clean, "params": []})
        row["params"] = _names(row["params"] + in_query + _names(params))

    for a in assets:
        for e in a.rest_endpoints if isinstance(a.rest_endpoints, list) else []:
            if isinstance(e, dict) and e.get("path"):
                add(e.get("method"), str(e["path"]), e.get("parameters"))
    for e in sorted(entries, key=lambda e: e.kind != KIND_API):
        # A crawled page says GET because it was read that way, which is right.
        # Its URL has no port; David notes where he saw it.
        origin = (e.extra or {}).get("origin") if isinstance(e.extra, dict) else None
        at = f"{origin}{e.path}" if origin and str(e.path).startswith("/") else e.url or e.path
        add(e.method, at, e.parameters)
    for a in assets:
        if a.asset_type in (AssetType.URL, AssetType.API_ENDPOINT):
            add(None, a.value, None)
        for p in a.endpoints if isinstance(a.endpoints, list) else []:
            if isinstance(p, str):
                add(None, p, None)
    return list(seen.values())[:MAX_ENDPOINTS_PER_HOST]


def _finding(v: Vulnerability) -> dict:
    where = next((u for u in (_url(v.evidence)[0], _url(v.affected_component)[0]) if u), "")
    return {
        "id": v.id,
        "title": _text(v.title),
        "severity": _enum(v.severity),
        "cve": _text(v.cve_id, 50) or None,
        "cwe": _text(v.cwe_id, 50) or None,
        "url": where or None,
        "status": _enum(v.status) or "open",
        "confirmed": v.verification_level == "exploit_verified"
        or v.last_validation_verdict == "confirmed"
        or v.detection_confidence == "exploit_confirmed",
    }


def _by_asset(rows: Iterable[Any]) -> Dict[int, list]:
    out: Dict[int, list] = {}
    for r in rows:
        out.setdefault(r.asset_id, []).append(r)
    return out


def build(db: Session, organization_id: int, scope: List[str]) -> Dict[str, Any]:
    """The inventory for the hosts of ``scope`` (as sent to David)."""
    groups: Dict[str, List[Asset]] = {}
    for host, asset in _assets(db, organization_id, scope):
        if host in groups or len(groups) < MAX_HOSTS:
            groups.setdefault(host, []).append(asset)
    ids = [a.id for assets in groups.values() for a in assets]
    if not ids:
        return {"hosts": []}

    techs: Dict[int, list] = {}
    for asset_id, name, version in (
        db.query(asset_technologies.c.asset_id, Technology.name, asset_technologies.c.version)
        .join(Technology, Technology.id == asset_technologies.c.technology_id)
        .filter(asset_technologies.c.asset_id.in_(ids))
        .order_by(Technology.name)
    ):
        techs.setdefault(asset_id, []).append((_text(name, 100), _text(version, 50) or None))
    ports = _by_asset(
        db.query(PortService)
        .filter(PortService.asset_id.in_(ids), PortService.state == PortState.OPEN)
        .order_by(PortService.port)
    )
    entries = _by_asset(
        db.query(SitemapEntry)
        .filter(SitemapEntry.organization_id == organization_id, SitemapEntry.asset_id.in_(ids),
                SitemapEntry.kind.in_((KIND_API, KIND_SITEMAP)))
        .order_by(SitemapEntry.kind, SitemapEntry.last_seen.desc())
        .limit(10_000)
    )
    findings = _by_asset(db.query(Vulnerability).filter(Vulnerability.asset_id.in_(ids)).limit(10_000))

    hosts, room = [], MAX_ENDPOINTS
    for host, assets in groups.items():
        def of(rows: Dict[int, list]) -> list:
            return [r for a in assets for r in rows.get(a.id, [])]

        rows = of(entries)
        endpoints = _endpoints(host, _base(host, assets), assets, rows)[:room]
        room -= len(endpoints)
        logins = [e.url for e in rows if e.has_login or e.has_sso]
        for a in assets:
            portals = a.login_portals if isinstance(a.login_portals, list) else []
            logins += [p.get("url") for p in portals if isinstance(p, dict)]
        logins = [u for u in (_url(x)[0] for x in logins) if u and target_host(u) == host]
        known = sorted((_finding(v) for v in of(findings)),
                       key=lambda f: (_SEVERITY.get(f["severity"], 9), f["id"]))
        services = {
            (p.port, _enum(p.protocol)): {
                "port": p.port, "protocol": _enum(p.protocol), "service": _text(p.service_name, 60) or None,
                "product": _text(p.service_product, 100) or None,
                "version": _text(p.service_version, 60) or None,
            } for p in of(ports)
        }
        hosts.append({
            "host": host,
            "title": next((_text(a.http_title) for a in assets if a.http_title), None),
            "technologies": [{"name": n, "version": v} for n, v in dict.fromkeys(of(techs))][:MAX_PER_HOST],
            "ports": list(services.values())[:MAX_PER_HOST],
            "endpoints": endpoints,
            "login_pages": list(dict.fromkeys(logins))[:10],
            "findings": known[:MAX_PER_HOST],
        })
    return {"hosts": hosts}


def load(organization_id: int, target: str, scope: Optional[List[str]] = None) -> Dict[str, Any]:
    """``build`` on a session of its own. A run does not fail for want of an
    inventory: on an error it starts without one."""
    from app.db.database import SessionLocal

    hosts = [h for h in map(target_host, [target, *(scope or [])]) if h]
    try:
        db = SessionLocal()
        try:
            return build(db, organization_id, hosts)
        finally:
            db.close()
    except Exception:
        logger.exception("inventory for a David run could not be read")
        return {"hosts": [], "failed": True}


def summary(inventory: Dict[str, Any]) -> str:
    """One line for the page."""
    hosts = inventory.get("hosts") or []
    if inventory.get("failed"):
        return "Judah's inventory could not be read, so this run is black box"
    if not hosts:
        return "Judah's inventory has nothing on these hosts yet, so this run is black box"
    endpoints = sum(len(h["endpoints"]) for h in hosts)
    findings = sum(len(h["findings"]) for h in hosts)
    return (f"Pentest: Judah's inventory gives it {len(hosts)} host(s), {endpoints} endpoint(s) and "
            f"{findings} earlier finding(s)")
