"""
Link assets to business applications from the ServiceNow CMDB.

``business_app_sync`` pulls the application list; this module works out which
of the organization's assets serve each application, so Business Impact comes
from ServiceNow instead of defaulting to "assumed medium".

How:
  1. Walk ``cmdb_rel_ci`` downward from every business application (parent →
     child), up to ``MAX_DEPTH`` hops. In the CSDM model that reaches the
     application services, then the servers, VMs and load balancers they run
     on. The walk never passes through another business application.
  2. Read the reached CIs from ``cmdb_ci`` (IP address, FQDN, host name).
  3. Match them to assets by exact IP or fully qualified host name. Short host
     names are not matched: "www" or "web01" would link unrelated assets.
  4. An asset serving several applications is linked to the most critical one.

Analyst links win. CMDB only writes an asset whose link it owns
(``business_app_link_source == "cmdb"``) or that has no link at all; an analyst
link — including one set before this module existed (source unset, app set) —
is never changed. CMDB links that no longer match are cleared, but only after a
complete walk, so a permissions error or a truncated walk never unlinks assets.
"""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from collections.abc import Iterable
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.business_application import BusinessApplication

logger = logging.getLogger(__name__)

REL_TABLE = "cmdb_rel_ci"
CI_TABLE = "cmdb_ci"
CI_FIELDS = "sys_id,name,sys_class_name,ip_address,fqdn,host_name,dns_domain"
MAX_DEPTH = 3
ID_CHUNK = 100  # sys_ids per IN query; keeps URLs well under ServiceNow's limit
PAGE_SIZE = 1000
MAX_CIS = 50_000
ASSET_PAGE = 1000
MAX_VIA = 5

LINK_SOURCE_CMDB = "cmdb"
LINK_SOURCE_MANUAL = "manual"


class CmdbAccessError(PermissionError):
    """The ServiceNow account cannot read a CMDB table the walk needs."""


@dataclass
class CmdbWalk:
    # CI sys_id → business application sys_ids that reach it.
    ci_apps: dict[str, set[str]] = field(default_factory=dict)
    cis: dict[str, dict[str, Any]] = field(default_factory=dict)
    complete: bool = True
    note: str = ""


def _value(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("value") or "")
    return str(value or "")


def _chunks(items: list[str], size: int) -> Iterable[list[str]]:
    for i in range(0, len(items), size):
        yield items[i : i + size]


async def _get_all(client: httpx.AsyncClient, url: str, headers: dict[str, str], params: dict[str, str]) -> list[dict]:
    rows: list[dict] = []
    offset = 0
    while True:
        resp = await client.get(
            url,
            headers=headers,
            params={**params, "sysparm_limit": str(PAGE_SIZE), "sysparm_offset": str(offset),
                    "sysparm_exclude_reference_link": "true"},
        )
        if resp.status_code == 403:
            table = url.rsplit("/", 1)[-1]
            raise CmdbAccessError(f"ServiceNow account cannot read {table}; grant it read access to link assets")
        resp.raise_for_status()
        page = (resp.json() or {}).get("result") or []
        rows.extend(page)
        if len(page) < PAGE_SIZE:
            return rows
        offset += PAGE_SIZE


async def walk_cmdb(
    client: httpx.AsyncClient,
    instance: str,
    headers: dict[str, str],
    app_sys_ids: Iterable[str],
    *,
    max_depth: int = MAX_DEPTH,
) -> CmdbWalk:
    """Find every CI below each business application, and read those CIs."""
    apps = {a for a in app_sys_ids if a}
    walk = CmdbWalk()
    # frontier: CI → apps that reached it at this depth and haven't yet been
    # pushed further down from it.
    frontier: dict[str, set[str]] = {a: {a} for a in apps}
    rel_url = f"{instance}/api/now/table/{REL_TABLE}"
    for _depth in range(max_depth):
        if not frontier:
            break
        nxt: dict[str, set[str]] = {}
        for chunk in _chunks(sorted(frontier), ID_CHUNK):
            rels = await _get_all(client, rel_url, headers,
                                  {"sysparm_query": f"parentIN{','.join(chunk)}", "sysparm_fields": "parent,child"})
            for rel in rels:
                parent, child = _value(rel.get("parent")), _value(rel.get("child"))
                if not child or child in apps or parent not in frontier:
                    continue
                known = walk.ci_apps.setdefault(child, set())
                new = frontier[parent] - known
                if new:
                    known.update(new)
                    nxt.setdefault(child, set()).update(new)
        frontier = nxt
        if len(walk.ci_apps) > MAX_CIS:
            walk.complete = False
            walk.note = f"stopped after {MAX_CIS} configuration items"
            break

    ci_url = f"{instance}/api/now/table/{CI_TABLE}"
    for chunk in _chunks(sorted(walk.ci_apps), ID_CHUNK):
        for ci in await _get_all(client, ci_url, headers,
                                 {"sysparm_query": f"sys_idIN{','.join(chunk)}", "sysparm_fields": CI_FIELDS}):
            sys_id = _value(ci.get("sys_id"))
            if sys_id:
                walk.cis[sys_id] = {k: _value(v) for k, v in ci.items()}
    return walk


# ── Matching ────────────────────────────────────────────────────────────────

def _ip(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return None


def _host(text: str) -> str | None:
    text = (text or "").strip().lower().rstrip(".")
    if "://" in text:
        text = (urlparse(text).hostname or "").lower()
    if not text or "." not in text or " " in text or _ip(text):
        return None
    return text


def ci_keys(ci: dict[str, Any]) -> set[str]:
    """Exact IPs and fully qualified names a CI can be matched on."""
    keys: set[str] = set()
    for raw in str(ci.get("ip_address") or "").replace(";", ",").split(","):
        ip = _ip(raw)
        if ip:
            keys.add(ip)
    host = (ci.get("host_name") or "").strip()
    domain = (ci.get("dns_domain") or "").strip().strip(".")
    candidates = [ci.get("fqdn"), ci.get("name"), host]
    if host and domain and "." not in host:
        candidates.append(f"{host}.{domain}")
    for raw in candidates:
        name = _host(str(raw or ""))
        if name:
            keys.add(name)
    return keys


def asset_keys(asset: Any) -> set[str]:
    keys: set[str] = set()
    for raw in [asset.value, asset.name, asset.ip_address, *(asset.ip_addresses or [])]:
        text = str(raw or "")
        ip = _ip(text)
        if ip:
            keys.add(ip)
            continue
        host = _host(text)
        if host:
            keys.add(host)
    return keys


def _rank(app: BusinessApplication) -> tuple[int, str]:
    return (app.criticality_level or 9, (app.name or "").lower())


def cmdb_owns(asset: Any) -> bool:
    """CMDB may write this asset's link: it set it, or nobody has."""
    source = getattr(asset, "business_app_link_source", None)
    if source == LINK_SOURCE_CMDB:
        return True
    return source is None and asset.business_app_id is None


def apply_links(db: Session, organization_id: int, walk: CmdbWalk) -> dict[str, Any]:
    """Write CMDB links onto the org's assets. The caller commits."""
    apps = {
        a.external_id: a
        for a in db.query(BusinessApplication).filter(
            BusinessApplication.organization_id == organization_id,
            BusinessApplication.source == "servicenow",
        )
    }
    # match key → {app sys_id: [CIs that carry the key]}
    index: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for ci_id, app_ids in walk.ci_apps.items():
        ci = walk.cis.get(ci_id)
        if not ci:
            continue
        for key in ci_keys(ci):
            slot = index.setdefault(key, {})
            for app_id in app_ids:
                if app_id in apps:
                    slot.setdefault(app_id, []).append(ci)

    stats = {"assets_matched": 0, "linked": 0, "changed": 0, "unlinked": 0,
             "kept_analyst_link": 0, "multiple_apps": 0}
    now = datetime.utcnow().isoformat()
    touched: list[int] = []  # assets whose link changed — the graph refreshes these
    last_id = 0
    while True:
        page = (
            db.query(Asset)
            .filter(Asset.organization_id == organization_id, Asset.id > last_id)
            .order_by(Asset.id)
            .limit(ASSET_PAGE)
            .all()
        )
        if not page:
            break
        last_id = page[-1].id
        for asset in page:
            found: dict[str, list[dict[str, Any]]] = {}
            for key in asset_keys(asset):
                for app_id, cis in index.get(key, {}).items():
                    found.setdefault(app_id, []).extend(cis)
            if found:
                stats["assets_matched"] += 1
            if not cmdb_owns(asset):
                if found:
                    stats["kept_analyst_link"] += 1
                continue
            if not found:
                if asset.business_app_link_source == LINK_SOURCE_CMDB and walk.complete:
                    asset.business_app_id = None
                    asset.business_app_link_source = None
                    meta = dict(asset.metadata_ or {})
                    meta.pop("business_app_cmdb", None)
                    asset.metadata_ = meta
                    stats["unlinked"] += 1
                    touched.append(asset.id)
                continue
            ranked = sorted((apps[a] for a in found), key=_rank)
            best = ranked[0]
            if len(ranked) > 1:
                stats["multiple_apps"] += 1
            if asset.business_app_id != best.id:
                stats["changed"] += 1
                touched.append(asset.id)
            asset.business_app_id = best.id
            asset.business_app_link_source = LINK_SOURCE_CMDB
            via = [
                {"ci": ci.get("name") or ci.get("fqdn") or ci.get("sys_id"), "class": ci.get("sys_class_name") or ""}
                for ci in found[best.external_id][:MAX_VIA]
            ]
            meta = dict(asset.metadata_ or {})
            meta["business_app_cmdb"] = {
                "app_ids": [a.id for a in ranked],
                "via": via,
                "linked_at": now,
            }
            asset.metadata_ = meta
            stats["linked"] += 1
        db.flush()
    stats["complete"] = walk.complete
    stats["touched_asset_ids"] = touched
    if walk.note:
        stats["note"] = walk.note
    return stats


async def link_assets_from_cmdb(
    db: Session,
    organization_id: int,
    instance: str,
    headers: dict[str, str],
    *,
    client: httpx.AsyncClient,
) -> dict[str, Any]:
    app_ids = [
        sys_id
        for (sys_id,) in db.query(BusinessApplication.external_id).filter(
            BusinessApplication.organization_id == organization_id,
            BusinessApplication.source == "servicenow",
        )
    ]
    walk = await walk_cmdb(client, instance, headers, app_ids)
    stats = apply_links(db, organization_id, walk)
    stats["configuration_items"] = len(walk.cis)
    logger.info("CMDB asset links for org %s: %s", organization_id, stats)
    return stats
