"""Turn an ``android_surface.v1`` document into platform records (E61).

Blocking (database) half of the ``ingest_android_surface`` agent tool:

* registers (or refreshes) the org's ``APP`` asset for the package (T56): a
  coverage-only scope root whose value is ``android:<package>``, never a host;
* adds a host from the package as an asset only when it is in scope: under
  an in-scope org domain / RoE ``scope_in`` rule (the P13b import scope, which
  also honours every RoE ``scope_out`` exclusion) or under a host registered
  for this assessment session, and not a known third-party SDK host;
* records every other host (out of scope or third-party) as a fact with
  ``origin=ingest`` linked to the app asset, or as an agent note when
  ``AGENT_ANDROID_INGEST_FACTS`` is off (or the fact store refuses);

Coverage cells are seeded by the caller on the run's engagement brain with
:func:`app.services.agent.coverage_cells.seed_android_coverage_cells`.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Any, Dict, Iterable, List

from app.services.agent import engine_store
from app.services.agent.engine_store import clip

logger = logging.getLogger(__name__)

MAX_NEW_ASSETS = 200
MAX_HOST_RECORDS = 150


def _scope(db: Any, organization_id: int, session_hosts: Iterable[str], session_id: str = ""):
    from app.services.import_scope import ImportScope, normalize_host

    # f6: asset block/allow rules (org + this run) apply; fail closed.
    scope = ImportScope.load(db, int(organization_id), session_id or None)
    for raw in session_hosts or []:
        host = normalize_host(str(raw or "").lstrip("*."))
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            scope.ips.add(host)
        except ValueError:
            scope.roots.add(host)
    return scope


def _ensure_host_asset(db: Any, organization_id: int, host: str, app_asset: Any,
                       package: str) -> tuple:
    from app.models.asset import Asset, AssetStatus, AssetType
    from app.services.import_scope import is_ip, root_domain

    row = (db.query(Asset)
           .filter(Asset.organization_id == int(organization_id), Asset.value == host,
                   Asset.asset_type.in_([AssetType.DOMAIN, AssetType.SUBDOMAIN,
                                         AssetType.IP_ADDRESS]))
           .first())
    created = row is None
    if created:
        kind = (AssetType.IP_ADDRESS if is_ip(host)
                else AssetType.SUBDOMAIN if host.count(".") >= 2 else AssetType.DOMAIN)
        row = Asset(organization_id=int(organization_id), name=host, value=host, asset_type=kind,
                    root_domain=root_domain(host), discovery_source="android_surface",
                    status=AssetStatus.DISCOVERED, in_scope=True,
                    association_reason=f"Referenced by Android app {package}"[:500],
                    metadata_={})
        db.add(row)
    meta = dict(row.metadata_ or {})
    apps = list(meta.get("seen_in_apps") or [])
    if app_asset is not None and app_asset.id not in apps:
        apps.append(app_asset.id)
        meta["seen_in_apps"] = apps[-20:]
        row.metadata_ = meta
    db.flush()
    return row, created


def _record_host(organization_id: int, session_id: str, *, host: Dict[str, Any], reason: str,
                 package: str, app_asset_id: int, use_facts: bool, db: Any) -> str:
    """Store one out-of-scope / third-party host. Returns ``fact``, ``note`` or ``''``."""
    sdk = host.get("sdk") or ""
    sources = ", ".join(host.get("sources") or [])
    summary = clip(
        f"Android app {package} references {'third-party ' + sdk + ' ' if sdk else ''}host "
        f"{host['host']} ({reason}); not added as an asset", 480)
    if use_facts:
        from app.services.agent import fact_store

        result = fact_store.record_fact(
            organization_id, session_id, summary=summary, source="tool_output",
            outcome="neutral", confidence="observed", detail=f"sources: {sources}"[:4000],
            observation_scope={"host": host["host"]}, asset_ids=[app_asset_id],
            origin="ingest", origin_detail=f"android_surface:{package}"[:120], db=db)
        return "fact" if not result.get("duplicate") else ""
    from app.models.agent_note import AgentNote

    exists = (db.query(AgentNote.id)
              .filter(AgentNote.organization_id == int(organization_id),
                      AgentNote.session_id == str(session_id),
                      AgentNote.category == "android_host",
                      AgentNote.target == host["host"][:512]).first())
    if exists:
        return ""
    db.add(AgentNote(organization_id=int(organization_id), session_id=str(session_id),
                     category="android_host", content=f"{summary}. Sources: {sources}"[:4000],
                     target=host["host"][:512]))
    db.flush()
    return "note"


def ingest_surface(organization_id: int, session_id: str, surface: Dict[str, Any], *,
                   session_hosts: Iterable[str] = (), actor: str = "") -> Dict[str, Any]:
    """Register the app asset, in-scope host assets and host facts. Commits; audited."""
    from app.core.config import settings
    from app.services import platform_audit
    from app.services.app_assets import upsert_app_asset

    if surface.get("schema") != "android_surface.v1":
        raise ValueError("not an android_surface.v1 document")
    app = surface.get("app") or {}
    package = str(app.get("package") or "")
    use_facts = bool(getattr(settings, "AGENT_ANDROID_INGEST_FACTS", True))
    in_scope: List[str] = []
    out_of_scope: List[Dict[str, Any]] = []
    created_assets = facts = notes = 0
    with engine_store.session() as db:
        app_asset, app_created = upsert_app_asset(
            db, organization_id, bundle_id=package, platform="android",
            app_name=app.get("label") or None,
            metadata={"android_surface": {
                "sha256": (surface.get("apk") or {}).get("sha256"),
                "version_name": app.get("version_name"), "version_code": app.get("version_code"),
                "min_sdk": app.get("min_sdk"), "target_sdk": app.get("target_sdk"),
                "session_id": session_id,
            }})
        scope = _scope(db, organization_id, session_hosts, session_id)
        for host in surface.get("hosts") or []:
            name = str(host.get("host") or "")
            if not name:
                continue
            if host.get("third_party"):
                out_of_scope.append({**host, "reason": f"third-party SDK host ({host.get('sdk')})"})
                continue
            ok, reason = scope.check(name)
            if not ok:
                out_of_scope.append({**host, "reason": reason})
                continue
            if created_assets >= MAX_NEW_ASSETS:
                out_of_scope.append({**host, "reason": "new asset limit reached"})
                continue
            _row, created = _ensure_host_asset(db, organization_id, name, app_asset, package)
            created_assets += int(created)
            in_scope.append(name)
        app_asset_id = app_asset.id
        db.commit()  # assets are kept even if a host record below is refused
        for host in out_of_scope[:MAX_HOST_RECORDS]:
            record = dict(organization_id=organization_id, session_id=session_id, host=host,
                          reason=host["reason"], package=package, app_asset_id=app_asset_id, db=db)
            try:
                kind = _record_host(use_facts=use_facts, **record)
            except Exception:
                if not use_facts:
                    raise
                db.rollback()
                logger.debug("android host fact refused; using notes", exc_info=True)
                use_facts = False
                kind = _record_host(use_facts=False, **record)
            facts += kind == "fact"
            notes += kind == "note"
        db.commit()
    platform_audit.record(
        "asset.ingest_android_surface", organization_id=organization_id,
        actor=(actor or f"agent:session:{session_id}")[:200], target=f"android:{package}"[:200],
        outcome="success",
        detail={"session_id": session_id, "app_asset_id": app_asset_id, "app_created": app_created,
                "in_scope_hosts": len(in_scope), "assets_created": created_assets,
                "out_of_scope_hosts": len(out_of_scope), "facts": facts, "notes": notes,
                "sha256": (surface.get("apk") or {}).get("sha256")})
    return {
        "app_asset_id": app_asset_id, "app_asset_created": app_created,
        "app_asset_value": f"android:{package}",
        "in_scope_hosts": in_scope[:50], "assets_created": created_assets,
        "out_of_scope_hosts": [{"host": h["host"], "reason": h["reason"]} for h in out_of_scope[:25]],
        "out_of_scope_total": len(out_of_scope),
        "facts_recorded": facts, "notes_recorded": notes,
        "host_records_capped": len(out_of_scope) > MAX_HOST_RECORDS,
    }


__all__ = ["ingest_surface"]
