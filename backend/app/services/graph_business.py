"""
Business layer of the graph: which business application each asset serves.

    (:Asset)-[:SUPPORTS {source}]->(:BusinessApplication)

Business applications come from ServiceNow (``business_applications``); the
asset link is ``Asset.business_app_id``, set from CMDB relationships or by an
analyst (``source`` says which). Attack paths read this layer to rank paths by
business tier. Assets with no link have no SUPPORTS edge; they are treated as
tier 3 (assumed) by the readers, never by a fake edge here.
"""

from __future__ import annotations

from typing import Any
from collections.abc import Iterable

from sqlalchemy.orm import Session

from app.models.business_application import BusinessApplication

UPSERT_APPS_QUERY = """
UNWIND $apps AS row
MERGE (b:BusinessApplication {app_pk: row.app_pk})
SET b += row.props, b.organization_id = $org_id
"""

PRUNE_APPS_QUERY = """
MATCH (b:BusinessApplication {organization_id: $org_id})
WHERE NOT b.app_pk IN $keep
DETACH DELETE b
"""

# Drop SUPPORTS edges that no longer match the asset's link, then add the
# current one. Running both per page keeps every synced asset exact without a
# separate prune pass.
CLEAR_SUPPORTS_QUERY = """
UNWIND $rows AS row
MATCH (a:Asset {asset_id: row.asset_id})-[r:SUPPORTS]->(b:BusinessApplication)
WHERE row.app_pk IS NULL OR b.app_pk <> row.app_pk
DELETE r
"""

SUPPORTS_QUERY = """
UNWIND $rows AS row
WITH row WHERE row.app_pk IS NOT NULL
MATCH (a:Asset {asset_id: row.asset_id, organization_id: $org_id})
MATCH (b:BusinessApplication {app_pk: row.app_pk, organization_id: $org_id})
MERGE (a)-[r:SUPPORTS]->(b)
SET r.source = row.source, r.organization_id = $org_id
"""


def app_rows(apps: Iterable[Any]) -> list[dict[str, Any]]:
    rows = []
    for app in apps:
        rows.append({
            "app_pk": app.id,
            "props": {
                "name": app.name,
                "app_id": app.app_id,
                "criticality_level": app.criticality_level,
                "business_criticality": app.business_criticality,
                "owner": app.owner,
                "operational_status": app.operational_status,
                "source": app.source,
                "external_url": app.external_url,
            },
        })
    return rows


def link_source(asset: Any) -> str:
    # Unset with a link = an analyst link made before CMDB linking existed.
    return getattr(asset, "business_app_link_source", None) or "manual"


def support_rows(assets: Iterable[Any]) -> list[dict[str, Any]]:
    return [
        {
            "asset_id": asset.id,
            "app_pk": asset.business_app_id,
            "source": link_source(asset) if asset.business_app_id else None,
        }
        for asset in assets
    ]


def sync_app_nodes(session: Any, db: Session, org_id: int, app_ids: Iterable[int] | None = None) -> int:
    """Upsert the org's business application nodes. With no ``app_ids``, every
    application is synced and nodes for removed applications are dropped."""
    query = db.query(BusinessApplication).filter(BusinessApplication.organization_id == org_id)
    if app_ids is not None:
        wanted = {i for i in app_ids if i is not None}
        if not wanted:
            return 0
        query = query.filter(BusinessApplication.id.in_(wanted))
    rows = app_rows(query.all())
    if rows:
        session.run(UPSERT_APPS_QUERY, apps=rows, org_id=org_id)
    if app_ids is None:
        session.run(PRUNE_APPS_QUERY, org_id=org_id, keep=[r["app_pk"] for r in rows])
    return len(rows)


def sync_asset_links(session: Any, org_id: int, assets: Iterable[Any]) -> int:
    rows = support_rows(assets)
    if not rows:
        return 0
    session.run(CLEAR_SUPPORTS_QUERY, rows=rows)
    session.run(SUPPORTS_QUERY, rows=rows, org_id=org_id)
    return sum(1 for r in rows if r["app_pk"] is not None)
