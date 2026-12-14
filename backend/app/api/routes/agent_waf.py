"""WAF-event corroboration of agent runs (n5, T62).

* ``GET  /agent/waf-corroboration/sources``: the org's Cloudflare / Akamai
  connections usable as event sources, and the default egress IPs (viewer).
* ``POST /agent/sessions/{id}/waf-corroboration``: label the session's
  recorded requests against WAF events (analyst; ``?format=csv`` for CSV).
* ``POST /agent/waf-corroboration``: the same for an exported assessment
  (HAR or a request list in the body).

Events come from a connector (``source: cloudflare | akamai`` +
``integration_id``) or from the body (``source: upload``, ``events``:
``prowl.waf_events.v1``). See app/services/agent/waf_corroboration.py.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_analyst, require_viewer
from app.models.user import User
from app.services.agent import waf_corroboration as waf

router = APIRouter(prefix="/agent", tags=["Agent WAF corroboration"])


class CorroborationPayload(BaseModel):
    source: str = Field(default="upload", pattern="^(upload|cloudflare|akamai)$")
    events: Optional[Any] = None
    integration_id: Optional[int] = None
    config_ids: List[str] = Field(default_factory=list, max_length=10)
    window_seconds: float = Field(default=waf.DEFAULT_WINDOW_SECONDS, ge=0,
                                  le=waf.MAX_WINDOW_SECONDS)
    egress_ips: Optional[List[str]] = Field(default=None, max_length=64)
    include_query: bool = False
    # Exported assessment only: HAR document or a list of requests.
    requests: Optional[Any] = None


def _org(user: User) -> int:
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _session_org(db: Session, user: User, session_id: str) -> int:
    from app.api.routes.agent_traffic import _session_org as traffic_session_org

    return traffic_session_org(db, user, session_id)


def _integration(db: Session, org: int, source: str, integration_id: Optional[int]):
    if source == "cloudflare":
        from app.models.cloudflare_integration import CloudflareWafIntegration as Model
    else:
        from app.models.akamai_integration import AkamaiWafIntegration as Model
    query = db.query(Model).filter(Model.organization_id == org, Model.is_active.is_(True))
    if integration_id is not None:
        query = query.filter(Model.id == int(integration_id))
    row = query.order_by(Model.id).first()
    if row is None:
        raise HTTPException(status_code=404, detail=f"No active {source} connection")
    return row


def default_egress_ips(db: Session, org: int) -> List[str]:
    """Platform scanner IPs plus every Cloudflare connection's override."""
    from app.models.cloudflare_integration import CloudflareWafIntegration
    from app.services.cloudflare_waf_service import _platform_scanner_ips

    ips = set(_platform_scanner_ips())
    for row in db.query(CloudflareWafIntegration).filter(
            CloudflareWafIntegration.organization_id == org).all():
        ips.update(str(x).strip() for x in (row.scanner_ips or []) if str(x).strip())
    return sorted(ips)


async def _events(db: Session, org: int, payload: CorroborationPayload,
                  requests: List[Dict[str, Any]]) -> Dict[str, Any]:
    if payload.source == "upload":
        if payload.events is None:
            raise HTTPException(status_code=422, detail="events are required for source=upload")
        doc = payload.events
    else:
        times = [t for t in (waf.parse_time(r.get("time")) for r in requests) if t is not None]
        if not times:
            raise HTTPException(status_code=422, detail="the run has no timed requests")
        margin = payload.window_seconds + 60
        start, end = min(times) - margin, max(times) + margin
        hosts = sorted({waf._host(r.get("host") or r.get("url")) for r in requests} - {""})
        integration = await asyncio.to_thread(_integration, db, org, payload.source,
                                              payload.integration_id)
        try:
            if payload.source == "cloudflare":
                doc = await waf.fetch_cloudflare(integration, start=start, end=end, hosts=hosts)
            else:
                doc = await waf.fetch_akamai(integration, start=start, end=end,
                                             config_ids=payload.config_ids, hosts=hosts)
        except waf.WafInputError as exc:
            raise HTTPException(status_code=502, detail=str(exc))
        except Exception as exc:  # network
            raise HTTPException(status_code=502,
                                detail=f"{payload.source} events unavailable: {type(exc).__name__}")
    try:
        return waf.parse_events(doc, include_query=payload.include_query)
    except waf.WafInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


async def _run(db: Session, user: User, org: int, payload: CorroborationPayload,
               requests: List[Dict[str, Any]], fmt: str, target: str, request: Request):
    events = await _events(db, org, payload, requests)
    egress = payload.egress_ips
    if egress is None:
        egress = await asyncio.to_thread(default_egress_ips, db, org)
    result = await asyncio.to_thread(waf.correlate, requests, events, egress_ips=egress,
                                     window_seconds=payload.window_seconds,
                                     include_query=payload.include_query)
    from app.services.platform_audit import record

    record("agent.waf_corroboration.run", user=user, organization_id=org, target=target,
           request=request, detail={"source": payload.source, "requests": len(requests),
                                    "events": len(events["events"]),
                                    "labels": result["summary"]["labels"]})
    if fmt == "csv":
        return Response(waf.to_csv(result["rows"]), media_type="text/csv",
                        headers={"Content-Disposition":
                                 f'attachment; filename="waf-corroboration-{target[:40]}.csv"',
                                 "X-Content-Type-Options": "nosniff"})
    return {"target": target, "summary": result["summary"], "rows": result["rows"]}


@router.get("/waf-corroboration/sources")
def sources(current_user: User = Depends(require_viewer),
            db: Session = Depends(get_db)) -> Dict[str, Any]:
    from app.models.akamai_integration import AkamaiWafIntegration
    from app.models.cloudflare_integration import CloudflareWafIntegration

    org = _org(current_user)
    out = []
    for kind, model in (("cloudflare", CloudflareWafIntegration), ("akamai", AkamaiWafIntegration)):
        for row in db.query(model).filter(model.organization_id == org,
                                          model.is_active.is_(True)).all():
            out.append({"source": kind, "integration_id": row.id, "name": row.connection_name})
    return {"sources": out, "default_egress_ips": default_egress_ips(db, org),
            "schema": waf.SCHEMA, "default_window_seconds": waf.DEFAULT_WINDOW_SECONDS}


@router.post("/sessions/{session_id}/waf-corroboration")
async def corroborate_session(session_id: str, payload: CorroborationPayload, request: Request,
                              format: str = Query("json", pattern="^(json|csv)$"),  # noqa: A002
                              current_user: User = Depends(require_analyst),
                              db: Session = Depends(get_db)):
    org = _session_org(db, current_user, session_id)
    from app.services.agent import traffic_workbench as tw

    requests = await asyncio.to_thread(
        lambda: waf.requests_from_store(tw.session_store(org, session_id)))
    return await _run(db, current_user, org, payload, requests, format, session_id, request)


@router.post("/waf-corroboration")
async def corroborate_export(payload: CorroborationPayload, request: Request,
                             format: str = Query("json", pattern="^(json|csv)$"),  # noqa: A002
                             current_user: User = Depends(require_analyst),
                             db: Session = Depends(get_db)):
    org = _org(current_user)
    if payload.requests is None:
        raise HTTPException(status_code=422, detail="requests (HAR or a request list) are required")
    try:
        requests = waf.requests_from_document(payload.requests)
    except waf.WafInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return await _run(db, current_user, org, payload, requests, format, "export", request)
