"""Runtime agent intake and host management (docs/RUNTIME_AGENT.md)."""

import json
import logging
import zlib
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ValidationError
from sqlalchemy.orm import Session

from app.api.deps import get_current_active_user, require_admin
from app.api.routes.ingestion import get_agent_key
from app.db.database import get_db
from app.models.agent_api_key import AgentAPIKey
from app.models.asset import Asset
from app.models.runtime_host import RuntimeHost
from app.models.user import User
from app.schemas.runtime import RuntimeReport
from app.services import runtime_evidence

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/runtime", tags=["Runtime evidence"])

MAX_COMPRESSED = 8 * 1024 * 1024
MAX_DECOMPRESSED = 64 * 1024 * 1024
SCOPE = "ingest:runtime"


def require_runtime_key(agent_key: AgentAPIKey = Depends(get_agent_key)) -> AgentAPIKey:
    """Only a runtime agent key with the runtime scope may submit host evidence."""
    if agent_key.agent_type != "runtime_agent" or SCOPE not in (agent_key.scopes or []):
        raise HTTPException(status_code=403, detail=f"Requires a runtime_agent key with scope {SCOPE}")
    return agent_key


def _decode(body: bytes, encoding: str) -> dict:
    if len(body) > MAX_COMPRESSED:
        raise HTTPException(status_code=413, detail="Report exceeds 8 MiB compressed")
    if encoding == "gzip":
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            body = inflater.decompress(body, MAX_DECOMPRESSED)
        except zlib.error:
            raise HTTPException(status_code=400, detail="Invalid gzip body")
        if inflater.unconsumed_tail or not inflater.eof:
            raise HTTPException(status_code=413, detail="Report exceeds 64 MiB decompressed")
    elif encoding not in ("", "identity"):
        raise HTTPException(status_code=415, detail="Content-Encoding must be gzip or identity")
    try:
        return json.loads(body)
    except ValueError:
        raise HTTPException(status_code=400, detail="Body is not JSON")


@router.post("/reports")
async def submit_report(
    request: Request,
    agent_key: AgentAPIKey = Depends(require_runtime_key),
    db: Session = Depends(get_db),
):
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_COMPRESSED:
        raise HTTPException(status_code=413, detail="Report exceeds 8 MiB compressed")
    payload = _decode(await request.body(), request.headers.get("content-encoding", "").lower())
    try:
        report = RuntimeReport.model_validate(payload)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors(include_url=False, include_input=False)[:20])
    try:
        result = runtime_evidence.ingest_report(db, agent_key.organization_id, report, api_key_id=agent_key.id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if agent_key.last_agent_ip != (request.client.host if request.client else None):
        agent_key.last_agent_ip = request.client.host if request.client else None
        db.commit()
    return result


def _host_out(host: RuntimeHost) -> dict:
    components = host.components or {}
    return {
        "id": host.id, "hostname": host.hostname, "ips": host.ips or [], "os": host.os, "kernel": host.kernel,
        "agent_version": host.agent_version, "mode": host.mode,
        "asset_id": host.asset_id, "match_status": host.match_status, "match_basis": host.match_basis,
        "first_seen": host.first_seen, "last_report_at": host.last_report_at,
        "continuous_since": host.continuous_since, "lost_events": host.lost_events,
        "counts": host.counts or {},
        "executing_components": sorted(k for k, v in components.items() if v.get("executing")),
        "listeners": host.listeners or [],
    }


@router.get("/hosts")
def list_hosts(current_user: User = Depends(get_current_active_user), db: Session = Depends(get_db)):
    if not current_user.organization_id:
        raise HTTPException(status_code=400, detail="User has no associated organization.")
    hosts = db.query(RuntimeHost).filter(
        RuntimeHost.organization_id == current_user.organization_id,
    ).order_by(RuntimeHost.last_report_at.desc()).all()
    return [_host_out(h) for h in hosts]


class HostLink(BaseModel):
    asset_id: Optional[int] = None


@router.put("/hosts/{host_id}/asset")
def link_host(host_id: int, body: HostLink, current_user: User = Depends(require_admin),
              db: Session = Depends(get_db)):
    """Link an unmatched or ambiguous host to an asset by hand, or unlink it (null)."""
    org_id = current_user.organization_id
    host = db.query(RuntimeHost).filter(RuntimeHost.id == host_id, RuntimeHost.organization_id == org_id).first()
    if host is None:
        raise HTTPException(status_code=404, detail="Runtime host not found")
    if body.asset_id is not None and db.query(Asset.id).filter(
            Asset.id == body.asset_id, Asset.organization_id == org_id).first() is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    # Both a link and an unlink are manual decisions that automatic matching keeps.
    host.asset_id = body.asset_id
    host.match_status = "manual"
    host.match_basis = "manual_link" if body.asset_id else "manual_unlink"
    db.commit()
    return _host_out(host)
