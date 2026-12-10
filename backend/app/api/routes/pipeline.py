"""CI pipeline scan API.

Pipelines authenticate with an agent API key (``X-API-Key`` or
``Authorization: Bearer tfasm_...``) that explicitly holds the
``pipeline:scan`` scope. An admin decides which assets each key may scan with
``PUT /pipeline/keys/{key_id}/assets``; a key with no assets can scan nothing.

Scans run on the durable autonomy workers, so ``POST /pipeline/scans`` returns
at once with a job id to poll.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.api.routes.ingestion import get_agent_key
from app.core.config import settings
from app.db.database import get_db
from app.models.agent_api_key import AgentAPIKey
from app.models.agent_autonomy_work import AgentAutonomyWork
from app.models.asset import Asset
from app.models.user import User
from app.services.agent import pipeline_scans
from app.services.agent.pipeline_sarif import results_to_sarif

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/pipeline", tags=["Pipeline scans"])


class PipelineContext(BaseModel):
    repository: Optional[str] = Field(None, max_length=200)
    ref: Optional[str] = Field(None, max_length=200)
    commit_sha: Optional[str] = Field(None, max_length=64)
    pr_number: Optional[int] = Field(None, ge=1)
    run_url: Optional[str] = Field(None, max_length=500)


class PipelineScanRequest(BaseModel):
    target: str = Field(..., max_length=500, description="Absolute http(s) URL of the running app")
    profile: Literal["pr", "nightly"] = "pr"
    scope: List[str] = Field(default_factory=list, max_length=10,
                             description="Extra hosts the app calls, each covered by an allowed asset")
    idempotency_key: Optional[str] = Field(None, max_length=128,
                                           description="Retrying with the same key returns the same job")
    max_spend_usd: Optional[float] = Field(None, gt=0, description="Lower the profile's spend cap")
    max_seconds: Optional[int] = Field(None, gt=0, description="Lower the profile's time cap")
    context: Optional[PipelineContext] = None
    with_source: bool = Field(False, description="The pipeline will upload the app's source next; "
                                                 "the scan waits for it (POST .../source)")
    changed_files: List[str] = Field(default_factory=list, max_length=2000,
                                     description="Repo-relative files this change touched; tested first")
    leads: List[Dict[str, Any]] = Field(default_factory=list, max_length=200,
                                        description="Static-analysis hits: file, line, rule, category, "
                                                    "title, message, severity, tool")


class KeyAssetsRequest(BaseModel):
    asset_ids: List[int] = Field(default_factory=list, max_length=200)


def pipeline_key(agent_key: AgentAPIKey = Depends(get_agent_key)) -> AgentAPIKey:
    if not pipeline_scans.key_has_pipeline_scope(agent_key):
        raise HTTPException(status_code=403, detail=f"API key lacks required scope: {pipeline_scans.PIPELINE_SCOPE}")
    return agent_key


def _owned_job(db: Session, key: AgentAPIKey, job_id: str) -> AgentAutonomyWork:
    row = db.get(AgentAutonomyWork, job_id)
    if (row is None or row.origin != pipeline_scans.PIPELINE_ORIGIN
            or row.api_key_id != key.id or row.organization_id != key.organization_id):
        raise HTTPException(status_code=404, detail="Pipeline scan not found")
    return row


def _raise(exc: pipeline_scans.PipelineError) -> None:
    raise HTTPException(status_code=exc.status, detail=exc.detail) from None


@router.post("/scans", status_code=202)
def create_pipeline_scan(
    request: PipelineScanRequest,
    key: AgentAPIKey = Depends(pipeline_key),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Queue a dynamic assessment of a running app for a CI pipeline."""
    try:
        row, created = pipeline_scans.enqueue_pipeline_scan(
            db, key,
            target=request.target,
            profile=request.profile,
            scope=request.scope,
            idempotency_key=request.idempotency_key,
            max_spend_usd=request.max_spend_usd,
            max_seconds=request.max_seconds,
            context=request.context.model_dump() if request.context else None,
            with_source=request.with_source,
            changed_files=request.changed_files,
            leads=request.leads,
        )
    except pipeline_scans.PipelineError as exc:
        db.rollback()
        _raise(exc)
    db.commit()
    db.refresh(row)
    logger.info("Pipeline scan %s key=%s org=%s target=%s created=%s",
                row.id, key.key_id, key.organization_id, row.target, created)
    return {**pipeline_scans.job_status(row), "created": created}


@router.get("/scans/{job_id}")
def get_pipeline_scan(
    job_id: str,
    key: AgentAPIKey = Depends(pipeline_key),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return pipeline_scans.job_status(_owned_job(db, key, job_id))


@router.get("/scans/{job_id}/results")
def get_pipeline_scan_results(
    job_id: str,
    format: Literal["json", "sarif"] = Query("json"),
    key: AgentAPIKey = Depends(pipeline_key),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Findings this scan published. Available while running (partial) and after."""
    results = pipeline_scans.job_results(db, _owned_job(db, key, job_id))
    if format == "sarif":
        return results_to_sarif(
            results["findings"],
            platform_url=getattr(settings, "PUBLIC_APP_URL", "") or "",
            tool_version=getattr(settings, "APP_VERSION", "") or "",
        )
    return results


@router.post("/scans/{job_id}/source")
async def upload_pipeline_scan_source(
    job_id: str,
    request: Request,
    key: AgentAPIKey = Depends(pipeline_key),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Upload the app's source as a .tar.gz body. Accepted once, while the scan waits for it.

    The archive is untrusted: only regular files are kept, paths cannot leave the
    scan's directory, dependency directories are dropped, and sizes are capped.
    The source is read, never run, and deleted when the scan ends.
    """
    from app.services.agent.source_store import MAX_UPLOAD_BYTES

    row = _owned_job(db, key, job_id)
    if row.status != pipeline_scans.AWAITING_SOURCE:
        raise HTTPException(status_code=409, detail="This scan is not waiting for a source upload")
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Source archive is too large")
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Source archive is too large")
        chunks.append(chunk)
    try:
        stats = await run_in_threadpool(pipeline_scans.attach_source, db, row, b"".join(chunks))
    except pipeline_scans.PipelineError as exc:
        db.rollback()
        _raise(exc)
    db.commit()
    db.refresh(row)
    logger.info("Pipeline scan %s source attached: %s", row.id, stats)
    return {**pipeline_scans.job_status(row), "upload": stats}


@router.post("/scans/{job_id}/cancel")
def cancel_pipeline_scan(
    job_id: str,
    key: AgentAPIKey = Depends(pipeline_key),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Cancel a queued scan now, or ask the worker to stop a running one."""
    row = _owned_job(db, key, job_id)
    pipeline_scans.request_cancel(db, row)
    db.commit()
    db.refresh(row)
    return pipeline_scans.job_status(row)


# ---------------------------------------------------------------------------
# Admin: which assets a pipeline key may scan (JWT auth)
# ---------------------------------------------------------------------------

@router.put("/keys/{key_id}/assets")
def set_pipeline_key_assets(
    key_id: str,
    request: KeyAssetsRequest,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Replace the list of assets this key's pipeline scans may target."""
    key = db.query(AgentAPIKey).filter(AgentAPIKey.key_id == key_id).first()
    if key is None or (not current_user.is_superuser and key.organization_id != current_user.organization_id):
        raise HTTPException(status_code=404, detail="API key not found")
    wanted = sorted(set(request.asset_ids))
    found = {
        asset.id for asset in db.query(Asset).filter(
            Asset.id.in_(wanted), Asset.organization_id == key.organization_id,
        ).all()
    } if wanted else set()
    missing = [asset_id for asset_id in wanted if asset_id not in found]
    if missing:
        raise HTTPException(status_code=422, detail=f"Assets not found in this key's organization: {missing}")
    key.allowed_asset_ids = wanted
    db.commit()
    logger.info("Pipeline key %s assets set by user %s: %s", key.key_id, current_user.id, wanted)
    return {
        "key_id": key.key_id,
        "allowed_asset_ids": wanted,
        "has_pipeline_scope": pipeline_scans.key_has_pipeline_scope(key),
    }
