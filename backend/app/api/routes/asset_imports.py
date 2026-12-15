"""Third-party scan output imports into the asset inventory (bbot)."""

from __future__ import annotations

import asyncio
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile

from app.api.deps import require_analyst
from app.models.user import User
from app.services import bbot_ingest
from app.services.asset_scope_rules import UNAVAILABLE_MESSAGE, AssetRulesUnavailable
from app.services.platform_audit import record as audit

router = APIRouter(prefix="/imports", tags=["Asset imports"])


def _org(user: User, organization_id: Optional[int]) -> int:
    if organization_id is None:
        organization_id = user.organization_id
    if not organization_id:
        raise HTTPException(status_code=400, detail="organization_id is required")
    if not user.is_superuser and user.organization_id != organization_id:
        raise HTTPException(status_code=403, detail="Access denied")
    return organization_id


@router.post("/bbot")
async def import_bbot(
    request: Request,
    file: UploadFile = File(...),
    organization_id: Optional[int] = Form(None),
    dry_run: bool = Form(False),
    current_user: User = Depends(require_analyst),
):
    """Import a bbot ``output.json`` (NDJSON) or JSON array of events.

    Only events bbot marked in scope (``scope_distance == 0``) whose host also
    passes the org's scope rules are written; the rest are reported.
    """
    from app.core.config import settings

    org_id = _org(current_user, organization_id)
    limit = int(settings.BBOT_IMPORT_MAX_BYTES)
    content = await file.read(limit + 1)
    if len(content) > limit:
        raise HTTPException(status_code=413, detail="File is larger than the import limit")
    try:
        result = await asyncio.to_thread(_run_import, org_id, content, dry_run)
    except bbot_ingest.BbotParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except AssetRulesUnavailable:
        raise HTTPException(status_code=503, detail=UNAVAILABLE_MESSAGE) from None
    if not dry_run:
        audit("asset.import_bbot", user=current_user, organization_id=org_id,
              target=(file.filename or "")[:200], request=request,
              detail={k: result.get(k) for k in (
                  "events_total", "imported", "out_of_scope_count", "assets_created",
                  "ports_created", "urls_created", "findings_created")})
    return result


def _run_import(org_id: int, content: bytes, dry_run: bool) -> dict:
    # Own session: the import runs off the event loop in a worker thread.
    from app.db import database

    with database.SessionLocal() as db:
        return bbot_ingest.import_bbot_file(db, org_id, content, dry_run=dry_run)
