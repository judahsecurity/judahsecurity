"""SECRET_KEY rotation for platform superusers (see app/services/rekey_service.py).

``GET  /admin/key-rotation``        key ring status (counts and public key ids only)
``POST /admin/key-rotation/rekey``  re-encrypt stored data with the current key

The route runs one pass in a worker thread and returns the report. For large
deployments prefer ``scripts/rekey.py``, which keeps a resume file.
"""

from __future__ import annotations

import asyncio
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.api.deps import get_current_superuser
from app.models.user import User

router = APIRouter(prefix="/admin/key-rotation", tags=["Admin"])


class RekeyRequest(BaseModel):
    dry_run: bool = True
    targets: Optional[List[str]] = None
    batch_size: int = Field(200, ge=1, le=5000)
    resign_archives: bool = False


@router.get("")
async def key_rotation_status(_user: User = Depends(get_current_superuser)):
    from app.services import rekey_service
    from app.services.secret_startup_check import last_result

    out = await asyncio.to_thread(rekey_service.status)
    # q4: counts from the startup scan of stored secrets (None when it did not run).
    out["startup_check"] = last_result()
    return out


@router.post("/rekey")
async def rekey(payload: RekeyRequest, request: Request,
                current_user: User = Depends(get_current_superuser)):
    from app.services import platform_audit, rekey_service

    targets = payload.targets or list(rekey_service.DEFAULT_TARGETS)
    unknown = [t for t in targets if t not in rekey_service.TARGETS]
    if unknown:
        raise HTTPException(status_code=422, detail=f"unknown target(s): {', '.join(unknown)}")

    def work():
        from app.db.database import SessionLocal

        db = SessionLocal()
        try:
            return rekey_service.run(db, targets=targets, dry_run=payload.dry_run,
                                     batch=payload.batch_size, resign=payload.resign_archives)
        finally:
            db.close()

    report = await asyncio.to_thread(work)
    platform_audit.record("platform.rekey", user=current_user, request=request,
                          outcome="success" if not report["errors"] else "partial",
                          detail={"dry_run": payload.dry_run, "targets": targets,
                                  "totals": report["totals"], "errors": len(report["errors"])})
    return report
