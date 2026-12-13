"""Per-session file workspace: operator uploads the agent may analyze (Ghidra)."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from app.api.deps import require_analyst
from app.db.database import get_db
from app.models.user import User
from app.services.agent import workspace
from app.services.platform_audit import record as audit

router = APIRouter(prefix="/agent/sessions", tags=["Agent workspace"])


def _org(db: Session, user: User, session_id: str) -> int:
    from app.api.routes.agent import _require_session_org

    return _require_session_org(db, user, session_id)


@router.get("/{session_id}/files")
async def list_files(session_id: str, db: Session = Depends(get_db),
                     user: User = Depends(require_analyst)):
    org_id = _org(db, user, session_id)
    try:
        return {"files": await asyncio.to_thread(workspace.list_files, org_id, session_id)}
    except workspace.WorkspaceError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@router.post("/{session_id}/files", status_code=201)
async def upload_file(session_id: str, request: Request, file: UploadFile = File(...),
                      db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    from app.core.config import settings

    org_id = _org(db, user, session_id)
    limit = int(settings.AGENT_WORKSPACE_MAX_FILE_BYTES)
    content = await file.read(limit + 1)
    if len(content) > limit:
        raise HTTPException(status_code=413, detail="File is larger than the workspace limit")
    try:
        saved = await asyncio.to_thread(workspace.save, org_id, session_id, file.filename or "", content)
    except workspace.WorkspaceError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    audit("agent.workspace_upload", user=user, organization_id=org_id, target=saved["name"],
          request=request, detail={"session_id": session_id, "size": saved["size"]})
    return saved


@router.delete("/{session_id}/files/{name}", status_code=204)
async def delete_file(session_id: str, name: str, db: Session = Depends(get_db),
                      user: User = Depends(require_analyst)):
    org_id = _org(db, user, session_id)
    try:
        await asyncio.to_thread(workspace.delete, org_id, session_id, name)
    except workspace.WorkspaceError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
