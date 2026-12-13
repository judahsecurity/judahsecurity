"""Session workspace browser (P28), chat uploads (P29) and @mentions (P30).

* ``GET    /agent/sessions/{id}/workspace``: files in the session workspace.
* ``GET    /agent/sessions/{id}/workspace/file?path=``: JSON preview (text,
  markdown, json; 256 KB cap).
* ``GET    /agent/sessions/{id}/workspace/download?path=``: the file, always as
  an attachment with ``nosniff``.
* ``DELETE /agent/sessions/{id}/workspace/file?path=``: analyst; audited.
* ``POST   /agent/sessions/{id}/uploads``: multipart upload into ``uploads/``
  (size and type caps, sanitized name); analyst; audited.
* ``GET    /agent/mentions?q=``: findings, assets and sessions of the caller's org.

Tenant: the session must not belong to another org (``_require_session_org``),
and the workspace path itself is keyed by the caller's org, so no request can
reach another org's files. See ``services/agent/session_workspace.py``.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_analyst, require_viewer
from app.models.user import User
from app.services.agent import mentions as mention_service
from app.services.agent import session_workspace as ws

router = APIRouter(prefix="/agent", tags=["agent-workspace"])


def _session_org(db: Session, user: User, session_id: str) -> int:
    from app.api.routes.agent import _require_session_org

    if not ws.enabled():
        raise HTTPException(status_code=404, detail="Session workspace is disabled")
    return _require_session_org(db, user, session_id)


def _audit(action: str, user: User, org: int, target: str, detail: dict) -> None:
    from app.services.platform_audit import record

    record(action, user=user, organization_id=org, target=target, detail=detail)


def _bad(exc: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail=str(exc))


@router.get("/sessions/{session_id}/workspace")
async def list_workspace(session_id: str, db: Session = Depends(get_db),
                         current_user: User = Depends(require_viewer)):
    org = _session_org(db, current_user, session_id)
    try:
        return await asyncio.to_thread(ws.list_files, org, session_id)
    except ws.WorkspaceError as exc:
        raise _bad(exc) from None


@router.get("/sessions/{session_id}/workspace/file")
async def preview_file(session_id: str, path: str = Query(..., max_length=ws.MAX_PATH_CHARS),
                       db: Session = Depends(get_db), current_user: User = Depends(require_viewer)):
    org = _session_org(db, current_user, session_id)
    try:
        return await asyncio.to_thread(ws.read_text, org, session_id, path, ws.PREVIEW_BYTES)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="File not found") from None
    except ws.WorkspaceError as exc:
        raise _bad(exc) from None


@router.get("/sessions/{session_id}/workspace/download")
async def download_file(session_id: str, path: str = Query(..., max_length=ws.MAX_PATH_CHARS),
                        db: Session = Depends(get_db), current_user: User = Depends(require_viewer)):
    org = _session_org(db, current_user, session_id)
    try:
        out = await asyncio.to_thread(ws.read_file, org, session_id, path, ws.max_file_bytes())
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="File not found") from None
    except ws.WorkspaceError as exc:
        raise _bad(exc) from None
    name = out["path"].rsplit("/", 1)[-1].replace('"', "")
    return Response(content=out["data"], media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{name}"',
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
    })


@router.delete("/sessions/{session_id}/workspace/file", status_code=204)
async def delete_file(session_id: str, path: str = Query(..., max_length=ws.MAX_PATH_CHARS),
                      db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    org = _session_org(db, current_user, session_id)
    try:
        removed = await asyncio.to_thread(ws.delete_file, org, session_id, path)
    except ws.WorkspaceError as exc:
        raise _bad(exc) from None
    if not removed:
        raise HTTPException(status_code=404, detail="File not found")
    _audit("agent.workspace.delete", current_user, org, session_id, {"path": ws.clean_relative(path)})
    return Response(status_code=204)


@router.post("/sessions/{session_id}/uploads", status_code=201)
async def upload_file(session_id: str, file: UploadFile = File(...), db: Session = Depends(get_db),
                      current_user: User = Depends(require_analyst)):
    org = _session_org(db, current_user, session_id)
    data = await file.read(ws.max_upload_bytes() + 1)
    if len(data) > ws.max_upload_bytes():
        raise HTTPException(status_code=413,
                            detail=f"file exceeds {ws.max_upload_bytes() // (1024 * 1024)} MB")
    try:
        saved = await asyncio.to_thread(ws.save_upload, org, session_id, file.filename, data,
                                        file.content_type or "")
    except ws.WorkspaceError as exc:
        raise _bad(exc) from None
    except OSError:
        raise HTTPException(status_code=503, detail="Workspace storage is unavailable") from None
    _audit("agent.workspace.upload", current_user, org, session_id,
           {"path": saved["path"], "size": saved["size"], "sha256": saved["sha256"]})
    return saved


@router.get("/mentions")
def search_mentions(q: str = Query("", max_length=100), limit: int = Query(8, ge=1, le=20),
                    db: Session = Depends(get_db), current_user: User = Depends(require_viewer)):
    from app.api.routes.agent import _resolve_agent_organization_id

    org = _resolve_agent_organization_id(current_user, db)
    if not org:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return {"results": mention_service.search(db, org, q, limit=limit)}


def chat_context_block(db: Session, organization_id: int, session_id: str,
                       attachments: object, mentions: object) -> str:
    """Validate a message's attachments and mentions; return the block to append.

    Raises HTTPException on anything invalid or outside the caller's org.
    """
    parts = []
    if attachments:
        if not isinstance(attachments, list):
            raise HTTPException(status_code=400, detail="attachments must be a list of paths")
        try:
            manifest = ws.attachment_manifest(organization_id, session_id, attachments)
        except ws.WorkspaceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        block = ws.manifest_block(manifest)
        if block:
            parts.append(block)
    if mentions:
        try:
            block = mention_service.expand(db, organization_id, mentions)
        except mention_service.MentionError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from None
        if block:
            parts.append(block)
    return "\n\n".join(parts)
