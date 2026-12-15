"""Per-session workspace API: uploads (P13b), workspace browser (P28), chat
attachments (P29) and @mentions (P30).

One workspace per session (``services/agent/workspace.py``, directory
``AGENT_WORKSPACE_DIR/<org_id>/<session_id>/``):

* ``GET    /agent/sessions/{id}/files``: top-level files (operator uploads).
* ``POST   /agent/sessions/{id}/files``: multipart upload (sanitized name, size
  and per-session caps); analyst; audited. These are the files a chat message
  can attach and the agent can read or hand to Ghidra.
* ``DELETE /agent/sessions/{id}/files/{name}``: delete an upload; analyst.
* ``GET    /agent/sessions/{id}/workspace``: every file, including the agent's
  ``sandbox/``, ``scripts/`` and ``artifacts/`` sections.
* ``GET    /agent/sessions/{id}/workspace/file?path=``: JSON preview (text,
  markdown, json; 256 KB cap).
* ``GET    /agent/sessions/{id}/workspace/download?path=``: the file, always as
  an attachment with ``nosniff``.
* ``PUT    /agent/sessions/{id}/workspace/file``: write a text file (f7);
  analyst; audited.
* ``DELETE /agent/sessions/{id}/workspace/file?path=``: analyst; audited.
* ``GET    /agent/mentions?q=``: findings, assets and sessions of the caller's org.

Tenant: the session must not belong to another org (``_require_session_org``),
and the workspace path itself is keyed by the caller's org, so no request can
reach another org's files. See ``services/agent/session_workspace.py``.
"""

from __future__ import annotations

import asyncio
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_analyst, require_viewer
from app.db.database import get_db
from app.models.user import User
from app.services.agent import mentions as mention_service
from app.services.agent import session_workspace as ws
from app.services.agent import workspace
from app.services.platform_audit import record as audit

router = APIRouter(prefix="/agent", tags=["Agent workspace"])


def _org(db: Session, user: User, session_id: str) -> int:
    from app.api.routes.agent import _require_session_org

    return _require_session_org(db, user, session_id)


def _browser_org(db: Session, user: User, session_id: str) -> int:
    if not ws.enabled():
        raise HTTPException(status_code=404, detail="Session workspace browser is disabled")
    return _org(db, user, session_id)


def _bad(exc: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail=str(exc))


# -- uploads (P13b; also chat attachments, P29) ----------------------------------------


@router.get("/sessions/{session_id}/files")
async def list_files(session_id: str, db: Session = Depends(get_db),
                     user: User = Depends(require_analyst)):
    org_id = _org(db, user, session_id)
    try:
        return {"files": await asyncio.to_thread(workspace.list_files, org_id, session_id)}
    except workspace.WorkspaceError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


@router.post("/sessions/{session_id}/files", status_code=201)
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
    except OSError:
        raise HTTPException(status_code=503, detail="Workspace storage is unavailable") from None
    audit("agent.workspace_upload", user=user, organization_id=org_id, target=saved["name"],
          request=request, detail={"session_id": session_id, "size": saved["size"]})
    # ``path`` is what a chat message lists in ``attachments`` (P29).
    return {**saved, "path": saved["name"], "preview": ws.preview_kind(saved["name"])}


@router.delete("/sessions/{session_id}/files/{name}", status_code=204)
async def delete_upload(session_id: str, name: str, db: Session = Depends(get_db),
                        user: User = Depends(require_analyst)):
    org_id = _org(db, user, session_id)
    try:
        await asyncio.to_thread(workspace.delete, org_id, session_id, name)
    except workspace.WorkspaceError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None


# -- workspace browser (P28) ------------------------------------------------------------


@router.get("/sessions/{session_id}/workspace")
async def list_workspace(session_id: str, db: Session = Depends(get_db),
                         current_user: User = Depends(require_viewer)):
    org = _browser_org(db, current_user, session_id)
    try:
        return await asyncio.to_thread(ws.list_files, org, session_id)
    except ws.WorkspaceError as exc:
        raise _bad(exc) from None


@router.get("/sessions/{session_id}/workspace/file")
async def preview_file(session_id: str, path: str = Query(..., max_length=ws.MAX_PATH_CHARS),
                       db: Session = Depends(get_db), current_user: User = Depends(require_viewer)):
    org = _browser_org(db, current_user, session_id)
    try:
        return await asyncio.to_thread(ws.read_text, org, session_id, path, ws.PREVIEW_BYTES)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="File not found") from None
    except ws.WorkspaceError as exc:
        raise _bad(exc) from None


@router.get("/sessions/{session_id}/workspace/download")
async def download_file(session_id: str, path: str = Query(..., max_length=ws.MAX_PATH_CHARS),
                        db: Session = Depends(get_db), current_user: User = Depends(require_viewer)):
    org = _browser_org(db, current_user, session_id)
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


class WorkspaceWrite(BaseModel):
    path: str = Field(..., min_length=1, max_length=ws.MAX_PATH_CHARS)
    content: str
    overwrite: bool = True
    # Refuse the write when the file changed since it was read (optimistic lock).
    expected_sha256: Optional[str] = Field(None, pattern="^[0-9a-fA-F]{64}$")


@router.put("/sessions/{session_id}/workspace/file")
async def write_file(session_id: str, body: WorkspaceWrite, request: Request,
                     db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    """f7: create or replace a text file (uploads or ``artifacts/``); analyst; audited.

    Confined to the session workspace (realpath check, no symlink component,
    O_NOFOLLOW opens, hard links refused), capped by
    AGENT_WORKSPACE_WRITE_MAX_BYTES and the session quota."""
    org = _browser_org(db, current_user, session_id)
    if len(body.content.encode("utf-8", errors="replace")) > ws.write_max_bytes():
        raise HTTPException(status_code=413, detail=f"content exceeds {ws.write_max_bytes() // 1024} KB")
    try:
        saved = await asyncio.to_thread(ws.write_text, org, session_id, body.path, body.content,
                                        writer="operator", overwrite=body.overwrite,
                                        expected_sha256=body.expected_sha256)
    except ws.WorkspaceError as exc:
        status = 409 if "changed" in str(exc) or "exists" in str(exc) else 400
        audit("agent.workspace.write", user=current_user, organization_id=org, target=session_id,
              request=request, outcome="refused",
              detail={"path": body.path[:ws.MAX_PATH_CHARS], "reason": str(exc)[:200]})
        raise HTTPException(status_code=status, detail=str(exc)) from None
    except OSError:
        raise HTTPException(status_code=503, detail="Workspace storage is unavailable") from None
    audit("agent.workspace.write", user=current_user, organization_id=org, target=session_id,
          request=request, detail={"path": saved["path"], "size": saved["size"],
                                   "sha256": saved["sha256"], "created": saved["created"],
                                   "actor": "operator"})
    return {**saved, "preview": ws.preview_kind(saved["path"])}


@router.delete("/sessions/{session_id}/workspace/file", status_code=204)
async def delete_file(session_id: str, path: str = Query(..., max_length=ws.MAX_PATH_CHARS),
                      db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    org = _browser_org(db, current_user, session_id)
    try:
        removed = await asyncio.to_thread(ws.delete_file, org, session_id, path)
    except ws.WorkspaceError as exc:
        raise _bad(exc) from None
    if not removed:
        raise HTTPException(status_code=404, detail="File not found")
    audit("agent.workspace.delete", user=current_user, organization_id=org, target=session_id,
          detail={"path": ws.clean_relative(path)})
    return Response(status_code=204)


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
