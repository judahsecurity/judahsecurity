"""Operator artifacts for an agent conversation: upload HAR/APK/binary/proto, list,
download, delete; and HAR export of the conversation's persisted traffic.

The agent uses uploads by ``artifact_id`` (import_har, analyze_apk_surface,
analyze_binary_ghidra; gRPC descriptors via grpc_list_services /
grpc_invoke ``descriptor_artifact_id``). Ownership follows the other ``/agent/sessions`` routes:
only the conversation's owner in their organization can reach its artifacts.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, Response
from sqlalchemy.orm import Session

from app.api.deps import get_current_active_user
from app.db.database import get_db
from app.models.user import User
from app.services.agent import session_artifacts

router = APIRouter(prefix="/agent", tags=["agent-artifacts"])


def _owned(db: Session, session_id: str, user: User) -> int:
    from app.api.routes.agent import _owned_conversation

    _conv, org_id = _owned_conversation(db, session_id, user)
    return org_id


def _http(exc: session_artifacts.ArtifactError) -> HTTPException:
    return HTTPException(status_code=exc.status, detail=exc.detail)


@router.post("/sessions/{session_id}/artifacts", status_code=201)
async def upload_artifact(
    session_id: str,
    file: UploadFile = File(...),
    kind: Optional[str] = Form(None),
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Store a HAR, APK, native binary or gRPC descriptor (``kind`` optional: har|apk|binary|proto).

    ``proto`` is a .proto file, a ZIP of .proto files, or a compiled FileDescriptorSet
    (``protoc --include_imports --descriptor_set_out=x.pb``) for services without reflection.
    """
    org_id = _owned(db, session_id, current_user)
    try:
        meta = session_artifacts.save(org_id, session_id, file.file, filename=file.filename or "",
                                      kind=(kind or "").strip().lower())
    except session_artifacts.ArtifactError as exc:
        raise _http(exc)
    finally:
        await file.close()
    tool = {"har": "import_har", "apk": "analyze_apk_surface", "binary": "analyze_binary_ghidra",
            "proto": "grpc_list_services"}
    return {"session_id": session_id, **meta, "agent_tool": tool[meta["kind"]]}


@router.get("/sessions/{session_id}/artifacts")
async def list_artifacts(
    session_id: str,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    org_id = _owned(db, session_id, current_user)
    return {"session_id": session_id,
            "artifacts": session_artifacts.list_artifacts(org_id, session_id)}


@router.get("/sessions/{session_id}/artifacts/{artifact_id}")
async def download_artifact(
    session_id: str,
    artifact_id: str,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    org_id = _owned(db, session_id, current_user)
    try:
        path, meta = session_artifacts.resolve(org_id, session_id, artifact_id)
    except session_artifacts.ArtifactError as exc:
        raise _http(exc)
    media = "application/json" if meta.get("kind") == "har" else "application/octet-stream"
    return FileResponse(path, media_type=media,
                        filename=meta.get("filename") or f"{artifact_id}.{meta.get('kind', 'bin')}")


@router.delete("/sessions/{session_id}/artifacts/{artifact_id}", status_code=204)
async def delete_artifact(
    session_id: str,
    artifact_id: str,
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    org_id = _owned(db, session_id, current_user)
    try:
        session_artifacts.delete(org_id, session_id, artifact_id)
    except session_artifacts.ArtifactError as exc:
        raise _http(exc)
    return Response(status_code=204)


@router.get("/sessions/{session_id}/traffic.har")
async def export_traffic_har(
    session_id: str,
    host: str = Query("", max_length=253),
    limit: int = Query(1000, ge=1, le=1000),
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Redacted HAR 1.2 of the conversation's persisted HTTP evidence.

    Needs persisted evidence (AEGIS_EVIDENCE_DIR). Without it traffic lives only
    in the running agent: ask the agent to call export_har instead.
    """
    from app.services.agent.evidence_store import EvidenceStore
    from app.services.agent.har_traffic import build_har, run_records

    org_id = _owned(db, session_id, current_user)
    if not (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip():
        raise HTTPException(status_code=409, detail=(
            "Evidence is not persisted on this deployment; ask the agent to run export_har"))
    namespace = hashlib.sha256(f"{org_id}:{session_id}".encode()).hexdigest()[:32]
    store = EvidenceStore(namespace=namespace)
    try:
        har = build_har(run_records(store, host=host.strip(), limit=limit), max_entries=limit)
    finally:
        store.index().close()
    if not har["log"]["entries"]:
        raise HTTPException(status_code=404, detail="No recorded HTTP traffic for this conversation")
    return Response(json.dumps(har, default=str), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{session_id}.har"'})
