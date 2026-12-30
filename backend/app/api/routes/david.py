"""Endpoints for David, the Rust agent service: its callback, and what the
/agent page needs beside its WebSocket (files for a run, the live browser).

David posts a run's events here with the per-run token the backend issued
when it started the run (see ``app.services.david_bridge``). There is no user
session on callback requests: the token is the only credential, and it is good
for one session only. An unknown session and a wrong token get the same 404,
and David stops a run whose events are refused.
"""

from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, File, Header, HTTPException, UploadFile
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.database import get_db
from app.models.user import User

from app.services import david_bridge

router = APIRouter(prefix="/agent/david", tags=["David"])


class CallbackBody(BaseModel):
    events: List[Dict[str, Any]] = Field(default_factory=list, max_length=david_bridge.MAX_EVENTS_PER_POST)


@router.post("/callback/{session_id}")
async def david_callback(
    session_id: str,
    body: CallbackBody,
    x_david_run_token: Optional[str] = Header(None, alias="X-David-Run-Token"),
):
    from app.api.routes.agent import ws_manager

    try:
        accepted = await david_bridge.handle_events(
            session_id, x_david_run_token or "", body.events, ws_manager.send_message
        )
    except david_bridge.CallbackRejected:
        raise HTTPException(status_code=404, detail="Unknown run")
    return {"accepted": accepted}


class BrowserCommand(BaseModel):
    """What the person does in David's live browser."""

    model_config = ConfigDict(extra="forbid")

    action: Literal["start", "input", "save", "close"]
    url: Optional[str] = Field(None, max_length=2000)
    sign_in_hosts: Optional[List[str]] = Field(None, max_length=10)
    events: Optional[List[Dict[str, Any]]] = Field(None, max_length=50)
    name: Optional[str] = Field(None, max_length=32)
    account: Optional[str] = Field(None, max_length=200)


@router.post("/{session_id}/browser")
async def david_browser(
    session_id: str,
    body: BrowserCommand,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Opens, drives or ends the live browser of the caller's own run."""
    from app.api.routes.agent import _owned_conversation

    _conv, org_id = _owned_conversation(db, session_id, current_user)
    try:
        return await david_bridge.browser(
            session_id, current_user.id, org_id, body.model_dump(exclude_none=True))
    except david_bridge.DavidError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/{session_id}/files", status_code=201)
async def upload_david_file(
    session_id: str,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Stores a file David reads during its next run in this conversation:
    source code or cloud settings (a ZIP, or one file), an APK, or a program.
    The conversation is created if the first message is still to come."""
    from app.api.routes.agent import _owned_conversation, _resolve_agent_organization_id
    from app.models.agent_conversation import AgentConversation
    from app.services.agent import session_artifacts

    conv = db.query(AgentConversation).filter_by(session_id=session_id).first()
    if conv is None:
        org_id = _resolve_agent_organization_id(current_user, db)
        if not org_id:
            raise HTTPException(status_code=400, detail="User must belong to an organization to use the agent.")
        if not session_artifacts._SESSION.fullmatch(session_id):
            raise HTTPException(status_code=422, detail="invalid session id")
        db.add(AgentConversation(
            session_id=session_id, user_id=current_user.id, organization_id=org_id,
            title="Files for David", mode="david", messages=[]))
        db.commit()
    _conv, org_id = _owned_conversation(db, session_id, current_user)
    name = file.filename or ""
    head = await file.read(4)
    await file.seek(0)
    if name.lower().endswith((".apk", ".apks", ".xapk", ".aab")):
        kind = "apk"
    elif head == b"\x7fELF" or head[:2] == b"MZ" or head in (
            b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        kind = "binary"
    else:
        kind = "source"
    try:
        meta = session_artifacts.save(org_id, session_id, file.file, filename=name, kind=kind)
    except session_artifacts.ArtifactError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.detail)
    finally:
        await file.close()
    return {"session_id": session_id, **meta}
