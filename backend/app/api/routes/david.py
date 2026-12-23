"""Callback endpoint for David, the Rust agent service.

David posts a run's events here with the per-run token the backend issued
when it started the run (see ``app.services.david_bridge``). There is no user
session on these requests: the token is the only credential, and it is good
for one session only. An unknown session and a wrong token get the same 404,
and David stops a run whose events are refused.
"""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from app.services import david_bridge, david_tools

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


class ToolBody(BaseModel):
    tool: str = Field(max_length=40)
    args: Dict[str, Any] = Field(default_factory=dict)


@router.post("/tools/{session_id}")
async def david_tool(
    session_id: str,
    body: ToolBody,
    x_david_run_token: Optional[str] = Header(None, alias="X-David-Run-Token"),
):
    """Runs a tool only the backend has (uploaded files, Ghidra, bbot) for a
    run in progress. Same credential and same 404 as the callback."""
    try:
        return await david_tools.run_tool(session_id, x_david_run_token or "", body.tool, body.args)
    except david_bridge.CallbackRejected:
        raise HTTPException(status_code=404, detail="Unknown run")
