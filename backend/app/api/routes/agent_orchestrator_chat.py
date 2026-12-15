"""Orchestrator chat routes (parity E63). 404 unless ``AGENT_MAIN_AGENT`` is on.

* ``GET  /agent/orchestrator-chat/tools``: the tools the caller's role may use.
* ``GET  /agent/orchestrator-chat``: the caller's chats.
* ``GET  /agent/orchestrator-chat/{chat_id}``: one of the caller's chats.
* ``POST /agent/orchestrator-chat``: send a message (new chat without ``chat_id``).
* ``POST /agent/orchestrator-chat/tools/{name}``: call one tool directly.

Viewer is enough to chat; each tool checks the role it needs and runs in the
caller's organization. Every tool call is audited (``agent.main.tool``).
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_viewer
from app.models.agent_orchestrator_chat import AgentOrchestratorChat
from app.models.user import User
from app.services.agent import orchestrator_chat as chat

router = APIRouter(prefix="/agent/orchestrator-chat", tags=["agent-orchestrator-chat"])


class ChatMessage(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    chat_id: Optional[int] = None


class ToolCall(BaseModel):
    args: Dict[str, Any] = Field(default_factory=dict)


def _context(db: Session, user: User, request: Request) -> chat.ChatContext:
    if not chat.enabled():
        raise HTTPException(status_code=404, detail="Orchestrator chat is disabled (AGENT_MAIN_AGENT)")
    org = getattr(user, "organization_id", None)
    if not org:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return chat.ChatContext(db=db, user=user, organization_id=int(org), request=request)


def _own_chat(db: Session, ctx: chat.ChatContext, chat_id: int) -> AgentOrchestratorChat:
    row = db.query(AgentOrchestratorChat).filter(
        AgentOrchestratorChat.id == chat_id,
        AgentOrchestratorChat.organization_id == ctx.organization_id,
        AgentOrchestratorChat.user_id == ctx.user.id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Chat not found")
    return row


def _view(row: AgentOrchestratorChat) -> Dict[str, Any]:
    return {"id": row.id, "title": row.title, "messages": list(row.messages or []),
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None}


@router.get("/tools")
def list_tools(request: Request, current_user: User = Depends(require_viewer),
               db: Session = Depends(get_db)):
    _context(db, current_user, request)
    return {"tools": chat.visible_tools(current_user)}


@router.get("")
def list_chats(request: Request, current_user: User = Depends(require_viewer),
               db: Session = Depends(get_db)):
    ctx = _context(db, current_user, request)
    rows = db.query(AgentOrchestratorChat).filter(
        AgentOrchestratorChat.organization_id == ctx.organization_id,
        AgentOrchestratorChat.user_id == current_user.id,
    ).order_by(AgentOrchestratorChat.updated_at.desc()).limit(50).all()
    return [{"id": r.id, "title": r.title,
             "updated_at": r.updated_at.isoformat() if r.updated_at else None} for r in rows]


@router.get("/{chat_id}")
def get_chat(chat_id: int, request: Request, current_user: User = Depends(require_viewer),
             db: Session = Depends(get_db)):
    ctx = _context(db, current_user, request)
    return _view(_own_chat(db, ctx, chat_id))


@router.post("")
async def send_message(body: ChatMessage, request: Request,
                       current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    ctx = _context(db, current_user, request)
    if body.chat_id is not None:
        row = _own_chat(db, ctx, body.chat_id)
    else:
        row = AgentOrchestratorChat(organization_id=ctx.organization_id, user_id=current_user.id,
                                    title=body.message.strip()[:200], messages=[])
        db.add(row)
        db.commit()
    history = list(row.messages or [])
    try:
        new = await chat.converse(ctx, history, body.message.strip())
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"The planner model failed: {type(exc).__name__}") from None
    row = db.get(AgentOrchestratorChat, row.id)
    row.messages = (history + new)[-chat.MAX_MESSAGES:]
    db.commit()
    reply = next((m["content"] for m in reversed(new) if m["role"] == "assistant"), "")
    return {"chat_id": row.id, "reply": reply, "messages": new}


@router.post("/tools/{name}")
async def call_tool(name: str, body: ToolCall, request: Request,
                    current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    ctx = _context(db, current_user, request)
    out = await chat.call_tool(ctx, name, body.args)
    if not out["ok"] and out.get("denied"):
        raise HTTPException(status_code=403, detail=out["error"])
    return out
