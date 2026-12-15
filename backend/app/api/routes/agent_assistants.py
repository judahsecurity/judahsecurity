"""Custom conversational assistants (phase f5). 404 unless ``AGENT_CUSTOM_ASSISTANTS``.

* ``GET  /agent/assistants/policy`` (analyst) / ``PUT`` (admin): tools and skills users may pick.
* ``GET  /agent/assistants``: the caller's assistants (an admin sees the org's).
* ``POST /agent/assistants`` (analyst): create.
* ``PUT/DELETE /agent/assistants/{id}``: owner or admin.
* ``PUT  /agent/assistants/{id}/grant`` (admin): grant or revoke E63 ``start_run``.
* ``GET  /agent/assistants/{id}/chats``, ``GET .../chats/{chat_id}``: the caller's chats.
* ``POST /agent/assistants/{id}/chat``: send a message (owner only).

All writes are audited (``agent.assistant.*``); tool calls inside a chat are
audited per call.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_analyst
from app.models.agent_definition import AgentAssistant, AgentAssistantChat
from app.models.user import User
from app.services.agent import custom_assistants as ca

router = APIRouter(prefix="/agent/assistants", tags=["agent-assistants"])


class PolicyPayload(BaseModel):
    tools: List[str] = Field(default_factory=list)
    skills: List[str] = Field(default_factory=list)


class AssistantPayload(BaseModel):
    name: str = Field(min_length=1, max_length=ca.MAX_NAME)
    description: str = Field(default="", max_length=500)
    prompt: str = Field(min_length=1, max_length=ca.MAX_PROMPT)
    tools: List[str] = Field(default_factory=list)
    skills: List[str] = Field(default_factory=list)


class GrantPayload(BaseModel):
    start_run: bool


class ChatPayload(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    chat_id: Optional[int] = None


def _org(user: User) -> int:
    if not ca.enabled():
        raise HTTPException(status_code=404, detail="Custom assistants are disabled (AGENT_CUSTOM_ASSISTANTS)")
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _is_admin(user: User) -> bool:
    from app.services.agent.orchestrator_chat import _role

    return _role(user) == "admin"


def _audit(action: str, user: User, org: int, target: str, detail: Dict[str, Any], request=None) -> None:
    from app.services.platform_audit import record

    record(action, user=user, organization_id=org, target=target[:120], detail=detail, request=request)


def _view(row: AgentAssistant) -> Dict[str, Any]:
    return {"id": row.id, "name": row.name, "description": row.description, "prompt": row.prompt,
            "tools": list(row.tools or []), "skills": list(row.skills or []),
            "start_run_granted": bool(row.start_run_granted), "owner_id": row.owner_id,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None}


def _get(db: Session, org: int, user: User, assistant_id: int, *, manage: bool) -> AgentAssistant:
    row = db.query(AgentAssistant).filter(AgentAssistant.id == assistant_id,
                                          AgentAssistant.organization_id == org).first()
    if row is None or (row.owner_id != user.id and not (manage and _is_admin(user))):
        raise HTTPException(status_code=404, detail="Assistant not found")
    return row


def _known_skills(db: Session, org: int) -> List[str]:
    from app.models.agent_skill_library import AgentOrgSkill

    return [r.name for r in db.query(AgentOrgSkill).filter(AgentOrgSkill.organization_id == org)]


@router.get("/policy")
def get_policy(db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    org = _org(current_user)
    return {**ca.policy(db, org), "catalog": list(ca.READ_TOOLS)}


@router.put("/policy")
def set_policy(body: PolicyPayload, request: Request, db: Session = Depends(get_db),
               current_user: User = Depends(require_admin)):
    from app.models.project_settings import ProjectSettings

    org = _org(current_user)
    try:
        clean = ca.validate_policy(body.tools, body.skills, _known_skills(db, org))
    except ca.AssistantError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    ProjectSettings.set_config(db, org, "agent", {"assistant_allowed_tools": clean["tools"],
                                                  "assistant_allowed_skills": clean["skills"]})
    db.commit()
    _audit("agent.assistant.policy", current_user, org, "policy", clean, request)
    return clean


@router.get("")
def list_assistants(db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    org = _org(current_user)
    query = db.query(AgentAssistant).filter(AgentAssistant.organization_id == org)
    if not _is_admin(current_user):
        query = query.filter(AgentAssistant.owner_id == current_user.id)
    return [_view(r) for r in query.order_by(AgentAssistant.name).all()]


@router.post("", status_code=201)
def create_assistant(body: AssistantPayload, request: Request, db: Session = Depends(get_db),
                     current_user: User = Depends(require_analyst)):
    org = _org(current_user)
    count = db.query(AgentAssistant.id).filter(AgentAssistant.organization_id == org,
                                               AgentAssistant.owner_id == current_user.id).count()
    if count >= ca.MAX_ASSISTANTS_PER_USER:
        raise HTTPException(status_code=409, detail=f"At most {ca.MAX_ASSISTANTS_PER_USER} assistants per user")
    try:
        clean = ca.validate_assistant(body.name, body.description, body.prompt, body.tools, body.skills,
                                      ca.policy(db, org))
    except ca.AssistantError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    row = AgentAssistant(organization_id=org, owner_id=current_user.id, start_run_granted=False, **clean)
    db.add(row)
    db.commit()
    _audit("agent.assistant.create", current_user, org, str(row.id),
           {"name": row.name, "tools": row.tools, "skills": row.skills}, request)
    return _view(row)


@router.put("/{assistant_id}")
def update_assistant(assistant_id: int, body: AssistantPayload, request: Request,
                     db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    org = _org(current_user)
    row = _get(db, org, current_user, assistant_id, manage=True)
    try:
        clean = ca.validate_assistant(body.name, body.description, body.prompt, body.tools, body.skills,
                                      ca.policy(db, org))
    except ca.AssistantError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    for key, value in clean.items():
        setattr(row, key, value)
    db.commit()
    _audit("agent.assistant.update", current_user, org, str(row.id),
           {"tools": row.tools, "skills": row.skills, "prompt_chars": len(row.prompt)}, request)
    return _view(row)


@router.delete("/{assistant_id}", status_code=204)
def delete_assistant(assistant_id: int, request: Request, db: Session = Depends(get_db),
                     current_user: User = Depends(require_analyst)):
    org = _org(current_user)
    row = _get(db, org, current_user, assistant_id, manage=True)
    db.query(AgentAssistantChat).filter(AgentAssistantChat.assistant_id == row.id).delete()
    db.delete(row)
    db.commit()
    _audit("agent.assistant.delete", current_user, org, str(assistant_id), {}, request)
    return Response(status_code=204)


@router.put("/{assistant_id}/grant")
def grant_start_run(assistant_id: int, body: GrantPayload, request: Request,
                    db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user)
    row = _get(db, org, current_user, assistant_id, manage=True)
    row.start_run_granted = bool(body.start_run)
    db.commit()
    _audit("agent.assistant.grant", current_user, org, str(row.id), {"start_run": row.start_run_granted},
           request)
    return _view(row)


def _chat_view(row: AgentAssistantChat) -> Dict[str, Any]:
    return {"id": row.id, "assistant_id": row.assistant_id, "title": row.title,
            "messages": list(row.messages or []),
            "updated_at": row.updated_at.isoformat() if row.updated_at else None}


@router.get("/{assistant_id}/chats")
def list_chats(assistant_id: int, db: Session = Depends(get_db),
               current_user: User = Depends(require_analyst)):
    org = _org(current_user)
    _get(db, org, current_user, assistant_id, manage=False)
    rows = db.query(AgentAssistantChat).filter(
        AgentAssistantChat.assistant_id == assistant_id, AgentAssistantChat.organization_id == org,
        AgentAssistantChat.user_id == current_user.id,
    ).order_by(AgentAssistantChat.updated_at.desc()).limit(50).all()
    return [{"id": r.id, "title": r.title, "updated_at": r.updated_at.isoformat() if r.updated_at else None}
            for r in rows]


def _own_chat(db: Session, org: int, user: User, assistant_id: int, chat_id: int) -> AgentAssistantChat:
    row = db.query(AgentAssistantChat).filter(
        AgentAssistantChat.id == chat_id, AgentAssistantChat.assistant_id == assistant_id,
        AgentAssistantChat.organization_id == org, AgentAssistantChat.user_id == user.id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Chat not found")
    return row


@router.get("/{assistant_id}/chats/{chat_id}")
def get_chat(assistant_id: int, chat_id: int, db: Session = Depends(get_db),
             current_user: User = Depends(require_analyst)):
    org = _org(current_user)
    _get(db, org, current_user, assistant_id, manage=False)
    return _chat_view(_own_chat(db, org, current_user, assistant_id, chat_id))


@router.post("/{assistant_id}/chat")
async def send_message(assistant_id: int, body: ChatPayload, request: Request,
                       db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    from app.services.agent.orchestrator_chat import MAX_MESSAGES, ChatContext

    org = _org(current_user)
    assistant = _get(db, org, current_user, assistant_id, manage=False)
    if body.chat_id is not None:
        row = _own_chat(db, org, current_user, assistant_id, body.chat_id)
    else:
        row = AgentAssistantChat(organization_id=org, assistant_id=assistant_id, user_id=current_user.id,
                                 title=body.message.strip()[:120], messages=[])
        db.add(row)
        db.commit()
    ctx = ChatContext(db=db, user=current_user, organization_id=org, request=request)
    history = list(row.messages or [])
    try:
        new = await ca.converse(ctx, assistant, ca.policy(db, org), history, body.message.strip())
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Assistant model call failed ({type(exc).__name__})") from None
    row.messages = (history + new)[-MAX_MESSAGES:]
    db.commit()
    return {"chat": _chat_view(row), "new": new}
