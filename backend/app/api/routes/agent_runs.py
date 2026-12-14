"""Runs as objects (parity phase P9, docs/parity/p9-runs.md).

Session routes (``/agent/sessions/{session_id}/...``) are tenant-checked with
``_require_session_org`` and need the conversation to exist in the caller's
organization. Reads need a viewer, changes an analyst; triggers and batch
archiving need an admin. Every change is audited (``platform_audit``).

* goals: ``GET /sessions/{id}/goals``, ``POST /sessions/{id}/goals/{gid}/waive``
* outcome card: ``GET /sessions/{id}/outcome``
* relations: ``GET /sessions/{id}/relations``
* retarget: ``POST /sessions/{id}/retarget``
* conversations: ``PATCH /conversations/{id}`` (title, pin, category),
  ``POST /conversations/batch-delete``, ``POST /sessions/batch-stop``
* categories: ``GET/POST /run-categories``, ``PATCH/DELETE /run-categories/{id}``
* templates: ``GET/POST /run-templates``, ``GET/PATCH/DELETE /run-templates/{id}``
* triggers: ``GET/POST /run-triggers``, ``PATCH/DELETE /run-triggers/{id}``,
  ``GET /run-triggers/{id}/fires``
* archives: ``POST /sessions/{id}/archive``, ``GET /archives``,
  ``POST /archives/{id}/verify|restore``, ``POST /archives/batch``,
  ``GET /archives/signing-key`` (admin), ``GET/PUT /archives/schedule``
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_analyst, require_viewer
from app.models.agent_conversation import AgentConversation
from app.models.user import User, UserRole
from app.services import platform_audit

router = APIRouter(prefix="/agent", tags=["agent-runs"])


def _org(db: Session, user: User) -> int:
    from app.api.routes.agent import _resolve_agent_organization_id

    org_id = _resolve_agent_organization_id(user, db)
    if not org_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(org_id)


def _session_org(db: Session, user: User, session_id: str) -> int:
    from app.api.routes.agent import _require_session_org

    if not session_id or len(session_id) > 64:
        raise HTTPException(status_code=400, detail="invalid session_id")
    org_id = _require_session_org(db, user, session_id)
    exists = db.query(AgentConversation.id).filter(
        AgentConversation.session_id == session_id,
        AgentConversation.organization_id == org_id).first()
    if exists is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return int(org_id)


def _is_admin(user: User) -> bool:
    return bool(getattr(user, "is_superuser", False) or getattr(user, "role", None) == UserRole.ADMIN)


def _audit(action: str, user: User, org_id: int, target: str, request: Optional[Request] = None,
           detail: Optional[Dict[str, Any]] = None, outcome: str = "success") -> None:
    platform_audit.record(action, user=user, organization_id=org_id, target=target,
                          request=request, detail=detail or {}, outcome=outcome)


# ---------------------------------------------------------------------------
# Goals (E2-E5)
# ---------------------------------------------------------------------------


class WaiveRequest(BaseModel):
    reason: str = Field(min_length=5, max_length=2000)


@router.get("/sessions/{session_id}/goals")
async def get_goals(session_id: str, current_user: User = Depends(require_viewer),
                    db: Session = Depends(get_db)):
    from app.services.agent import run_goals

    org_id = _session_org(db, current_user, session_id)
    goals = await asyncio.to_thread(run_goals.list_goals, org_id, session_id)
    return {"enabled": run_goals.goals_enabled(), "goals": goals,
            "complete_allowed": all(g["status"] != "open" for g in goals)}


@router.post("/sessions/{session_id}/goals/{goal_id}/waive")
async def waive_goal(session_id: str, goal_id: str, body: WaiveRequest, request: Request,
                     current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.services.agent import run_goals

    org_id = _session_org(db, current_user, session_id)
    try:
        goal = await asyncio.to_thread(run_goals.waive_goal, org_id, session_id, goal_id,
                                       user_id=current_user.id, reason=body.reason)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    _audit("agent.goal.waive", current_user, org_id, session_id, request,
           {"goal_id": goal["id"], "title": goal["title"][:200], "reason": body.reason[:500]})
    return goal


# ---------------------------------------------------------------------------
# Outcome card (E48) and relations (P37)
# ---------------------------------------------------------------------------


@router.get("/sessions/{session_id}/outcome")
async def get_outcome(session_id: str, current_user: User = Depends(require_viewer),
                      db: Session = Depends(get_db)):
    from app.services.agent.run_outcome import build_outcome

    org_id = _session_org(db, current_user, session_id)
    return await asyncio.to_thread(build_outcome, db, org_id, session_id)


@router.get("/sessions/{session_id}/relations")
async def get_relations(session_id: str, current_user: User = Depends(require_viewer),
                        db: Session = Depends(get_db)):
    from app.services.agent.run_relations import for_session

    org_id = _session_org(db, current_user, session_id)
    return await asyncio.to_thread(for_session, db, org_id, session_id)


# ---------------------------------------------------------------------------
# Retarget (T49)
# ---------------------------------------------------------------------------


class RetargetRequest(BaseModel):
    host_map: Dict[str, str] = Field(min_length=1, max_length=10)
    objective: Optional[str] = Field(default=None, max_length=8000)
    new_session_id: Optional[str] = Field(default=None, max_length=64)
    start: bool = False
    # Source identity name -> {action: drop|reenter|existing|copy, ...}. Unnamed identities drop.
    identity_map: Optional[Dict[str, Dict[str, Any]]] = Field(default=None, max_length=25)


class RetargetIdentityOptionsRequest(BaseModel):
    host_map: Dict[str, str] = Field(min_length=1, max_length=10)


@router.post("/sessions/{session_id}/retarget/identity-options")
async def retarget_identity_options(session_id: str, body: RetargetIdentityOptionsRequest,
                                    current_user: User = Depends(require_analyst),
                                    db: Session = Depends(get_db)):
    """The source run's saved identities (masked) and, per identity, identities the
    organization already saved for the mapped new host."""
    from app.services.agent.run_retarget import identity_options

    org_id = _session_org(db, current_user, session_id)
    return await asyncio.to_thread(identity_options, db, org_id, session_id, body.host_map)


@router.post("/sessions/{session_id}/retarget", status_code=201)
async def retarget_session(session_id: str, body: RetargetRequest, request: Request,
                           current_user: User = Depends(require_analyst),
                           db: Session = Depends(get_db)):
    from app.services.agent.run_retarget import RetargetError, retarget

    org_id = _session_org(db, current_user, session_id)
    try:
        result = await asyncio.to_thread(retarget, db, org_id, session_id, body.host_map,
                                         user_id=current_user.id, objective=body.objective,
                                         new_session_id=body.new_session_id,
                                         identity_map=body.identity_map)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RetargetError as exc:
        _audit("agent.run.retarget", current_user, org_id, session_id, request,
               {"host_map": body.host_map, "reason": str(exc)[:300],
                "identity_actions": {k: str((v or {}).get("action") or "drop")
                                     for k, v in (body.identity_map or {}).items()}},
               outcome="refused")
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit("agent.run.retarget", current_user, org_id, session_id, request,
           {"new_session_id": result["session_id"], "host_map": result["host_map"],
            "identities": [{k: i.get(k) for k in ("source", "action", "name", "target", "from_session_id")}
                           for i in result.get("identities") or []]})
    if body.start:
        from app.api.routes.agent import AgentQueryRequest, query_agent

        started = await query_agent(AgentQueryRequest(
            question=result["objective"], target=result["target"], mode="agent",
            session_id=result["session_id"]), current_user=current_user, db=db)
        result["started"] = bool(getattr(started, "running", False))
    return result


# ---------------------------------------------------------------------------
# Conversation management (P31, P36)
# ---------------------------------------------------------------------------


class ConversationPatch(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=255)
    pinned: Optional[bool] = None
    category_id: Optional[int] = None
    clear_category: bool = False


def _own_conversation(db: Session, user: User, org_id: int, session_id: str) -> AgentConversation:
    conv = db.query(AgentConversation).filter(
        AgentConversation.session_id == session_id,
        AgentConversation.organization_id == org_id).first()
    if conv is None or (conv.user_id != user.id and not _is_admin(user)):
        raise HTTPException(status_code=404, detail="Conversation not found")
    return conv


@router.patch("/conversations/{session_id}")
async def update_conversation(session_id: str, body: ConversationPatch, request: Request,
                              current_user: User = Depends(require_analyst),
                              db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunCategory

    org_id = _session_org(db, current_user, session_id)
    conv = _own_conversation(db, current_user, org_id, session_id)
    changes: Dict[str, Any] = {}
    if body.title is not None:
        changes["title"] = {"from": conv.title, "to": body.title.strip()}
        conv.title = body.title.strip()
    if body.pinned is not None:
        changes["pinned"] = body.pinned
        conv.pinned = body.pinned
    if body.clear_category:
        changes["category_id"] = None
        conv.category_id = None
    elif body.category_id is not None:
        found = db.query(AgentRunCategory.id).filter(
            AgentRunCategory.id == body.category_id,
            AgentRunCategory.organization_id == org_id).first()
        if not found:
            raise HTTPException(status_code=404, detail="Category not found")
        changes["category_id"] = body.category_id
        conv.category_id = body.category_id
    db.commit()
    if changes:
        _audit("agent.conversation.update", current_user, org_id, session_id, request, changes)
    return {"session_id": session_id, "title": conv.title, "pinned": bool(conv.pinned),
            "category_id": conv.category_id}


class SessionBatch(BaseModel):
    session_ids: List[str] = Field(min_length=1, max_length=100)


@router.post("/conversations/batch-delete")
async def batch_delete_conversations(body: SessionBatch, request: Request,
                                     current_user: User = Depends(require_analyst),
                                     db: Session = Depends(get_db)):
    """Delete several of the caller's conversations; running ones are refused."""
    from app.api.routes.agent import delete_conversation

    org_id = _org(db, current_user)
    deleted, refused = [], []
    for sid in dict.fromkeys(body.session_ids):
        try:
            _session_org(db, current_user, sid)
            await delete_conversation(sid, current_user=current_user, db=db)
            deleted.append(sid)
        except HTTPException as exc:
            refused.append({"session_id": sid, "status": exc.status_code, "reason": str(exc.detail)})
    _audit("agent.conversation.batch_delete", current_user, org_id, f"{len(deleted)} sessions",
           request, {"deleted": deleted, "refused": refused})
    return {"deleted": deleted, "refused": refused}


@router.post("/sessions/batch-stop")
async def batch_stop_sessions(body: SessionBatch, request: Request,
                              current_user: User = Depends(require_analyst),
                              db: Session = Depends(get_db)):
    from app.api.routes.agent import _stop_agent_session
    from app.services.agent.run_control import has_running_task

    org_id = _org(db, current_user)
    stopped, not_running, refused = [], [], []
    for sid in dict.fromkeys(body.session_ids):
        try:
            _session_org(db, current_user, sid)
        except HTTPException as exc:
            refused.append({"session_id": sid, "reason": str(exc.detail)})
            continue
        if not has_running_task(sid):
            not_running.append(sid)
            continue
        if _stop_agent_session(sid):
            stopped.append(sid)
        else:
            not_running.append(sid)
    _audit("agent.session.batch_stop", current_user, org_id, f"{len(stopped)} sessions", request,
           {"stopped": stopped, "not_running": not_running, "refused": refused})
    return {"stopped": stopped, "not_running": not_running, "refused": refused}


class CategoryBody(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    color: str = Field(default="", max_length=16)


def _category_view(row: Any) -> Dict[str, Any]:
    return {"id": row.id, "name": row.name, "color": row.color or "",
            "created_at": row.created_at.isoformat() if row.created_at else None}


@router.get("/run-categories")
async def list_categories(current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunCategory

    org_id = _org(db, current_user)
    rows = db.query(AgentRunCategory).filter(AgentRunCategory.organization_id == org_id) \
        .order_by(AgentRunCategory.name).all()
    return [_category_view(r) for r in rows]


@router.post("/run-categories", status_code=201)
async def create_category(body: CategoryBody, request: Request,
                          current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunCategory

    org_id = _org(db, current_user)
    name = body.name.strip()
    if db.query(AgentRunCategory.id).filter(AgentRunCategory.organization_id == org_id,
                                            AgentRunCategory.name == name).first():
        raise HTTPException(status_code=409, detail="A category with this name exists")
    row = AgentRunCategory(organization_id=org_id, name=name, color=body.color.strip(),
                           created_by=current_user.id)
    db.add(row)
    db.commit()
    _audit("agent.run_category.create", current_user, org_id, name, request)
    return _category_view(row)


@router.patch("/run-categories/{category_id}")
async def update_category(category_id: int, body: CategoryBody, request: Request,
                          current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunCategory

    org_id = _org(db, current_user)
    row = db.query(AgentRunCategory).filter(AgentRunCategory.id == category_id,
                                            AgentRunCategory.organization_id == org_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Category not found")
    clash = db.query(AgentRunCategory.id).filter(AgentRunCategory.organization_id == org_id,
                                                 AgentRunCategory.name == body.name.strip(),
                                                 AgentRunCategory.id != category_id).first()
    if clash:
        raise HTTPException(status_code=409, detail="A category with this name exists")
    row.name, row.color = body.name.strip(), body.color.strip()
    db.commit()
    _audit("agent.run_category.update", current_user, org_id, row.name, request)
    return _category_view(row)


@router.delete("/run-categories/{category_id}")
async def delete_category(category_id: int, request: Request,
                          current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunCategory, AgentRunTemplate

    org_id = _org(db, current_user)
    row = db.query(AgentRunCategory).filter(AgentRunCategory.id == category_id,
                                            AgentRunCategory.organization_id == org_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Category not found")
    db.query(AgentConversation).filter(AgentConversation.organization_id == org_id,
                                       AgentConversation.category_id == category_id) \
        .update({AgentConversation.category_id: None}, synchronize_session=False)
    db.query(AgentRunTemplate).filter(AgentRunTemplate.organization_id == org_id,
                                      AgentRunTemplate.category_id == category_id) \
        .update({AgentRunTemplate.category_id: None}, synchronize_session=False)
    db.delete(row)
    db.commit()
    _audit("agent.run_category.delete", current_user, org_id, row.name, request)
    return {"ok": True}


# ---------------------------------------------------------------------------
# Templates (P35)
# ---------------------------------------------------------------------------


@router.get("/run-templates")
async def list_templates(current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    from app.services.agent import run_templates

    return run_templates.list_templates(db, _org(db, current_user))


@router.get("/run-templates/{template_id}")
async def get_template(template_id: int, current_user: User = Depends(require_viewer),
                       db: Session = Depends(get_db)):
    from app.services.agent import run_templates

    row = run_templates.get(db, _org(db, current_user), template_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Run template not found")
    return run_templates.view(row)


@router.post("/run-templates", status_code=201)
async def create_template(body: Dict[str, Any], request: Request,
                          current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunTemplate
    from app.services.agent import run_templates

    org_id = _org(db, current_user)
    if "name" not in body:
        raise HTTPException(status_code=422, detail="name is required")
    try:
        clean = run_templates.validate(db, org_id, body)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if db.query(AgentRunTemplate.id).filter(AgentRunTemplate.organization_id == org_id,
                                            AgentRunTemplate.name == clean["name"]).first():
        raise HTTPException(status_code=409, detail="A template with this name exists")
    row = AgentRunTemplate(organization_id=org_id, created_by=current_user.id,
                           **{"targets": [], "llm_profile_ids": [], "interception_rules": [],
                              "flags": {}, **clean})
    db.add(row)
    db.commit()
    _audit("agent.run_template.create", current_user, org_id, row.name, request, {"id": row.id})
    return run_templates.view(row)


@router.patch("/run-templates/{template_id}")
async def update_template(template_id: int, body: Dict[str, Any], request: Request,
                          current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunTemplate
    from app.services.agent import run_templates

    org_id = _org(db, current_user)
    row = run_templates.get(db, org_id, template_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Run template not found")
    try:
        clean = run_templates.validate(db, org_id, body)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if "name" in clean and db.query(AgentRunTemplate.id).filter(
            AgentRunTemplate.organization_id == org_id, AgentRunTemplate.name == clean["name"],
            AgentRunTemplate.id != template_id).first():
        raise HTTPException(status_code=409, detail="A template with this name exists")
    for key, value in clean.items():
        setattr(row, key, value)
    db.commit()
    _audit("agent.run_template.update", current_user, org_id, row.name, request,
           {"id": row.id, "fields": sorted(clean)})
    return run_templates.view(row)


@router.delete("/run-templates/{template_id}")
async def delete_template(template_id: int, request: Request,
                          current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunTrigger
    from app.services.agent import run_templates

    org_id = _org(db, current_user)
    row = run_templates.get(db, org_id, template_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Run template not found")
    used = db.query(AgentRunTrigger.id).filter(AgentRunTrigger.organization_id == org_id,
                                               AgentRunTrigger.template_id == template_id).first()
    if used:
        raise HTTPException(status_code=409, detail="A trigger uses this template; delete it first")
    db.delete(row)
    db.commit()
    _audit("agent.run_template.delete", current_user, org_id, row.name, request, {"id": template_id})
    return {"ok": True}


# ---------------------------------------------------------------------------
# Triggers (P34)
# ---------------------------------------------------------------------------


@router.get("/run-triggers")
async def list_triggers(current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunTrigger
    from app.services.agent.run_triggers import EVENT_KINDS, view

    org_id = _org(db, current_user)
    rows = db.query(AgentRunTrigger).filter(AgentRunTrigger.organization_id == org_id) \
        .order_by(AgentRunTrigger.id).all()
    from app.services.agent.run_triggers import CONCURRENCY_POLICIES

    return {"triggers": [view(r) for r in rows], "event_kinds": list(EVENT_KINDS),
            "concurrency_policies": list(CONCURRENCY_POLICIES)}


def _check_trigger_refs(db: Session, org_id: int, clean: Dict[str, Any]) -> None:
    from app.services.agent import run_templates

    if "template_id" in clean and run_templates.get(db, org_id, clean["template_id"]) is None:
        raise HTTPException(status_code=422, detail="template_id is not a template of this organization")
    if clean.get("target"):
        from app.services.mcp_platform_server import in_scope_host

        if not in_scope_host(db, org_id, clean["target"]):
            raise HTTPException(status_code=422, detail="target is not an in-scope asset of this organization")


def _finish_trigger_change(row: Any) -> None:
    from app.services.agent import run_triggers

    try:
        run_triggers.check_complete(row)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    run_triggers.schedule_next(row)
    run_triggers.invalidate_tool_cache(row.organization_id)


@router.post("/run-triggers", status_code=201)
async def create_trigger(body: Dict[str, Any], request: Request,
                         current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunTrigger
    from app.services.agent.run_triggers import validate, view

    org_id = _org(db, current_user)
    try:
        clean = validate(body)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _check_trigger_refs(db, org_id, clean)
    # Every trigger starts disabled; enabling it is a separate, audited change.
    clean["enabled"] = False
    row = AgentRunTrigger(organization_id=org_id, run_as_user_id=current_user.id, **clean)
    _finish_trigger_change(row)
    db.add(row)
    db.commit()
    _audit("agent.run_trigger.create", current_user, org_id, row.name, request,
           {"id": row.id, "event_kind": row.event_kind, "template_id": row.template_id,
            "concurrency_policy": row.concurrency_policy, "interval_minutes": row.interval_minutes,
            "tool_names": row.tool_names, "target": row.target})
    return view(row)


@router.patch("/run-triggers/{trigger_id}")
async def update_trigger(trigger_id: int, body: Dict[str, Any], request: Request,
                         current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunTrigger
    from app.services.agent.run_triggers import validate, view

    org_id = _org(db, current_user)
    row = db.query(AgentRunTrigger).filter(AgentRunTrigger.id == trigger_id,
                                           AgentRunTrigger.organization_id == org_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Trigger not found")
    try:
        clean = validate(body, partial=True)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _check_trigger_refs(db, org_id, clean)
    for key, value in clean.items():
        setattr(row, key, value)
    if clean.get("enabled"):
        # The person who enables it is the one the runs start as.
        row.run_as_user_id = current_user.id
    try:
        _finish_trigger_change(row)
    except HTTPException:
        db.rollback()
        raise
    db.commit()
    _audit("agent.run_trigger.update", current_user, org_id, row.name, request,
           {"id": row.id, "changes": clean})
    return view(row)


@router.delete("/run-triggers/{trigger_id}")
async def delete_trigger(trigger_id: int, request: Request,
                         current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunTrigger

    org_id = _org(db, current_user)
    row = db.query(AgentRunTrigger).filter(AgentRunTrigger.id == trigger_id,
                                           AgentRunTrigger.organization_id == org_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Trigger not found")
    db.delete(row)
    db.commit()
    from app.services.agent.run_triggers import invalidate_tool_cache

    invalidate_tool_cache(org_id)
    _audit("agent.run_trigger.delete", current_user, org_id, row.name, request, {"id": trigger_id})
    return {"ok": True}


@router.get("/run-triggers/{trigger_id}/fires")
async def list_trigger_fires(trigger_id: int, limit: int = Query(50, ge=1, le=200),
                             current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    from app.models.agent_run_objects import AgentRunTriggerFire
    from app.services.agent.run_triggers import fire_view

    org_id = _org(db, current_user)
    rows = db.query(AgentRunTriggerFire).filter(AgentRunTriggerFire.organization_id == org_id,
                                                AgentRunTriggerFire.trigger_id == trigger_id) \
        .order_by(AgentRunTriggerFire.id.desc()).limit(limit).all()
    return [fire_view(r) for r in rows]


# ---------------------------------------------------------------------------
# Archives (P38/T45)
# ---------------------------------------------------------------------------


class ArchiveRequest(BaseModel):
    trim: bool = False


class BatchArchiveRequest(BaseModel):
    older_than_days: int = Field(ge=1, le=3650)
    trim: bool = False
    limit: int = Field(default=50, ge=1, le=200)


class ArchiveScheduleRequest(BaseModel):
    enabled: Optional[bool] = None
    older_than_days: Optional[int] = Field(default=None, ge=1, le=3650)
    trim: Optional[bool] = None
    interval_hours: Optional[int] = Field(default=None, ge=1, le=720)
    max_per_pass: Optional[int] = Field(default=None, ge=1, le=200)


def _archive_http(exc: Exception) -> HTTPException:
    from app.services.agent.run_archive import ArchiveConflict
    from app.services.agent.run_archive_package import ArchiveError

    if isinstance(exc, ArchiveConflict):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, LookupError):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, ArchiveError):
        return HTTPException(status_code=422, detail=str(exc))
    return HTTPException(status_code=500, detail="Archive operation failed")


@router.post("/sessions/{session_id}/archive", status_code=201)
async def archive_session(session_id: str, body: ArchiveRequest, request: Request,
                          current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.services.agent import run_archive

    org_id = _session_org(db, current_user, session_id)
    try:
        result = await asyncio.to_thread(run_archive.archive_session, org_id, session_id,
                                         created_by=f"user:{current_user.id}", trim=body.trim)
    except Exception as exc:
        _audit("agent.run.archive", current_user, org_id, session_id, request,
               {"error": str(exc)[:300]}, outcome="failure")
        raise _archive_http(exc) from exc
    _audit("agent.run.archive", current_user, org_id, session_id, request,
           {"archive_id": result["id"], "sha256": result["sha256"], "trimmed": result["trimmed"]})
    return result


@router.get("/archives/signing-key")
async def archive_signing_key(current_user: User = Depends(require_admin)):
    """Public verification material for offline checks (no secret is returned)."""
    from app.services.agent import run_archive

    return await asyncio.to_thread(run_archive.public_key_info)


@router.get("/archives/schedule")
async def get_archive_schedule(current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    from app.services.agent import run_archive_schedule

    return run_archive_schedule.get(db, _org(db, current_user))


@router.put("/archives/schedule")
async def put_archive_schedule(body: ArchiveScheduleRequest, request: Request,
                               current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    from app.services.agent import run_archive_schedule

    org_id = _org(db, current_user)
    data = body.model_dump(exclude_unset=True)
    try:
        result = run_archive_schedule.save(db, org_id, data, by=f"user:{current_user.id}")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit("agent.run.archive_schedule", current_user, org_id, "archive schedule", request, data)
    return result


@router.get("/archives")
async def list_archives(session_id: Optional[str] = Query(None, max_length=64),
                        current_user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    from app.services.agent import run_archive

    return run_archive.list_archives(db, _org(db, current_user), session_id)


@router.post("/archives/{archive_id}/verify")
async def verify_archive(archive_id: int, request: Request,
                         current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.services.agent import run_archive

    org_id = _org(db, current_user)
    try:
        result = await asyncio.to_thread(run_archive.verify_archive, org_id, archive_id)
    except Exception as exc:
        raise _archive_http(exc) from exc
    _audit("agent.run.archive_verify", current_user, org_id, str(archive_id), request,
           {"ok": result.get("ok"), "error": result.get("error")},
           outcome="success" if result.get("ok") else "failure")
    return result


@router.post("/archives/{archive_id}/restore")
async def restore_archive(archive_id: int, request: Request,
                          current_user: User = Depends(require_analyst), db: Session = Depends(get_db)):
    from app.services.agent import run_archive

    org_id = _org(db, current_user)
    try:
        result = await asyncio.to_thread(run_archive.restore_archive, org_id, archive_id,
                                         user_id=current_user.id)
    except Exception as exc:
        _audit("agent.run.archive_restore", current_user, org_id, str(archive_id), request,
               {"error": str(exc)[:300]}, outcome="failure")
        raise _archive_http(exc) from exc
    _audit("agent.run.archive_restore", current_user, org_id, str(archive_id), request,
           result["restored"])
    return result


@router.post("/archives/batch")
async def batch_archive(body: BatchArchiveRequest, request: Request,
                        current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    from app.services.agent import run_archive

    org_id = _org(db, current_user)
    result = await asyncio.to_thread(run_archive.batch_archive, org_id,
                                     older_than_days=body.older_than_days, trim=body.trim,
                                     created_by=f"user:{current_user.id}", limit=body.limit)
    _audit("agent.run.archive_batch", current_user, org_id, f"older than {body.older_than_days}d",
           request, {"archived": [a["session_id"] for a in result["archived"]],
                     "skipped": len(result["skipped"]), "failed": result["failed"][:20]})
    return result
