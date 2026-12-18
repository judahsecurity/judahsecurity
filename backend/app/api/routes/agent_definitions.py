"""Agent definitions (P33, E21) and tool catalog overrides (P24), phase f5.

Admin only, org scoped (superusers may pass ``?organization_id=``), audited.

Definitions:

* ``GET    /agent/definitions``: built-in roles (with any org changes) and custom agents.
* ``GET    /agent/definitions/meta``: catalog tools, skills, MCP servers, LLM profiles, limits.
* ``POST   /agent/definitions``: create a custom agent.
* ``GET    /agent/definitions/{key}``: one definition with its built-in defaults.
* ``PUT    /agent/definitions/{key}``: save (creates a version).
* ``DELETE /agent/definitions/{key}``: reset a built-in role / delete a custom agent.
* ``GET    /agent/definitions/{key}/versions``: version list.
* ``GET    /agent/definitions/{key}/versions/{n}``: one snapshot.
* ``GET    /agent/definitions/{key}/diff?from_version=&to_version=``: unified diff.
* ``POST   /agent/definitions/{key}/versions/{n}/restore``: restore (new version).

Tool catalog overrides:

* ``GET    /agent/tool-overrides``: the org's overrides.
* ``GET    /agent/tool-overrides/{tool}``: override, argument schema, default description.
* ``PUT    /agent/tool-overrides/{tool}``: set description, defaults, disabled, agents.
* ``DELETE /agent/tool-overrides/{tool}``: reset to default.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin
from app.models.agent_definition import AgentDefinition, AgentDefinitionVersion, AgentToolOverride
from app.models.user import User
from app.services.agent import agent_definitions as defs
from app.services.agent import tool_overrides

router = APIRouter(prefix="/agent", tags=["agent-definitions"])


class DefinitionPayload(BaseModel):
    display_name: str = Field(default="", max_length=defs.MAX_DISPLAY)
    description: str = Field(default="", max_length=defs.MAX_DESCRIPTION)
    prompt_mode: Optional[str] = None
    prompt_text: str = Field(default="", max_length=40_000)
    allowed_tools: Optional[List[str]] = None
    max_turns: Optional[int] = None
    run_seconds: Optional[int] = None
    web_search: Optional[bool] = None
    interactive_shell: Optional[bool] = None
    llm_profile_id: Optional[int] = None
    wrapup_prompt: Optional[str] = Field(default=None, max_length=defs.MAX_WRAPUP_PROMPT)
    wrapup_turns: Optional[int] = None
    enabled: bool = True
    # None leaves the skill / MCP visibility lists untouched.
    skills: Optional[List[str]] = None
    mcp_servers: Optional[List[str]] = None
    note: str = Field(default="", max_length=200)
    # q1: optimistic concurrency. The version the editor loaded (0 for a
    # built-in never customised); a save against a newer version is refused
    # with 409 instead of overwriting another admin's change.
    base_version: Optional[int] = Field(default=None, ge=0)


class CreatePayload(DefinitionPayload):
    key: str = Field(min_length=2, max_length=48)


class ToolOverridePayload(BaseModel):
    description: Optional[str] = Field(default=None, max_length=tool_overrides.MAX_DESCRIPTION)
    defaults: Dict[str, Any] = Field(default_factory=dict)
    disabled: bool = False
    agents: Optional[List[str]] = None


def _org(user: User, organization_id: Optional[int]) -> int:
    if organization_id is not None and getattr(user, "is_superuser", False):
        return int(organization_id)
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _by(user: User) -> str:
    return str(getattr(user, "email", "") or getattr(user, "username", "") or f"user:{user.id}")


def _audit(action: str, user: User, org: int, target: str, detail: Dict[str, Any]) -> None:
    from app.services.platform_audit import record

    record(action, user=user, organization_id=org, target=target[:120], detail=detail)


def _row(db: Session, org: int, key: str, *, lock: bool = False) -> Optional[AgentDefinition]:
    query = db.query(AgentDefinition).filter(AgentDefinition.organization_id == org,
                                             AgentDefinition.key == key)
    if lock:
        query = query.with_for_update()
    return query.first()


def _check_base_version(row: Optional[AgentDefinition], base_version: Optional[int]) -> None:
    """409 when the editor's loaded version is not the stored one (q1)."""
    if base_version is None:
        return
    current = int(row.version or 0) if row is not None else 0
    if int(base_version) != current:
        raise HTTPException(status_code=409, detail=(
            f"This agent changed since it was loaded (now version {current}, loaded "
            f"{int(base_version)}). Reload it and apply your edit again."))


def _kind(key: str) -> Optional[str]:
    return "builtin" if key in defs.builtin_keys() else None


def _view(db: Session, org: int, key: str, row: Optional[AgentDefinition]) -> Dict[str, Any]:
    base = defs.builtin_defaults(key) if _kind(key) else None
    out: Dict[str, Any] = {"key": key, "kind": row.kind if row else "builtin",
                           "protected": key in defs.PROTECTED_KEYS or key == defs.COMMANDER,
                           "defaults": base, "definition": defs.row_dict(row) if row else None,
                           "skills": defs.skills_for(db, org, key),
                           "mcp_servers": defs.mcp_servers_for(db, org, key)}
    effective = dict(base or {})
    if row:
        for name in defs._FIELDS:
            value = getattr(row, name)
            if value is not None and value != "":
                effective[name] = value
        if row.prompt_mode == "default":
            effective["prompt_text"] = ""
    effective.setdefault("enabled", True)
    effective.setdefault("prompt_mode", "default")
    out["effective"] = effective
    return out


def _error(exc: Exception) -> HTTPException:
    return HTTPException(status_code=422, detail=str(exc))


def _apply(db: Session, org: int, row: AgentDefinition, body: DefinitionPayload, user: User,
           note: str) -> AgentDefinition:
    data = body.model_dump()
    try:
        clean = defs.validate(row.key, row.kind, data)
        defs.validate_llm_profile(db, org, clean["llm_profile_id"])
        skills = defs.set_skills(db, org, row.key, body.skills) if body.skills is not None else None
        mcp = defs.set_mcp_servers(db, org, row.key, body.mcp_servers) if body.mcp_servers is not None else None
    except defs.DefinitionError as exc:
        db.rollback()
        raise _error(exc) from None
    for name, value in clean.items():
        setattr(row, name, value)
    row.updated_by = _by(user)
    row.updated_at = datetime.utcnow()
    row.version = int(row.version or 0) + 1 if row.id else 1
    db.flush()
    defs.add_version(db, row, _by(user), note or body.note,
                     skills if skills is not None else defs.skills_for(db, org, row.key),
                     mcp if mcp is not None else defs.mcp_servers_for(db, org, row.key))
    db.commit()
    defs.refresh(db, org)
    return row


@router.get("/definitions")
def list_definitions(organization_id: Optional[int] = None, db: Session = Depends(get_db),
                     current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    rows = {r.key: r for r in db.query(AgentDefinition).filter(AgentDefinition.organization_id == org)}
    items = []
    for key in defs.builtin_keys():
        view = _view(db, org, key, rows.get(key))
        items.append({k: view[k] for k in ("key", "kind", "protected")}
                     | {"display_name": view["effective"].get("display_name"),
                        "description": view["effective"].get("description"),
                        "enabled": view["effective"].get("enabled", True),
                        "customized": key in rows, "version": rows[key].version if key in rows else 0})
    for key, row in sorted(rows.items()):
        if row.kind == "custom":
            items.append({"key": key, "kind": "custom", "protected": False,
                          "display_name": row.display_name, "description": row.description,
                          "enabled": bool(row.enabled), "customized": True, "version": row.version})
    return {"enabled": defs.enabled(), "agents": items}


@router.get("/definitions/meta")
def definitions_meta(organization_id: Optional[int] = None, db: Session = Depends(get_db),
                     current_user: User = Depends(require_admin)):
    from app.models.agent_skill_library import AgentOrgSkill
    from app.models.llm_profile import LLMProfile
    from app.models.mcp_server_registry import McpServerRegistration

    org = _org(current_user, organization_id)
    return {
        "tools": sorted(tool_overrides.catalog_tool_names()),
        "custom_default_tools": list(defs.CUSTOM_DEFAULT_TOOLS),
        "skills": sorted(r.name for r in db.query(AgentOrgSkill).filter(AgentOrgSkill.organization_id == org)),
        "mcp_servers": sorted(r.name for r in db.query(McpServerRegistration).filter(
            McpServerRegistration.organization_id == org)),
        "llm_profiles": [{"id": r.id, "name": r.name, "model": r.model} for r in db.query(LLMProfile).filter(
            LLMProfile.organization_id == org).order_by(LLMProfile.name)],
        "limits": {"max_turns": defs.TURNS_RANGE, "run_seconds": defs.RUN_SECONDS_RANGE,
                   "wrapup_turns": defs.WRAPUP_TURNS_RANGE, "description": defs.MAX_DESCRIPTION,
                   "wrapup_prompt": defs.MAX_WRAPUP_PROMPT},
        "protected": sorted(defs.PROTECTED_KEYS | {defs.COMMANDER}),
        "variables": ["reason", "tools", "specialist"],
    }


@router.post("/definitions", status_code=201)
def create_definition(body: CreatePayload, organization_id: Optional[int] = None,
                      db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    try:
        key = defs.validate_key(body.key)
    except defs.DefinitionError as exc:
        raise _error(exc) from None
    if _kind(key) or key in ("operator", "reporter", "*"):
        raise HTTPException(status_code=409, detail="That key is a built-in role")
    if _row(db, org, key):
        raise HTTPException(status_code=409, detail="An agent with that key exists")
    count = db.query(AgentDefinition.id).filter(AgentDefinition.organization_id == org,
                                                AgentDefinition.kind == "custom").count()
    if count >= defs.MAX_CUSTOM_AGENTS:
        raise HTTPException(status_code=409, detail=f"At most {defs.MAX_CUSTOM_AGENTS} custom agents")
    row = AgentDefinition(organization_id=org, key=key, kind="custom", created_by=_by(current_user),
                          version=0)
    db.add(row)
    row = _apply(db, org, row, body, current_user, body.note or "created")
    _audit("agent.definition.create", current_user, org, key,
           {"tools": row.allowed_tools, "enabled": row.enabled})
    return _view(db, org, key, row)


@router.get("/definitions/{key}")
def get_definition(key: str, organization_id: Optional[int] = None, db: Session = Depends(get_db),
                   current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _row(db, org, key)
    if row is None and not _kind(key):
        raise HTTPException(status_code=404, detail="Unknown agent")
    return _view(db, org, key, row)


@router.put("/definitions/{key}")
def save_definition(key: str, body: DefinitionPayload, organization_id: Optional[int] = None,
                    db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _row(db, org, key, lock=True)
    if row is None and not _kind(key):
        raise HTTPException(status_code=404, detail="Unknown agent")
    _check_base_version(row, body.base_version)
    if row is None:
        row = AgentDefinition(organization_id=org, key=key, kind="builtin",
                              created_by=_by(current_user), version=0)
        db.add(row)
    previous = defs.snapshot(row) if row.id else None
    row = _apply(db, org, row, body, current_user, body.note)
    changed = sorted(k for k in defs._FIELDS if (previous or {}).get(k) != defs.snapshot(row).get(k))
    _audit("agent.definition.update", current_user, org, key,
           {"version": row.version, "changed": changed, "kind": row.kind})
    return _view(db, org, key, row)


@router.delete("/definitions/{key}", status_code=204)
def delete_definition(key: str, organization_id: Optional[int] = None,
                      base_version: Optional[int] = Query(default=None, ge=0),
                      db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _row(db, org, key, lock=True)
    if row is not None or _kind(key):
        _check_base_version(row, base_version)
    if row is None:
        if _kind(key):
            return Response(status_code=204)
        raise HTTPException(status_code=404, detail="Unknown agent")
    if row.kind == "builtin":
        # Reset: back to the built-in values, keeping the history.
        _apply(db, org, row, DefinitionPayload(), current_user, "reset to default")
        _audit("agent.definition.reset", current_user, org, key, {"version": row.version})
        return Response(status_code=204)
    defs.set_skills(db, org, key, [])
    defs.set_mcp_servers(db, org, key, [])
    db.query(AgentDefinitionVersion).filter(AgentDefinitionVersion.definition_id == row.id).delete()
    db.delete(row)
    db.commit()
    defs.refresh(db, org)
    _audit("agent.definition.delete", current_user, org, key, {})
    return Response(status_code=204)


def _versions(db: Session, org: int, key: str) -> List[AgentDefinitionVersion]:
    row = _row(db, org, key)
    if row is None:
        if _kind(key):
            return []
        raise HTTPException(status_code=404, detail="Unknown agent")
    return db.query(AgentDefinitionVersion).filter(
        AgentDefinitionVersion.definition_id == row.id).order_by(AgentDefinitionVersion.version.desc()).all()


def _version(db: Session, org: int, key: str, number: int) -> AgentDefinitionVersion:
    match = next((v for v in _versions(db, org, key) if v.version == number), None)
    if match is None:
        raise HTTPException(status_code=404, detail="Version not found")
    return match


@router.get("/definitions/{key}/versions")
def list_versions(key: str, organization_id: Optional[int] = None, db: Session = Depends(get_db),
                  current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    return {"key": key, "versions": [
        {"version": v.version, "note": v.note, "created_by": v.created_by,
         "created_at": v.created_at.isoformat() + "Z" if v.created_at else None,
         "prompt_chars": len(str((v.snapshot or {}).get("prompt_text") or ""))}
        for v in _versions(db, org, key)]}


@router.get("/definitions/{key}/versions/{number}")
def get_version(key: str, number: int, organization_id: Optional[int] = None,
                db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    v = _version(db, org, key, number)
    return {"key": key, "version": v.version, "note": v.note, "created_by": v.created_by,
            "snapshot": v.snapshot}


@router.get("/definitions/{key}/diff")
def diff_versions(key: str, from_version: int, to_version: Optional[int] = None,
                  organization_id: Optional[int] = None, db: Session = Depends(get_db),
                  current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    old = _version(db, org, key, from_version)
    if to_version is None:
        versions = _versions(db, org, key)
        new = versions[0]
    else:
        new = _version(db, org, key, to_version)
    return {"key": key, "from_version": old.version, "to_version": new.version,
            "diff": defs.diff(old.snapshot or {}, new.snapshot or {}, f"v{old.version}", f"v{new.version}")}


@router.post("/definitions/{key}/versions/{number}/restore")
def restore_version(key: str, number: int, organization_id: Optional[int] = None,
                    db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    v = _version(db, org, key, number)
    row = _row(db, org, key)
    snap = dict(v.snapshot or {})
    payload = DefinitionPayload(**{k: val for k, val in defs.restorable(snap).items()},
                                skills=snap.get("skills"), mcp_servers=snap.get("mcp_servers"))
    row = _apply(db, org, row, payload, current_user, f"restored from v{number}")
    _audit("agent.definition.restore", current_user, org, key,
           {"from_version": number, "version": row.version})
    return _view(db, org, key, row)


# ---------------------------------------------------------------------------
# Tool catalog overrides
# ---------------------------------------------------------------------------


def _known_agents(db: Session, org: int) -> List[str]:
    keys = list(defs.builtin_keys())
    keys += [r.key for r in db.query(AgentDefinition).filter(AgentDefinition.organization_id == org,
                                                             AgentDefinition.kind == "custom")]
    return keys


@router.get("/tool-overrides")
def list_tool_overrides(organization_id: Optional[int] = None, db: Session = Depends(get_db),
                        current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    rows = db.query(AgentToolOverride).filter(AgentToolOverride.organization_id == org) \
        .order_by(AgentToolOverride.tool).all()
    return {"enabled": tool_overrides.enabled(), "overrides": [tool_overrides.row_dict(r) for r in rows],
            "agents": _known_agents(db, org), "max_description": tool_overrides.MAX_DESCRIPTION}


@router.get("/tool-overrides/{tool}")
def get_tool_override(tool: str, organization_id: Optional[int] = None, db: Session = Depends(get_db),
                      current_user: User = Depends(require_admin)):
    from app.services.agent.prompts import all_tool_docs

    org = _org(current_user, organization_id)
    if tool not in tool_overrides.catalog_tool_names():
        raise HTTPException(status_code=404, detail="Unknown tool")
    row = db.query(AgentToolOverride).filter(AgentToolOverride.organization_id == org,
                                             AgentToolOverride.tool == tool).first()
    return {"tool": tool, "override": tool_overrides.row_dict(row) if row else None,
            "schema": tool_overrides.tool_schema(tool), "default_doc": all_tool_docs().get(tool, "")}


@router.put("/tool-overrides/{tool}")
def set_tool_override(tool: str, body: ToolOverridePayload, organization_id: Optional[int] = None,
                      db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    try:
        clean = tool_overrides.validate(tool, body.description, body.defaults, body.disabled,
                                        body.agents, known_agents=_known_agents(db, org))
    except tool_overrides.OverrideError as exc:
        status = 404 if str(exc) == "unknown tool" else 422
        raise HTTPException(status_code=status, detail=str(exc)) from None
    row = db.query(AgentToolOverride).filter(AgentToolOverride.organization_id == org,
                                             AgentToolOverride.tool == clean["tool"]).first()
    previous = tool_overrides.row_dict(row) if row else None
    if row is None:
        row = AgentToolOverride(organization_id=org, tool=clean["tool"])
        db.add(row)
    row.description, row.defaults = clean["description"], clean["defaults"]
    row.disabled, row.agents = clean["disabled"], clean["agents"]
    row.updated_by, row.updated_at = _by(current_user), datetime.utcnow()
    db.commit()
    tool_overrides.refresh(db, org)
    _audit("agent.tool_override.update", current_user, org, clean["tool"], {
        "disabled": clean["disabled"], "agents": clean["agents"],
        "default_keys": sorted(clean["defaults"]), "description_chars": len(clean["description"] or ""),
        "previous_disabled": (previous or {}).get("disabled")})
    return tool_overrides.row_dict(row)


@router.delete("/tool-overrides/{tool}", status_code=204)
def reset_tool_override(tool: str, organization_id: Optional[int] = None, db: Session = Depends(get_db),
                        current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = db.query(AgentToolOverride).filter(AgentToolOverride.organization_id == org,
                                             AgentToolOverride.tool == tool).first()
    if row is not None:
        db.delete(row)
        db.commit()
        tool_overrides.refresh(db, org)
        _audit("agent.tool_override.reset", current_user, org, tool, {})
    return Response(status_code=204)
