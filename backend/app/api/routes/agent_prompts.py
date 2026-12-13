"""Prompt editor (parity P33): view, override, preview and reset per-role prompts.

* ``GET    /agent/prompts``: roles (commander, each specialist) with override state.
* ``GET    /agent/prompts/{role}``: default text, override, effective preview.
* ``PUT    /agent/prompts/{role}``: store an override (mode replace | append).
* ``DELETE /agent/prompts/{role}``: reset to the default.
* ``POST   /agent/prompts/preview``: render a draft with sample variables.

Admin only; changes are audited (``agent.prompt.*``). Overrides live in the
``agent`` settings module under ``custom_system_prompts``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin
from app.models.user import User
from app.services.agent import prompt_overrides as po

router = APIRouter(prefix="/agent/prompts", tags=["agent-prompts"])


class OverridePayload(BaseModel):
    mode: str = "append"
    text: str = Field(max_length=po.MAX_PROMPT_CHARS)


class PreviewPayload(BaseModel):
    role: str
    mode: str = "append"
    text: str = Field(default="", max_length=po.MAX_PROMPT_CHARS)
    variables: Dict[str, Any] = Field(default_factory=dict)


def _org(user: User, organization_id: Optional[int]) -> int:
    if organization_id is not None and getattr(user, "is_superuser", False):
        return int(organization_id)
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _stored(db: Session, org: int) -> Dict[str, Any]:
    from app.models.project_settings import ProjectSettings

    raw = ProjectSettings.get_config(db, org, "agent").get("custom_system_prompts") or {}
    return dict(raw) if isinstance(raw, dict) else {}


def _save(db: Session, org: int, prompts: Dict[str, Any]) -> None:
    from app.models.project_settings import ProjectSettings

    ProjectSettings.set_config(db, org, "agent", {"custom_system_prompts": prompts})
    db.commit()
    po.invalidate(org)


def _audit(action: str, user: User, org: int, role: str, detail: Dict[str, Any]) -> None:
    from app.services.platform_audit import record

    record(action, user=user, organization_id=org, target=role, detail=detail)


def _role(role: str) -> Dict[str, str]:
    match = next((r for r in po.roles() if r["role"] == role), None)
    if match is None:
        raise HTTPException(status_code=404, detail="Unknown role")
    return match


@router.get("")
def list_prompts(organization_id: Optional[int] = None, db: Session = Depends(get_db),
                 current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    overrides = po.overrides_from_config({"custom_system_prompts": _stored(db, org)})
    return {
        "enabled": po.enabled(),
        "variables": po.VARIABLES,
        "roles": [{**r, "override": overrides.get(r["role"])} for r in po.roles()],
    }


@router.post("/preview")
def preview(body: PreviewPayload, current_user: User = Depends(require_admin)):
    _role(body.role)
    try:
        text = po.preview(body.role, body.mode, body.text, body.variables)
    except po.PromptError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return {"role": body.role, "effective": text, "chars": len(text)}


@router.get("/{role}")
def get_prompt(role: str, organization_id: Optional[int] = None, db: Session = Depends(get_db),
               current_user: User = Depends(require_admin)):
    meta = _role(role)
    org = _org(current_user, organization_id)
    override = po.normalize(_stored(db, org).get(role))
    effective = po.preview(role, override["mode"], override["text"]) if override else po.preview(role, "append", "")
    return {**meta, "default": po.default_prompt(role), "override": override,
            "effective": effective}


@router.put("/{role}")
def set_prompt(role: str, body: OverridePayload, organization_id: Optional[int] = None,
               db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    _role(role)
    org = _org(current_user, organization_id)
    try:
        role, mode, text = po.validate(role, body.mode, body.text)
    except po.PromptError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    prompts = _stored(db, org)
    previous = po.normalize(prompts.get(role))
    prompts[role] = {"mode": mode, "text": text,
                     "updated_by": getattr(current_user, "email", "") or "",
                     "updated_at": datetime.utcnow().isoformat() + "Z"}
    _save(db, org, prompts)
    _audit("agent.prompt.override", current_user, org, role,
           {"mode": mode, "chars": len(text), "had_override": previous is not None})
    return {"role": role, "override": po.normalize(prompts[role])}


@router.delete("/{role}", status_code=204)
def reset_prompt(role: str, organization_id: Optional[int] = None, db: Session = Depends(get_db),
                 current_user: User = Depends(require_admin)):
    _role(role)
    org = _org(current_user, organization_id)
    prompts = _stored(db, org)
    if role in prompts:
        prompts.pop(role)
        _save(db, org, prompts)
        _audit("agent.prompt.reset", current_user, org, role, {})
    return Response(status_code=204)
