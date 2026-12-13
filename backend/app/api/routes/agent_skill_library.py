"""Organization skill library (parity P25) and skill usage / gaps (P26, E47).

* ``GET  /agent/skill-library``: org skills plus the bundled packs (analyst).
* ``GET  /agent/skill-library/agents``: agent names for the visibility picker.
* ``GET  /agent/skill-library/bundled/{name}``: a bundled pack (read-only).
* ``GET  /agent/skill-library/{id}``: one org skill with body and files.
* ``POST /agent/skill-library``, ``PUT/DELETE /agent/skill-library/{id}``: admin.
* ``POST /agent/skill-library/import``: upload a SKILL.md zip (admin).
* ``GET  /agent/skill-library/{id}/export``, ``/bundled/{name}/export``: zip.
* ``GET  /agent/skill-library/usage`` and ``/gaps``: load counts and the
  most-requested missing skills (analyst).

Superusers may pass ``?organization_id=``. Changes are audited (``agent.skill.*``).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_analyst
from app.models.agent_skill_library import AgentOrgSkill
from app.models.user import User
from app.services.agent import org_skills, skill_usage

router = APIRouter(prefix="/agent/skill-library", tags=["agent-skill-library"])

SKILLS_PER_ORG = 200


class SkillPayload(BaseModel):
    name: str
    description: str
    body: str
    files: Dict[str, str] = Field(default_factory=dict)
    enabled: bool = True
    override_bundled: bool = False
    visibility: List[str] = Field(default_factory=lambda: ["commander"])


def _org(user: User, organization_id: Optional[int]) -> int:
    if organization_id is not None and getattr(user, "is_superuser", False):
        return int(organization_id)
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _actor(user: User) -> str:
    return getattr(user, "email", "") or getattr(user, "username", "") or ""


def _audit(action: str, user: User, org: int, target: str, detail: Optional[dict] = None) -> None:
    from app.services.platform_audit import record

    record(action, user=user, organization_id=org, target=target, detail=detail or {})


def _out(row: AgentOrgSkill, *, full: bool = False) -> Dict[str, Any]:
    from app.services.agent.skill_md import load_skill_md

    data = {
        "id": row.id, "name": row.name, "description": row.description or "",
        "enabled": bool(row.enabled), "override_bundled": bool(row.override_bundled),
        "visibility": list(row.visibility or []),
        "file_count": len(row.files or {}),
        "shadows_bundled": load_skill_md(row.name) is not None,
        "created_by": row.created_by or "", "updated_by": row.updated_by or "",
        "updated_at": row.updated_at.isoformat() + "Z" if row.updated_at else None,
    }
    if full:
        data["body"] = row.body or ""
        data["files"] = dict(row.files or {})
    return data


def _get(db: Session, org: int, skill_id: int) -> AgentOrgSkill:
    row = db.query(AgentOrgSkill).filter(AgentOrgSkill.id == skill_id,
                                         AgentOrgSkill.organization_id == org).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Skill not found")
    return row


def _bundled() -> List[Dict[str, Any]]:
    from app.services.agent.skill_md import list_skill_packs, load_skill_md

    out = []
    for name in list_skill_packs():
        pack = load_skill_md(name) or {}
        out.append({"name": name, "description": str(pack.get("description") or ""),
                    "reference_count": len(pack.get("references") or {})})
    return out


@router.get("")
def list_library(organization_id: Optional[int] = None, db: Session = Depends(get_db),
                 current_user: User = Depends(require_analyst)):
    org = _org(current_user, organization_id)
    rows = db.query(AgentOrgSkill).filter(AgentOrgSkill.organization_id == org) \
        .order_by(AgentOrgSkill.name).all()
    return {"org_skills": [_out(r) for r in rows], "bundled": _bundled(),
            "enabled": org_skills.enabled(),
            "limits": {"max_zip_bytes": org_skills.MAX_ZIP_BYTES, "max_files": org_skills.MAX_FILES,
                       "max_file_bytes": org_skills.MAX_FILE_BYTES,
                       "max_body_chars": org_skills.MAX_BODY_CHARS}}


@router.get("/agents")
def list_agents(current_user: User = Depends(require_analyst)):
    from app.services.agent.prompt_overrides import roles

    return [{"name": r["role"], "label": r["label"], "kind": r["kind"]} for r in roles()]


@router.get("/usage")
def usage(days: int = Query(30, ge=1, le=365), limit: int = Query(50, ge=1, le=500),
          organization_id: Optional[int] = None, db: Session = Depends(get_db),
          current_user: User = Depends(require_analyst)):
    org = _org(current_user, organization_id)
    return {"days": days, "skills": skill_usage.usage_report(db, org, days=days, limit=limit)}


@router.get("/gaps")
def gaps(days: int = Query(30, ge=1, le=365), limit: int = Query(50, ge=1, le=500),
         organization_id: Optional[int] = None, db: Session = Depends(get_db),
         current_user: User = Depends(require_analyst)):
    org = _org(current_user, organization_id)
    return {"days": days, "gaps": skill_usage.gaps_report(db, org, days=days, limit=limit)}


@router.get("/bundled/{name}")
def get_bundled(name: str, current_user: User = Depends(require_analyst)):
    from app.services.agent.skill_md import load_skill_md

    if not org_skills.NAME_RE.match(name or ""):
        raise HTTPException(status_code=404, detail="Skill not found")
    pack = load_skill_md(name)
    if not pack:
        raise HTTPException(status_code=404, detail="Skill not found")
    return {"name": pack["name"], "description": pack["description"], "body": pack["body"],
            "files": {f"references/{k}.md": v for k, v in (pack.get("references") or {}).items()}}


@router.get("/bundled/{name}/export")
def export_bundled(name: str, current_user: User = Depends(require_analyst)):
    pack = get_bundled(name, current_user)
    data = org_skills.export_zip(name, pack["description"], pack["body"], pack["files"])
    return Response(content=data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}.zip"'})


@router.post("/import", status_code=201)
async def import_skill(file: UploadFile = File(...), replace: bool = False,
                       organization_id: Optional[int] = None, db: Session = Depends(get_db),
                       current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    data = await file.read(org_skills.MAX_ZIP_BYTES + 1)
    try:
        parsed = org_skills.import_zip(data)
    except org_skills.SkillError as exc:
        _audit("agent.skill.import", current_user, org, str(file.filename or "")[:100],
               {"outcome": "rejected", "error": str(exc)[:300]})
        raise HTTPException(status_code=422, detail=str(exc)) from None
    row = db.query(AgentOrgSkill).filter(AgentOrgSkill.organization_id == org,
                                         AgentOrgSkill.name == parsed["name"]).first()
    if row is not None and not replace:
        raise HTTPException(status_code=409, detail=f"A skill named '{parsed['name']}' already exists")
    if row is None:
        if db.query(AgentOrgSkill).filter(AgentOrgSkill.organization_id == org).count() >= SKILLS_PER_ORG:
            raise HTTPException(status_code=409, detail=f"An organization can store at most {SKILLS_PER_ORG} skills")
        row = AgentOrgSkill(organization_id=org, name=parsed["name"], visibility=["commander"],
                            enabled=True, override_bundled=False, created_by=_actor(current_user))
        db.add(row)
    row.description, row.body, row.files = parsed["description"], parsed["body"], parsed["files"]
    row.updated_by = _actor(current_user)
    db.commit()
    db.refresh(row)
    org_skills.invalidate(org)
    _audit("agent.skill.import", current_user, org, row.name,
           {"files": len(row.files or {}), "replaced": bool(replace)})
    return _out(row, full=True)


@router.get("/{skill_id}")
def get_skill(skill_id: int, organization_id: Optional[int] = None, db: Session = Depends(get_db),
              current_user: User = Depends(require_analyst)):
    return _out(_get(db, _org(current_user, organization_id), skill_id), full=True)


@router.get("/{skill_id}/export")
def export_skill(skill_id: int, organization_id: Optional[int] = None, db: Session = Depends(get_db),
                 current_user: User = Depends(require_analyst)):
    row = _get(db, _org(current_user, organization_id), skill_id)
    data = org_skills.export_zip(row.name, row.description or "", row.body or "", row.files or {})
    return Response(content=data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{row.name}.zip"'})


def _apply(db: Session, org: int, row: AgentOrgSkill, body: SkillPayload, user: User) -> None:
    try:
        clean = org_skills.validate_skill(body.name, body.description, body.body, body.files,
                                          body.visibility)
    except org_skills.SkillError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    clash = db.query(AgentOrgSkill.id).filter(
        AgentOrgSkill.organization_id == org, AgentOrgSkill.name == clean["name"],
        AgentOrgSkill.id != (row.id or 0)).first()
    if clash:
        raise HTTPException(status_code=409, detail=f"A skill named '{clean['name']}' already exists")
    row.name, row.description, row.body = clean["name"], clean["description"], clean["body"]
    row.files, row.visibility = clean["files"], clean["visibility"]
    row.enabled, row.override_bundled = body.enabled, body.override_bundled
    row.updated_by = _actor(user)


@router.post("", status_code=201)
def create_skill(body: SkillPayload, organization_id: Optional[int] = None,
                 db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    if db.query(AgentOrgSkill).filter(AgentOrgSkill.organization_id == org).count() >= SKILLS_PER_ORG:
        raise HTTPException(status_code=409, detail=f"An organization can store at most {SKILLS_PER_ORG} skills")
    row = AgentOrgSkill(organization_id=org, created_by=_actor(current_user), files={}, visibility=[])
    _apply(db, org, row, body, current_user)
    db.add(row)
    db.commit()
    db.refresh(row)
    org_skills.invalidate(org)
    _audit("agent.skill.create", current_user, org, row.name,
           {"override_bundled": row.override_bundled, "visibility": row.visibility})
    return _out(row, full=True)


@router.put("/{skill_id}")
def update_skill(skill_id: int, body: SkillPayload, organization_id: Optional[int] = None,
                 db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _get(db, org, skill_id)
    _apply(db, org, row, body, current_user)
    db.commit()
    db.refresh(row)
    org_skills.invalidate(org)
    _audit("agent.skill.update", current_user, org, row.name,
           {"enabled": row.enabled, "override_bundled": row.override_bundled,
            "visibility": row.visibility})
    return _out(row, full=True)


@router.delete("/{skill_id}", status_code=204)
def delete_skill(skill_id: int, organization_id: Optional[int] = None,
                 db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _get(db, org, skill_id)
    name = row.name
    db.delete(row)
    db.commit()
    org_skills.invalidate(org)
    _audit("agent.skill.delete", current_user, org, name)
    return Response(status_code=204)
