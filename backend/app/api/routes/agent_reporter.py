"""Reporter agent routes (phase f5).

* ``GET  /agent/reporter/settings`` (analyst), ``PUT`` (admin): org switch, default off.
* ``GET  /vulnerabilities/{id}/report-draft`` (analyst): the stored draft.
* ``POST /vulnerabilities/{id}/report-draft`` (analyst): write a draft now.
* ``PUT  /vulnerabilities/{id}/report-draft`` (analyst): edit the Markdown or set
  the review status (``draft``, ``accepted``, ``discarded``).

The draft lives on the finding's metadata (``report_draft``); the P56
pre-submission review uses it when the analyst does not paste a draft.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_analyst
from app.models.user import User
from app.services.agent import reporter_agent

router = APIRouter(tags=["agent-reporter"])


class ReporterSettings(BaseModel):
    enabled: bool


class DraftUpdate(BaseModel):
    markdown: Optional[str] = Field(default=None, max_length=reporter_agent.MAX_DRAFT_CHARS)
    status: Optional[str] = None


def _org(user: User) -> int:
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _finding(db: Session, user: User, vuln_id: int):
    from app.api.routes.vulnerabilities import _review_finding

    return _review_finding(db, user, vuln_id)


def _finding_org(db: Session, vuln) -> int:
    from app.models.asset import Asset

    asset = db.query(Asset).filter(Asset.id == vuln.asset_id).first()
    if asset is None or not asset.organization_id:
        raise HTTPException(status_code=404, detail="Finding has no organization")
    return int(asset.organization_id)


def _by(user: User) -> str:
    return str(getattr(user, "email", "") or getattr(user, "username", "") or f"user:{user.id}")


@router.get("/agent/reporter/settings")
def get_settings(db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    from app.models.project_settings import ProjectSettings

    org = _org(current_user)
    config = ProjectSettings.get_config(db, org, "agent")
    return {"enabled": bool(config.get(reporter_agent.SETTING_KEY, False)),
            "tools": sorted(reporter_agent.REPORTER_TOOLS)}


@router.put("/agent/reporter/settings")
def set_settings(body: ReporterSettings, request: Request, db: Session = Depends(get_db),
                 current_user: User = Depends(require_admin)):
    from app.models.project_settings import ProjectSettings
    from app.services.platform_audit import record

    org = _org(current_user)
    ProjectSettings.set_config(db, org, "agent", {reporter_agent.SETTING_KEY: bool(body.enabled)})
    db.commit()
    record("agent.reporter.settings", user=current_user, organization_id=org, target="reporter",
           request=request, detail={"enabled": bool(body.enabled)})
    return {"enabled": bool(body.enabled)}


@router.get("/vulnerabilities/{vuln_id}/report-draft")
def get_draft(vuln_id: int, db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    vuln = _finding(db, current_user, vuln_id)
    meta = vuln.metadata_ if isinstance(vuln.metadata_, dict) else {}
    return {"finding_id": vuln_id, "report_draft": meta.get("report_draft")}


@router.post("/vulnerabilities/{vuln_id}/report-draft")
async def write_draft(vuln_id: int, db: Session = Depends(get_db),
                      current_user: User = Depends(require_analyst)):
    vuln = _finding(db, current_user, vuln_id)
    org = _finding_org(db, vuln)
    draft = await reporter_agent.draft_for_finding(vuln_id, org, created_by=_by(current_user))
    if draft is None:
        raise HTTPException(status_code=502, detail="The reporter could not write a draft")
    return {"finding_id": vuln_id, "report_draft": draft}


@router.put("/vulnerabilities/{vuln_id}/report-draft")
def update_draft(vuln_id: int, body: DraftUpdate, request: Request, db: Session = Depends(get_db),
                 current_user: User = Depends(require_analyst)):
    from app.services.platform_audit import record

    vuln = _finding(db, current_user, vuln_id)
    org = _finding_org(db, vuln)
    meta = dict(vuln.metadata_ or {})
    draft = dict(meta.get("report_draft") or {})
    if not draft and body.markdown is None:
        raise HTTPException(status_code=404, detail="No report draft")
    if body.status is not None and body.status not in reporter_agent.DRAFT_STATUSES:
        raise HTTPException(status_code=422, detail="status must be draft, accepted or discarded")
    if body.markdown is not None:
        draft["markdown"] = body.markdown
        draft["edited_by"] = _by(current_user)
        draft.setdefault("status", "draft")
    if body.status is not None:
        draft["status"] = body.status
        draft["reviewed_by"] = _by(current_user)
        draft["reviewed_at"] = datetime.utcnow().isoformat() + "Z"
    meta["report_draft"] = draft
    vuln.metadata_ = meta
    db.commit()
    record("finding.report_draft.review", user=current_user, organization_id=org,
           target=f"finding:{vuln_id}", request=request,
           detail={"status": draft.get("status"), "edited": body.markdown is not None})
    return {"finding_id": vuln_id, "report_draft": draft}
