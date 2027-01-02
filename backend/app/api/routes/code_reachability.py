"""Link source checkouts to assets and analyze code reachability (phase 1)."""

import logging
from typing import List

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_current_active_user, require_admin
from app.db.database import SessionLocal, get_db
from app.models.asset import Asset
from app.models.code_repository import CodeRepository
from app.models.user import User

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/code-reachability", tags=["Code reachability"])


class RepoIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    source_ref: str = Field(..., min_length=1, max_length=500)
    asset_ids: List[int] = Field(default_factory=list, max_length=1000)


def _org(user: User) -> int:
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User has no associated organization.")
    return user.organization_id


def _out(repo: CodeRepository) -> dict:
    return {"id": repo.id, "name": repo.name, "source_ref": repo.source_ref, "asset_ids": repo.asset_ids or [],
            "last_analyzed_at": repo.last_analyzed_at, "last_status": repo.last_status,
            "last_error": repo.last_error, "counts": repo.counts or {}}


def _checked(db: Session, org_id: int, body: RepoIn) -> None:
    from app.services.agent.source_leads import resolve_source_dir

    try:
        resolve_source_dir(body.source_ref)
    except Exception as exc:  # noqa: BLE001 — bad ref, missing root or outside it
        raise HTTPException(status_code=400, detail=f"source_ref: {exc}")
    found = {a for (a,) in db.query(Asset.id).filter(
        Asset.organization_id == org_id, Asset.id.in_(body.asset_ids or [-1])).all()}
    missing = sorted(set(body.asset_ids) - found)
    if missing:
        raise HTTPException(status_code=404, detail=f"Assets not found: {missing[:20]}")


@router.get("/repos")
def list_repos(current_user: User = Depends(get_current_active_user), db: Session = Depends(get_db)):
    org_id = _org(current_user)
    return [_out(r) for r in db.query(CodeRepository).filter(CodeRepository.organization_id == org_id)
            .order_by(CodeRepository.name).all()]


@router.post("/repos", status_code=201)
def create_repo(body: RepoIn, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    org_id = _org(current_user)
    _checked(db, org_id, body)
    if db.query(CodeRepository.id).filter(CodeRepository.organization_id == org_id,
                                          CodeRepository.name == body.name).first():
        raise HTTPException(status_code=409, detail=f"A repository named '{body.name}' already exists.")
    repo = CodeRepository(organization_id=org_id, name=body.name, source_ref=body.source_ref,
                          asset_ids=sorted(set(body.asset_ids)), results={}, counts={})
    db.add(repo)
    db.commit()
    return _out(repo)


@router.put("/repos/{repo_id}")
def update_repo(repo_id: int, body: RepoIn, current_user: User = Depends(require_admin),
                db: Session = Depends(get_db)):
    org_id = _org(current_user)
    repo = _get(db, org_id, repo_id)
    _checked(db, org_id, body)
    repo.name, repo.source_ref, repo.asset_ids = body.name, body.source_ref, sorted(set(body.asset_ids))
    db.commit()
    return _out(repo)


@router.delete("/repos/{repo_id}", status_code=204)
def delete_repo(repo_id: int, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    db.delete(_get(db, _org(current_user), repo_id))
    db.commit()


def _get(db: Session, org_id: int, repo_id: int) -> CodeRepository:
    repo = db.query(CodeRepository).filter(CodeRepository.id == repo_id,
                                           CodeRepository.organization_id == org_id).first()
    if repo is None:
        raise HTTPException(status_code=404, detail="Repository not found")
    return repo


def run_analysis(repo_id: int) -> None:
    """Background job: its own session, and failures are recorded on the repository."""
    from app.services.code_reachability import analyze_repository

    with SessionLocal() as db:
        repo = db.get(CodeRepository, repo_id)
        if repo is None:
            return
        try:
            analyze_repository(db, repo)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Code reachability failed for repository %s: %s", repo_id, exc)
            db.rollback()
            repo = db.get(CodeRepository, repo_id)
            repo.last_status, repo.last_error = "failed", str(exc)[:1000]
            db.commit()


@router.post("/repos/{repo_id}/analyze", status_code=202)
def analyze(repo_id: int, background: BackgroundTasks, current_user: User = Depends(require_admin),
            db: Session = Depends(get_db)):
    from app.services.code_reachability import trivy_available

    repo = _get(db, _org(current_user), repo_id)
    if repo.last_status == "running":
        raise HTTPException(status_code=409, detail="An analysis of this repository is already running.")
    if not trivy_available():
        raise HTTPException(status_code=503, detail="trivy is not installed on this server.")
    repo.last_status = "running"
    db.commit()
    background.add_task(run_analysis, repo.id)
    return _out(repo)
