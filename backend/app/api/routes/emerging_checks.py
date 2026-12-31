"""Run safe external checks against scoped inventory assets and read their evidence."""

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_current_active_user, get_db, require_analyst
from app.api.roe_guard import enforce_rules_of_engagement
from app.models.asset import Asset
from app.models.emerging_check_run import EmergingCheckRun
from app.services.emerging_checks import oracle24shell

router = APIRouter(prefix="/emerging-checks", tags=["emerging-checks"])


class RunRequest(BaseModel):
    asset_id: int
    reported_release: str | None = Field(default=None, max_length=100)
    patch_evidence: str | None = Field(default=None, max_length=2000)


def _check_access(user, org_id: int) -> None:
    if not user.is_superuser and user.organization_id != org_id:
        raise HTTPException(status_code=403, detail="Organization access denied")


def _serialize(run: EmergingCheckRun) -> dict:
    return {
        "id": run.id, "organization_id": run.organization_id,
        "asset_id": run.asset_id, "cve_id": run.cve_id,
        "check_version": run.check_version, "status": run.status,
        "result": run.result, "created_at": run.created_at.isoformat(),
    }


@router.get("/catalog")
def catalog(_user=Depends(get_current_active_user)):
    return [{
        "cve_id": oracle24shell.CVE_ID, "name": "Oracle24Shell XDB exposure",
        "check_type": "external_safe_probe", "check_version": oracle24shell.CHECK_VERSION,
        "advisory": oracle24shell.ADVISORY,
        "meaning": "Confirms reachable XDB; does not remotely verify patch status.",
    }]


@router.post("/oracle24shell/run")
def run_oracle24shell(
    payload: RunRequest,
    db: Session = Depends(get_db),
    user=Depends(require_analyst),
):
    asset = db.query(Asset).filter(Asset.id == payload.asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    _check_access(user, asset.organization_id)
    if not asset.in_scope:
        raise HTTPException(status_code=403, detail="Asset is outside scanning scope")

    enforce_rules_of_engagement(db, asset.organization_id, [asset.value], "vulnerability")

    result = oracle24shell.assess_asset(
        asset, reported_release=payload.reported_release,
        patch_evidence=payload.patch_evidence,
    )
    run = EmergingCheckRun(
        organization_id=asset.organization_id, asset_id=asset.id,
        cve_id=oracle24shell.CVE_ID, check_version=oracle24shell.CHECK_VERSION,
        status=result["status"], result=result,
        created_by_user_id=getattr(user, "id", None),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return _serialize(run)


@router.get("/runs")
def list_runs(
    organization_id: int = Query(...),
    asset_id: int | None = Query(None),
    db: Session = Depends(get_db),
    user=Depends(get_current_active_user),
):
    _check_access(user, organization_id)
    query = db.query(EmergingCheckRun).filter(EmergingCheckRun.organization_id == organization_id)
    if asset_id is not None:
        query = query.filter(EmergingCheckRun.asset_id == asset_id)
    return [_serialize(run) for run in query.order_by(EmergingCheckRun.created_at.desc()).limit(100).all()]
