"""ScopeSentry connections: CRUD, test, browse projects/tasks, sync."""

from __future__ import annotations

import asyncio
import re
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.api.deps import require_analyst, require_viewer
from app.db.database import get_db
from app.models.llm_profile import mask_secret
from app.models.scopesentry_integration import ScopeSentryIntegration
from app.models.user import User
from app.services import scopesentry_scheduler as scheduler
from app.services import scopesentry_service as svc
from app.services.platform_audit import record as audit

router = APIRouter(prefix="/integrations/scopesentry", tags=["Integrations"])

_HEADER = re.compile(r"^[A-Za-z0-9-]{1,64}$")
AssetKind = Literal["subdomain", "asset", "url"]


class ScopeSentryIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    base_url: str = Field(..., min_length=1, max_length=512)
    api_key: Optional[str] = Field(None, max_length=4096)
    auth_header: str = "Authorization"
    dimension: Literal["project", "task"] = "project"
    targets: List[str] = Field(default_factory=list, max_length=200)
    asset_types: List[AssetKind] = Field(default_factory=lambda: ["subdomain", "asset"])
    page_size: int = Field(100, ge=10, le=500)
    max_items_per_type: int = Field(10000, ge=100, le=100000)
    is_active: bool = True
    # Scheduled sync: None/0 = on demand only (default).
    sync_interval_minutes: Optional[int] = Field(None, ge=0, le=10080)

    @field_validator("auth_header")
    @classmethod
    def _header(cls, v: str) -> str:
        v = (v or "Authorization").strip()
        if not _HEADER.match(v) or v.lower() in ("host", "content-length", "cookie"):
            raise ValueError("auth_header must be a plain header name")
        return v

    @field_validator("targets")
    @classmethod
    def _targets(cls, v: List[str]) -> List[str]:
        return [t.strip()[:200] for t in v if t and t.strip()]


class ScopeSentryUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=128)
    base_url: Optional[str] = Field(None, min_length=1, max_length=512)
    api_key: Optional[str] = Field(None, max_length=4096)  # omitted = keep, "" = remove
    auth_header: Optional[str] = None
    dimension: Optional[Literal["project", "task"]] = None
    targets: Optional[List[str]] = Field(None, max_length=200)
    asset_types: Optional[List[AssetKind]] = None
    page_size: Optional[int] = Field(None, ge=10, le=500)
    max_items_per_type: Optional[int] = Field(None, ge=100, le=100000)
    is_active: Optional[bool] = None
    sync_interval_minutes: Optional[int] = Field(None, ge=0, le=10080)  # 0 = on demand only

    @field_validator("auth_header")
    @classmethod
    def _header(cls, v: Optional[str]) -> Optional[str]:
        return None if v is None else ScopeSentryIn._header(v)

    @field_validator("targets")
    @classmethod
    def _targets(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        return None if v is None else ScopeSentryIn._targets(v)


def _out(row: ScopeSentryIntegration) -> Dict[str, Any]:
    return {
        "id": row.id, "name": row.name, "base_url": row.base_url,
        "api_key_masked": mask_secret(row.get_api_key()), "auth_header": row.auth_header,
        "dimension": row.dimension, "targets": row.targets or [],
        "asset_types": row.asset_types or [], "page_size": row.page_size,
        "max_items_per_type": row.max_items_per_type, "is_active": row.is_active,
        "last_tested_at": row.last_tested_at, "last_test_ok": row.last_test_ok,
        "last_sync_at": row.last_sync_at, "last_sync_ok": row.last_sync_ok,
        "last_sync_stats": row.last_sync_stats or {}, "last_error": row.last_error,
        "sync_interval_minutes": row.sync_interval_minutes, "next_sync_at": row.next_sync_at,
        "scheduled_sync_available": scheduler.worker_enabled(),
        "created_at": row.created_at,
    }


def _set_interval(row: ScopeSentryIntegration, value: Any) -> None:
    try:
        scheduler.apply_interval(row, value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _org(user: User) -> int:
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User has no associated organization.")
    return user.organization_id


def _get(db: Session, user: User, integration_id: int) -> ScopeSentryIntegration:
    row = db.query(ScopeSentryIntegration).filter(
        ScopeSentryIntegration.id == integration_id,
        ScopeSentryIntegration.organization_id == _org(user)).first()
    if row is None:
        raise HTTPException(status_code=404, detail="ScopeSentry connection not found.")
    return row


def _check_url(url: str) -> str:
    from app.services.agent.llm_profiles import BaseUrlRejected, check_base_url

    try:
        return check_base_url(url)
    except BaseUrlRejected as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


def _guard_key_destination(row: ScopeSentryIntegration, data: Dict[str, Any], user: User) -> None:
    """The stored key never follows the connection to a new destination.

    Pointing a connection at another host, or putting the key in another
    header, would let /test or /sync send the stored key somewhere the
    person who entered it never chose. So such a change needs an admin and
    the key typed again ("" to drop it)."""
    from app.services.agent.llm_profiles import same_origin

    host_changed = data.get("base_url") is not None and not same_origin(data["base_url"], row.base_url)
    header_changed = (data.get("auth_header") is not None
                      and data["auth_header"].lower() != (row.auth_header or "Authorization").lower())
    if not (host_changed or header_changed):
        return
    from app.models.user import UserRole

    what = "host" if host_changed else "auth header"
    if not (user.is_superuser or user.role == UserRole.ADMIN):
        audit("integration.scopesentry.update", user=user, target=row.name, outcome="denied",
              detail={"reason": f"{what} change needs admin"})
        raise HTTPException(status_code=403,
                            detail=f"Only organization admins can change a connection's {what}.")
    if data.get("api_key") is None and row.get_api_key():
        raise HTTPException(status_code=400, detail=(
            f"Changing the {what} requires entering the API key again "
            "(send an empty api_key to remove it)."))


@router.get("")
def list_connections(db: Session = Depends(get_db), user: User = Depends(require_viewer)):
    rows = db.query(ScopeSentryIntegration).filter(
        ScopeSentryIntegration.organization_id == _org(user)).order_by(
        ScopeSentryIntegration.created_at.desc()).all()
    return [_out(r) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_connection(payload: ScopeSentryIn, request: Request, db: Session = Depends(get_db),
                            user: User = Depends(require_analyst)):
    org_id = _org(user)
    base_url = await asyncio.to_thread(_check_url, payload.base_url)
    if db.query(ScopeSentryIntegration).filter(
            ScopeSentryIntegration.organization_id == org_id,
            ScopeSentryIntegration.name == payload.name).first():
        raise HTTPException(status_code=409, detail="A ScopeSentry connection with this name exists.")
    row = ScopeSentryIntegration(
        organization_id=org_id, name=payload.name, base_url=base_url,
        auth_header=payload.auth_header, dimension=payload.dimension, targets=payload.targets,
        asset_types=list(dict.fromkeys(payload.asset_types)), page_size=payload.page_size,
        max_items_per_type=payload.max_items_per_type, is_active=payload.is_active,
    )
    row.set_api_key(payload.api_key)
    _set_interval(row, payload.sync_interval_minutes)
    result = await asyncio.to_thread(svc.test_connection, base_url, payload.api_key, payload.auth_header)
    row.last_tested_at, row.last_test_ok = datetime.utcnow(), result["ok"]
    db.add(row)
    db.commit()
    db.refresh(row)
    audit("integration.scopesentry.create", user=user, target=row.name, request=request,
          detail={"base_url": base_url, "test_ok": result["ok"],
                  "sync_interval_minutes": row.sync_interval_minutes})
    return {**_out(row), "test_message": result["message"]}


@router.put("/{integration_id}")
async def update_connection(integration_id: int, payload: ScopeSentryUpdate, request: Request,
                            db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    row = _get(db, user, integration_id)
    data = payload.model_dump(exclude_unset=True)
    if "base_url" in data and data["base_url"] is not None:
        data["base_url"] = await asyncio.to_thread(_check_url, data["base_url"])
    _guard_key_destination(row, data, user)
    if "api_key" in data:
        key = data.pop("api_key")
        if key is not None:
            row.set_api_key(key or None)
    if "asset_types" in data and data["asset_types"] is not None:
        data["asset_types"] = list(dict.fromkeys(data["asset_types"]))
    if "sync_interval_minutes" in data:
        _set_interval(row, data.pop("sync_interval_minutes"))
    for field, value in data.items():
        if value is not None:
            setattr(row, field, value)
    db.commit()
    db.refresh(row)
    audit("integration.scopesentry.update", user=user, target=row.name, request=request,
          detail={"fields": sorted(payload.model_dump(exclude_unset=True)),
                  "sync_interval_minutes": row.sync_interval_minutes})
    return _out(row)


@router.delete("/{integration_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_connection(integration_id: int, request: Request, db: Session = Depends(get_db),
                      user: User = Depends(require_analyst)):
    row = _get(db, user, integration_id)
    name = row.name
    db.delete(row)
    db.commit()
    audit("integration.scopesentry.delete", user=user, target=name, request=request)


@router.post("/{integration_id}/test")
async def test_connection(integration_id: int, db: Session = Depends(get_db),
                          user: User = Depends(require_analyst)):
    row = _get(db, user, integration_id)
    result = await asyncio.to_thread(svc.test_connection, row.base_url, row.get_api_key(),
                                     row.auth_header)
    row.last_tested_at, row.last_test_ok = datetime.utcnow(), result["ok"]
    db.commit()
    return result


def _client(row: ScopeSentryIntegration) -> svc.ScopeSentryClient:
    try:
        return svc.ScopeSentryClient(row.base_url, row.get_api_key(), auth_header=row.auth_header)
    except svc.ScopeSentryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


async def _browse(row: ScopeSentryIntegration, what: str, search: str, page: int, size: int):
    def run():
        client = _client(row)
        fn = client.list_projects if what == "projects" else client.list_tasks
        return fn(search=search, page=page, size=size)

    try:
        return await asyncio.to_thread(run)
    except svc.ScopeSentryError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from None


@router.get("/{integration_id}/projects")
async def list_projects(integration_id: int, search: str = Query("", max_length=100),
                        page: int = Query(1, ge=1, le=1000), size: int = Query(50, ge=1, le=200),
                        db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    row = _get(db, user, integration_id)
    return {"projects": await _browse(row, "projects", search, page, size)}


@router.get("/{integration_id}/tasks")
async def list_tasks(integration_id: int, search: str = Query("", max_length=100),
                     page: int = Query(1, ge=1, le=1000), size: int = Query(50, ge=1, le=200),
                     db: Session = Depends(get_db), user: User = Depends(require_analyst)):
    row = _get(db, user, integration_id)
    return {"tasks": await _browse(row, "tasks", search, page, size)}


@router.post("/{integration_id}/sync")
async def sync_connection(integration_id: int, request: Request, db: Session = Depends(get_db),
                          user: User = Depends(require_analyst)):
    row = _get(db, user, integration_id)
    if not row.is_active:
        raise HTTPException(status_code=400, detail="This ScopeSentry connection is disabled.")
    org_id, row_id = row.organization_id, row.id

    def run() -> dict:
        from app.db import database

        with database.SessionLocal() as session:
            target = session.get(ScopeSentryIntegration, row_id)
            if target is None or target.organization_id != org_id:
                return {"ok": False, "error": "Connection disappeared"}
            return svc.sync_integration(session, target)

    report = await asyncio.to_thread(run)
    audit("integration.scopesentry.sync", user=user, target=row.name, request=request,
          outcome="success" if report.get("ok") else "failure",
          detail={k: report.get(k) for k in ("imported", "out_of_scope_count", "assets_created",
                                              "error")})
    return report
