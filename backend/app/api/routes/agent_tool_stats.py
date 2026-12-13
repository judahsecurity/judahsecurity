"""Cross-run agent tool statistics and command history (from the action ledger)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import require_analyst
from app.models.user import User
from app.services.agent import tool_stats

router = APIRouter(prefix="/agent/analytics", tags=["Agent analytics"])


def _scope(user: User, organization_id: Optional[int], all_orgs: bool) -> Optional[int]:
    """Org filter: own org; superusers may pick one or ask for all."""
    if user.is_superuser:
        if all_orgs:
            return None
        return organization_id or user.organization_id
    if organization_id is not None and organization_id != user.organization_id:
        raise HTTPException(status_code=403, detail="Access denied")
    if all_orgs:
        raise HTTPException(status_code=403, detail="Only platform superusers can see all organizations")
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User has no associated organization.")
    return user.organization_id


def _run(fn, **kwargs):
    from app.db import database

    with database.SessionLocal() as db:
        return fn(db, **kwargs)


@router.get("/tools")
async def get_tool_stats(
    days: int = Query(30, ge=1, le=365),
    period: str = Query("day", pattern="^(hour|day|week)$"),
    organization_id: Optional[int] = Query(None, ge=1),
    all_orgs: bool = False,
    user: User = Depends(require_analyst),
):
    org = _scope(user, organization_id, all_orgs)
    since = datetime.utcnow() - timedelta(days=days)
    return await asyncio.to_thread(_run, tool_stats.tool_stats, organization_id=org, since=since,
                                   period=period, by_org=org is None)


@router.get("/commands")
async def get_command_history(
    days: int = Query(7, ge=1, le=365),
    tool: str = Query("", max_length=128),
    status: str = Query("", pattern="^(|running|completed|failed|interrupted|skipped)$"),
    session_id: str = Query("", max_length=64),
    target: str = Query("", max_length=200),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100000),
    organization_id: Optional[int] = Query(None, ge=1),
    all_orgs: bool = False,
    user: User = Depends(require_analyst),
):
    org = _scope(user, organization_id, all_orgs)
    since = datetime.utcnow() - timedelta(days=days)
    return await asyncio.to_thread(_run, tool_stats.command_history, organization_id=org,
                                   since=since, tool=tool, status=status, session_id=session_id,
                                   target=target, limit=limit, offset=offset)
