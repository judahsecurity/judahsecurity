"""Opt-in release check for admins (``UPDATE_CHECK_ENABLED``, off by default)."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends

from app.api.deps import require_admin
from app.models.user import User
from app.services import update_check

router = APIRouter(prefix="/system", tags=["System"])


@router.get("/update-check")
async def get_update_check(_user: User = Depends(require_admin)):
    """Cached for 24 hours; makes no request at all when the check is off."""
    return await asyncio.to_thread(update_check.status)
