"""Organization OOB pin, SSRF verification URL and enrichment switch (f6).

* ``GET  /agent/integrations``: current settings, token masked (viewer).
* ``PUT  /agent/integrations``: partial update (admin, audited; a masked token
  sent back keeps the stored one).
* ``POST /agent/integrations/oob/test``: registers one session on the pinned
  OOB server, polls it once and stops it (admin, audited).
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_viewer
from app.models.user import User
from app.services.agent import integration_settings

router = APIRouter(prefix="/agent/integrations", tags=["Agent integrations"])


class SettingsPayload(BaseModel):
    oob_server: Optional[str] = Field(default=None, max_length=300)
    oob_token: Optional[str] = Field(default=None, max_length=500)
    ssrf_verification_url: Optional[str] = Field(default=None, max_length=2048)
    asset_enrichment: Optional[Literal["on", "off"]] = None


def _org(user: User, organization_id: Optional[int] = None) -> int:
    if organization_id is not None and getattr(user, "is_superuser", False):
        return int(organization_id)
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _actor(user: User) -> str:
    return getattr(user, "email", None) or getattr(user, "username", None) or f"user:{user.id}"


@router.get("")
def get_settings(organization_id: Optional[int] = None,
                 current_user: User = Depends(require_viewer),
                 db: Session = Depends(get_db)) -> Dict[str, Any]:
    org = _org(current_user, organization_id)
    return integration_settings.public_dict(db, org)


@router.put("")
def put_settings(payload: SettingsPayload, request: Request, organization_id: Optional[int] = None,
                 current_user: User = Depends(require_admin),
                 db: Session = Depends(get_db)) -> Dict[str, Any]:
    from app.services.platform_audit import record

    org = _org(current_user, organization_id)
    data = payload.model_dump(exclude_unset=True)
    try:
        out = integration_settings.save(db, org, data, by=_actor(current_user))
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from None
    detail = {k: v for k, v in data.items() if k != "oob_token"}
    if "oob_token" in data:
        detail["oob_token"] = "changed" if not str(data["oob_token"] or "").startswith("*") else "kept"
    record("agent.integrations.update", user=current_user, organization_id=org,
           target=f"org:{org}", detail=detail, request=request)
    return out


@router.post("/oob/test")
async def test_oob(request: Request, organization_id: Optional[int] = None,
                   current_user: User = Depends(require_admin)) -> Dict[str, Any]:
    """Register on the pinned server, poll once, stop. Never leaves a session running."""
    from app.services import interactsh_service
    from app.services.platform_audit import record

    org = _org(current_user, organization_id)
    try:
        cfg = await asyncio.to_thread(integration_settings.load, org)
    except Exception:
        raise HTTPException(status_code=503, detail="OOB settings could not be read") from None
    server = cfg.get("oob_server") or None
    token = cfg.get("oob_token") or None
    registration = await asyncio.to_thread(interactsh_service.register, server, token)
    out: Dict[str, Any] = {"ok": False, "server": server or "default (client built-in)",
                           "pinned": bool(server)}
    session_id = str(registration.get("session_id") or "")
    if not registration.get("success") or not session_id:
        out["error"] = str(registration.get("error") or "registration failed")[:500]
    else:
        out["payload_domain"] = registration.get("payload_domain")
        try:
            polled = await asyncio.to_thread(interactsh_service.poll, session_id)
            out["ok"] = bool(polled.get("success"))
            out["interactions"] = len(polled.get("interactions") or [])
            if not out["ok"]:
                out["error"] = str(polled.get("error") or "poll failed")[:500]
        finally:
            await asyncio.to_thread(interactsh_service.stop, session_id)
    record("agent.integrations.oob_test", user=current_user, organization_id=org,
           target=f"org:{org}", outcome="success" if out["ok"] else "failure",
           detail={"server": out["server"], "ok": out["ok"], "error": out.get("error")},
           request=request)
    return out
