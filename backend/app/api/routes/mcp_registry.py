"""Registry of external MCP servers the agent may use (per organization).

* ``GET  /mcp/servers``: registered servers (headers masked), with cached tools.
* ``POST /mcp/servers``, ``PUT/DELETE /mcp/servers/{id}``: admin only.
* ``POST /mcp/servers/{id}/refresh``: handshake and refresh the tool cache.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_analyst
from app.models.mcp_server_registry import McpServerRegistration
from app.models.user import User
from app.services import mcp_registry
from app.services.secret_box import encrypt_json, mask_config, merge_secrets

router = APIRouter(prefix="/mcp/servers", tags=["MCP registry"])


class ServerPayload(BaseModel):
    name: str
    url: str
    transport: str = "http"
    headers: Dict[str, str] = Field(default_factory=dict)
    enabled: bool = True
    allowed_specialists: List[str] = Field(default_factory=list)


def _org(user: User, organization_id: Optional[int]) -> int:
    if organization_id is not None and getattr(user, "is_superuser", False):
        return int(organization_id)
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _out(row: McpServerRegistration) -> Dict[str, Any]:
    headers = mcp_registry.headers_of(row)
    return {
        "id": row.id, "name": row.name, "url": row.url, "transport": row.transport,
        "headers": mask_config({"headers": headers}, ["headers"])["headers"] if headers else {},
        "enabled": bool(row.enabled), "allowed_specialists": list(row.allowed_specialists or []),
        "tools": list(row.tools_cache or []),
        "tools_refreshed_at": row.tools_refreshed_at.isoformat() + "Z" if row.tools_refreshed_at else None,
        "last_error": row.last_error or "", "created_by": row.created_by or "",
    }


def _audit(action: str, user: User, org: int, target: str, detail: Optional[dict] = None) -> None:
    from app.services.platform_audit import record

    record(action, user=user, organization_id=org, target=target, detail=detail or {})


def _get(db: Session, org: int, server_id: int) -> McpServerRegistration:
    row = db.query(McpServerRegistration).filter(McpServerRegistration.id == server_id,
                                                 McpServerRegistration.organization_id == org).first()
    if row is None:
        raise HTTPException(status_code=404, detail="MCP server not found")
    return row


def _apply(db: Session, org: int, row: McpServerRegistration, body: ServerPayload) -> None:
    headers = merge_secrets({"headers": body.headers}, {"headers": mcp_registry.headers_of(row)},
                            ["headers"])["headers"] if row.id else body.headers
    try:
        name, url, transport, headers, specialists = mcp_registry.validate(
            body.name, body.url, body.transport, headers, body.allowed_specialists)
    except mcp_registry.RegistryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    clash = db.query(McpServerRegistration.id).filter(
        McpServerRegistration.organization_id == org, McpServerRegistration.name == name,
        McpServerRegistration.id != (row.id or 0)).first()
    if clash:
        raise HTTPException(status_code=409, detail=f"A server named '{name}' already exists")
    if row.id and (url != row.url or transport != row.transport):
        row.tools_cache, row.tools_refreshed_at = [], None
    row.name, row.url, row.transport = name, url, transport
    row.headers_encrypted = encrypt_json(headers) if headers else ""
    row.enabled = body.enabled
    row.allowed_specialists = specialists


@router.get("")
def list_servers(organization_id: Optional[int] = None, db: Session = Depends(get_db),
                 current_user: User = Depends(require_analyst)):
    org = _org(current_user, organization_id)
    rows = db.query(McpServerRegistration).filter(McpServerRegistration.organization_id == org) \
        .order_by(McpServerRegistration.name).all()
    return [_out(row) for row in rows]


@router.post("", status_code=201)
def create_server(body: ServerPayload, organization_id: Optional[int] = None,
                  db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    if db.query(McpServerRegistration).filter(McpServerRegistration.organization_id == org).count() >= 50:
        raise HTTPException(status_code=409, detail="An organization can register at most 50 MCP servers")
    row = McpServerRegistration(organization_id=org, tools_cache=[], allowed_specialists=[],
                                created_by=getattr(current_user, "email", "") or "")
    _apply(db, org, row, body)
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit("mcp.registry.create", current_user, org, row.name,
           {"url": row.url, "transport": row.transport, "allowed_specialists": row.allowed_specialists})
    return _out(row)


@router.put("/{server_id}")
def update_server(server_id: int, body: ServerPayload, organization_id: Optional[int] = None,
                  db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _get(db, org, server_id)
    _apply(db, org, row, body)
    db.commit()
    db.refresh(row)
    from app.services.agent import mcp_client

    mcp_client.drop_registered(org, row.id)
    _audit("mcp.registry.update", current_user, org, row.name,
           {"url": row.url, "enabled": row.enabled, "allowed_specialists": row.allowed_specialists})
    return _out(row)


@router.delete("/{server_id}", status_code=204)
def delete_server(server_id: int, organization_id: Optional[int] = None,
                  db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _get(db, org, server_id)
    name = row.name
    db.delete(row)
    db.commit()
    from app.services.agent import mcp_client

    mcp_client.drop_registered(org, server_id)
    _audit("mcp.registry.delete", current_user, org, name)


@router.post("/{server_id}/refresh")
def refresh_server(server_id: int, organization_id: Optional[int] = None,
                   db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _get(db, org, server_id)
    try:
        mcp_registry.refresh(row)
    except mcp_registry.RegistryError as exc:
        db.commit()  # keep last_error
        raise HTTPException(status_code=502, detail=f"Could not refresh tools: {exc}") from None
    db.commit()
    db.refresh(row)
    _audit("mcp.registry.refresh", current_user, org, row.name, {"tools": len(row.tools_cache or [])})
    return _out(row)
