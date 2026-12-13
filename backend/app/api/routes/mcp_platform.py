"""MCP endpoint exposing the platform: ``POST /mcp/platform`` (JSON-RPC).

See ``services/mcp_platform_server.py`` for the protocol, tools and scopes,
and ``docs/parity/p7-reach.md`` for a Claude Desktop configuration.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Header, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.core.config import settings
from app.services import mcp_platform_server as mps

router = APIRouter(prefix="/mcp/platform", tags=["MCP server"])

MAX_BODY = 1_000_000


def _unauthorized(message: str, status: int = 401) -> JSONResponse:
    headers = {"WWW-Authenticate": 'Bearer realm="prowl-mcp"'} if status == 401 else {}
    return JSONResponse(status_code=status, headers=headers,
                        content={"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32001, "message": message}})


def authenticate(db: Session, x_api_key: Optional[str], authorization: Optional[str]):
    from app.services.ingestion_service import verify_agent_api_key

    api_key = (x_api_key or "").strip()
    if not api_key and authorization and authorization.startswith("Bearer "):
        api_key = authorization[7:].strip()
    if not api_key:
        return None, _unauthorized("Missing API key: send Authorization: Bearer tfasm_... or X-API-Key")
    key = verify_agent_api_key(db, api_key)
    if key is None:
        return None, _unauthorized("Invalid or expired API key")
    if not mps.key_scopes(key):
        return None, _unauthorized("This API key has no MCP scope (mcp:read or mcp:run)", status=403)
    return key, None


@router.post("")
async def mcp_endpoint(
    request: Request,
    db: Session = Depends(get_db),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    authorization: Optional[str] = Header(None),
):
    if not getattr(settings, "MCP_SERVER_ENABLED", True):
        return JSONResponse(status_code=404, content={"detail": "MCP server is disabled"})
    key, refusal = authenticate(db, x_api_key, authorization)
    if refusal is not None:
        return refusal
    body = await request.body()
    if len(body) > MAX_BODY:
        return JSONResponse(status_code=413, content={"jsonrpc": "2.0", "id": None,
                                                      "error": {"code": -32600, "message": "Body too large"}})
    result, session_id = await mps.handle_body(body, mps.PlatformTools(db, key))
    if result is None:
        return Response(status_code=202)
    response = JSONResponse(content=result)
    if session_id:
        response.headers["Mcp-Session-Id"] = session_id
    return response


@router.get("")
async def mcp_stream_not_offered():
    # No server-initiated stream: every response comes back on its POST.
    return Response(status_code=405, headers={"Allow": "POST, DELETE"})


@router.delete("")
async def mcp_end_session():
    # Sessions are stateless (the id is informational), so ending one is a no-op.
    return Response(status_code=204)
