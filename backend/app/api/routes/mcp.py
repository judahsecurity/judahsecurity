"""
MCP Tool Server API Routes

Endpoints for calling security tools via the Model Context Protocol.
"""

import logging
from typing import Optional, List, Dict, Any
import asyncio

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db, require_analyst
from app.models.user import User
from app.services.mcp.server import get_mcp_server

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/mcp", tags=["MCP Tools"])


# =============================================================================
# REQUEST/RESPONSE MODELS
# =============================================================================

class ToolCallRequest(BaseModel):
    """Request to call an MCP tool."""
    tool_name: str
    arguments: Dict[str, Any] = {}


class ToolCallResponse(BaseModel):
    """Response from an MCP tool call."""
    success: bool
    output: Optional[str] = None
    error: Optional[str] = None
    exit_code: Optional[int] = None


class ToolDefinition(BaseModel):
    """Tool definition."""
    name: str
    description: str
    type: str
    parameters: Dict[str, Any]
    required: List[str]
    phase: str


# =============================================================================
# DIRECT-CALL GATE (sec3)
# =============================================================================

def _audit(user: User, request: Optional[Request], tool_name: str, outcome: str,
           detail: Dict[str, Any]) -> None:
    from app.services.platform_audit import record

    record("mcp.direct_call", user=user, organization_id=user.organization_id,
           target=tool_name, outcome=outcome, request=request, detail=detail)


async def _run_gated(tool, arguments: Dict[str, Any], user: User, db: Session,
                     request: Optional[Request]) -> Dict[str, Any]:
    """Scope, RoE and policy checks, then the call under the caller's tenant context.

    Refusals are 403 and audited; so is every call that runs.
    """
    from app.services.agent.tools import current_organization_id, current_user_id
    from app.services.mcp_direct_guard import DirectCallRefused, authorize

    preview = {"args": str(arguments.get("args", ""))[:500]} if "args" in arguments else {
        k: str(v)[:200] for k, v in list(arguments.items())[:8]}
    try:
        decision = await asyncio.to_thread(authorize, db, user, tool, arguments)
    except DirectCallRefused as exc:
        _audit(user, request, tool.name, "denied",
               {"reason": exc.reason[:500], "kind": exc.kind, "targets": exc.targets[:20],
                "arguments": preview})
        raise HTTPException(status_code=403, detail=exc.reason)
    org_token = current_organization_id.set(user.organization_id)
    user_token = current_user_id.set(user.id)
    try:
        server = get_mcp_server()
        result = await server.call_tool(tool.name, arguments)
    finally:
        current_organization_id.reset(org_token)
        current_user_id.reset(user_token)
    _audit(user, request, tool.name, "success" if result.get("success") else "failed",
           {"targets": decision.targets[:20], "policy": decision.policy,
            "approved_by_admin": decision.approved_by_admin, "arguments": preview,
            "exit_code": result.get("exit_code")})
    return result


# =============================================================================
# ENDPOINTS
# =============================================================================

@router.get("/tools", response_model=List[ToolDefinition])
async def list_tools(
    phase: Optional[str] = None,
    current_user: User = Depends(get_current_user)
):
    """
    List available MCP tools.
    
    Args:
        phase: Optional phase filter (informational, exploitation, post_exploitation)
    """
    server = get_mcp_server()
    
    if phase:
        tools = server.get_tools_for_phase(phase)
    else:
        tools = server.get_tools()
    
    return [ToolDefinition(**t) for t in tools]


@router.post("/call", response_model=ToolCallResponse)
async def call_tool(
    request: ToolCallRequest,
    http_request: Request,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """
    Call an MCP tool.
    
    Available tools (dynamic CLI + help):
    - execute_nuclei, execute_naabu, execute_httpx, execute_subfinder, execute_dnsx, execute_katana, execute_curl
    - execute_tldfinder: TLD/domain discovery (ProjectDiscovery tldfinder)
    - execute_waybackurls: Historical URL discovery (Wayback Machine)
    - nuclei_help, naabu_help, httpx_help, subfinder_help, dnsx_help, katana_help, tldfinder_help, waybackurls_help

    Every target in the arguments must be an in-scope asset of the caller's
    organization and pass its Rules of Engagement; tools the organization's
    policy denies are refused, and tools it sends for approval need an admin
    (see app.services.mcp_direct_guard). Every call is audited.
    """
    server = get_mcp_server()

    tool = server.registry.get(request.tool_name)
    if not tool:
        raise HTTPException(
            status_code=404,
            detail=f"Tool '{request.tool_name}' not found"
        )

    result = await _run_gated(tool, dict(request.arguments or {}), current_user, db, http_request)

    return ToolCallResponse(
        success=result.get("success", False),
        output=result.get("output"),
        error=result.get("error"),
        exit_code=result.get("exit_code"),
    )


@router.get("/tools/{tool_name}")
async def get_tool_details(
    tool_name: str,
    current_user: User = Depends(get_current_user)
):
    """
    Get details for a specific tool.
    """
    server = get_mcp_server()
    tool = server.registry.get(tool_name)
    
    if not tool:
        raise HTTPException(
            status_code=404,
            detail=f"Tool '{tool_name}' not found"
        )
    
    return {
        "name": tool.name,
        "description": tool.description,
        "type": tool.tool_type.value,
        "parameters": tool.parameters,
        "required": tool.required_params,
        "phase": tool.phase,
    }


@router.post("/execute/{tool_name}")
async def execute_tool(
    tool_name: str,
    http_request: Request,
    args: str = "",
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """
    Convenience endpoint to execute a tool with CLI-style arguments.
    
    Example:
        POST /mcp/execute/execute_naabu?args=-host 192.168.1.1 -p 1-1000
    """
    server = get_mcp_server()
    
    tool = server.registry.get(tool_name)
    if not tool:
        raise HTTPException(
            status_code=404,
            detail=f"Tool '{tool_name}' not found"
        )
    
    # Build arguments based on tool requirements
    arguments = {}
    if "args" in tool.required_params or "args" in tool.parameters:
        arguments["args"] = args
    
    result = await _run_gated(tool, arguments, current_user, db, http_request)

    return {
        "tool": tool_name,
        "success": result.get("success", False),
        "output": result.get("output"),
        "error": result.get("error"),
    }


@router.get("/health")
async def mcp_health():
    """
    Check MCP server health and tool availability.
    """
    server = get_mcp_server()
    
    # Check if tools can be listed
    try:
        tools = server.get_tools()
        tool_count = len(tools)
    except Exception as e:
        return {
            "status": "error",
            "error": str(e),
        }
    
    return {
        "status": "healthy",
        "tools_available": tool_count,
        "tools": [t["name"] for t in tools],
    }
