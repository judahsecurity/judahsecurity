"""Registered MCP servers: validation, tool-cache refresh, agent access.

Admins register external MCP servers (HTTP or SSE transport) per
organization. Headers (API keys) are stored encrypted. ``refresh`` performs a
handshake and caches the tool list. The agent sees enabled servers through
``mcp_registry_list`` and calls their cached tools with ``mcp_registry_call``
without an ad-hoc ``mcp_connect``. Specialists may call a server only when
listed in its ``allowed_specialists`` (``"*"`` = all); the main agent may
call every enabled server.

Registry URLs pass the SSRF guard with private networks allowed (a local Burp
or Caido is the common case) but link-local / cloud-metadata addresses
refused; redirects are never followed.

Task-scoped stdio servers in per-session containers (P22) are added by
``services/agent/mcp_containers.py`` as ``ctr-<profile>`` rows when
``AGENT_MCP_CONTAINERS`` is on.
"""

from __future__ import annotations

import re
from contextvars import ContextVar
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from app.services.net_guard import UnsafeURL, check_url

# Set by the fireteam for the duration of one specialist's run.
current_specialist: ContextVar[str] = ContextVar("current_mcp_specialist", default="")

TRANSPORTS = ("http", "sse")
_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_SPECIALIST = re.compile(r"^(\*|[a-z0-9_]{1,64})$")
MAX_TOOLS_CACHED = 200


class RegistryError(ValueError):
    pass


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def validate(name: str, url: str, transport: str, headers: Any,
             allowed_specialists: Any) -> Tuple[str, str, str, Dict[str, str], List[str]]:
    name = str(name or "").strip().lower()
    if not _NAME.match(name):
        raise RegistryError("name: lowercase letters, digits, '-' or '_', at most 64 characters")
    transport = str(transport or "http").lower()
    if transport not in TRANSPORTS:
        raise RegistryError("transport must be http or sse")
    url = str(url or "").strip()
    try:
        check_url(url, allow_private=True)
    except UnsafeURL as exc:
        raise RegistryError(f"url refused: {exc}") from None
    if not isinstance(headers, dict) or len(headers) > 20:
        raise RegistryError("headers must be an object with at most 20 entries")
    clean: Dict[str, str] = {}
    for key, value in headers.items():
        key = str(key).strip()
        value = str(value)
        if not _HEADER_NAME.match(key) or key.lower() in {"host", "content-length", "content-type"}:
            raise RegistryError(f"header name not allowed: {key[:64]}")
        if "\n" in value or "\r" in value or len(value) > 4000:
            raise RegistryError(f"header value not allowed for {key}")
        clean[key] = value
    specialists = []
    for item in allowed_specialists or []:
        item = str(item).strip().lower()
        if not _SPECIALIST.match(item):
            raise RegistryError(f"not a specialist name: {item[:64]}")
        if item not in specialists:
            specialists.append(item)
    return name, url, transport, clean, specialists


def headers_of(row: Any) -> Dict[str, str]:
    from app.services.secret_box import decrypt_json

    plain = getattr(row, "_plain_headers", None)
    if plain is not None:  # container rows (mcp_containers.py): never stored
        return dict(plain)

    return {str(k): str(v) for k, v in decrypt_json(row.headers_encrypted or "").items()}


def _reg_key(row: Any) -> str:
    stamp = int((row.updated_at or row.created_at or datetime.utcnow()).timestamp())
    return f"{row.id}:{stamp}"


def refresh(row: Any) -> List[Dict[str, Any]]:
    """Handshake, list tools, store them on the row (caller commits)."""
    from app.services.agent import mcp_client

    try:
        check_url(row.url, allow_private=True)
        session = mcp_client.registered_handshake(row.url, row.name, row.transport, headers_of(row))
    except Exception as exc:
        row.last_error = _safe_error(exc, row)
        raise RegistryError(row.last_error) from None
    try:
        tools = []
        for tool in session.tools[:MAX_TOOLS_CACHED]:
            if isinstance(tool, dict) and tool.get("name"):
                tools.append({
                    "name": str(tool["name"])[:128],
                    "description": str(tool.get("description") or "")[:500],
                    "inputSchema": tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {},
                })
    finally:
        session.close()
    row.tools_cache = tools
    row.tools_refreshed_at = datetime.utcnow()
    row.last_error = ""
    return tools


def _safe_error(exc: Exception, row: Any) -> str:
    text = str(exc)
    for value in headers_of(row).values():
        if value and len(value) >= 4:
            text = text.replace(value, "[redacted]")
    return text[:500]


def specialist_allowed(row: Any, specialist: str) -> bool:
    if not specialist:
        return True  # the main agent
    allowed = [str(s).lower() for s in (row.allowed_specialists or [])]
    return "*" in allowed or specialist.lower() in allowed


def servers_for(organization_id: int, specialist: str = "") -> List[Any]:
    from app.models.mcp_server_registry import McpServerRegistration

    with _session() as db:
        rows = db.query(McpServerRegistration).filter(
            McpServerRegistration.organization_id == int(organization_id),
            McpServerRegistration.enabled.is_(True)).order_by(McpServerRegistration.name).all()
        for row in rows:
            db.expunge(row)
    try:
        from app.services.agent import mcp_containers

        rows = list(rows) + mcp_containers.session_rows(int(organization_id))
    except Exception:
        pass
    return [row for row in rows if specialist_allowed(row, specialist)]


def specialist_has_servers(organization_id: Optional[int], specialist: str) -> bool:
    from app.core.config import settings

    if not organization_id or not getattr(settings, "AGENT_MCP_REGISTRY_ENABLED", True):
        return False
    try:
        return bool(servers_for(int(organization_id), specialist))
    except Exception:
        return False


def describe_for_agent(organization_id: int, specialist: str = "") -> str:
    rows = servers_for(organization_id, specialist)
    if not rows:
        return "No registered MCP servers are available to you."
    lines = []
    for row in rows:
        tools = row.tools_cache or []
        names = ", ".join(t.get("name", "?") for t in tools[:40]) or "(tool list not cached; an admin can refresh it)"
        lines.append(f"- {row.name} [{row.transport}]: {names}")
    return ("Registered MCP servers (call with mcp_registry_call(server, tool, arguments)):\n"
            + "\n".join(lines))


def call(organization_id: int, server: str, tool: str, arguments: Optional[dict] = None,
         specialist: str = "") -> Any:
    from app.services.agent import mcp_client

    name = str(server or "").strip().lower()
    rows = [row for row in servers_for(organization_id, "") if row.name == name]
    if not rows:
        raise RegistryError(f"no enabled registered MCP server named '{name}'")
    row = rows[0]
    if not specialist_allowed(row, specialist):
        raise RegistryError(f"specialist '{specialist}' may not use MCP server '{name}'")
    cached = {t.get("name") for t in (row.tools_cache or []) if isinstance(t, dict)}
    if cached and tool not in cached:
        raise RegistryError(f"'{tool}' is not a tool of '{name}'. Tools: {', '.join(sorted(cached))[:800]}")
    check_url(row.url, allow_private=True)
    container = bool(getattr(row, "_container_profile", None))
    if container:
        from app.services.agent import mcp_containers

        try:
            if mcp_containers.ensure_started(row):
                # A new container (first call, or the old one was reaped): a
                # cached client session would skip the MCP initialize.
                mcp_client.forget_registered(organization_id, _reg_key(row))
        except Exception as exc:
            raise RegistryError(_safe_error(exc, row)) from None
    try:
        result = mcp_client.call_registered(organization_id, _reg_key(row), row.name, row.url,
                                            row.transport, headers_of(row), tool, arguments or {})
    except Exception as exc:
        raise RegistryError(_safe_error(exc, row)) from None
    if container:
        mcp_containers.remember_tools(organization_id, row,
                                      mcp_client.registered_tools(organization_id, _reg_key(row)))
    return result
