"""Task-scoped stdio MCP servers in per-session containers (P22).

An admin defines container profiles (image, command, memory). With
``AGENT_MCP_CONTAINERS`` on and the runner's docker or kubernetes backend
(``PROBE_SANDBOX_BACKEND=docker|kubernetes``), each enabled profile shows up in the MCP
registry for the current session as a server named ``ctr-<profile>``. The
first call starts the container (no network, read-only rootfs, caps dropped,
memory limit) through probe-egress -> probe-runner, which bridges its
stdin/stdout to MCP streamable HTTP. The container is removed with the
session (kill switch ``end_session``, worker reaper).

The backend talks to ``{AGENT_PROBE_RUNNER_URL}/mcp/<session_key>/<profile>``
with the relay token; the registry's normal confirmation, audit and
specialist checks apply.
"""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,59}$")
_IMAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")
_SPECIALIST = re.compile(r"^(\*|[a-z0-9_]{1,64})$")
PREFIX = "ctr-"

# Tool lists seen on a live handshake, per (org, profile, image, command), so
# the agent sees tool names before the first call of a new session. In
# memory: refilled by the first call after a restart.
_TOOLS: Dict[tuple, List[Dict[str, Any]]] = {}
_TOOLS_LOCK = threading.Lock()
MAX_TOOLS_CACHED = 200


class ProfileError(ValueError):
    pass


# n7 (P52): ready-made profiles an admin can create from (the image is built
# from deploy/<dir>/Dockerfile by the operator; nothing is pulled here).
TEMPLATES: Dict[str, Dict[str, Any]] = {
    "rea": {
        "name": "rea", "image": "prowl-mcp-rea:1", "command": [], "memory_mb": 2048,
        "allowed_specialists": [],
        "description": "jadx decompiler for APK / JAR / AAR / DEX (deploy/mcp-rea). Tools: upload, "
                       "open, classes, decompile, search, manifest, close. Used by re_decompile.",
        "dockerfile": "deploy/mcp-rea/Dockerfile",
    },
}


def template(name: str) -> Optional[Dict[str, Any]]:
    item = TEMPLATES.get(str(name or "").strip().lower())
    return dict(item) if item else None


def validate(name: Any, image: Any, command: Any, memory_mb: Any,
             allowed_specialists: Any) -> Dict[str, Any]:
    name = str(name or "").strip().lower()
    if not _NAME.match(name):
        raise ProfileError("name: lowercase letters, digits, '-' or '_', at most 60 characters")
    image = str(image or "").strip()
    if not _IMAGE.match(image):
        raise ProfileError("image must be a plain image reference (repo/name:tag or @sha256:...)")
    if command is None:
        command = []
    if not isinstance(command, list) or len(command) > 32 or any(
            not isinstance(c, str) or len(c) > 512 or "\x00" in c for c in command):
        raise ProfileError("command must be a list of at most 32 strings")
    try:
        memory = int(memory_mb or 256)
    except (TypeError, ValueError):
        raise ProfileError("memory_mb must be a number") from None
    if not 64 <= memory <= 4096:
        raise ProfileError("memory_mb must be between 64 and 4096")
    specialists: List[str] = []
    for item in allowed_specialists or []:
        item = str(item).strip().lower()
        if not _SPECIALIST.match(item):
            raise ProfileError(f"not a specialist name: {item[:64]}")
        if item not in specialists:
            specialists.append(item)
    return {"name": name, "image": image, "command": list(command), "memory_mb": memory,
            "allowed_specialists": specialists}


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_MCP_CONTAINERS", False))


def _profiles(organization_id: int) -> List[Any]:
    from app.models.sandbox_control import McpContainerProfile
    from app.services.mcp_registry import _session

    with _session() as db:
        rows = db.query(McpContainerProfile).filter(
            McpContainerProfile.organization_id == int(organization_id),
            McpContainerProfile.enabled.is_(True)).order_by(McpContainerProfile.name).all()
        for row in rows:
            db.expunge(row)
    return rows


def session_rows(organization_id: int, session_id: Optional[str] = None) -> List[Any]:
    """Registry-shaped rows for this session's container profiles."""
    from app.core.config import settings
    from app.services.agent.sandbox_jobs import session_key

    if not enabled():
        return []
    if session_id is None:
        try:
            from app.services.agent.tools import current_session_id

            session_id = current_session_id.get()
        except Exception:
            session_id = None
    if not session_id:
        return []
    key = session_key(session_id)
    base = str(getattr(settings, "AGENT_PROBE_RUNNER_URL", "") or "").rstrip("/")
    token = str(getattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "") or "")
    if not base or not token:
        return []
    rows = []
    for profile in _profiles(organization_id):
        spec = {"name": profile.name, "image": profile.image,
                "command": list(profile.command or []),
                "memory_mb": int(profile.memory_mb or 256)}
        rows.append(SimpleNamespace(
            id=f"ctr{profile.id}-{key}", name=PREFIX + profile.name,
            url=f"{base}/mcp/{key}/{profile.name}", transport="http",
            enabled=True, allowed_specialists=list(profile.allowed_specialists or []),
            tools_cache=cached_tools(int(organization_id), spec), tools_refreshed_at=None,
            last_error="",
            created_at=profile.created_at or datetime.utcnow(),
            updated_at=profile.updated_at or profile.created_at or datetime.utcnow(),
            headers_encrypted="", _plain_headers={"Authorization": f"Bearer {token}"},
            _container_profile=spec,
            _session_key=key,
        ))
    return rows


def _tools_key(organization_id: int, spec: Dict[str, Any]) -> tuple:
    return (int(organization_id), spec.get("name"), spec.get("image"),
            json.dumps(spec.get("command") or []))


def cached_tools(organization_id: int, spec: Dict[str, Any]) -> List[Dict[str, Any]]:
    with _TOOLS_LOCK:
        return list(_TOOLS.get(_tools_key(organization_id, spec)) or [])


def remember_tools(organization_id: int, row: Any, tools: Any) -> None:
    """Keep the tool list a live handshake returned (name, description, schema)."""
    spec = getattr(row, "_container_profile", None)
    if not spec or not isinstance(tools, list):
        return
    clean = [{"name": str(t["name"])[:128], "description": str(t.get("description") or "")[:500],
              "inputSchema": t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {}}
             for t in tools[:MAX_TOOLS_CACHED] if isinstance(t, dict) and t.get("name")]
    with _TOOLS_LOCK:
        _TOOLS[_tools_key(organization_id, spec)] = clean


def ensure_started(row: Any, post: Any = None) -> bool:
    """Start the row's container (idempotent on the runner).

    True when a new container was started: a client session cached for an
    earlier container of this row must then handshake again.
    """
    import httpx

    from app.core.config import settings

    base = str(getattr(settings, "AGENT_PROBE_RUNNER_URL", "") or "").rstrip("/")
    token = str(getattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "") or "")
    payload = {"session_key": row._session_key, "profile": row._container_profile}
    if post is None:
        with httpx.Client(trust_env=False, timeout=90) as client:
            response = client.post(f"{base}/mcp/start", json=payload,
                                   headers={"Authorization": f"Bearer {token}"})
        status, data = response.status_code, (response.json() if response.content else {})
    else:
        status, data = post(payload)
    if status != 200 or not (data or {}).get("ok"):
        raise RuntimeError(f"MCP container did not start: {(data or {}).get('error') or status}")
    return bool((data or {}).get("started"))
