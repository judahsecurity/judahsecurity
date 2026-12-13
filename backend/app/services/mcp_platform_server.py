"""MCP server exposing the platform (runs, findings, reports) to MCP clients.

Transport: MCP "streamable HTTP" in its simplest form. Every JSON-RPC message
is one ``POST``; responses are ``application/json`` (no server-initiated
stream, so ``GET`` answers 405). Implemented directly on the JSON-RPC
protocol: ``initialize``, ``notifications/*``, ``ping``, ``tools/list`` and
``tools/call``; batches are accepted.

Authentication is an agent API key (``X-API-Key`` or ``Authorization: Bearer
tfasm_...``). Every tool is scoped to the key's organization. Scopes:

* ``mcp:read``: list_runs, get_run, list_findings, get_finding,
  get_report_summary, list_pending_approvals.
* ``mcp:run``: start_run, start_retest. Runs start through the normal agent
  run API as the user who created the key (who must still be an active
  analyst or admin of the organization), so scope checks, Rules of
  Engagement, tool gates and human approvals all apply. Nothing here can
  decide an approval: pending approvals are listed read-only.
"""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_INFO = {"name": "prowl-platform", "version": "1.0.0"}
SCOPE_READ = "mcp:read"
SCOPE_RUN = "mcp:run"
MCP_SCOPES = (SCOPE_READ, SCOPE_RUN)

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

_SEVERITIES = ["critical", "high", "medium", "low", "info"]
_STATUSES = ["open", "in_progress", "resolved", "accepted", "false_positive", "mitigated"]


def _schema(properties: Dict[str, Any], required: Optional[List[str]] = None) -> Dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required or [],
            "additionalProperties": False}


TOOLS: List[Dict[str, Any]] = [
    {"name": "list_runs", "scope": SCOPE_READ,
     "description": "Recent Prowl agent runs of your organization (newest first).",
     "inputSchema": _schema({"limit": {"type": "integer", "minimum": 1, "maximum": 100},
                             "status": {"type": "string"}})},
    {"name": "get_run", "scope": SCOPE_READ,
     "description": "One run: status, objective, action counts and finding counts. "
                    "run_id accepts the run id, session id or a unique session-id prefix.",
     "inputSchema": _schema({"run_id": {"type": "string"}}, ["run_id"])},
    {"name": "list_findings", "scope": SCOPE_READ,
     "description": "Findings, most severe first. Optional filters: severity, status, run_id.",
     "inputSchema": _schema({"severity": {"type": "string", "enum": _SEVERITIES},
                             "status": {"type": "string", "enum": _STATUSES},
                             "run_id": {"type": "string"},
                             "limit": {"type": "integer", "minimum": 1, "maximum": 200}})},
    {"name": "get_finding", "scope": SCOPE_READ,
     "description": "One finding with its description, remediation and an evidence summary "
                    "(what backs it, retest history). Raw evidence is not returned.",
     "inputSchema": _schema({"finding_id": {"type": "integer"}}, ["finding_id"])},
    {"name": "get_report_summary", "scope": SCOPE_READ,
     "description": "Finding counts by severity and status and the top findings, for the "
                    "organization or one run.",
     "inputSchema": _schema({"run_id": {"type": "string"}})},
    {"name": "list_pending_approvals", "scope": SCOPE_READ,
     "description": "Agent actions waiting for a human decision (read-only: decide in the "
                    "Prowl UI or the chat bridge).",
     "inputSchema": _schema({"run_id": {"type": "string"}})},
    {"name": "start_run", "scope": SCOPE_RUN,
     "description": "Start a Prowl run against an in-scope target of your organization. Goes "
                    "through the normal run API: scope, Rules of Engagement, tool gates and "
                    "human approvals apply. Returns the session id to poll with get_run.",
     "inputSchema": _schema({"target": {"type": "string", "description": "Host or URL; must be an in-scope asset"},
                             "objective": {"type": "string", "maxLength": 4000},
                             "mode": {"type": "string", "enum": ["assist", "agent"]},
                             "playbook_id": {"type": "string"}}, ["target", "objective"])},
    {"name": "start_retest", "scope": SCOPE_RUN,
     "description": "Start a retest run that replays the recorded proof of the given findings "
                    "and records a verdict (reproduced / fixed / inconclusive).",
     "inputSchema": _schema({"finding_ids": {"type": "array", "items": {"type": "integer"},
                                             "minItems": 1, "maxItems": 20}}, ["finding_ids"])},
]
_TOOL_BY_NAME = {tool["name"]: tool for tool in TOOLS}


class ToolError(Exception):
    """Reported to the client as a tool result with isError (not a protocol error)."""


def key_scopes(key: Any) -> List[str]:
    return [s for s in (getattr(key, "scopes", None) or []) if s in MCP_SCOPES]


def has_scope(key: Any, scope: str) -> bool:
    scopes = key_scopes(key)
    # mcp:run implies read access to what it starts.
    return scope in scopes or (scope == SCOPE_READ and SCOPE_RUN in scopes)


def visible_tools(key: Any) -> List[Dict[str, Any]]:
    return [{k: v for k, v in tool.items() if k != "scope"} for tool in TOOLS
            if has_scope(key, tool["scope"])]


# ---------------------------------------------------------------------------
# Tool implementations
# ---------------------------------------------------------------------------


StartRun = Callable[..., Awaitable[Dict[str, Any]]]


class PlatformTools:
    def __init__(self, db: Any, key: Any, *, start_run: Optional[StartRun] = None,
                 approvals: Optional[Callable[[int], List[Any]]] = None):
        self.db = db
        self.key = key
        self.org = int(key.organization_id)
        self._start_run = start_run or start_run_via_agent_api
        self._approvals = approvals

    async def call(self, name: str, args: Dict[str, Any]) -> Any:
        tool = _TOOL_BY_NAME.get(name)
        if tool is None:
            raise KeyError(name)
        if not has_scope(self.key, tool["scope"]):
            raise ToolError(f"This API key lacks the {tool['scope']} scope.")
        return await getattr(self, f"_t_{name}")(args or {})

    def _run_session(self, ref: Any) -> str:
        from app.services import platform_queries as pq

        if ref in (None, ""):
            return ""
        run = pq.resolve_run(self.db, self.org, str(ref))
        if run is None:
            raise ToolError("Run not found in your organization.")
        return run.session_id

    async def _t_list_runs(self, args: Dict[str, Any]) -> Any:
        from app.services import platform_queries as pq

        return {"runs": pq.list_runs(self.db, self.org, limit=_int(args.get("limit"), 20, 1, 100),
                                     status=str(args.get("status") or "") or None)}

    async def _t_get_run(self, args: Dict[str, Any]) -> Any:
        from app.services import platform_queries as pq

        run = pq.get_run(self.db, self.org, str(args.get("run_id") or ""))
        if run is None:
            raise ToolError("Run not found in your organization.")
        return run

    async def _t_list_findings(self, args: Dict[str, Any]) -> Any:
        from app.services import platform_queries as pq

        severity = args.get("severity")
        status = args.get("status")
        if severity is not None and severity not in _SEVERITIES:
            raise ToolError("severity must be one of " + ", ".join(_SEVERITIES))
        if status is not None and status not in _STATUSES:
            raise ToolError("status must be one of " + ", ".join(_STATUSES))
        return {"findings": pq.list_findings(
            self.db, self.org, severity=severity, status=status,
            session_id=self._run_session(args.get("run_id")) or None,
            limit=_int(args.get("limit"), 20, 1, 200))}

    async def _t_get_finding(self, args: Dict[str, Any]) -> Any:
        from app.services import platform_queries as pq

        finding = pq.get_finding(self.db, self.org, _int(args.get("finding_id"), 0, 0, 2**31 - 1))
        if finding is None:
            raise ToolError("Finding not found in your organization.")
        return finding

    async def _t_get_report_summary(self, args: Dict[str, Any]) -> Any:
        from app.services import platform_queries as pq

        return pq.report_summary(self.db, self.org,
                                 session_id=self._run_session(args.get("run_id")) or None)

    async def _t_list_pending_approvals(self, args: Dict[str, Any]) -> Any:
        from datetime import datetime

        from app.services.chat_bridge import filter_text

        session_id = self._run_session(args.get("run_id"))
        if self._approvals is not None:
            pending = self._approvals(self.org)
        else:
            from app.services.agent.confirmation_service import get_store

            pending = get_store().list_pending(organization_id=self.org)
        out = []
        for pc in pending:
            if pc.organization_id != self.org or (session_id and pc.session_id != session_id):
                continue
            try:
                from app.services.agent.confirmation_service import preview_tool_args

                preview = json.dumps(preview_tool_args(pc.tool_args or {}), default=str)
            except Exception:
                preview = ""
            out.append({
                # The token decides the request; only a short reference is shown.
                "ref": pc.token[:8],
                "session_id": pc.session_id,
                "tool_name": pc.tool_name,
                "risk": (pc.risk or {}).get("score") if isinstance(pc.risk, dict) else None,
                "created_at": datetime.utcfromtimestamp(pc.created_at).isoformat() + "Z",
                "expires_at": datetime.utcfromtimestamp(pc.created_at + pc.timeout_seconds).isoformat() + "Z",
                "arguments_excerpt": filter_text(preview, limit=400),
            })
        return {"pending": out, "note": "Approvals are decided by a person in Prowl or the chat bridge."}

    async def _t_start_run(self, args: Dict[str, Any]) -> Any:
        target = str(args.get("target") or "").strip()
        objective = str(args.get("objective") or "").strip()
        mode = str(args.get("mode") or "agent")
        if not target or not objective:
            raise ToolError("target and objective are required.")
        if mode not in ("assist", "agent"):
            raise ToolError("mode must be assist or agent.")
        host = in_scope_host(self.db, self.org, target)
        if not host:
            raise ToolError("target is not an in-scope asset of your organization.")
        return await self._start_run(self.db, self.key, question=objective[:4000], target=target,
                                     mode=mode, playbook_id=args.get("playbook_id") or None,
                                     action="mcp.start_run")

    async def _t_start_retest(self, args: Dict[str, Any]) -> Any:
        from app.models.asset import Asset
        from app.models.vulnerability import Vulnerability

        raw = args.get("finding_ids") or []
        if not isinstance(raw, list) or not raw:
            raise ToolError("finding_ids must be a non-empty list.")
        ids = []
        for item in raw[:20]:
            try:
                ids.append(int(item))
            except (TypeError, ValueError):
                raise ToolError("finding_ids must be integers.") from None
        found = {vid for (vid,) in self.db.query(Vulnerability.id).join(Asset, Vulnerability.asset_id == Asset.id)
                 .filter(Asset.organization_id == self.org, Vulnerability.id.in_(ids)).all()}
        missing = [i for i in ids if i not in found]
        if missing:
            raise ToolError(f"Findings not found in your organization: {missing}")
        question = ("Retest finding " + ", ".join(f"#{i}" for i in ids)
                    + ": replay the recorded proof and record a verdict for each.")
        return await self._start_run(self.db, self.key, question=question, target=None, mode="agent",
                                     playbook_id=None, action="mcp.start_retest")


def _int(value: Any, default: int, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def in_scope_host(db: Any, organization_id: int, target: str) -> str:
    """The target's host if it, or a parent domain, is an in-scope org asset."""
    from urllib.parse import urlparse

    from app.models.asset import Asset

    raw = target if "://" in target else f"https://{target}"
    host = (urlparse(raw).hostname or "").lower().rstrip(".")
    if not host:
        return ""
    labels = host.split(".")
    candidates = {".".join(labels[i:]) for i in range(len(labels) - 1)} | {host}
    rows = db.query(Asset.value).filter(Asset.organization_id == organization_id,
                                        Asset.in_scope.is_(True)).filter(
        Asset.value.in_(list(candidates) + [f"https://{host}", f"http://{host}"])).first()
    return host if rows else ""


async def start_run_via_agent_api(db: Any, key: Any, *, question: str, target: Optional[str],
                                  mode: str, playbook_id: Optional[str], action: str) -> Dict[str, Any]:
    """Start a run through POST /agent/query as the key's creator."""
    from fastapi import HTTPException

    from app.api.routes.agent import AgentQueryRequest, query_agent
    from app.models.user import User, UserRole
    from app.services.platform_audit import record as audit

    user = db.get(User, key.created_by_user_id) if key.created_by_user_id else None
    if (user is None or not user.is_active or user.organization_id != key.organization_id
            or not (user.is_superuser or user.role in (UserRole.ADMIN, UserRole.ANALYST))):
        raise ToolError("This API key has no active analyst or admin owner in the organization; "
                        "create the key as such a user to start runs.")
    try:
        request = AgentQueryRequest(question=question, target=target, mode=mode,
                                    playbook_id=playbook_id)
        response = await query_agent(request, current_user=user, db=db)
    except HTTPException as exc:
        audit(action, organization_id=key.organization_id, actor=f"apikey:{key.key_prefix}",
              target=target or "", outcome="refused", detail={"reason": str(exc.detail)[:300]})
        raise ToolError(f"Run refused: {exc.detail}") from None
    except ValueError as exc:
        raise ToolError(f"Run refused: {str(exc)[:300]}") from None
    audit(action, organization_id=key.organization_id, actor=f"apikey:{key.key_prefix}",
          target=target or "", detail={"session_id": response.session_id, "mode": mode,
                                       "on_behalf_of": user.id})
    return {"session_id": response.session_id, "status": "running",
            "note": "Poll get_run with this session_id. Approvals wait for a person."}


# ---------------------------------------------------------------------------
# JSON-RPC dispatch
# ---------------------------------------------------------------------------


def _error(msg_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _result(msg_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


async def handle_message(message: Any, tools: PlatformTools) -> Tuple[Optional[Dict[str, Any]], bool]:
    """Handle one JSON-RPC message. Returns (response or None, was_initialize)."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(
            message.get("method"), str):
        return _error(message.get("id") if isinstance(message, dict) else None,
                      INVALID_REQUEST, "Invalid JSON-RPC request"), False
    method = message["method"]
    msg_id = message.get("id")
    is_notification = "id" not in message
    params = message.get("params") or {}
    if not isinstance(params, dict):
        return (None if is_notification else _error(msg_id, INVALID_PARAMS, "params must be an object")), False
    if method.startswith("notifications/"):
        return None, False
    if is_notification:
        return None, False
    if method == "initialize":
        requested = str(params.get("protocolVersion") or "")
        version = requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
        return _result(msg_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
            "instructions": ("Prowl platform tools for your organization: runs, findings and "
                             "reports. Starting runs needs the mcp:run scope; approvals stay human."),
        }), True
    if method == "ping":
        return _result(msg_id, {}), False
    if method == "tools/list":
        return _result(msg_id, {"tools": visible_tools(tools.key)}), False
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return _error(msg_id, INVALID_PARAMS, "tools/call needs name and object arguments"), False
        try:
            data = await tools.call(name, arguments)
        except KeyError:
            return _error(msg_id, INVALID_PARAMS, f"Unknown tool: {name}"[:200]), False
        except ToolError as exc:
            return _result(msg_id, {"content": [{"type": "text", "text": str(exc)}], "isError": True}), False
        except Exception:
            logger.exception("MCP platform tool %s failed", name)
            return _result(msg_id, {"content": [{"type": "text", "text": "Internal error"}],
                                    "isError": True}), False
        text = json.dumps(data, default=str)
        result = {"content": [{"type": "text", "text": text}], "isError": False}
        if isinstance(data, dict):
            result["structuredContent"] = data
        return _result(msg_id, result), False
    return _error(msg_id, METHOD_NOT_FOUND, f"Method not found: {method}"[:200]), False


async def handle_body(raw: bytes, tools: PlatformTools) -> Tuple[Optional[Any], Optional[str]]:
    """Handle a POST body. Returns (JSON to send or None for 202, new session id)."""
    try:
        payload = json.loads(raw or b"")
    except ValueError:
        return _error(None, PARSE_ERROR, "Parse error"), None
    session_id = None
    if isinstance(payload, list):
        if not payload or len(payload) > 50:
            return _error(None, INVALID_REQUEST, "Batch must hold 1 to 50 messages"), None
        responses = []
        for item in payload:
            response, initialized = await handle_message(item, tools)
            if initialized:
                session_id = uuid.uuid4().hex
            if response is not None:
                responses.append(response)
        return (responses or None), session_id
    response, initialized = await handle_message(payload, tools)
    return response, (uuid.uuid4().hex if initialized else None)
