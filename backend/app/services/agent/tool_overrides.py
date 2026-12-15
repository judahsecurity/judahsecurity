"""Tool catalog overrides (phase f5, P24).

Per org and per tool (``agent_tool_overrides``) an admin may set:

* ``description``: replaces the tool's description where the model sees it
  (commander tool docs, specialist tool contracts). Capped.
* ``defaults``: input values used when the model leaves an argument out. Each
  key must be a parameter of the tool and its value must fit the parameter's
  type. Parameters that carry approvals, credentials or bypass switches
  cannot have defaults.
* ``disabled``: the tool is hidden from every agent and refused at execution.
* ``agents``: which agents see the tool (``commander``, specialist or custom
  agent keys, ``*``); null means every agent that already has it. An agent
  outside the list is refused at execution as well.

Overrides only narrow what is offered or fill missing arguments. They run
before the tools manager's own gates (scope, approvals, never-auto tools,
interception rules), which still decide every call.
"""

from __future__ import annotations

import functools
import inspect
import json
import re
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

MAX_DESCRIPTION = 600
MAX_DEFAULTS_BYTES = 2048
MAX_AGENTS = 60
_CACHE_TTL = 15.0
# Defaults may never set approvals, credentials, identities or bypass switches.
_FORBIDDEN_DEFAULT = re.compile(
    r"approv|confirm|force|bypass|skip|unsafe|allow|authori[sz]|fallback|identity|token|secret|"
    r"password|passwd|cookie|header|credential|key$", re.I)

_cache: Dict[int, Tuple[float, Dict[str, Dict[str, Any]]]] = {}
_lock = threading.Lock()


class OverrideError(ValueError):
    pass


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_TOOL_OVERRIDES_ENABLED", True))


# ---------------------------------------------------------------------------
# Catalog and schemas
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=1)
def catalog_tool_names() -> frozenset:
    """Every built-in tool name an agent can be offered."""
    from app.services.agent import sandbox_pty
    from app.services.agent.agent_definitions import CUSTOM_DEFAULT_TOOLS, WEB_SEARCH_TOOLS
    from app.services.agent.confirmation_service import READONLY_TOOLS, SAFE_RECON_TOOLS
    from app.services.agent.fireteam_service import DEFAULT_SPECIALISTS
    from app.services.agent.prompts import TOOL_PHASE_MAP, all_tool_docs

    names = set(TOOL_PHASE_MAP) | set(all_tool_docs()) | set(READONLY_TOOLS) | set(SAFE_RECON_TOOLS)
    for profile in DEFAULT_SPECIALISTS:
        names.update(profile.allowed_tools)
    names.update(sandbox_pty.PTY_TOOLS)
    names.update(CUSTOM_DEFAULT_TOOLS)
    names.update(WEB_SEARCH_TOOLS)
    names.update(("sandbox_shell", "sandbox_browser", "read_evidence", "search_evidence",
                  "list_test_identities", "list_created_records", "record_fact"))
    return frozenset(n for n in names if re.match(r"^[a-z][a-z0-9_]{1,100}$", n))


def _type_of(annotation: Any) -> str:
    if annotation is inspect.Parameter.empty:
        return "any"
    text = annotation if isinstance(annotation, str) else repr(annotation)
    text = text.replace("typing.", "").replace("Optional[", "").lower()
    for marker, kind in (("bool", "boolean"), ("int", "integer"), ("float", "number"),
                         ("list", "array"), ("dict", "object"), ("str", "string")):
        if text.startswith(marker) or text.startswith(f"<class '{marker}"):
            return kind
    return "any"


def tool_schema(tool: str) -> Optional[Dict[str, Dict[str, Any]]]:
    """``{param: {type, required}}`` from the tool's method signature, or None."""
    try:
        from app.services.agent.tools import ASMToolsManager
    except Exception:
        return None
    method = getattr(ASMToolsManager, tool, None)
    if not callable(method):
        return None
    try:
        params = inspect.signature(method).parameters.values()
    except (TypeError, ValueError):
        return None
    out: Dict[str, Dict[str, Any]] = {}
    for p in params:
        if p.name == "self" or p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            continue
        out[p.name] = {"type": _type_of(p.annotation), "required": p.default is p.empty}
    return out


def _fits(kind: str, value: Any) -> bool:
    if value is None:
        return True
    if kind == "boolean":
        return isinstance(value, bool)
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if kind == "string":
        return isinstance(value, str)
    if kind == "array":
        return isinstance(value, list)
    if kind == "object":
        return isinstance(value, dict)
    return isinstance(value, (str, int, float, bool, list, dict))


def validate(tool: str, description: Any, defaults: Any, disabled: Any,
             agents: Any, known_agents: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    tool = str(tool or "").strip()
    if tool not in catalog_tool_names():
        raise OverrideError("unknown tool")
    desc = None if description is None or not str(description).strip() else str(description).strip()
    if desc is not None:
        if len(desc) > MAX_DESCRIPTION:
            raise OverrideError(f"description is longer than {MAX_DESCRIPTION} characters")
        if "\x00" in desc:
            raise OverrideError("description contains a NUL byte")
    clean_defaults: Dict[str, Any] = {}
    if defaults:
        if not isinstance(defaults, dict):
            raise OverrideError("defaults must be an object")
        schema = tool_schema(tool)
        if schema is None:
            raise OverrideError("this tool has no known argument schema; defaults are not supported")
        for name, value in defaults.items():
            name = str(name)
            if name not in schema:
                raise OverrideError(f"{tool} has no argument '{name[:60]}'")
            if _FORBIDDEN_DEFAULT.search(name):
                raise OverrideError(f"'{name}' cannot have a default (approvals, credentials and "
                                    "bypass switches are always the model's or the operator's choice)")
            if not _fits(schema[name]["type"], value):
                raise OverrideError(f"default for '{name}' must be of type {schema[name]['type']}")
            clean_defaults[name] = value
        if len(json.dumps(clean_defaults, default=str)) > MAX_DEFAULTS_BYTES:
            raise OverrideError(f"defaults are larger than {MAX_DEFAULTS_BYTES} bytes")
    clean_agents: Optional[List[str]] = None
    if agents is not None:
        if not isinstance(agents, list):
            raise OverrideError("agents must be a list or null")
        allowed = set(known_agents or []) | {"*", "commander"}
        clean_agents = []
        for agent in agents:
            agent = str(agent or "").strip().lower()
            if known_agents is not None and agent not in allowed:
                raise OverrideError(f"unknown agent: {agent[:64]}")
            if agent and agent not in clean_agents:
                clean_agents.append(agent)
        if len(clean_agents) > MAX_AGENTS:
            raise OverrideError(f"at most {MAX_AGENTS} agents")
    return {"tool": tool, "description": desc, "defaults": clean_defaults,
            "disabled": bool(disabled), "agents": clean_agents}


def row_dict(row: Any) -> Dict[str, Any]:
    return {"tool": row.tool, "description": row.description, "defaults": dict(row.defaults or {}),
            "disabled": bool(row.disabled), "agents": row.agents,
            "updated_by": row.updated_by or "",
            "updated_at": row.updated_at.isoformat() + "Z" if row.updated_at else None}


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------


def _load(db: Any, organization_id: int) -> Dict[str, Dict[str, Any]]:
    from app.models.agent_definition import AgentToolOverride

    rows = db.query(AgentToolOverride).filter(AgentToolOverride.organization_id == organization_id).all()
    return {r.tool: row_dict(r) for r in rows}


def refresh(db: Any, organization_id: int) -> Dict[str, Dict[str, Any]]:
    data = _load(db, int(organization_id))
    with _lock:
        _cache[int(organization_id)] = (time.monotonic(), data)
    return data


def is_fresh(organization_id: Optional[int]) -> bool:
    if not organization_id:
        return True
    with _lock:
        hit = _cache.get(int(organization_id))
    return bool(hit and time.monotonic() - hit[0] < _CACHE_TTL)


def warm(organization_id: Optional[int]) -> Dict[str, Dict[str, Any]]:
    """Blocking: the org's overrides, reloaded when stale."""
    if not organization_id or not enabled():
        return {}
    with _lock:
        hit = _cache.get(int(organization_id))
    if hit and time.monotonic() - hit[0] < _CACHE_TTL:
        return hit[1]
    try:
        from app.db.database import SessionLocal

        with SessionLocal() as db:
            return refresh(db, int(organization_id))
    except Exception:
        # Back off for one TTL instead of retrying the database on every call.
        data = hit[1] if hit else {}
        with _lock:
            _cache[int(organization_id)] = (time.monotonic(), data)
        return data


def cached(organization_id: Optional[int]) -> Dict[str, Dict[str, Any]]:
    if not organization_id or not enabled():
        return {}
    with _lock:
        hit = _cache.get(int(organization_id))
    return hit[1] if hit else {}


def invalidate(organization_id: Optional[int] = None) -> None:
    with _lock:
        if organization_id is None:
            _cache.clear()
        else:
            _cache.pop(int(organization_id), None)


# ---------------------------------------------------------------------------
# Applying overrides
# ---------------------------------------------------------------------------


def _bound(entry: Dict[str, Any], agent: str) -> bool:
    agents = entry.get("agents")
    if agents is None:
        return True
    return "*" in agents or (agent or "commander").lower() in agents


def visible(entry: Optional[Dict[str, Any]], agent: str) -> bool:
    return not entry or (not entry.get("disabled") and _bound(entry, agent))


def filter_for_agent(organization_id: Optional[int], agent: str, tools: List[str]) -> List[str]:
    overrides = cached(organization_id)
    if not overrides:
        return list(tools)
    return [t for t in tools if visible(overrides.get(t), agent)]


def decorate_contract(organization_id: Optional[int], tool: str, line: str) -> str:
    entry = cached(organization_id).get(tool)
    if not entry:
        return line
    if entry.get("description"):
        line = f"{line}: {' '.join(str(entry['description']).split())}"
    if entry.get("defaults"):
        line = f"{line} (defaults: {json.dumps(entry['defaults'], sort_keys=True)[:400]})"
    return line


def apply_to_docs(text: str, organization_id: Optional[int], agent: str = "commander") -> str:
    """The commander's tool docs with descriptions replaced and hidden tools removed. Blocking."""
    overrides = warm(organization_id)
    if not overrides or not text:
        return text
    hidden = sorted(t for t, e in overrides.items() if not visible(e, agent))
    out: List[str] = []
    for line in text.split("\n"):
        match = re.match(r"^- \*\*([a-z0-9_]+)\*\*(.*)$", line)
        if match:
            name = match.group(1)
            entry = overrides.get(name)
            single = not re.match(r"^\s*(?:\([^)]*\))?\s*(?:/|,)\s*\*\*", match.group(2))
            if entry and name in hidden and single:
                continue
            if entry and entry.get("description") and single:
                sig = re.match(r"^(\s*\([^)]*\))?", match.group(2)).group(1) or ""
                line = f"- **{name}**{sig}: {' '.join(str(entry['description']).split())}"
            if entry and entry.get("defaults") and single:
                line += f" (defaults: {json.dumps(entry['defaults'], sort_keys=True)[:400]})"
        out.append(line)
    if hidden:
        out.append("")
        out.append("Tools disabled for you by your organization (calls are refused): "
                   + ", ".join(hidden[:60]))
    return "\n".join(out)


def execution_check(organization_id: Optional[int], agent: str, tool: str,
                    args: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """(refusal or None, args with defaults filled). Uses the cache; warm it first."""
    entry = cached(organization_id).get(tool)
    if not entry:
        return None, args
    if entry.get("disabled"):
        return ({"success": False, "error": "tool_disabled_by_org",
                 "output": f"{tool} is disabled by your organization's tool catalog."}, args)
    if not _bound(entry, agent):
        return ({"success": False, "error": "tool_not_bound_to_agent",
                 "output": f"{tool} is not available to {agent or 'commander'} in this organization."},
                args)
    defaults = entry.get("defaults") or {}
    if defaults and isinstance(args, dict):
        args = {**defaults, **args}
    return None, args


def current_agent() -> str:
    try:
        from app.services.agent.custom_tools import current_specialist

        return current_specialist.get() or "commander"
    except Exception:
        return "commander"
