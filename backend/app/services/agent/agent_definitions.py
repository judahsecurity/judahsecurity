"""Agent definitions (phase f5: P33, E21).

One table per org (``agent_definitions``) describes every agent the commander
can use:

* built-in roles: ``commander`` and each default specialist. A row exists only
  once an admin changes something. Prompt changes are ``append`` or
  ``replace`` of the role prompt (the same rules as ``prompt_overrides``).
* custom specialists: created by an admin, with a full role prompt. They
  default to read-only recon tools (``CUSTOM_DEFAULT_TOOLS``).

What a definition can change, and what it can never change:

* the role prompt, the description the commander reads, the tool list (a
  subset of the catalog), runtime limits (turns, a soft run-time limit, web
  search, interactive shells), a bound LLM profile, the wrap-up prompt and
  wrap-up turns, and the enabled flag;
* never the code-owned parts: the F3 untrusted-data rule is appended to every
  system prompt after any override, the wrap-up write-back tool allowlist
  and result contract stay in code, and every tool call still goes through
  the tools manager's gates (scope, approvals, never-auto tools, interception
  rules, tool guard). A definition can only choose which tools are *offered*.

Resolution is cache-only on the hot path (``resolve``), so the fireteam can
call it from the event loop; ``warm`` (blocking, run in a thread) refreshes the
cache at dispatch and before each specialist run.
"""

from __future__ import annotations

import dataclasses
import difflib
import json
import re
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

COMMANDER = "commander"
# Roles the platform calls by name (verification, judging, risk). They may be
# edited but never disabled.
PROTECTED_KEYS = frozenset({"finding_judge", "independent_verifier", "risk_assessor"})
KEY_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
BUILTIN_PROMPT_MODES = ("default", "append", "replace")
MAX_DISPLAY = 120
MAX_DESCRIPTION = 1000
MAX_WRAPUP_PROMPT = 4000
MAX_TOOLS = 80
TURNS_RANGE = (1, 40)
RUN_SECONDS_RANGE = (30, 3600)
WRAPUP_TURNS_RANGE = (1, 5)
MAX_CUSTOM_AGENTS = 50
# Read-only recon: platform inventory, memory and recorded evidence only. No
# target traffic, no shell, no MCP.
CUSTOM_DEFAULT_TOOLS = (
    "query_assets",
    "query_ports",
    "query_technologies",
    "query_vulnerabilities",
    "get_asset_details",
    "analyze_attack_surface",
    "search_memory",
    "search_knowledge_base",
    "get_notes",
    "search_evidence",
    "read_evidence",
)
WEB_SEARCH_TOOLS = ("web_search",)
_CACHE_TTL = 15.0
_FIELDS = ("display_name", "description", "prompt_mode", "prompt_text", "allowed_tools",
           "max_turns", "run_seconds", "web_search", "interactive_shell", "llm_profile_id",
           "wrapup_prompt", "wrapup_turns", "enabled")
_COMMANDER_FIELDS = {"display_name", "description", "prompt_mode", "prompt_text",
                     "wrapup_prompt", "wrapup_turns", "enabled"}

_cache: Dict[int, Tuple[float, Dict[str, Dict[str, Any]]]] = {}
_lock = threading.Lock()


class DefinitionError(ValueError):
    pass


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_DEFINITIONS_ENABLED", True))


# ---------------------------------------------------------------------------
# Built-in roles
# ---------------------------------------------------------------------------


def builtin_keys() -> List[str]:
    from app.services.agent.fireteam_service import DEFAULT_SPECIALISTS

    return [COMMANDER] + [p.name for p in DEFAULT_SPECIALISTS]


def builtin_profile(key: str) -> Any:
    from app.services.agent.fireteam_service import _SPECIALISTS_BY_NAME

    return _SPECIALISTS_BY_NAME.get(key)


def builtin_defaults(key: str) -> Dict[str, Any]:
    """The built-in role's values, as a definition would show them."""
    from app.services.agent.fireteam_service import _WRAPUP_HEAD, _WRAPUP_TURNS
    from app.services.agent.settlement import SETTLEMENT_INSTRUCTIONS

    if key == COMMANDER:
        return {"key": COMMANDER, "kind": "builtin", "display_name": "Commander (main agent)",
                "description": "Plans the run and dispatches specialists.",
                "allowed_tools": None, "max_turns": None, "run_seconds": None,
                "web_search": None, "interactive_shell": None, "llm_profile_id": None,
                "wrapup_prompt": SETTLEMENT_INSTRUCTIONS, "wrapup_turns": 1}
    profile = builtin_profile(key)
    if profile is None:
        raise DefinitionError(f"unknown built-in role: {key[:64]}")
    return {"key": key, "kind": "builtin", "display_name": f"{profile.epithet} ({profile.name})",
            "description": profile.role, "allowed_tools": list(profile.allowed_tools),
            "max_turns": profile.max_iterations, "run_seconds": None, "web_search": None,
            "interactive_shell": None, "llm_profile_id": None,
            "wrapup_prompt": _WRAPUP_HEAD, "wrapup_turns": _WRAPUP_TURNS}


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _int_or_none(value: Any, name: str, bounds: Tuple[int, int]) -> Optional[int]:
    if value in (None, ""):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise DefinitionError(f"{name} must be an integer") from None
    low, high = bounds
    if not low <= number <= high:
        raise DefinitionError(f"{name} must be between {low} and {high}")
    return number


def _bool_or_none(value: Any, name: str) -> Optional[bool]:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    raise DefinitionError(f"{name} must be true, false or null")


def _text(value: Any, name: str, cap: int) -> str:
    text = str(value or "")
    if len(text) > cap:
        raise DefinitionError(f"{name} is longer than {cap} characters")
    if "\x00" in text:
        raise DefinitionError(f"{name} contains a NUL byte")
    return text


def _no_code_owned_text(text: str, name: str) -> None:
    """An override must not carry the code-owned untrusted-data rule itself."""
    from app.services.agent.content_shield import UNTRUSTED_DATA_RULE

    head = UNTRUSTED_DATA_RULE.strip().splitlines()[0].strip() if UNTRUSTED_DATA_RULE else ""
    if head and head in text:
        raise DefinitionError(f"{name} may not contain the platform's untrusted-data rule; "
                              "it is always appended by code")


def validate_key(key: Any) -> str:
    key = str(key or "").strip().lower()
    if not KEY_RE.match(key):
        raise DefinitionError("key must be 2-48 characters: a lowercase letter, then letters, digits or _")
    return key


def validate_tools(tools: Any) -> Optional[List[str]]:
    if tools is None:
        return None
    if not isinstance(tools, list):
        raise DefinitionError("allowed_tools must be a list of tool names or null")
    from app.services.agent.tool_overrides import catalog_tool_names

    known = catalog_tool_names()
    clean: List[str] = []
    for item in tools:
        name = str(item or "").strip()
        if name not in known:
            raise DefinitionError(f"unknown tool: {name[:80]}")
        if name not in clean:
            clean.append(name)
    if len(clean) > MAX_TOOLS:
        raise DefinitionError(f"at most {MAX_TOOLS} tools")
    return clean


def validate(key: str, kind: str, data: Dict[str, Any]) -> Dict[str, Any]:
    """Clean definition fields for ``key`` (``kind`` builtin or custom)."""
    from app.services.agent.prompt_overrides import MAX_PROMPT_CHARS

    out: Dict[str, Any] = {}
    out["display_name"] = _text(data.get("display_name"), "display_name", MAX_DISPLAY).strip()
    out["description"] = _text(data.get("description"), "description", MAX_DESCRIPTION).strip()
    mode = str(data.get("prompt_mode") or ("full" if kind == "custom" else "default")).lower()
    text = _text(data.get("prompt_text"), "prompt_text", MAX_PROMPT_CHARS)
    if kind == "custom":
        if mode != "full":
            raise DefinitionError("a custom agent's prompt_mode is full")
        if not text.strip():
            raise DefinitionError("a custom agent needs a system prompt")
        if not out["description"]:
            raise DefinitionError("a custom agent needs a description (the commander picks agents by it)")
    else:
        if mode not in BUILTIN_PROMPT_MODES:
            raise DefinitionError("prompt_mode must be default, append or replace")
        if mode != "default" and not text.strip():
            raise DefinitionError("prompt text is required for append or replace")
        if mode == "default":
            text = ""
    _no_code_owned_text(text, "prompt_text")
    out["prompt_mode"], out["prompt_text"] = mode, text
    out["allowed_tools"] = validate_tools(data.get("allowed_tools"))
    if kind == "custom" and out["allowed_tools"] is None:
        out["allowed_tools"] = list(CUSTOM_DEFAULT_TOOLS)
    if kind == "custom" and not out["allowed_tools"]:
        raise DefinitionError("a custom agent needs at least one tool")
    out["max_turns"] = _int_or_none(data.get("max_turns"), "max_turns", TURNS_RANGE)
    out["run_seconds"] = _int_or_none(data.get("run_seconds"), "run_seconds", RUN_SECONDS_RANGE)
    out["web_search"] = _bool_or_none(data.get("web_search"), "web_search")
    out["interactive_shell"] = _bool_or_none(data.get("interactive_shell"), "interactive_shell")
    profile_id = data.get("llm_profile_id")
    out["llm_profile_id"] = None if profile_id in (None, "", 0) else _int_or_none(
        profile_id, "llm_profile_id", (1, 2**31 - 1))
    wrapup = data.get("wrapup_prompt")
    out["wrapup_prompt"] = None if wrapup is None or not str(wrapup).strip() else _text(
        wrapup, "wrapup_prompt", MAX_WRAPUP_PROMPT)
    if out["wrapup_prompt"]:
        _no_code_owned_text(out["wrapup_prompt"], "wrapup_prompt")
    out["wrapup_turns"] = _int_or_none(data.get("wrapup_turns"), "wrapup_turns", WRAPUP_TURNS_RANGE)
    out["enabled"] = bool(data.get("enabled", True))
    if key in PROTECTED_KEYS and not out["enabled"]:
        raise DefinitionError(f"{key} is used by the platform and cannot be disabled")
    if key == COMMANDER:
        if not out["enabled"]:
            raise DefinitionError("the commander cannot be disabled")
        for name in _FIELDS:
            if name not in _COMMANDER_FIELDS and out.get(name) is not None:
                raise DefinitionError(f"{name} does not apply to the commander (set run limits per run)")
    return out


def validate_llm_profile(db: Any, organization_id: int, profile_id: Optional[int]) -> None:
    if profile_id is None:
        return
    from app.models.llm_profile import LLMProfile

    row = db.query(LLMProfile.id).filter(LLMProfile.id == profile_id,
                                         LLMProfile.organization_id == organization_id).first()
    if row is None:
        raise DefinitionError("llm_profile_id is not an LLM profile of this organization")


# ---------------------------------------------------------------------------
# Rows, snapshots, versions
# ---------------------------------------------------------------------------


def row_dict(row: Any) -> Dict[str, Any]:
    return {
        "id": row.id, "key": row.key, "kind": row.kind,
        **{name: getattr(row, name) for name in _FIELDS},
        "version": row.version, "updated_by": row.updated_by or "",
        "updated_at": row.updated_at.isoformat() + "Z" if row.updated_at else None,
    }


def snapshot(row: Any, skills: Optional[List[str]] = None,
             mcp_servers: Optional[List[str]] = None) -> Dict[str, Any]:
    snap = {name: getattr(row, name) for name in _FIELDS}
    snap["kind"] = row.kind
    if skills is not None:
        snap["skills"] = list(skills)
    if mcp_servers is not None:
        snap["mcp_servers"] = list(mcp_servers)
    return json.loads(json.dumps(snap, default=str))


def add_version(db: Any, row: Any, user_label: str, note: str = "",
                skills: Optional[List[str]] = None, mcp_servers: Optional[List[str]] = None) -> Any:
    from app.models.agent_definition import AgentDefinitionVersion

    version = AgentDefinitionVersion(
        organization_id=row.organization_id, definition_id=row.id, key=row.key,
        version=int(row.version or 1), snapshot=snapshot(row, skills, mcp_servers),
        note=(note or "")[:200], created_by=(user_label or "")[:255])
    db.add(version)
    return version


def render_snapshot(snap: Dict[str, Any]) -> List[str]:
    """Stable text form of a snapshot, for diffs."""
    lines: List[str] = []
    for name in _FIELDS + ("skills", "mcp_servers"):
        if name in ("prompt_text", "wrapup_prompt") or name not in snap:
            continue
        lines.append(f"{name}: {json.dumps(snap.get(name), sort_keys=True)}")
    for name in ("prompt_text", "wrapup_prompt"):
        lines.append(f"--- {name} ---")
        lines.extend(str(snap.get(name) or "").splitlines())
    return lines


def diff(old: Dict[str, Any], new: Dict[str, Any], old_label: str, new_label: str) -> str:
    return "\n".join(difflib.unified_diff(render_snapshot(old), render_snapshot(new),
                                          fromfile=old_label, tofile=new_label, lineterm=""))


def restorable(snap: Dict[str, Any]) -> Dict[str, Any]:
    return {name: snap.get(name) for name in _FIELDS if name in snap}


# ---------------------------------------------------------------------------
# Skill and MCP visibility (reuses the existing per-specialist lists)
# ---------------------------------------------------------------------------


def skills_for(db: Any, organization_id: int, key: str) -> List[str]:
    from app.models.agent_skill_library import AgentOrgSkill

    rows = db.query(AgentOrgSkill).filter(AgentOrgSkill.organization_id == organization_id).all()
    return sorted(r.name for r in rows if key in [str(v).lower() for v in (r.visibility or [])])


def mcp_servers_for(db: Any, organization_id: int, key: str) -> List[str]:
    from app.models.mcp_server_registry import McpServerRegistration

    rows = db.query(McpServerRegistration).filter(
        McpServerRegistration.organization_id == organization_id).all()
    return sorted(r.name for r in rows if key in [str(v).lower() for v in (r.allowed_specialists or [])])


def set_skills(db: Any, organization_id: int, key: str, names: Iterable[str]) -> List[str]:
    """Make ``key`` appear in exactly the named skills' visibility lists."""
    from app.models.agent_skill_library import AgentOrgSkill

    wanted = {str(n) for n in names}
    rows = db.query(AgentOrgSkill).filter(AgentOrgSkill.organization_id == organization_id).all()
    unknown = wanted - {r.name for r in rows}
    if unknown:
        raise DefinitionError(f"unknown skill: {sorted(unknown)[0][:80]}")
    for row in rows:
        current = [str(v) for v in (row.visibility or [])]
        has = key in [v.lower() for v in current]
        if row.name in wanted and not has:
            row.visibility = current + [key]
        elif row.name not in wanted and has:
            row.visibility = [v for v in current if v.lower() != key]
    try:
        from app.services.agent.org_skills import invalidate

        invalidate(organization_id)
    except Exception:
        pass
    return sorted(wanted)


def set_mcp_servers(db: Any, organization_id: int, key: str, names: Iterable[str]) -> List[str]:
    from app.models.mcp_server_registry import McpServerRegistration

    wanted = {str(n) for n in names}
    rows = db.query(McpServerRegistration).filter(
        McpServerRegistration.organization_id == organization_id).all()
    unknown = wanted - {r.name for r in rows}
    if unknown:
        raise DefinitionError(f"unknown MCP server: {sorted(unknown)[0][:80]}")
    for row in rows:
        current = [str(v) for v in (row.allowed_specialists or [])]
        has = key in [v.lower() for v in current]
        if row.name in wanted and not has:
            row.allowed_specialists = current + [key]
        elif row.name not in wanted and has:
            row.allowed_specialists = [v for v in current if v.lower() != key]
    return sorted(wanted)


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------


def _load_rows(db: Any, organization_id: int) -> Dict[str, Dict[str, Any]]:
    from app.models.agent_definition import AgentDefinition

    rows = db.query(AgentDefinition).filter(AgentDefinition.organization_id == organization_id).all()
    return {r.key: row_dict(r) for r in rows}


def store(organization_id: int, defs: Dict[str, Dict[str, Any]]) -> None:
    with _lock:
        _cache[int(organization_id)] = (time.monotonic(), defs)


def refresh(db: Any, organization_id: int) -> Dict[str, Dict[str, Any]]:
    """Reload from ``db`` (after a save) so this process sees the change at once."""
    defs = _load_rows(db, int(organization_id))
    store(organization_id, defs)
    try:
        from app.services.agent.prompt_overrides import invalidate

        invalidate(organization_id)
    except Exception:
        pass
    return defs


def warm(organization_id: Optional[int]) -> Dict[str, Dict[str, Any]]:
    """The org's definitions, loading them when the cache is stale. Blocking."""
    if not organization_id or not enabled():
        return {}
    now = time.monotonic()
    with _lock:
        hit = _cache.get(int(organization_id))
        if hit and now - hit[0] < _CACHE_TTL:
            return hit[1]
    try:
        from app.db.database import SessionLocal

        with SessionLocal() as db:
            defs = _load_rows(db, int(organization_id))
    except Exception:
        # Back off for one TTL instead of retrying the database on every call.
        defs = hit[1] if hit else {}
    store(organization_id, defs)
    return defs


def cached(organization_id: Optional[int]) -> Dict[str, Dict[str, Any]]:
    """Last loaded definitions, without touching the database (event-loop safe)."""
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
# Resolution (fireteam)
# ---------------------------------------------------------------------------


def _apply(profile: Any, definition: Dict[str, Any]) -> Any:
    changes: Dict[str, Any] = {}
    if definition.get("allowed_tools") is not None:
        changes["allowed_tools"] = list(definition["allowed_tools"])
    if definition.get("max_turns"):
        changes["max_iterations"] = int(definition["max_turns"])
    changes.update(
        run_seconds=int(definition.get("run_seconds") or 0),
        web_search=definition.get("web_search"),
        interactive_shell=definition.get("interactive_shell"),
        llm_profile_id=definition.get("llm_profile_id"),
        wrapup_prompt=str(definition.get("wrapup_prompt") or ""),
        wrapup_turns=int(definition.get("wrapup_turns") or 0),
        description=str(definition.get("description") or ""),
    )
    return dataclasses.replace(profile, **changes)


def _custom_profile(definition: Dict[str, Any]) -> Any:
    from app.services.agent.confirmation_service import READONLY_TOOLS
    from app.services.agent.fireteam_service import SpecialistProfile

    tools = list(definition.get("allowed_tools") or CUSTOM_DEFAULT_TOOLS)
    read_only = all(t in READONLY_TOOLS or t in CUSTOM_DEFAULT_TOOLS for t in tools)
    profile = SpecialistProfile(
        name=definition["key"],
        role=str(definition.get("description") or definition.get("display_name") or definition["key"]),
        allowed_tools=tools,
        max_iterations=int(definition.get("max_turns") or 6),
        system_prompt_suffix=str(definition.get("prompt_text") or ""),
        epithet=str(definition.get("display_name") or definition["key"]),
        llm_task="recon" if read_only else "offensive",
        custom=True,
    )
    return _apply(profile, {**definition, "allowed_tools": tools})


def resolve(key: str, base: Any, organization_id: Optional[int]) -> Any:
    """The profile the fireteam runs for ``key`` (None: unknown or disabled)."""
    definition = cached(organization_id).get(str(key or ""))
    if not definition:
        return base
    if definition.get("kind") == "custom":
        return _custom_profile(definition) if definition.get("enabled") else None
    if base is None:
        return None
    if not definition.get("enabled") and key not in PROTECTED_KEYS:
        return None
    return _apply(base, definition)


def apply_runtime_tools(profile: Any, allowed_tools: List[str]) -> List[str]:
    """Web search and interactive shell switches, after the fireteam's own additions."""
    tools = list(allowed_tools)
    web = getattr(profile, "web_search", None)
    if web is True:
        tools.extend(t for t in WEB_SEARCH_TOOLS if t not in tools)
    elif web is False:
        tools = [t for t in tools if t not in WEB_SEARCH_TOOLS]
    shell = getattr(profile, "interactive_shell", None)
    from app.services.agent import sandbox_pty

    if shell is False:
        tools = [t for t in tools if t not in sandbox_pty.PTY_TOOLS]
    elif shell is True and "sandbox_shell" in tools and sandbox_pty.enabled():
        tools.extend(t for t in sandbox_pty.PTY_TOOLS if t not in tools)
    return tools


def commander_block(organization_id: Optional[int]) -> str:
    """Prompt text: the org's custom agents and disabled roles. Blocking (warms)."""
    defs = warm(organization_id)
    if not defs:
        return ""
    custom = [d for d in defs.values() if d.get("kind") == "custom" and d.get("enabled")]
    described = [d for d in defs.values() if d.get("kind") == "builtin" and d.get("enabled")
                 and d.get("key") != COMMANDER and str(d.get("description") or "").strip()]
    disabled = sorted(d["key"] for d in defs.values()
                      if d.get("kind") == "builtin" and not d.get("enabled"))
    lines: List[str] = []
    if custom:
        lines.append("### Organization agents (dispatch by key with fireteam_dispatch(specialists=[key]))")
        for d in sorted(custom, key=lambda x: x["key"])[:30]:
            lines.append(f"- {d['key']} ({d.get('display_name') or d['key']}): "
                         f"{' '.join(str(d.get('description') or '').split())[:300]}")
    if described:
        lines.append("### Specialist notes from your organization")
        for d in sorted(described, key=lambda x: x["key"])[:30]:
            lines.append(f"- {d['key']}: {' '.join(str(d['description']).split())[:300]}")
    if disabled:
        lines.append("Specialists disabled by your organization (do not dispatch): " + ", ".join(disabled))
    return ("\n\n" + "\n".join(lines)) if lines else ""


def prompt_overrides(organization_id: Optional[int]) -> Dict[str, Dict[str, str]]:
    """Built-in role prompt overrides set through definitions (blocking)."""
    out: Dict[str, Dict[str, str]] = {}
    for key, d in warm(organization_id).items():
        if d.get("kind") == "builtin" and d.get("prompt_mode") in ("append", "replace") \
                and str(d.get("prompt_text") or "").strip():
            out[key] = {"mode": d["prompt_mode"], "text": d["prompt_text"],
                        "updated_by": d.get("updated_by") or "", "updated_at": d.get("updated_at") or ""}
    return out


def commander_wrapup(organization_id: Optional[int]) -> Tuple[Optional[str], int]:
    """(wrap-up instructions or None for the default, turns) for the commander settlement."""
    d = warm(organization_id).get(COMMANDER) or {}
    turns = int(d.get("wrapup_turns") or 1)
    return (str(d["wrapup_prompt"]) if d.get("wrapup_prompt") else None), max(1, min(5, turns))


def bound_llm_profile(organization_id: Optional[int], key: str) -> Optional[int]:
    d = cached(organization_id).get(str(key or "")) or {}
    value = d.get("llm_profile_id")
    return int(value) if value else None
