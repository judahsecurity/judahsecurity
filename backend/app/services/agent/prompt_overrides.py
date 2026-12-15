"""Per-role system prompt overrides (parity P33).

Overrides are stored in the org's ``agent`` settings module under
``custom_system_prompts``::

    {"commander": {"mode": "append", "text": "...", "updated_by": "...", "updated_at": "..."},
     "api_authz": {"mode": "replace", "text": "..."}}

A plain string value (older JSON overrides) means ``replace``.

* commander: ``replace`` swaps the static instruction block of the main agent
  prompt (role, rules, decision format, methodology); the per-step state, the
  tool docs and the code-owned proof/assessment guidance stay. ``append`` adds
  the text after the static block.
* specialist: ``replace`` swaps the specialist's role prompt
  (``system_prompt_suffix``); skill packs, proof guidance and authorization
  notes are still appended by code. ``append`` adds text after the role prompt.

Variables: ``{name}`` placeholders from ``VARIABLES`` are substituted in an
override; any other brace text is left untouched (no ``str.format``), so JSON
examples need no escaping. Bounded pilot prompts are never overridden.
"""

from __future__ import annotations

import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

MODES = ("replace", "append")
MAX_PROMPT_CHARS = 40_000
_CACHE_TTL = 15.0
VARIABLES = {
    "current_phase": "informational",
    "iteration": "3",
    "max_iterations": "100",
    "objective": "Assess https://app.example.com for authorization flaws",
    "target": "app.example.com",
    "specialist": "api_authz",
    "organization_id": "1",
}
_VAR = re.compile(r"\{([a-z_]{1,40})\}")

_cache: Dict[int, Tuple[float, Dict[str, Dict[str, str]]]] = {}
_lock = threading.Lock()


class PromptError(ValueError):
    pass


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_CUSTOM_PROMPTS_ENABLED", True))


def roles() -> List[Dict[str, str]]:
    from app.services.agent.fireteam_service import DEFAULT_SPECIALISTS

    out = [{"role": "commander", "label": "Commander (main agent)", "kind": "commander"}]
    for profile in DEFAULT_SPECIALISTS:
        out.append({"role": profile.name, "label": f"{profile.epithet} ({profile.name})",
                    "kind": "specialist"})
    return out


def _role_names() -> set:
    return {r["role"] for r in roles()}


def normalize(entry: Any) -> Optional[Dict[str, str]]:
    if isinstance(entry, str):
        return {"mode": "replace", "text": entry} if entry.strip() else None
    if isinstance(entry, dict) and str(entry.get("text") or "").strip():
        mode = str(entry.get("mode") or "replace").lower()
        return {
            "mode": mode if mode in MODES else "replace",
            "text": str(entry.get("text")),
            "updated_by": str(entry.get("updated_by") or ""),
            "updated_at": str(entry.get("updated_at") or ""),
        }
    return None


def validate(role: str, mode: str, text: str) -> Tuple[str, str, str]:
    role = str(role or "").strip()
    if role not in _role_names():
        raise PromptError(f"unknown role: {role[:64]}")
    mode = str(mode or "").lower()
    if mode not in MODES:
        raise PromptError("mode must be replace or append")
    text = str(text or "")
    if not text.strip():
        raise PromptError("prompt text is required (use reset to return to the default)")
    if len(text) > MAX_PROMPT_CHARS:
        raise PromptError(f"prompt is longer than {MAX_PROMPT_CHARS} characters")
    if "\x00" in text:
        raise PromptError("prompt contains a NUL byte")
    return role, mode, text


def substitute(text: str, variables: Dict[str, Any]) -> str:
    """Replace known ``{name}`` placeholders only."""
    def repl(match: "re.Match[str]") -> str:
        key = match.group(1)
        return str(variables[key]) if key in variables else match.group(0)

    return _VAR.sub(repl, text or "")


# ---------------------------------------------------------------------------
# Defaults and effective prompts
# ---------------------------------------------------------------------------


def default_prompt(role: str) -> str:
    if role == "commander":
        from app.services.agent.prompts import _REACT_STATIC

        return _REACT_STATIC
    from app.services.agent.fireteam_service import get_specialist

    profile = get_specialist(role)
    if profile is None:
        raise PromptError(f"unknown role: {role[:64]}")
    return (profile.system_prompt_suffix or "").strip() or (
        f"You are the {profile.epithet} specialist. Role: {profile.role}")


def apply(default_text: str, override: Optional[Dict[str, str]], variables: Dict[str, Any]) -> str:
    if not override:
        return default_text
    text = substitute(override["text"], variables)
    if override["mode"] == "append":
        return f"{default_text.rstrip()}\n\n## Organization instructions\n{text.strip()}"
    return text


def overrides_from_config(config: Dict[str, Any]) -> Dict[str, Dict[str, str]]:
    raw = (config or {}).get("custom_system_prompts") or {}
    out: Dict[str, Dict[str, str]] = {}
    if isinstance(raw, dict):
        for role, entry in raw.items():
            norm = normalize(entry)
            if norm:
                out[str(role)] = norm
    return out


def load_overrides(organization_id: Optional[int]) -> Dict[str, Dict[str, str]]:
    """The org's overrides (cached briefly). Blocking: call from a thread in async code."""
    if not organization_id or not enabled():
        return {}
    now = time.monotonic()
    with _lock:
        hit = _cache.get(int(organization_id))
        if hit and now - hit[0] < _CACHE_TTL:
            return hit[1]
    try:
        from app.db.database import SessionLocal
        from app.models.project_settings import ProjectSettings

        with SessionLocal() as db:
            config = ProjectSettings.get_config(db, int(organization_id), "agent")
        overrides = overrides_from_config(config)
    except Exception:
        overrides = {}
    try:
        # Agent definitions (f5): a built-in role's definition prompt wins over
        # the older settings-stored override for that role.
        from app.services.agent.agent_definitions import prompt_overrides as _definition_prompts

        overrides = {**overrides, **_definition_prompts(organization_id)}
    except Exception:
        pass
    with _lock:
        _cache[int(organization_id)] = (now, overrides)
    return overrides


def invalidate(organization_id: Optional[int] = None) -> None:
    with _lock:
        if organization_id is None:
            _cache.clear()
        else:
            _cache.pop(int(organization_id), None)


def override_for(organization_id: Optional[int], role: str) -> Optional[Dict[str, str]]:
    return load_overrides(organization_id).get(role)


def specialist_role_prompt(profile: Any, organization_id: Optional[int],
                           variables: Optional[Dict[str, Any]] = None) -> str:
    """The specialist's role prompt with any org override applied (blocking)."""
    base = (getattr(profile, "system_prompt_suffix", "") or "").strip()
    override = override_for(organization_id, getattr(profile, "name", ""))
    if not override:
        return base
    return apply(base, override, {"specialist": profile.name, **(variables or {})})


def preview(role: str, mode: str, text: str, variables: Optional[Dict[str, Any]] = None) -> str:
    """Render what the role would see, with sample (or given) variables."""
    values = {**VARIABLES, **{k: str(v) for k, v in (variables or {}).items() if k in VARIABLES}}
    values["specialist"] = role if role != "commander" else values.get("specialist", "")
    base = default_prompt(role)
    if role == "commander":
        try:
            base = base.format(**values)
        except (KeyError, IndexError, ValueError):
            pass
    if not str(text or "").strip():
        return base
    role, mode, text = validate(role, mode, text)
    return apply(base, {"mode": mode, "text": text}, values)


def commander_extras(organization_id: Optional[int]) -> Tuple[str, Optional[Dict[str, str]]]:
    """(extra tool-docs text, commander override) for the main agent. Blocking."""
    if not organization_id:
        return "", None
    parts: List[str] = []
    try:
        from app.services.agent import custom_tools

        docs = custom_tools.docs_for_prompt(custom_tools.tools_for(organization_id, ""))
        if docs:
            parts.append(docs)
    except Exception:
        pass
    try:
        # Skill index (E46, f3): names and one-line descriptions, capped.
        from app.services.agent.skill_index import skill_index_block

        index = skill_index_block(organization_id, "commander")
        if index:
            parts.append(index)
    except Exception:
        pass
    try:
        # Noise profile (g1, E54): per-scanner rate flags for the org's active
        # egress profile; empty for passthrough.
        from app.services.agent.noise_profile import block_for

        noise = block_for(organization_id)
        if noise:
            parts.append(noise)
    except Exception:
        pass
    try:
        # Org agent definitions (f5): custom agents the commander may dispatch
        # by key, description notes and disabled roles.
        from app.services.agent.agent_definitions import commander_block

        block = commander_block(organization_id).strip()
        if block:
            parts.append(block)
    except Exception:
        pass
    text = ("\n\n" + "\n\n".join(parts)) if parts else ""
    return text, override_for(organization_id, "commander")
