"""Planner flags: server defaults with an optional per-organization override.

The server's environment sets each flag for every organization. An org can
override any of them in its agent settings (``project_settings`` module
``agent``, key ``planner_flags``), which lets a change be trialled on one
organization without touching the others. An empty or missing override means
"use the server default".

Flags are resolved once when a run starts and kept in the run's state, so a run
never changes behaviour halfway through and the planner does not read the
database on every step. A state without resolved flags (for example a run
checkpointed before this existed) uses the server defaults.
"""

from __future__ import annotations

import logging
from typing import Any, Mapping

from app.core.config import settings

logger = logging.getLogger(__name__)

SETTINGS_KEY = "planner_flags"
STATE_KEY = "planner_flags"

# flag -> (server setting, allowed values; None means a boolean)
_FLAGS: dict[str, tuple[str, tuple | None]] = {
    "native_decision": ("AGENT_NATIVE_DECISION", None),
    "fold_output_analysis": ("AGENT_FOLD_OUTPUT_ANALYSIS", None),
    "tool_docs_mode": ("AGENT_TOOL_DOCS_MODE", ("full", "index")),
    "cache_situation": ("AGENT_CACHE_SITUATION", None),
    "parallel_tools": ("AGENT_PARALLEL_TOOLS", None),
    "wrap_up": ("AGENT_WRAP_UP", None),
    "loop_breakers": ("AGENT_LOOP_BREAKERS", None),
    "finding_fingerprints": ("AGENT_FINDING_FINGERPRINTS", None),
}


def _coerce(name: str, value: Any) -> Any:
    allowed = _FLAGS[name][1]
    if allowed is None:
        if isinstance(value, bool):
            return value
        raise ValueError(f"planner_flags.{name} must be true or false")
    text = str(value).strip().lower()
    if text not in allowed:
        raise ValueError(f"planner_flags.{name} must be one of {', '.join(allowed)}")
    return text


def validate_overrides(overrides: Any) -> dict:
    """Clean an org's override dict; raise ValueError on unknown keys or values.

    ``None`` for a flag removes the override, so the server default applies.
    """
    if overrides is None:
        return {}
    if not isinstance(overrides, Mapping):
        raise ValueError("planner_flags must be an object")
    unknown = sorted(set(overrides) - set(_FLAGS))
    if unknown:
        raise ValueError(f"Unknown planner flags: {', '.join(unknown)}")
    return {name: _coerce(name, value) for name, value in overrides.items() if value is not None}


def server_defaults() -> dict:
    flags = {}
    for name, (setting, allowed) in _FLAGS.items():
        value = getattr(settings, setting, None)
        try:
            flags[name] = _coerce(name, value)
        except ValueError:
            flags[name] = False if allowed is None else allowed[0]
    return flags


def resolve(overrides: Any) -> dict:
    """Server defaults with valid org overrides applied; bad overrides are ignored."""
    flags = server_defaults()
    if isinstance(overrides, Mapping):
        for name, value in overrides.items():
            if name not in _FLAGS or value is None:
                continue
            try:
                flags[name] = _coerce(name, value)
            except ValueError:
                logger.warning("Ignoring invalid planner flag override %s=%r", name, value)
    return flags


def load_for_org(organization_id: Any) -> dict:
    """Resolve the flags for an organization (blocking: reads its agent settings)."""
    if not organization_id:
        return server_defaults()
    try:
        from app.db.database import SessionLocal
        from app.models.project_settings import MODULE_AGENT, ProjectSettings

        with SessionLocal() as db:
            config = ProjectSettings.get_config(db, int(organization_id), MODULE_AGENT) or {}
    except Exception:
        logger.warning("Planner flags for org %s unavailable; using server defaults",
                       organization_id, exc_info=True)
        return server_defaults()
    return resolve(config.get(SETTINGS_KEY))


def from_state(state: Any) -> dict:
    """The flags a run started with, or the server defaults."""
    flags = (state or {}).get(STATE_KEY) if isinstance(state, Mapping) else None
    return resolve(flags) if isinstance(flags, Mapping) else server_defaults()
