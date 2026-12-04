"""The agent's tool surface may only change on purpose.

Removing or renaming a tool, or changing its arguments, silently takes a
capability away from the planner and the specialists. This test compares every
registered tool's name and arguments with a checked-in snapshot. When a change
is intended, regenerate the snapshot and review its diff:

    UPDATE_TOOL_SNAPSHOT=1 python -m pytest backend/tests/test_agent_tool_surface.py
"""

import inspect
import json
import os
from pathlib import Path

from app.services.agent.tools import ASMToolsManager

SNAPSHOT = Path(__file__).parent / "fixtures" / "agent_tool_surface.json"


def _parameter(param: inspect.Parameter) -> str:
    kinds = {inspect.Parameter.VAR_POSITIONAL: "*", inspect.Parameter.VAR_KEYWORD: "**"}
    required = param.default is inspect.Parameter.empty and param.kind not in kinds
    return kinds.get(param.kind, "") + param.name + ("" if required else "?")


def current_tool_surface() -> dict:
    tools = ASMToolsManager().tools
    return {
        name: [_parameter(p) for p in inspect.signature(tools[name]).parameters.values()]
        for name in sorted(tools)
    }


def test_tool_surface_matches_snapshot():
    surface = current_tool_surface()
    if os.environ.get("UPDATE_TOOL_SNAPSHOT"):
        SNAPSHOT.write_text(json.dumps(surface, indent=1, sort_keys=True) + "\n")
    expected = json.loads(SNAPSHOT.read_text())

    removed = sorted(set(expected) - set(surface))
    added = sorted(set(surface) - set(expected))
    changed = sorted(name for name in set(expected) & set(surface)
                     if expected[name] != surface[name])
    assert not (removed or added or changed), (
        f"Agent tool surface changed. removed={removed} added={added} "
        f"changed_arguments={changed}. If intended, regenerate the snapshot "
        "(see this module's docstring) and review the diff."
    )
