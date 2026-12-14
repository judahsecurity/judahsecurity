"""Runtime guard for the RSI Loop C contract (E58).

Prowl may learn *data* at runtime (facts, the exploration graph, lessons,
Dreamer hints: Loops A and B in docs/RSI_CONTRACT.md). It must never change
its own *instructions* at runtime: system prompts, skill packs, methodology
procedure packs, specialist rules and the agent's own code change only
through a reviewed commit.

With ``AGENT_RSI_GUARD`` on (default), ``ASMToolsManager.execute`` refuses a
call to a tool that can write files or reach an external tool server when
one of its string arguments names a protected surface (a path under the
agent package, a ``SKILL.md``, ``prompts.py``, the skill or procedure pack
directories). The refusal is ``error: rsi_guard`` and is logged; nothing is
written. Read-only tools are not checked.

This is defence in depth: no shipped agent tool writes those files today,
and the sandbox shell runs in an isolated runner. The guard keeps it that
way if a future tool or MCP server would make it possible.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

logger = logging.getLogger(__name__)

AGENT_DIR = Path(__file__).resolve().parent
PROTECTED_DIRS = (
    AGENT_DIR,
    AGENT_DIR / "skill_packs",
    AGENT_DIR / "methodology_procedures",
)
PROTECTED_MARKERS = (
    "skill_packs/", "methodology_procedures/", "skill.md", "app/services/agent/",
    "prompts.py", "specialist_skills.py", "aegis-vanguard/skills", ".claude/skills",
    "claude.md",
)
# Tools that can write to a filesystem or relay arbitrary calls to one.
# ``custom_tool_call`` relays arguments to an admin-registered custom tool
# (HTTP or command), so it is checked like the MCP relays. ``workspace_write_file``
# is not listed: it can only write under the session workspace's artifacts/.
WRITE_CAPABLE_TOOLS = frozenset({
    "mcp_call", "mcp_registry_call", "run_custom_probe", "run_poc_python", "sandbox_shell",
    "shell_send",
    "execute_mcp_tool", "custom_tool_call",
})


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_RSI_GUARD", True))


def _strings(value: Any, depth: int = 0) -> Iterable[str]:
    if depth > 4:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value[:50]:
            yield from _strings(item, depth + 1)


def is_protected_path(text: str) -> bool:
    lowered = str(text or "").lower().replace("\\", "/")
    if any(marker in lowered for marker in PROTECTED_MARKERS):
        return True
    candidate = str(text or "").strip()
    if candidate.startswith("/") and len(candidate) < 4096:
        try:
            resolved = Path(candidate).resolve()
        except (OSError, RuntimeError, ValueError):
            return False
        return any(resolved == d or d in resolved.parents for d in PROTECTED_DIRS)
    return False


def refusal_for(tool_name: str, tool_args: Any) -> Optional[Dict[str, Any]]:
    if not enabled() or tool_name not in WRITE_CAPABLE_TOOLS:
        return None
    for text in _strings(tool_args):
        if is_protected_path(text):
            logger.warning("rsi_guard refused %s: argument names a protected surface", tool_name)
            return {
                "success": False,
                "error": "rsi_guard",
                "output": ("Refused: this call names the agent's own prompts, skills, procedure "
                           "packs or code. Those change only through a reviewed commit "
                           "(docs/RSI_CONTRACT.md), never at runtime. Record what you learned "
                           "with record_fact or save_note instead."),
            }
    return None


__all__ = ["is_protected_path", "refusal_for", "WRITE_CAPABLE_TOOLS"]
