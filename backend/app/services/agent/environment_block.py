"""Environmental failures: learn once per engagement, then stop paying for them.

A missing scanner binary, an unreachable probe runner or a browser service
that is not running fails the same way on every call, whatever the arguments.
The loop guard only stops identical calls, so specialists kept spending turns
on them with new arguments, and each new specialist rediscovered the failure.

ARTEX stops a worker at the first environmental failure and asks the operator
for one exact fix (github.com/BaaRai/ARTEX, agent/worker.go). Here:

* ``classify`` recognises an environmental failure from a tool's error text
  and says what the operator has to fix;
* ``block`` records the tool for the whole engagement (on the tools manager),
  so later calls are refused before execution and new specialists do not see
  the tool at all;
* a specialist whose whole turn failed for environmental reasons stops as
  ``blocked`` with the operator fix as its rewrite hint (fireteam_service).

Target behaviour (connection refused by the target, timeouts, 4xx/5xx) is
never environmental: those are results.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

# (pattern, operator fix). {tool} is filled in.
_RULES: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r"is not installed on this worker|tool_unavailable|command not found|"
                r"executable file not found|No such file or directory: '[\w./-]+'$|"
                r"is not installed\. It is optional", re.I),
     "install {tool}'s binary on the scanner worker, or drop it from the specialist profiles"),
    (re.compile(r"playwright not installed|playwright_not_available", re.I),
     "install Playwright and Chromium where the backend runs"),
    (re.compile(r"probe runner unreachable|probe-runner unreachable|custom probe mode is off", re.I),
     "start the isolated probe runner (probe_sandbox) or set AGENT_CUSTOM_PROBE_MODE"),
    (re.compile(r"assessment proxy unreachable", re.I),
     "start the assessment proxy or unset AEGIS_ASSESSMENT_PROXY_URL"),
    (re.compile(r"(?:Browser automation|Deep crawl|Interceptor|ASTF) service not available", re.I),
     "start the service behind {tool} or remove it from this deployment"),
    (re.compile(r"ghidra sidecar unreachable", re.I),
     "start the Ghidra sidecar (docker-compose.ghidra.yml)"),
    (re.compile(r"No space left on device", re.I),
     "free disk space on the worker"),
)


def classify(tool: str, error: str) -> Optional[str]:
    """The operator fix when ``error`` is environmental, else None."""
    text = str(error or "")
    if not text:
        return None
    for pattern, fix in _RULES:
        if pattern.search(text):
            return fix.format(tool=tool or "the tool")
    return None


def blocked_tools(tools_manager: Any) -> Dict[str, str]:
    """tool -> operator fix, for this engagement."""
    table = getattr(tools_manager, "_environment_blocked", None)
    return table if isinstance(table, dict) else {}


def block(tools_manager: Any, tool: str, fix: str) -> bool:
    """Record ``tool`` as unusable in this engagement. True when new."""
    if tools_manager is None or not tool:
        return False
    table = getattr(tools_manager, "_environment_blocked", None)
    if not isinstance(table, dict):
        table = {}
        try:
            setattr(tools_manager, "_environment_blocked", table)
        except Exception:
            return False
    if tool in table:
        return False
    table[tool] = fix
    brain = getattr(tools_manager, "_engagement_brain", None)
    if isinstance(brain, dict):
        from app.services.agent.engagement_brain import count_gate_event

        count_gate_event(brain, "environment_blocked_tools", 1)
    return True


def startup_blocks(tools_manager: Any) -> Dict[str, str]:
    """Seed the table once from the MCP server's own missing-binary list."""
    if getattr(tools_manager, "_environment_seeded", False):
        return blocked_tools(tools_manager)
    try:
        setattr(tools_manager, "_environment_seeded", True)
        getter = getattr(tools_manager, "_get_mcp_server", None)
        mcp = getter() if callable(getter) else None
        missing: List[str] = list(mcp.unavailable_tools()) if mcp else []
    except Exception:
        missing = []
    for name in missing:
        block(tools_manager, str(name), f"install {name}'s binary on the scanner worker")
    return blocked_tools(tools_manager)


__all__ = ["classify", "block", "blocked_tools", "startup_blocks"]
