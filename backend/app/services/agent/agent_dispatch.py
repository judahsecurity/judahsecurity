"""Pick the runner that serves an agent mode.

Both the REST and WebSocket query paths call ``X.invoke(question=..., ...)``
with the same keyword arguments. ``david`` mode is served by ``DavidRunner``;
every other mode is served by the single ``AgentOrchestrator``. ``DavidRunner``
accepts and ignores the kwargs it does not use, so callers pass one uniform
argument set regardless of mode.
"""

from __future__ import annotations

from typing import Any


async def get_runner_for_mode(mode: str) -> Any:
    if mode == "david":
        from app.services.agent.david.runner import get_david_runner

        return get_david_runner()
    from app.services.agent.orchestrator import get_agent_orchestrator

    return await get_agent_orchestrator(initialize=False)
