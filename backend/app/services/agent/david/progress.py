"""Live progress for a David run, in the chat UI's existing event shapes.

The agent page already renders ``thinking``, ``tool_start``, ``tool_complete``
and ``cost`` events from the WebSocket ``status_callback``. David emits the
same shapes, so a run shows its rounds, each worker starting and finishing,
proven goals and spend without any frontend change. Emitting never raises:
a broken socket must not stop a run.
"""

from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable, Dict, Optional

logger = logging.getLogger(__name__)

StatusCallback = Callable[[Dict[str, Any]], Awaitable[Any]]


class Progress:
    def __init__(self, callback: Optional[StatusCallback] = None) -> None:
        self._callback = callback

    async def emit(self, msg: Dict[str, Any]) -> None:
        if self._callback is None:
            return
        try:
            await self._callback(msg)
        except Exception:
            logger.debug("david: status callback failed", exc_info=True)

    async def round(self, round_no: int, *, open_goals: int, planned: int, proven: int) -> None:
        parts = [f"{open_goals} goal(s) open"]
        if proven:
            parts.append(f"{proven} proven this round")
        parts.append(f"{planned} new intent(s) planned")
        await self.emit({
            "type": "thinking",
            "iteration": round_no,
            "phase": "david",
            "thought": f"Round {round_no}: " + ", ".join(parts) + ".",
        })

    async def intent_started(self, *, intent_id: str, specialist: str, summary: str) -> None:
        await self.emit({
            "type": "tool_start",
            "tool_name": f"david:{specialist}",
            "tool_args": {"intent": summary[:300], "intent_id": intent_id},
        })

    async def intent_finished(self, *, specialist: str, state: str, summary: str,
                              findings: int) -> None:
        note = f"{state}"
        if findings:
            note += f", {findings} finding(s)"
        await self.emit({
            "type": "tool_complete",
            "tool_name": f"david:{specialist}",
            "success": state == "done",
            "output_summary": (f"[{note}] " + (summary or ""))[:500],
        })

    async def mapped(self, *, tool: str, success: bool, summary: str) -> None:
        await self.emit({
            "type": "tool_complete",
            "tool_name": f"david:map:{tool}",
            "success": success,
            "output_summary": summary[:500],
        })

    async def cost(self, *, cost_usd: float, limit_usd: Optional[float], capped: bool) -> None:
        msg: Dict[str, Any] = {"type": "cost", "cost_usd": round(cost_usd, 6), "capped": capped}
        if limit_usd is not None:
            msg["limit_usd"] = limit_usd
        await self.emit(msg)
