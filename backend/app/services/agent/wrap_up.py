"""Wrap-up round: the end of a run's budget is reserved for writing results back.

Without it a run simply stops at its iteration, spend or time cap, and a lead
the planner was about to record is lost. With the ``wrap_up`` planner flag the
last ``AGENT_WRAP_UP_ITERATIONS`` iterations, the last
``AGENT_WRAP_UP_SPEND_FRACTION`` of the spend cap, or the last
``AGENT_WRAP_UP_SECONDS`` of the turn's time budget become a wrap-up round:
only tools that record or read back results may run, deterministic forced steps
stand aside, and the planner may finish even while coverage gates would still
want more testing.
"""

from __future__ import annotations

from typing import Any, Optional

from app.core.config import settings

# Tools that record results, or read back what a run already has.
WRAP_UP_TOOLS = frozenset({
    "submit_finding_candidate",
    "create_finding",
    "record_verify_verdict",
    "assess_finding_risk",
    "record_surface_coverage",
    "queue_finding_followups",
    "save_note",
    "store_memory",
    "wait_tool_execution",
    "get_tool_execution",
    "read_evidence",
    "search_evidence",
})


def _setting(name: str, default: float) -> float:
    try:
        return float(getattr(settings, name, default))
    except (TypeError, ValueError):
        return default


def wrap_up_reason(*, iteration: int, max_iterations: int, spent_usd: float,
                   limit_usd: float, seconds_left: Optional[float]) -> Optional[str]:
    """Why this step is in the wrap-up round, or None."""
    reserve = int(_setting("AGENT_WRAP_UP_ITERATIONS", 3))
    # Short runs (fewer than three reserves' worth of iterations) keep testing.
    if reserve > 0 and max_iterations > 3 * reserve and max_iterations - iteration < reserve:
        left = max(0, max_iterations - iteration)
        return f"{left} iteration(s) left of {max_iterations}"
    fraction = _setting("AGENT_WRAP_UP_SPEND_FRACTION", 0.1)
    if limit_usd and limit_usd > 0 and 0 < fraction < 1 and spent_usd >= limit_usd * (1 - fraction):
        return f"${spent_usd:.2f} spent of the ${limit_usd:.2f} cap"
    reserve_seconds = _setting("AGENT_WRAP_UP_SECONDS", 120)
    if seconds_left is not None and reserve_seconds > 0 and seconds_left <= reserve_seconds:
        return f"{int(max(0, seconds_left))}s left in this turn"
    return None


def prompt_block(reason: str) -> str:
    return (
        f"WRAP-UP ROUND ({reason}). Testing is over for this run. Only these tools "
        f"can run now: {', '.join(sorted(WRAP_UP_TOOLS))}. Record every finding or "
        "candidate you have evidence for that is not recorded yet, record coverage for "
        "surfaces you tested, save a note on promising leads you could not finish, then "
        "complete. Do not start new tests."
    )


def blocked_tool_note(tool_name: Any, reason: str) -> str:
    return (f"Wrap-up round ({reason}): {tool_name} was not run. Only result-recording "
            "tools may run now; record what you have, then complete.")
