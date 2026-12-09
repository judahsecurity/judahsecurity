"""Stop the agent from retrying a call that keeps failing the same way.

A tool called with the same arguments that returns the same error three times
in a row is a deterministic failure: a fourth try cannot change the outcome,
it only burns turns and budget. Likewise a call that keeps returning the
identical result is not progress.

The guard is a pure function of the run's own history (the orchestrator's
``execution_trace`` or a specialist's tool calls), so it needs no extra state
and survives checkpoint/resume unchanged. A later success on the same call
clears its count: the failure was intermittent, not deterministic.

Idea borrowed from ARTEX's fail-loop and poll-loop guards
(github.com/BaaRai/ARTEX, agent/failloop.go, agent/antipoll.go); this is an
independent implementation.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional

from app.core.config import settings

# Three identical deterministic failures mean retrying cannot help.
DEFAULT_REPEAT_THRESHOLD = 3

# Calls that legitimately repeat with an unchanged answer (polling a background
# job, reading the run's own state). Never counted as a no-progress loop.
POLL_EXEMPT_TOOLS = frozenset({
    "get_tool_execution",
    "list_tool_executions",
    "read_evidence",
    "search_evidence",
    "get_engagement_brain",
    "sync_engagement_brain",
    "search_peer_traces",
    "describe_tools",
    "ask_user",
})


def loop_guard_enabled() -> bool:
    return bool(getattr(settings, "AGENT_LOOP_GUARD", True))


def repeat_threshold() -> int:
    try:
        value = int(getattr(settings, "AGENT_LOOP_GUARD_THRESHOLD", DEFAULT_REPEAT_THRESHOLD))
    except (TypeError, ValueError):
        value = DEFAULT_REPEAT_THRESHOLD
    return max(2, value)


def _digest(value: Any) -> str:
    try:
        raw = json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError):
        raw = str(value)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def call_signature(tool: str, args: Optional[Mapping[str, Any]]) -> str:
    """Stable identity for a tool call: tool name plus canonical arguments."""
    return f"{tool}:{_digest(dict(args or {}))}"


def _norm_result(text: Any, limit: int = 400) -> str:
    return " ".join(str(text or "").split())[:limit]


@dataclass(frozen=True)
class Attempt:
    """One past call, in the shape both loops can produce."""
    tool: str
    args: Mapping[str, Any]
    success: bool
    error: str = ""
    output: str = ""


@dataclass(frozen=True)
class LoopVerdict:
    kind: str  # "fail_loop" | "no_progress"
    tool: str
    count: int
    error: str = ""

    def message(self) -> str:
        if self.kind == "fail_loop":
            return (
                f"LOOP GUARD: {self.tool} has failed {self.count} times in a row with the "
                f"same arguments and the same error ({self.error[:200] or 'no detail'}). "
                "Retrying cannot change the outcome, so this call was not sent again. "
                "Do not retry it with cosmetic changes. Either take a materially different "
                "approach, record the blocker as a negative with evidence, or if the cause "
                "is environmental (network filtered, missing binary, key, TLS/proxy) ask the "
                "operator for the one exact step that unblocks it."
            )
        return (
            f"LOOP GUARD: {self.tool} returned the identical result {self.count} times in a "
            "row with the same arguments. Repeating it is not progress, so this call was not "
            "sent again. Use the result you already have and move on to a different check."
        )


def _attempt_from_trace_step(step: Mapping[str, Any]) -> Optional[Attempt]:
    tool = str(step.get("tool_name") or "")
    if not tool:
        return None
    return Attempt(
        tool=tool,
        args=step.get("tool_args") or {},
        success=bool(step.get("success")),
        error=str(step.get("error_message") or ""),
        output=str(step.get("tool_output") or ""),
    )


def attempts_from_trace(trace: Iterable[Any]) -> list[Attempt]:
    out: list[Attempt] = []
    for step in trace or []:
        # A refusal is not an attempt: counting it would reset the run it
        # belongs to and let the looping call through on the next try.
        if isinstance(step, Mapping) and not str(step.get("error_message") or "").startswith("loop_guard:"):
            attempt = _attempt_from_trace_step(step)
            if attempt is not None:
                out.append(attempt)
    return out


def check_before_call(
    tool: str,
    args: Optional[Mapping[str, Any]],
    history: Iterable[Attempt],
    *,
    threshold: Optional[int] = None,
) -> Optional[LoopVerdict]:
    """Return a verdict when ``tool(args)`` should not be sent again.

    Looks only at earlier attempts of the exact same call. Interleaved calls to
    other tools do not hide a loop, and the run of identical outcomes must be
    unbroken: one success (for failures) or one different answer resets it.
    """
    if not loop_guard_enabled() or not tool:
        return None
    limit = threshold or repeat_threshold()
    signature = call_signature(tool, args)
    same = [a for a in history if call_signature(a.tool, a.args) == signature]
    if len(same) < limit:
        return None
    tail = same[-limit:]

    # Deterministic failure: every recent attempt failed with the same error.
    if all(not a.success for a in tail):
        errors = {_norm_result(a.error or a.output) for a in tail}
        if len(errors) == 1:
            return LoopVerdict("fail_loop", tool, _run_length(same, failed=True), tail[-1].error or tail[-1].output)
        return None

    # No progress: identical successful answers to a non-polling call.
    if tool in POLL_EXEMPT_TOOLS:
        return None
    if all(a.success for a in tail):
        outputs = {_digest(_norm_result(a.output, 4000)) for a in tail}
        if len(outputs) == 1 and tail[-1].output:
            return LoopVerdict("no_progress", tool, _run_length(same, failed=False))
    return None


def _run_length(same: list[Attempt], *, failed: bool) -> int:
    count = 0
    last_key = None
    for attempt in reversed(same):
        if attempt.success == failed:
            break
        key = _norm_result(attempt.error or attempt.output) if failed else _digest(_norm_result(attempt.output, 4000))
        if last_key is not None and key != last_key:
            break
        last_key = key
        count += 1
    return count


__all__ = [
    "Attempt",
    "LoopVerdict",
    "POLL_EXEMPT_TOOLS",
    "attempts_from_trace",
    "call_signature",
    "check_before_call",
    "loop_guard_enabled",
    "repeat_threshold",
]
