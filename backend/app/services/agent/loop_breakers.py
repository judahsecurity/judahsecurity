"""Loop breakers: stop the planner repeating work that has stopped telling it anything.

Two patterns are detected in the execution trace (planner-chosen steps only;
the deterministic tester-loop steps are coverage work and are left alone):

* **Polling** — the last ``POLL_RUN`` tool steps are the same status tool
  (background executions, recon workers, progress) and each returned the same
  answer. Waiting longer by asking again is not progress.
* **Identical-response sweep** — the last ``SWEEP_RUN`` tool steps are the same
  tool with all-different arguments, all succeeded, and all got the same
  response once numbers, IDs and the arguments' own echoed values are blanked.
  The input is being ignored, so more values will not change the answer.

On a trip the planner is told what is looping and a decision to call that same
tool again is refused for that step. On the ``AGENT_LOOP_HANDOFF_TRIPS``-th
distinct trip of a run the operator is asked how to proceed, or, in an
unattended run, the run stops with the reason. Trips then reset, so one answer
is not followed by another hand-off for the same loop.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.core.config import settings

POLL_RUN = 4
SWEEP_RUN = 6

POLL_TOOLS = frozenset({
    "get_tool_execution",
    "wait_tool_execution",
    "list_tool_executions",
    "list_recon_workers",
    "wait_recon_workers",
    "scoped_assessment_status",
    "get_methodology_progress",
    "list_captured_requests",
    "list_proof_captures",
})

_VOLATILE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"  # uuids
    r"|\b[0-9a-f]{16,}\b"                                            # hex ids / hashes
    r"|\d+(?:\.\d+)?",                                               # numbers, times, sizes
    re.I,
)


@dataclass(frozen=True)
class Trip:
    kind: str        # "poll" | "sweep"
    tool: str
    count: int
    signature: str   # identifies this loop instance (tool + its last step)

    def describe(self) -> str:
        if self.kind == "poll":
            return (f"{self.tool} was called {self.count} times in a row with the same answer; "
                    "polling again will not change it")
        return (f"{self.tool} got the same response for {self.count} different inputs in a row; "
                "the input is being ignored, so more values will not change the answer")


def _arg_values(args: Any) -> List[str]:
    values: List[str] = []
    if isinstance(args, dict):
        for value in args.values():
            values.extend(_arg_values(value))
    elif isinstance(args, (list, tuple)):
        for value in args:
            values.extend(_arg_values(value))
    elif isinstance(args, str) and len(args.strip()) >= 3:
        values.append(args.strip())
    return values


def output_fingerprint(output: Any, args: Any = None) -> str:
    text = output if isinstance(output, str) else json.dumps(output, default=str, sort_keys=True)
    text = text.split("\n\n[parallel lookup]", 1)[0]
    for value in sorted(_arg_values(args), key=len, reverse=True):
        text = text.replace(value, "<arg>")
    text = _VOLATILE.sub("#", text.lower())
    text = " ".join(text.split())
    return hashlib.sha256(text.encode()).hexdigest()


def _args_fingerprint(args: Any) -> str:
    return hashlib.sha256(json.dumps(args or {}, default=str, sort_keys=True).encode()).hexdigest()


def _planner_steps(trace: List[Any]) -> List[dict]:
    return [s for s in trace or []
            if isinstance(s, dict) and s.get("tool_name") and s.get("decision_source") != "forced"]


def detect(trace: List[Any]) -> Optional[Trip]:
    steps = _planner_steps(trace)
    if not steps:
        return None
    last = steps[-1]
    tool = last["tool_name"]
    signature = f"{tool}@{last.get('iteration', len(steps))}"

    if tool in POLL_TOOLS and len(steps) >= POLL_RUN:
        run = steps[-POLL_RUN:]
        if all(s["tool_name"] == tool for s in run) and len({
            output_fingerprint(s.get("tool_output") or s.get("error_message"))
            for s in run
        }) == 1:
            return Trip("poll", tool, POLL_RUN, signature)

    if tool not in POLL_TOOLS and len(steps) >= SWEEP_RUN:
        run = steps[-SWEEP_RUN:]
        if (all(s["tool_name"] == tool and s.get("success") for s in run)
                and len({_args_fingerprint(s.get("tool_args")) for s in run}) == SWEEP_RUN
                and len({output_fingerprint(s.get("tool_output"), s.get("tool_args"))
                         for s in run}) == 1):
            return Trip("sweep", tool, SWEEP_RUN, signature)
    return None


def handoff_trips() -> int:
    try:
        return max(1, int(getattr(settings, "AGENT_LOOP_HANDOFF_TRIPS", 3)))
    except (TypeError, ValueError):
        return 3


def record_trip(memory: Optional[Dict[str, Any]], trip: Trip) -> tuple:
    """(updated memory, whether to hand off now). A loop already seen is not re-counted."""
    memory = dict(memory or {})
    seen = list(memory.get("seen") or [])
    if trip.signature not in seen:
        memory["trips"] = int(memory.get("trips") or 0) + 1
        seen.append(trip.signature)
    memory["seen"] = seen[-20:]
    if int(memory.get("trips") or 0) >= handoff_trips():
        memory["trips"] = 0
        memory["handoffs"] = int(memory.get("handoffs") or 0) + 1
        return memory, True
    return memory, False


def prompt_block(trip: Trip) -> str:
    return (f"LOOP BREAKER: {trip.describe()}. Do not call {trip.tool} again now. "
            "Change approach: test a different surface, input or technique, record what "
            "you learned, or complete if nothing productive remains.")


def blocked_note(trip: Trip) -> str:
    return f"Loop breaker: {trip.tool} was not run again ({trip.describe()})."


def handoff_question(trip: Trip) -> str:
    return (f"I'm stuck in a loop: {trip.describe()}. How should I proceed? For example, "
            "point me at a different surface or technique, give credentials or context I'm "
            "missing, or tell me to wrap up.")
