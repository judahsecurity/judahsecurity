"""Resume a specialist's transcript instead of starting the same task over.

A specialist that runs out of turns or time, or stops because the environment
could not run a tool, has usually mapped the input and tried a few payloads.
A retry of the same task used to start from a blank transcript and repeat
that work. ARTEX keeps a fixed transcript id per intent and resumes it with
"Continue." (github.com/BaaRai/ARTEX, agent/worker.go). Here:

* ``save`` keeps the tail of the transcript (no system prompt, at most
  ``MAX_CHARS``), keyed by the task, on the tools manager;
* ``take`` hands it to the next run of that task once, which shows it after
  its own system prompt and opening, followed by a note to continue.

The key is the specialist profile plus the task identity: the leased
hypothesis and coverage cell for task-graph work, or the hunt route
(target path and parameter) for hunt workers.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage

MAX_CHARS = 60_000
MAX_ENTRIES = 40
CONTINUE_NOTE = (
    "The messages above are your earlier attempt at this same task, which stopped "
    "before it finished ({reason}). Continue from where it stopped: do not repeat "
    "checks it already completed, and start with the next untested step."
)


def _chars(message: BaseMessage) -> int:
    content = message.content
    if isinstance(content, str):
        return len(content)
    return sum(len(str(part.get("text", ""))) if isinstance(part, dict) else len(str(part))
               for part in content or [])


def _store(tools_manager: Any) -> Optional[Dict[str, Dict[str, Any]]]:
    store = getattr(tools_manager, "_specialist_resume", None)
    if isinstance(store, dict):
        return store
    store = {}
    try:
        setattr(tools_manager, "_specialist_resume", store)
    except Exception:
        return None
    return store


def task_key(profile: str, *, directive: Any = None, route: str = "") -> str:
    """Stable identity of one task, or "" when there is none to resume by."""
    if route:
        return f"{profile}|route|{route}"
    if directive is not None:
        hyps = ",".join(sorted(str(h) for h in (getattr(directive, "hypothesis_ids", None) or [])))
        cell = str(getattr(directive, "coverage_cell_id", "") or "")
        if hyps or cell:
            return f"{profile}|task|{hyps}|{cell}"
    return ""


def save(tools_manager: Any, key: str, messages: List[BaseMessage], reason: str) -> bool:
    """Keep the transcript tail for ``key``. The tail starts at a human turn."""
    store = _store(tools_manager)
    if store is None or not key:
        return False
    body = [m for m in messages if not isinstance(m, SystemMessage)]
    kept: List[BaseMessage] = []
    total = 0
    for message in reversed(body):
        size = _chars(message)
        if kept and total + size > MAX_CHARS:
            break
        kept.append(message)
        total += size
    kept.reverse()
    while kept and not isinstance(kept[0], HumanMessage):
        kept.pop(0)
    if len(kept) < 2:
        return False
    store.pop(key, None)
    store[key] = {"messages": kept, "reason": reason[:200]}
    while len(store) > MAX_ENTRIES:
        store.pop(next(iter(store)))
    return True


def take(tools_manager: Any, key: str) -> Optional[Dict[str, Any]]:
    """The saved transcript for ``key``, removed so it is resumed once."""
    store = getattr(tools_manager, "_specialist_resume", None)
    if not key or not isinstance(store, dict):
        return None
    return store.pop(key, None)


def resumable(report: Any) -> str:
    """Why this run may be resumed, or "" when a restart is the right call."""
    if getattr(report, "stop_reason", "") == "exhausted" and getattr(report, "tool_calls", None):
        return "out of " + (str(getattr(report, "progress", "") or "budget")[:120])
    hint = str(getattr(report, "rewrite_hint", "") or "")
    if hint.startswith("environment:"):
        return hint[:160]
    return ""


__all__ = ["task_key", "save", "take", "resumable", "CONTINUE_NOTE"]
