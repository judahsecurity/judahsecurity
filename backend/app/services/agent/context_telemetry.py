"""Per-call context telemetry: how big each part of a model request is.

For every model call made through ``orchestrator._ledger_llm_call`` this
records character counts (never content) of the system prompt's static and
dynamic parts, user text, tool results and assistant turns, keyed by call
kind (planner, specialist, report, ...). The totals are kept per session and
saved in the run snapshot, so the outcome API shows where the context goes
and whether tool RAG or compaction actually shrank it.

It also recognises a provider's context-overflow error, so the next planning
turn compacts the trace instead of failing the same way again.

Idea from ARTEX's context telemetry (github.com/BaaRai/ARTEX,
llmrec/context_telemetry.go, sizes only, on by default); independent
implementation.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, Iterable, Optional

PARTS = ("system_static", "system_dynamic", "user", "tool_results", "assistant")
CHARS_PER_TOKEN = 3.5
_OVERFLOW_MARKERS = (
    "prompt is too long", "context_length_exceeded", "maximum context length",
    "context window", "too many tokens", "input is too long", "reduce the length",
    "exceeds the context", "request too large",
)

_lock = threading.Lock()
_by_session: Dict[str, Dict[str, Dict[str, int]]] = {}


def _text_len(content: Any) -> int:
    if isinstance(content, str):
        return len(content)
    if isinstance(content, list):
        total = 0
        for part in content:
            if isinstance(part, dict):
                total += len(str(part.get("text") or ""))
            else:
                total += len(str(part))
        return total
    return len(str(content or ""))


def measure(messages: Iterable[Any]) -> Dict[str, int]:
    """Character counts per part of one request."""
    out = {part: 0 for part in PARTS}
    for message in messages or []:
        kind = type(message).__name__
        content = getattr(message, "content", "")
        if kind == "SystemMessage":
            if isinstance(content, list) and content:
                # Cache-marked blocks are the static prefix; the last block is per step.
                static = [p for p in content if isinstance(p, dict) and p.get("cache_control")]
                out["system_static"] += sum(len(str(p.get("text") or "")) for p in static)
                out["system_dynamic"] += _text_len(content) - sum(
                    len(str(p.get("text") or "")) for p in static)
            else:
                out["system_dynamic"] += _text_len(content)
        elif kind == "AIMessage":
            out["assistant"] += _text_len(content)
        elif kind == "ToolMessage":
            out["tool_results"] += _text_len(content)
        else:
            text = content if isinstance(content, str) else ""
            if text.lstrip().startswith('{"tool_results"'):
                out["tool_results"] += len(text)
            else:
                out["user"] += _text_len(content)
    return out


def estimate_tokens(messages: Iterable[Any]) -> int:
    return int(sum(measure(messages).values()) / CHARS_PER_TOKEN)


def record(session_id: Optional[str], kind: str, sizes: Dict[str, int]) -> None:
    if not session_id:
        return
    with _lock:
        per_kind = _by_session.setdefault(str(session_id), {})
        row = per_kind.setdefault(kind or "unknown", {"calls": 0, **{p: 0 for p in PARTS}})
        row["calls"] += 1
        for part in PARTS:
            row[part] += int(sizes.get(part) or 0)
        if len(_by_session) > 500:  # bounded: drop the oldest session
            _by_session.pop(next(iter(_by_session)))


def snapshot(session_id: Optional[str]) -> Dict[str, Dict[str, int]]:
    with _lock:
        return {k: dict(v) for k, v in (_by_session.get(str(session_id or "")) or {}).items()}


def summary(by_kind: Any) -> Dict[str, Dict[str, Any]]:
    """Average size per call and share of each part, per call kind."""
    out: Dict[str, Dict[str, Any]] = {}
    if not isinstance(by_kind, dict):
        return out
    for kind, row in sorted(by_kind.items()):
        if not isinstance(row, dict) or not row.get("calls"):
            continue
        calls = int(row["calls"])
        total = sum(int(row.get(p) or 0) for p in PARTS) or 1
        out[str(kind)] = {
            "calls": calls,
            "avg_tokens": round(total / calls / CHARS_PER_TOKEN),
            "share": {p: round(int(row.get(p) or 0) / total, 3) for p in PARTS},
        }
    return out


def is_context_overflow(exc: BaseException) -> bool:
    text = f"{exc} {type(exc).__name__} {getattr(exc, 'body', '') or ''}".lower()
    return any(marker in text for marker in _OVERFLOW_MARKERS)


__all__ = ["measure", "estimate_tokens", "record", "snapshot", "summary",
           "is_context_overflow"]
