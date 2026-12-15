"""The commander's recent trace window, readable from any process (f4b).

Side questions (E44) and the pause checkpoint need what the run actually did
last, not only the ledger receipts. The think node publishes the last steps
of its execution trace here at the start of every turn. Each step is kept
small: tool, a redacted argument preview, a redacted output preview and the
thought. The window lives in this process and, with a shared coordination
backend (G1), in the ``run_trace`` read model. It is never written into the
run and holds no credentials (``redact_string`` runs over every field).

Everything here is target-derived data: readers must frame it as untrusted
(``content_shield.DataEnvelope``) before it reaches a model.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any, Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)

READ_MODEL = "run_trace"
WINDOW = 16
MAX_SESSIONS = 500
_ARGS = 240
_OUTPUT = 700
_THOUGHT = 240

_lock = threading.RLock()
_windows: Dict[str, Dict[str, Any]] = {}


def _clip(value: Any, limit: int) -> str:
    from app.services.agent.observability import redact_string

    if value is None:
        return ""
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    text = redact_string(text)
    return text if len(text) <= limit else text[:limit] + "…"


def compact(steps: Iterable[Any]) -> List[Dict[str, Any]]:
    out = []
    for step in list(steps or [])[-WINDOW:]:
        if not isinstance(step, dict):
            continue
        out.append({
            "iteration": step.get("iteration"),
            "phase": step.get("phase"),
            "tool": str(step.get("tool_name") or "")[:120],
            "args": _clip(step.get("tool_args"), _ARGS),
            "thought": _clip(step.get("thought"), _THOUGHT),
            "output": _clip(step.get("tool_output"), _OUTPUT),
            "success": step.get("success"),
        })
    return out


def publish(session_id: Optional[str], organization_id: Optional[int], trace: Iterable[Any]) -> None:
    """Store the newest steps of ``trace``. Never raises."""
    if not session_id:
        return
    try:
        window = {"organization_id": int(organization_id) if organization_id else None,
                  "updated_at": time.time(), "steps": compact(trace)}
        with _lock:
            _windows.pop(str(session_id), None)
            _windows[str(session_id)] = window
            while len(_windows) > MAX_SESSIONS:
                _windows.pop(next(iter(_windows)))
        from app.services import coordination

        coordination.get().mark_dirty(READ_MODEL, str(session_id))
    except Exception:
        logger.debug("trace window publish failed", exc_info=True)


def local_window(session_id: Optional[str]) -> List[Dict[str, Any]]:
    with _lock:
        window = _windows.get(str(session_id or ""))
        return [dict(s) for s in (window or {}).get("steps", [])]


def window_for(session_id: str, organization_id: int) -> List[Dict[str, Any]]:
    """The newest window here or in another process (org-checked), else []."""
    with _lock:
        window = _windows.get(str(session_id))
    if window is None:
        try:
            from app.services import coordination

            for row in coordination.get().read_model(READ_MODEL, str(session_id)):
                if isinstance(row.get("data"), dict):
                    window = row["data"]
                    break
        except Exception:
            window = None
    if not window:
        return []
    org = window.get("organization_id")
    if org is not None and int(org) != int(organization_id):
        return []
    return [dict(s) for s in window.get("steps") or []]


def forget(session_id: Optional[str]) -> None:
    with _lock:
        _windows.pop(str(session_id or ""), None)


def _register() -> None:
    from app.services.coordination import read_model

    def _published(key: Optional[str]) -> Optional[Dict[str, Any]]:
        with _lock:
            window = _windows.get(str(key or ""))
            return dict(window) if window else None

    read_model(READ_MODEL, ttl=3600.0)(_published)


_register()


def _purge_hook(ctx) -> None:
    forget(ctx.session_id)


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("run_trace_window", _purge_hook)
