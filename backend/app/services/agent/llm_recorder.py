"""Opt-in recorder of every model request and response, for debugging and evals.

With ``AGENT_LLM_RECORD`` on, each call through ``_ledger_llm_call`` is
written as one gzip JSON file under ``AGENT_LLM_RECORD_DIR/<session>/``:
call kind, model, timing, the messages sent and the response text, both
passed through ``observability.redact_value`` (tokens, cookies and secret
formats removed). Off by default: transcripts are large and may contain
target data, so turn it on for a run you mean to debug.

Idea from ARTEX's LLM wire recorder (github.com/BaaRai/ARTEX, llmrec/);
independent implementation.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Iterable, Optional


def enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_LLM_RECORD", False))
    except Exception:
        return False


def _root() -> Path:
    try:
        from app.core.config import settings

        configured = str(getattr(settings, "AGENT_LLM_RECORD_DIR", "") or "")
    except Exception:
        configured = ""
    return Path(configured or os.environ.get("AGENT_LLM_RECORD_DIR", "")
                or Path.home() / ".aegis" / "llm-records")


def _content(value: Any) -> Any:
    if isinstance(value, list):
        return [p.get("text", "") if isinstance(p, dict) else str(p) for p in value]
    return str(value or "")


def record(session_id: Optional[str], kind: str, model: str, messages: Iterable[Any],
           response: Any = None, error: str = "", started: float = 0.0) -> Optional[str]:
    """Write one call; returns the file path, or None when off or on error."""
    if not enabled():
        return None
    try:
        from app.services.agent.observability import redact_value

        payload = redact_value({
            "kind": kind, "model": model, "at": time.time(),
            "duration_s": round(time.monotonic() - started, 3) if started else None,
            "messages": [{"role": type(m).__name__.replace("Message", "").lower(),
                          "content": _content(getattr(m, "content", m))} for m in messages],
            "response": _content(getattr(response, "content", response)) if response is not None else None,
            "error": error[:500],
        })
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(session_id or "no-session"))[:80]
        directory = _root() / safe
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = directory / f"{time.strftime('%Y%m%dT%H%M%S')}-{kind[:40]}-{uuid.uuid4().hex[:8]}.json.gz"
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            json.dump(payload, handle, default=str)
        os.chmod(path, 0o600)
        return str(path)
    except Exception:
        return None


__all__ = ["enabled", "record"]
