"""Per-call member selection for a profile chain (d3: P1/P6/P8 depth).

Two decisions are made before every call of a ``ResilientFallbackChatModel``
built from LLM profiles:

* **Context fit.** A member whose profile declares a ``context_window`` that
  cannot hold the request (estimated input tokens + tool schemas + the
  member's maximum output) is skipped for this call. The skip is recorded:
  a usage row with ``status="skipped"`` / ``error_class="context_window"`` and
  an entry in a bounded in-process ring shown by ``GET /llm/health``. If every
  member would be skipped, only the member with the largest window is tried
  (the context guard may still trim the prompt) and that is recorded too.
* **Rotation.** ``rotation="priority"`` (default) keeps the chain order.
  ``rotation="round_robin"`` sorts members by profile priority (lower first,
  chain order breaking ties) and, inside each group of equal priority, puts
  the least recently used member first, so equal-priority keys share load.

Token counts use the context guard's estimator (``chars / 3.5``).
"""

from __future__ import annotations

import json
import logging
import math
import threading
import time
from collections import OrderedDict, deque
from typing import Any, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

ROTATIONS = ("priority", "round_robin")
_MAX_KEYS = 8192
_LOCK = threading.Lock()
_LAST_USED: "OrderedDict[Tuple[str, str], float]" = OrderedDict()
_SKIPS: deque = deque(maxlen=200)


def normalize_rotation(value: Any) -> str:
    value = str(value or "priority").strip().lower().replace("-", "_")
    return value if value in ROTATIONS else "priority"


# ── Context fit ───────────────────────────────────────────────────────────

def request_tokens(messages: Sequence[Any], kwargs: Optional[dict] = None) -> int:
    """Estimated input tokens of one call: messages plus bound tool schemas."""
    from app.services.agent.context_guard import CHARS_PER_TOKEN, estimate_tokens

    total = sum(estimate_tokens(m) for m in messages or [])
    tools = (kwargs or {}).get("tools") if isinstance(kwargs, dict) else None
    if tools:
        try:
            total += int(math.ceil(len(json.dumps(tools, default=str)) / CHARS_PER_TOKEN))
        except Exception:
            pass
    return total


def member_output_cap(meta: dict, llm: Any) -> int:
    from app.services.agent.context_guard import max_output_for

    cap = meta.get("max_output_tokens")
    try:
        cap = int(cap) if cap else 0
    except (TypeError, ValueError):
        cap = 0
    return cap if cap > 0 else max_output_for(llm)


def fit_reason(meta: dict, llm: Any, tokens: int) -> str:
    """Empty when the member can hold the request, else a readable reason."""
    try:
        window = int(meta.get("context_window") or 0)
    except (TypeError, ValueError):
        window = 0
    if window <= 0:
        return ""
    need = tokens + member_output_cap(meta, llm)
    if need <= window:
        return ""
    return (f"request needs ~{need:,} tokens (input ~{tokens:,} + max output "
            f"{need - tokens:,}) but the context window is {window:,}")


def record_skip(organization_id: Any, session_id: Any, meta: dict, reason: str,
                *, tags: Optional[dict] = None, messages: Sequence[Any] = (),
                kwargs: Optional[dict] = None) -> None:
    """Remember a skipped member (health ring + a usage row). Never raises."""
    entry = {
        "at": time.time(), "organization_id": organization_id,
        "session_id": (str(session_id)[:64] if session_id else None),
        "label": meta.get("label"), "profile_id": meta.get("profile_id"),
        "reason": "context_window", "detail": reason[:300],
    }
    with _LOCK:
        _SKIPS.append(entry)
    logger.info("LLM pool skipped %s: %s", meta.get("label"), reason)
    try:
        from app.services.agent.llm_usage import report_call

        report_call(tags=tags or {}, member=meta, messages=messages, kwargs=kwargs, result=None,
                    error=None, error_class="context_window", latency_ms=0, status="skipped")
    except Exception:
        logger.debug("skip usage row not written", exc_info=True)


def recent_skips(organization_id: Optional[int], *, all_orgs: bool = False,
                 limit: int = 50) -> List[dict]:
    with _LOCK:
        rows = list(_SKIPS)
    out = [dict(r) for r in reversed(rows)
           if all_orgs or r.get("organization_id") == organization_id]
    return out[:limit]


# ── Rotation ──────────────────────────────────────────────────────────────

def member_key(meta: dict, breaker_key: str, index: int) -> str:
    if meta.get("profile_id") is not None:
        return f"profile:{meta['profile_id']}"
    return breaker_key or str(meta.get("label") or index)


def note_used(rotation_key: str, key: str) -> None:
    if not rotation_key:
        return
    with _LOCK:
        _LAST_USED[(rotation_key, key)] = time.monotonic()
        _LAST_USED.move_to_end((rotation_key, key))
        while len(_LAST_USED) > _MAX_KEYS:
            _LAST_USED.popitem(last=False)


def _last_used(rotation_key: str, key: str) -> float:
    with _LOCK:
        return _LAST_USED.get((rotation_key, key), 0.0)


def rotate(order: List[int], metas: List[dict], keys: List[str], rotation_key: str) -> List[int]:
    """Priority groups (lower first); least recently used first inside a group."""
    def priority(i: int) -> int:
        try:
            return int(metas[i].get("priority", 100))
        except (TypeError, ValueError, IndexError):
            return 100

    position = {i: pos for pos, i in enumerate(order)}
    return sorted(order, key=lambda i: (
        priority(i), _last_used(rotation_key, member_key(metas[i], keys[i], i)), position[i]))


def clear() -> None:
    with _LOCK:
        _LAST_USED.clear()
        _SKIPS.clear()
