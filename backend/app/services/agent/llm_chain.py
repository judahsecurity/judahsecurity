"""Per-run model chain: an ordered list of LLM profile ids chosen at launch.

Stored on ``agent_conversations.llm_chain`` as ``{"profile_ids": [...],
"rotate": bool, "rotation": "priority"|"round_robin"}`` and mirrored in a small in-process cache so the router does
not read the database on every resolution. With ``rotate`` the first model of
each worker run advances through the chain (A, B, A, B); without it every run
starts at the first healthy profile and later profiles serve as fallbacks.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict
from typing import Optional

logger = logging.getLogger(__name__)

MAX_CHAIN = 8
_TTL = 60.0
_CACHE: "OrderedDict[str, tuple[float, Optional[dict]]]" = OrderedDict()
_LOCK = threading.Lock()


def normalize_chain(profile_ids, rotate: bool = False, rotation: Optional[str] = None) -> Optional[dict]:
    """``rotation`` is the per-call member order (``priority`` keeps the chain
    order; ``round_robin`` rotates among equal-priority profiles, llm_pool)."""
    from app.services.agent.llm_pool import normalize_rotation

    ids: list[int] = []
    for raw in profile_ids or []:
        try:
            value = int(raw)
        except (TypeError, ValueError):
            continue
        if value > 0 and value not in ids:
            ids.append(value)
    if not ids:
        return None
    chain = {"profile_ids": ids[:MAX_CHAIN], "rotate": bool(rotate)}
    if normalize_rotation(rotation) != "priority":  # default stays implicit
        chain["rotation"] = normalize_rotation(rotation)
    return chain


def _remember(session_id: str, chain: Optional[dict]) -> None:
    with _LOCK:
        _CACHE[session_id] = (time.monotonic(), chain)
        _CACHE.move_to_end(session_id)
        while len(_CACHE) > 4096:
            _CACHE.popitem(last=False)


def set_session_chain(db, session_id: str, chain: Optional[dict]) -> None:
    """Persist ``chain`` on the session's conversation row (if any) and cache it."""
    if not session_id:
        return
    if db is not None:
        from app.models.agent_conversation import AgentConversation

        conv = db.query(AgentConversation).filter(AgentConversation.session_id == session_id).first()
        if conv is not None:
            conv.llm_chain = chain
            db.commit()
    _remember(session_id, chain)


def get_session_chain(db, session_id: Optional[str]) -> Optional[dict]:
    if not session_id:
        return None
    now = time.monotonic()
    with _LOCK:
        hit = _CACHE.get(session_id)
    if hit and now - hit[0] < _TTL:
        return hit[1]
    chain = None
    if db is not None:
        try:
            from app.models.agent_conversation import AgentConversation

            row = db.query(AgentConversation.llm_chain).filter(
                AgentConversation.session_id == session_id).first()
            chain = row[0] if row and isinstance(row[0], dict) else None
        except Exception:
            logger.debug("session chain lookup failed", exc_info=True)
            return hit[1] if hit else None
    _remember(session_id, chain)
    return chain


def clear_cache() -> None:
    with _LOCK:
        _CACHE.clear()


def forget_session(session_id: str) -> None:
    """Drop the cached model chain of a deleted session (sec3)."""
    with _LOCK:
        _CACHE.pop(str(session_id), None)


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("llm_chain_cache", lambda ctx: forget_session(ctx.session_id))
