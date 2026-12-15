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


_REVISIONS: "dict[str, int]" = {}


def chain_revision(session_id: Optional[str]) -> int:
    """Bumped whenever an operator changes a run's chain in this process.

    Model caches keyed by session (the orchestrator's resolved-LLM cache)
    include it, so a change lands on the run's next model call instead of
    after their TTL.
    """
    if not session_id:
        return 0
    with _LOCK:
        return _REVISIONS.get(str(session_id), 0)


def apply_chain_change(session_id: str, chain: Optional[dict]) -> int:
    """Install ``chain`` for ``session_id`` in this process and bump its revision."""
    sid = str(session_id)
    _remember(sid, chain)
    with _LOCK:
        _REVISIONS[sid] = _REVISIONS.get(sid, 0) + 1
        while len(_REVISIONS) > 4096:
            _REVISIONS.pop(next(iter(_REVISIONS)))
        return _REVISIONS[sid]


def propagate_chain_change(session_id: str, chain: Optional[dict]) -> str:
    """Apply a changed chain here and, if another process runs the session, there (G1).

    Returns ``"local"`` or ``"owner"``. When the owner process cannot be
    reached it still picks the change up from the database within the cache
    TTL; that case returns ``"stored"``.
    """
    apply_chain_change(session_id, chain)
    try:
        from app.services import coordination

        owner = coordination.remote_owner("run", str(session_id))
        if not owner:
            return "local"
        coordination.get().request(owner, "llm.chain", {"session_id": str(session_id), "chain": chain})
        return "owner"
    except Exception:
        logger.warning("Could not tell the owner process of %s about its new LLM chain",
                       session_id, exc_info=True)
        return "stored"


def _register_handler() -> None:
    try:
        from app.services.coordination import handler
    except Exception:  # pragma: no cover - coordination always importable in the app
        return

    @handler("llm.chain")
    def _on_chain(payload: dict) -> dict:
        chain = payload.get("chain")
        return {"revision": apply_chain_change(str(payload.get("session_id") or ""),
                                               chain if isinstance(chain, dict) else None)}


_register_handler()


def clear_cache() -> None:
    with _LOCK:
        _CACHE.clear()
        _REVISIONS.clear()


def forget_session(session_id: str) -> None:
    """Drop the cached model chain of a deleted session (sec3)."""
    with _LOCK:
        _CACHE.pop(str(session_id), None)
        _REVISIONS.pop(str(session_id), None)


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("llm_chain_cache", lambda ctx: forget_session(ctx.session_id))
