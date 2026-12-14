"""Shared store for the model router's provider breakers and rotation cursors.

The breakers (1 / 5 / 30 minute cooling-off after a credit, quota or auth
failure) and the rotation cursors used to live only in process memory, so a
restart forgot that a key was out of credit and every worker rediscovered it
with a failing call. This module persists both to Redis when the stack has it
(``REDIS_URL``, already used by the pilot policy and interactsh workers):

- ``prowl:llmstate:v1:breaker:<provider:model|key-digest>`` holds the trip
  count and the wall-clock time the breaker reopens. Its TTL equals the
  breaker's cooling-off window, so Redis forgets it exactly when it would close.
  The key digest is the router's 16-hex SHA-256 prefix; no key is stored.
- ``prowl:llmstate:v1:rot:<org>:<task>:<scope-digest>`` holds one rotation
  cursor. Rotation is per organization, so the organization is part of the key.

The store is advisory. Every call has a short socket timeout, swallows errors
and, after a failure, skips Redis for ``_DOWN_BACKOFF_SECONDS``. The router
keeps its in-memory state either way, so an unavailable Redis means exactly the
previous behaviour.

Idea borrowed from ARTEX's shared LLM pool health
(github.com/BaaRai/ARTEX, llmpool/pool.go, server/llmpool.go, llmpolicy/);
this is an independent implementation.
"""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from typing import Protocol

from app.core.config import settings

logger = logging.getLogger(__name__)

NAMESPACE = "prowl:llmstate:v1"
_DOWN_BACKOFF_SECONDS = 30.0
_SOCKET_TIMEOUT_SECONDS = 0.25


class LLMStateStore(Protocol):
    """What the router needs from a persistent store. All methods are best-effort."""

    def get_breaker(self, key: str) -> tuple[int, float] | None: ...

    def set_breaker(self, key: str, trips: int, open_until_epoch: float, ttl_seconds: float) -> None: ...

    def delete_breaker(self, key: str) -> None: ...

    def get_cursor(self, scope_key: str) -> int | None: ...

    def set_cursor(self, scope_key: str, value: int, ttl_seconds: float) -> None: ...

    def next_cursor(self, scope_key: str, ttl_seconds: float) -> int | None: ...

    def clear(self, kind: str) -> None: ...


class NullLLMStateStore:
    """No persistence: the router's in-memory state is all there is."""

    def get_breaker(self, key: str) -> tuple[int, float] | None:
        return None

    def set_breaker(self, key: str, trips: int, open_until_epoch: float, ttl_seconds: float) -> None:
        return None

    def delete_breaker(self, key: str) -> None:
        return None

    def get_cursor(self, scope_key: str) -> int | None:
        return None

    def set_cursor(self, scope_key: str, value: int, ttl_seconds: float) -> None:
        return None

    def next_cursor(self, scope_key: str, ttl_seconds: float) -> int | None:
        return None

    def clear(self, kind: str) -> None:
        return None


def rotation_scope_key(organization_id: int | None, scope: str, task: str) -> str:
    """Store key suffix for one rotation cursor; the session scope is hashed."""
    digest = hashlib.sha256((scope or "").encode("utf-8")).hexdigest()[:16]
    org = "none" if organization_id is None else str(organization_id)
    return f"{org}:{task}:{digest}"


class RedisLLMStateStore:
    """Redis-backed store that degrades to a no-op whenever Redis misbehaves."""

    def __init__(self, url: str, *, client=None) -> None:
        self._url = url
        self._client = client
        self._lock = threading.Lock()
        self._down_until = 0.0

    # ── plumbing ──
    def _redis(self):
        if time.monotonic() < self._down_until:
            return None
        if self._client is None:
            with self._lock:
                if self._client is None:
                    try:
                        import redis

                        self._client = redis.Redis.from_url(
                            self._url,
                            socket_connect_timeout=_SOCKET_TIMEOUT_SECONDS,
                            socket_timeout=_SOCKET_TIMEOUT_SECONDS,
                            decode_responses=True,
                        )
                    except Exception:
                        self._mark_down()
                        return None
        return self._client

    def _mark_down(self) -> None:
        self._down_until = time.monotonic() + _DOWN_BACKOFF_SECONDS
        logger.debug("LLM state store unavailable; using in-memory state", exc_info=True)

    def _call(self, fn, default=None):
        client = self._redis()
        if client is None:
            return default
        try:
            return fn(client)
        except Exception:
            self._mark_down()
            return default

    @staticmethod
    def _breaker_name(key: str) -> str:
        return f"{NAMESPACE}:breaker:{key}"

    @staticmethod
    def _cursor_name(scope_key: str) -> str:
        return f"{NAMESPACE}:rot:{scope_key}"

    # ── breakers ──
    def get_breaker(self, key: str) -> tuple[int, float] | None:
        raw = self._call(lambda c: c.hgetall(self._breaker_name(key)))
        if not raw:
            return None
        try:
            return int(raw.get("trips", 0)), float(raw.get("open_until", 0.0))
        except (TypeError, ValueError, AttributeError):
            return None

    def set_breaker(self, key: str, trips: int, open_until_epoch: float, ttl_seconds: float) -> None:
        name = self._breaker_name(key)
        ttl_ms = max(1, int(ttl_seconds * 1000))

        def _write(c):
            pipe = c.pipeline()
            pipe.hset(name, mapping={"trips": int(trips), "open_until": f"{open_until_epoch:.3f}"})
            pipe.pexpire(name, ttl_ms)
            pipe.execute()

        self._call(_write)

    def delete_breaker(self, key: str) -> None:
        self._call(lambda c: c.delete(self._breaker_name(key)))

    # ── rotation ──
    def get_cursor(self, scope_key: str) -> int | None:
        raw = self._call(lambda c: c.get(self._cursor_name(scope_key)))
        try:
            return int(raw) if raw is not None else None
        except (TypeError, ValueError):
            return None

    def set_cursor(self, scope_key: str, value: int, ttl_seconds: float) -> None:
        ttl_ms = max(1, int(ttl_seconds * 1000))
        self._call(lambda c: c.set(self._cursor_name(scope_key), int(value), px=ttl_ms))

    def next_cursor(self, scope_key: str, ttl_seconds: float) -> int | None:
        """Atomically take the next ticket (1, 2, 3, ...) shared by every worker."""
        name = self._cursor_name(scope_key)
        ttl_ms = max(1, int(ttl_seconds * 1000))

        def _incr(c):
            value = int(c.incr(name))
            c.pexpire(name, ttl_ms)
            return value

        return self._call(_incr)

    def clear(self, kind: str) -> None:
        pattern = f"{NAMESPACE}:{kind}:*"

        def _clear(c):
            names = list(c.scan_iter(match=pattern, count=500))
            if names:
                c.delete(*names)

        self._call(_clear)


_store_lock = threading.Lock()
_store: LLMStateStore | None = None


def _redis_url() -> str:
    return (
        (getattr(settings, "AGENT_LLM_STATE_REDIS_URL", None) or "").strip()
        or os.environ.get("REDIS_URL", "").strip()
    )


def _build_store() -> LLMStateStore:
    mode = str(getattr(settings, "AGENT_LLM_STATE_STORE", "auto") or "auto").strip().lower()
    if mode in ("memory", "off", "none", "false"):
        return NullLLMStateStore()
    url = _redis_url()
    if mode == "redis" and not url:
        url = "redis://redis:6379/0"
    if not url:
        return NullLLMStateStore()
    return RedisLLMStateStore(url)


def get_llm_state_store() -> LLMStateStore:
    """Process-wide store chosen from settings on first use."""
    global _store
    if _store is None:
        with _store_lock:
            if _store is None:
                _store = _build_store()
    return _store


def set_llm_state_store(store: LLMStateStore | None) -> None:
    """Replace the store (tests); ``None`` re-reads settings on next use."""
    global _store
    with _store_lock:
        _store = store
