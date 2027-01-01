"""Short-lived JSON results shared through Redis (``REDIS_URL``).

Best effort: with no Redis, or when it fails, the value is computed as if there
were no cache. Callers put every input that changes the result, above all the
organization, in the key, and check access before calling.
"""

import json
import logging
import os
import threading
import time
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

NAMESPACE = "judah:cache:v1"
_SOCKET_TIMEOUT_SECONDS = 0.5
_DOWN_BACKOFF_SECONDS = 30.0

_lock = threading.Lock()
_client: Any = None
_down_until = 0.0


def _redis() -> Optional[Any]:
    global _client
    url = os.environ.get("REDIS_URL", "").strip()
    if not url or time.monotonic() < _down_until:
        return None
    with _lock:
        if _client is None:
            import redis

            _client = redis.Redis.from_url(
                url,
                socket_connect_timeout=_SOCKET_TIMEOUT_SECONDS,
                socket_timeout=_SOCKET_TIMEOUT_SECONDS,
                decode_responses=True,
            )
    return _client


def _call(fn: Callable[[Any], Any]) -> Any:
    """Run ``fn`` on the client; on any error skip Redis for a while."""
    global _down_until
    try:
        client = _redis()
        return fn(client) if client is not None else None
    except Exception:
        _down_until = time.monotonic() + _DOWN_BACKOFF_SECONDS
        logger.warning("Redis cache unavailable; computing results directly", exc_info=True)
        return None


def cached_json(key: str, ttl_seconds: int, compute: Callable[[], Any]) -> Any:
    """Return the cached value for ``key``, else compute and store it."""
    if ttl_seconds <= 0:
        return compute()
    full_key = f"{NAMESPACE}:{key}"
    raw = _call(lambda c: c.get(full_key))
    if raw is not None:
        try:
            return json.loads(raw)
        except ValueError:
            pass  # unreadable entry: recompute and overwrite it
    value = compute()
    payload = json.dumps(value)
    _call(lambda c: c.set(full_key, payload, ex=ttl_seconds))
    return value
