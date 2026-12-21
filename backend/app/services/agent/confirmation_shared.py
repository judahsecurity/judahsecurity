"""Share pending tool confirmations between backend workers through Redis.

``ConfirmationStore`` keeps pending approvals in process memory, and the agent
waits for a decision in the worker that runs the session. With several
backend workers the approve/deny request can land on a different worker,
which then answers 404 and the run times out. This mirror puts each pending
confirmation in Redis:

* ``create`` writes the record (without waiters) with a TTL just past its
  timeout and indexes it per organization;
* ``decide`` on a worker that does not hold the token decides it in Redis,
  atomically and only while it is still pending (a Lua script), so two
  approvers cannot both win;
* the waiting worker re-reads the status about once a second and resolves
  its local waiters when another worker decided.

Selection follows ``AGENT_CONFIRMATION_STORE`` (``auto``: Redis when
``REDIS_URL`` or ``AGENT_LLM_STATE_REDIS_URL`` is set, else memory only).
Every Redis error degrades to the in-memory behaviour for 30 seconds, as the
LLM state store does: a single-worker deployment works exactly as before.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from typing import Any, Optional

from app.core.config import settings

logger = logging.getLogger(__name__)

NAMESPACE = "prowl:confirm:v1"
_SOCKET_TIMEOUT_SECONDS = 0.25
_DOWN_BACKOFF_SECONDS = 30.0
# Kept a while after expiry so a late decision gets "expired", not "unknown".
_GRACE_SECONDS = 600

# Decide only a pending record; returns 1 when this call decided it.
_DECIDE_LUA = """
local status = redis.call('HGET', KEYS[1], 'status')
if status ~= 'pending' then return 0 end
redis.call('HSET', KEYS[1], 'status', ARGV[1], 'decided_by', ARGV[2],
           'decided_at', ARGV[3], 'reason', ARGV[4])
return 1
"""

_FIELDS = (
    "token", "tool_name", "tool_args", "organization_id", "session_id", "created_at",
    "status", "decided_by", "decided_at", "reason", "timeout_seconds", "ai_review",
    "governance", "initiator_user_id",
)
_JSON_FIELDS = {"tool_args", "ai_review", "governance"}


def _encode(pc: Any) -> dict:
    out = {}
    for name in _FIELDS:
        value = getattr(pc, name, None)
        if name in _JSON_FIELDS:
            out[name] = json.dumps(value, default=str)
        else:
            out[name] = "" if value is None else str(value)
    return out


def _decode(raw: dict) -> Optional[dict]:
    if not raw or not raw.get("token"):
        return None
    out: dict[str, Any] = {}
    for name in _FIELDS:
        value = raw.get(name, "")
        if name in _JSON_FIELDS:
            try:
                out[name] = json.loads(value) if value else None
            except (TypeError, ValueError):
                out[name] = None
        elif name in ("organization_id", "initiator_user_id", "timeout_seconds"):
            out[name] = int(value) if str(value).lstrip("-").isdigit() else None
        elif name in ("created_at", "decided_at"):
            try:
                out[name] = float(value) if value != "" else None
            except (TypeError, ValueError):
                out[name] = None
        else:
            out[name] = value if value != "" else None
    out["tool_args"] = out.get("tool_args") or {}
    out["status"] = out.get("status") or "pending"
    out["timeout_seconds"] = out.get("timeout_seconds") or 300
    out["created_at"] = out.get("created_at") or 0.0
    return out


class SharedConfirmations:
    """Redis mirror; every method is best effort and never raises."""

    def __init__(self, url: str = "", *, client: Any = None) -> None:
        self._url = url
        self._client = client
        self._lock = threading.Lock()
        self._down_until = 0.0
        self._decide = None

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
        logger.debug("shared confirmation store unavailable; using process memory", exc_info=True)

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
    def _key(token: str) -> str:
        return f"{NAMESPACE}:item:{token}"

    @staticmethod
    def _org_key(organization_id: Any) -> str:
        return f"{NAMESPACE}:org:{organization_id if organization_id is not None else '-'}"

    def put(self, pc: Any) -> None:
        ttl = max(1, int(pc.timeout_seconds) + _GRACE_SECONDS)

        def _write(c):
            pipe = c.pipeline()
            pipe.hset(self._key(pc.token), mapping=_encode(pc))
            pipe.expire(self._key(pc.token), ttl)
            pipe.zadd(self._org_key(pc.organization_id),
                      {pc.token: pc.created_at + pc.timeout_seconds})
            pipe.expire(self._org_key(pc.organization_id), ttl)
            pipe.execute()

        self._call(_write)

    def load(self, token: str) -> Optional[dict]:
        if not token:
            return None
        return _decode(self._call(lambda c: c.hgetall(self._key(token))) or {})

    def decide(self, token: str, status: str, decided_by: str, reason: str) -> Optional[bool]:
        """True when this call decided it, False when it was not pending, None when unavailable."""
        def _run(c):
            if self._decide is None:
                self._decide = c.register_script(_DECIDE_LUA)
            return self._decide(keys=[self._key(token)],
                                args=[status, decided_by or "", f"{time.time():.3f}", reason or ""])

        result = self._call(_run)
        return None if result is None else bool(int(result))

    def mark_expired(self, token: str) -> None:
        self.decide(token, "expired", "", "")

    def pending_tokens(self, organization_id: Any) -> list[str]:
        now = time.time()

        def _read(c):
            key = self._org_key(organization_id)
            c.zremrangebyscore(key, "-inf", now)
            return list(c.zrangebyscore(key, now, "+inf"))

        return self._call(_read, default=[]) or []

    def org_ids_with_pending(self) -> list[Any]:
        def _scan(c):
            out = []
            for name in c.scan_iter(match=f"{NAMESPACE}:org:*", count=200):
                raw = name.rsplit(":", 1)[-1]
                out.append(None if raw == "-" else int(raw) if raw.lstrip("-").isdigit() else raw)
            return out

        return self._call(_scan, default=[]) or []


class _NoShared(SharedConfirmations):
    def _redis(self):  # pragma: no cover - trivial
        return None


_instance: Optional[SharedConfirmations] = None
_instance_lock = threading.Lock()


def _redis_url() -> str:
    return (
        (getattr(settings, "AGENT_CONFIRMATION_REDIS_URL", None) or "").strip()
        or (getattr(settings, "AGENT_LLM_STATE_REDIS_URL", None) or "").strip()
        or os.environ.get("REDIS_URL", "").strip()
    )


def get_shared() -> SharedConfirmations:
    global _instance
    if _instance is None:
        with _instance_lock:
            if _instance is None:
                mode = str(getattr(settings, "AGENT_CONFIRMATION_STORE", "auto") or "auto").strip().lower()
                url = _redis_url()
                if mode == "redis" and not url:
                    url = "redis://redis:6379/0"
                _instance = SharedConfirmations(url) if mode != "memory" and url else _NoShared()
    return _instance


def set_shared(instance: Optional[SharedConfirmations]) -> None:
    """Tests: install a store (or None to re-read settings)."""
    global _instance
    _instance = instance


__all__ = ["SharedConfirmations", "get_shared", "set_shared"]
