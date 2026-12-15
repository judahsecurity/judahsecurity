"""Cross-process coordination for control-plane state (parity gap G1).

Several stores of the agent control plane live in one process (the run's
asyncio tasks, the shared browser, the confirmation waiters). With more than
one API replica, or with runs executing in the autonomy worker while operators
call the API, a request can land in a process that does not hold the state.
This module lets those stores reach each other:

* **Ownership**: ``claim(kind, key)`` records which process owns a run
  (``run``/session id) or a shared browser (``browser``/session id). Entries
  expire (``COORDINATION_OWNER_TTL_SECONDS``) unless the owner's heartbeat
  thread renews them, so a dead process stops owning anything.
* **Commands**: ``send`` (fire and forget), ``request`` (one reply),
  ``broadcast`` and ``broadcast_request`` deliver an operation to the owning
  process, or to every live process. Handlers are registered per operation
  name with :func:`handler`; async handlers run on the process's main loop.
* **Relays**: a stream (the shared browser's screencast) can be forwarded to a
  relay id in another process.
* **Read models**: a process publishes small JSON snapshots (egress ledger,
  noise counters, LLM breaker health) in a hash per model and key, one field
  per process, refreshed by the heartbeat thread and dropped when stale.
* **Key/value** with TTL and set-if-absent, for shared records (pending
  confirmations, decisions).

Backends: ``memory`` (default without ``REDIS_URL``: nothing is shared and
every helper reports "no remote owner", so a single process behaves exactly as
before) and ``redis`` (Redis pub/sub + keys, via the ``redis`` package that is
already a dependency). ``postgres`` is accepted but not implemented, since the
stack ships Redis; it falls back to ``memory`` with an error log.

A Redis failure never breaks a caller: operations return their "nothing
shared" result and log (rate-limited), so the process degrades to local state.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import json
import logging
import os
import queue
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

logger = logging.getLogger(__name__)

PREFIX = "prowl:coord:"
ALL_CHANNEL = PREFIX + "all"
PROCS_KEY = PREFIX + "procs"


def _process_channel(process_id: str) -> str:
    return f"{PREFIX}p:{process_id}"


def _own_key(kind: str, key: str) -> str:
    return f"{PREFIX}own:{kind}:{key}"


def _rm_key(name: str, key: str) -> str:
    return f"{PREFIX}rm:{name}:{key}"


class CoordinationError(Exception):
    """A remote operation could not be completed."""


class CoordinationTimeout(CoordinationError):
    """The owning process did not answer in time."""


class RemoteError(CoordinationError):
    """The remote handler raised; ``kind`` is its exception class name."""

    def __init__(self, kind: str, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.kind = kind
        self.status = status

    def reraise(self) -> None:
        """Raise the closest local equivalent (LookupError, ValueError, ...)."""
        if self.kind in ("LookupError", "KeyError"):
            raise LookupError(str(self)) from None
        if self.kind == "ValueError":
            raise ValueError(str(self)) from None
        if self.kind == "PermissionError":
            raise PermissionError(str(self)) from None
        raise self


# ---------------------------------------------------------------- backends


class _MemorySubscription:
    def __init__(self, backend: "MemoryBackend", channels: List[str]):
        self._backend = backend
        self._channels = list(channels)
        self._queue: "queue.Queue[str]" = queue.Queue()
        for channel in self._channels:
            backend._subs.setdefault(channel, []).append(self._queue)

    def get(self, timeout: float) -> Optional[str]:
        try:
            return self._queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self) -> None:
        with self._backend._lock:
            for channel in self._channels:
                subs = self._backend._subs.get(channel, [])
                if self._queue in subs:
                    subs.remove(self._queue)


class MemoryBackend:
    """In-process bus: one instance is "the shared store" of every
    Coordinator built on it (tests simulate several processes this way)."""

    name = "memory"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._kv: Dict[str, Tuple[str, Optional[float]]] = {}
        self._hashes: Dict[str, Dict[str, str]] = {}
        self._hash_expiry: Dict[str, float] = {}
        self._subs: Dict[str, List["queue.Queue[str]"]] = {}

    def _live(self, key: str) -> bool:
        item = self._kv.get(key)
        if item is None:
            return False
        if item[1] is not None and item[1] <= time.monotonic():
            self._kv.pop(key, None)
            return False
        return True

    def set(self, key: str, value: str, ttl: Optional[float] = None, nx: bool = False) -> bool:
        with self._lock:
            if nx and self._live(key):
                return False
            self._kv[key] = (value, time.monotonic() + ttl if ttl else None)
            return True

    def get(self, key: str) -> Optional[str]:
        with self._lock:
            return self._kv[key][0] if self._live(key) else None

    def delete(self, key: str) -> None:
        with self._lock:
            self._kv.pop(key, None)
            self._hashes.pop(key, None)

    def incr(self, key: str, ttl: Optional[float] = None) -> int:
        """Atomic counter; the TTL is set when the key is created (f6 rate limits)."""
        with self._lock:
            if self._live(key):
                value, deadline = self._kv[key]
                count = int(value) + 1
                self._kv[key] = (str(count), deadline)
                return count
            self._kv[key] = ("1", time.monotonic() + ttl if ttl else None)
            return 1

    def _hash(self, name: str) -> Dict[str, str]:
        expiry = self._hash_expiry.get(name)
        if expiry is not None and expiry <= time.monotonic():
            self._hashes.pop(name, None)
            self._hash_expiry.pop(name, None)
        return self._hashes.setdefault(name, {})

    def hset(self, name: str, field: str, value: str) -> None:
        with self._lock:
            self._hash(name)[field] = value

    def hgetall(self, name: str) -> Dict[str, str]:
        with self._lock:
            return dict(self._hash(name))

    def hdel(self, name: str, field: str) -> None:
        with self._lock:
            self._hash(name).pop(field, None)

    def expire(self, name: str, ttl: float) -> None:
        with self._lock:
            deadline = time.monotonic() + ttl
            if name in self._kv:
                self._kv[name] = (self._kv[name][0], deadline)
            if name in self._hashes:
                self._hash_expiry[name] = deadline

    def publish(self, channel: str, message: str) -> int:
        with self._lock:
            subs = list(self._subs.get(channel, []))
        for q in subs:
            q.put(message)
        return len(subs)

    def subscribe(self, channels: List[str]) -> _MemorySubscription:
        with self._lock:
            return _MemorySubscription(self, channels)


class _RedisSubscription:
    def __init__(self, client: Any, channels: List[str]):
        self._pubsub = client.pubsub(ignore_subscribe_messages=True)
        self._pubsub.subscribe(*channels)

    def get(self, timeout: float) -> Optional[str]:
        message = self._pubsub.get_message(timeout=timeout)
        if not message or message.get("type") != "message":
            if not message:
                # get_message returns at once while (re)subscribing.
                time.sleep(0.01)
            return None
        data = message.get("data")
        if isinstance(data, bytes):
            data = data.decode("utf-8", "replace")
        return data

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._pubsub.close()


class RedisBackend:
    """Redis keys + pub/sub. Uses only SET (PX, NX), GET, DEL, INCR, HSET,
    HGETALL, HDEL, PEXPIRE, PUBLISH and SUBSCRIBE."""

    name = "redis"

    def __init__(self, client: Any = None, url: str = ""):
        if client is None:
            import redis

            client = redis.Redis.from_url(url, decode_responses=True, socket_timeout=2.0,
                                          socket_connect_timeout=2.0, health_check_interval=30)
        self.client = client

    @staticmethod
    def _text(value: Any) -> Optional[str]:
        if value is None:
            return None
        return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)

    def set(self, key: str, value: str, ttl: Optional[float] = None, nx: bool = False) -> bool:
        px = max(1, int(ttl * 1000)) if ttl else None
        return bool(self.client.set(key, value, px=px, nx=nx))

    def get(self, key: str) -> Optional[str]:
        return self._text(self.client.get(key))

    def delete(self, key: str) -> None:
        self.client.delete(key)

    def incr(self, key: str, ttl: Optional[float] = None) -> int:
        """INCR, plus PEXPIRE when the key was just created (f6 rate limits)."""
        count = int(self.client.incr(key))
        if count == 1 and ttl:
            self.client.pexpire(key, max(1, int(ttl * 1000)))
        return count

    def hset(self, name: str, field: str, value: str) -> None:
        self.client.hset(name, field, value)

    def hgetall(self, name: str) -> Dict[str, str]:
        raw = self.client.hgetall(name) or {}
        return {self._text(k): self._text(v) for k, v in raw.items()}

    def hdel(self, name: str, field: str) -> None:
        self.client.hdel(name, field)

    def expire(self, name: str, ttl: float) -> None:
        self.client.pexpire(name, max(1, int(ttl * 1000)))

    def publish(self, channel: str, message: str) -> int:
        return int(self.client.publish(channel, message) or 0)

    def subscribe(self, channels: List[str]) -> _RedisSubscription:
        return _RedisSubscription(self.client, channels)


# ---------------------------------------------------------------- handlers

_HANDLERS: Dict[str, Tuple[Callable[[Dict[str, Any]], Any], bool]] = {}


def handler(op: str, *, is_async: bool = False) -> Callable:
    """Register the handler of one operation (decorator). Handlers receive the
    payload dict and return a JSON-serialisable result. They run in the
    process that receives the command, never route again, and must only touch
    that process's local state."""

    def wrap(fn: Callable) -> Callable:
        _HANDLERS[op] = (fn, is_async)
        return fn

    return wrap


_READ_MODELS: Dict[str, Dict[str, Any]] = {}


def read_model(name: str, *, ttl: float = 30.0, periodic: bool = False) -> Callable:
    """Register a read-model provider (decorator). ``provider(key)`` returns
    the snapshot of one key, published after :meth:`Coordinator.mark_dirty`;
    with ``periodic``, ``provider(None)`` returns ``{key: snapshot}`` for every
    live key and is published on each heartbeat. Snapshots older than ``ttl``
    are ignored by readers."""

    def wrap(fn: Callable) -> Callable:
        _READ_MODELS[name] = {"provider": fn, "ttl": float(ttl), "periodic": periodic}
        return fn

    return wrap


def _ensure_handlers() -> None:
    """Import the modules that register handlers (idempotent)."""
    for module in ("app.services.agent.run_control", "app.services.agent.specialist_control",
                   "app.services.agent.kill_switch", "app.services.agent.shared_browser",
                   "app.services.agent.confirmation_service", "app.services.agent.egress_ledger",
                   "app.services.agent.egress_governor", "app.services.agent.model_router",
                   "app.services.agent.scope_requests"):
        try:
            __import__(module)
        except Exception:
            logger.debug("coordination: %s not importable", module, exc_info=True)


# ---------------------------------------------------------------- coordinator


class Coordinator:
    def __init__(self, backend: Any, *, process_id: Optional[str] = None,
                 distributed: bool = True, owner_ttl: float = 20.0,
                 heartbeat_interval: Optional[float] = None, request_timeout: float = 5.0):
        self.backend = backend
        self.process_id = process_id or (
            f"{socket.gethostname()[:40]}:{os.getpid()}:{uuid.uuid4().hex[:6]}")
        self.distributed = bool(distributed)
        self.owner_ttl = float(owner_ttl)
        self.heartbeat_interval = float(heartbeat_interval or max(0.05, owner_ttl / 4.0))
        self.request_timeout = float(request_timeout)
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self._owned: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._owned_lock = threading.Lock()
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._pending_lock = threading.Lock()
        self._relays: Dict[str, Callable[[Dict[str, Any]], None]] = {}
        self._local_handlers: Dict[str, List[Callable[[Dict[str, Any]], Any]]] = {}
        self._dirty: Dict[str, set] = {}
        self._dirty_lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []
        self._executor: Optional[ThreadPoolExecutor] = None
        self._started = False
        self._subscribed = threading.Event()
        self._last_error_log = 0.0

    # -------------------------------------------------------------- plumbing

    @property
    def backend_name(self) -> str:
        return getattr(self.backend, "name", type(self.backend).__name__)

    def _fail(self, what: str) -> None:
        now = time.monotonic()
        if now - self._last_error_log > 30:
            self._last_error_log = now
            logger.warning("coordination (%s): %s failed; using process-local state",
                           self.backend_name, what, exc_info=True)

    def _safe(self, what: str, fn: Callable[[], Any], default: Any = None) -> Any:
        try:
            return fn()
        except Exception:
            self._fail(what)
            return default

    def start(self, loop: Optional[asyncio.AbstractEventLoop] = None) -> None:
        """Start the listener and heartbeat threads (no-op when not distributed)."""
        if loop is not None:
            self.loop = loop
        if not self.distributed or self._started:
            return
        _ensure_handlers()
        self._started = True
        self._stop.clear()
        self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="coord-handler")
        for target, name in ((self._listen, "coord-listen"), (self._heartbeat, "coord-heartbeat")):
            thread = threading.Thread(target=target, name=name, daemon=True)
            thread.start()
            self._threads.append(thread)
        self._subscribed.wait(timeout=2.0)
        self._beat()
        logger.info("coordination: %s backend, process %s", self.backend_name, self.process_id)

    def stop(self, *, release: bool = True) -> None:
        """Stop the threads. ``release=False`` simulates a crash (tests): owned
        keys are left to expire."""
        if not self._started:
            return
        if release:
            with self._owned_lock:
                owned = list(self._owned)
            for kind, key in owned:
                self.release(kind, key)
            self._safe("deregister", lambda: self.backend.hdel(PROCS_KEY, self.process_id))
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=3)
        self._threads.clear()
        if self._executor is not None:
            self._executor.shutdown(wait=False)
            self._executor = None
        self._started = False
        self._subscribed.clear()

    @property
    def running(self) -> bool:
        return self._started

    # -------------------------------------------------------------- threads

    def _listen(self) -> None:
        channels = [_process_channel(self.process_id), ALL_CHANNEL]
        subscription = None
        while not self._stop.is_set():
            try:
                if subscription is None:
                    subscription = self.backend.subscribe(channels)
                    self._subscribed.set()
                raw = subscription.get(0.5)
            except Exception:
                self._fail("subscribe")
                if subscription is not None:
                    subscription.close()
                subscription = None
                self._stop.wait(1.0)
                continue
            if raw is None:
                continue
            try:
                envelope = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if isinstance(envelope, dict):
                self._dispatch(envelope)
        if subscription is not None:
            subscription.close()

    def _heartbeat(self) -> None:
        while not self._stop.wait(self.heartbeat_interval):
            self._beat()

    def _beat(self) -> None:
        now = time.time()
        self._safe("heartbeat", lambda: self.backend.hset(PROCS_KEY, self.process_id, str(now)))
        with self._owned_lock:
            owned = list(self._owned.items())
        for (kind, key), meta in owned:
            def renew(kind=kind, key=key, meta=meta) -> None:
                current = self._owner_record(kind, key)
                if current is not None and current.get("process_id") != self.process_id:
                    # Another process took it over (a resumed run): let go.
                    with self._owned_lock:
                        self._owned.pop((kind, key), None)
                    return
                self.backend.set(_own_key(kind, key), json.dumps(
                    {"process_id": self.process_id, "at": now, **meta}), ttl=self.owner_ttl)
            self._safe("renew", renew)
        self._flush_read_models()
        if int(now) % 60 < self.heartbeat_interval:
            self._safe("prune", self._prune_procs)

    def _prune_procs(self) -> None:
        cutoff = time.time() - max(60.0, self.owner_ttl * 3)
        for pid, ts in self.backend.hgetall(PROCS_KEY).items():
            try:
                if float(ts) < cutoff:
                    self.backend.hdel(PROCS_KEY, pid)
            except (TypeError, ValueError):
                self.backend.hdel(PROCS_KEY, pid)

    # -------------------------------------------------------------- dispatch

    def _dispatch(self, envelope: Dict[str, Any]) -> None:
        kind = envelope.get("t")
        if envelope.get("from") == self.process_id and kind != "reply":
            return  # our own broadcast
        if kind == "reply":
            with self._pending_lock:
                waiter = self._pending.get(str(envelope.get("id")))
            if waiter is not None:
                waiter["replies"].append(envelope)
                waiter["event"].set()
            return
        if kind == "relay":
            callback = self._relays.get(str(envelope.get("relay")))
            if callback is not None:
                try:
                    callback(envelope.get("payload") or {})
                except Exception:
                    logger.debug("coordination relay callback failed", exc_info=True)
            return
        if kind == "cmd" and self._executor is not None:
            try:
                self._executor.submit(self._run_command, envelope)
            except RuntimeError:
                pass

    def _run_command(self, envelope: Dict[str, Any]) -> None:
        op = str(envelope.get("op") or "")
        reply: Dict[str, Any] = {"t": "reply", "id": envelope.get("id"), "from": self.process_id}
        try:
            reply["result"] = self.call_local(op, envelope.get("payload") or {},
                                              timeout=float(envelope.get("timeout") or self.request_timeout))
            reply["ok"] = True
        except Exception as exc:
            reply["ok"] = False
            reply["error"] = {"type": type(exc).__name__, "message": str(exc)[:1000],
                              "status": getattr(exc, "status", None)}
            if type(exc).__name__ not in ("LookupError", "ValueError", "SharedBrowserError",
                                          "PermissionError", "KeyError"):
                logger.warning("coordination: handler %s failed", op, exc_info=True)
        reply_to = envelope.get("reply_to")
        if reply_to:
            self._publish(_process_channel(str(reply_to)), reply)

    def call_local(self, op: str, payload: Dict[str, Any], *, timeout: Optional[float] = None) -> Any:
        """Run a handler in this process (from a non-loop thread)."""
        local = self._local_handlers.get(op)
        if local:
            result = None
            for fn in list(local):
                result = fn(payload)
            return result
        entry = _HANDLERS.get(op)
        if entry is None:
            raise LookupError(f"no handler for {op}")
        fn, is_async = entry
        if not is_async:
            return fn(payload)
        loop = self.loop
        if loop is not None and loop.is_running():
            future = asyncio.run_coroutine_threadsafe(fn(payload), loop)
            return future.result(timeout=timeout or self.request_timeout)
        return asyncio.run(fn(payload))

    def _publish(self, channel: str, envelope: Dict[str, Any]) -> int:
        data = json.dumps(envelope, default=str)
        return int(self._safe("publish", lambda: self.backend.publish(channel, data), 0) or 0)

    def local_handler(self, op: str, fn: Callable[[Dict[str, Any]], Any]) -> None:
        """A sync handler bound to this coordinator instance (an object that
        lives once per process, e.g. the confirmation store). Takes precedence
        over the module-level handler of the same op."""
        self._local_handlers.setdefault(op, []).append(fn)

    # -------------------------------------------------------------- ownership

    def _owner_record(self, kind: str, key: str) -> Optional[Dict[str, Any]]:
        raw = self.backend.get(_own_key(kind, key))
        if not raw:
            return None
        try:
            record = json.loads(raw)
        except ValueError:
            return None
        return record if isinstance(record, dict) else None

    def claim(self, kind: str, key: str, **meta: Any) -> None:
        if not self.distributed or not key:
            return
        with self._owned_lock:
            self._owned[(kind, str(key))] = dict(meta)
        record = json.dumps({"process_id": self.process_id, "at": time.time(), **meta})
        self._safe("claim", lambda: self.backend.set(_own_key(kind, str(key)), record,
                                                      ttl=self.owner_ttl))

    def release(self, kind: str, key: str) -> None:
        if not self.distributed or not key:
            return
        with self._owned_lock:
            self._owned.pop((kind, str(key)), None)

        def drop() -> None:
            record = self._owner_record(kind, str(key))
            if record is not None and record.get("process_id") == self.process_id:
                self.backend.delete(_own_key(kind, str(key)))
        self._safe("release", drop)

    def owner(self, kind: str, key: str) -> Optional[str]:
        if not self.distributed or not key:
            return None
        record = self._safe("owner", lambda: self._owner_record(kind, str(key)))
        return str(record["process_id"]) if record and record.get("process_id") else None

    def owner_meta(self, kind: str, key: str) -> Optional[Dict[str, Any]]:
        if not self.distributed or not key:
            return None
        return self._safe("owner", lambda: self._owner_record(kind, str(key)))

    def remote_owner(self, kind: str, key: str) -> Optional[str]:
        """The owning process when it is another live process, else None."""
        pid = self.owner(kind, key)
        return pid if pid and pid != self.process_id else None

    def live_processes(self) -> List[str]:
        if not self.distributed:
            return [self.process_id]
        cutoff = time.time() - max(self.owner_ttl, self.heartbeat_interval * 3)
        rows = self._safe("procs", lambda: self.backend.hgetall(PROCS_KEY), {}) or {}
        out = []
        for pid, ts in rows.items():
            try:
                if float(ts) >= cutoff:
                    out.append(pid)
            except (TypeError, ValueError):
                continue
        return sorted(out)

    # -------------------------------------------------------------- messaging

    def send(self, process_id: str, op: str, payload: Dict[str, Any]) -> bool:
        """Fire and forget. True when a subscriber received it."""
        envelope = {"t": "cmd", "op": op, "payload": payload, "from": self.process_id,
                    "id": uuid.uuid4().hex}
        return self._publish(_process_channel(process_id), envelope) > 0

    def broadcast(self, op: str, payload: Dict[str, Any]) -> int:
        envelope = {"t": "cmd", "op": op, "payload": payload, "from": self.process_id,
                    "id": uuid.uuid4().hex}
        return self._publish(ALL_CHANNEL, envelope)

    def _wait_replies(self, channel: str, op: str, payload: Dict[str, Any], timeout: float,
                      expected: Optional[int]) -> Tuple[List[Dict[str, Any]], int]:
        request_id = uuid.uuid4().hex
        waiter = {"event": threading.Event(), "replies": []}
        with self._pending_lock:
            self._pending[request_id] = waiter
        try:
            envelope = {"t": "cmd", "op": op, "payload": payload, "from": self.process_id,
                        "id": request_id, "reply_to": self.process_id, "timeout": timeout}
            delivered = self._publish(channel, envelope)
            if channel == ALL_CHANNEL:
                delivered = max(0, delivered - 1)  # our own subscription
            want = delivered if expected is None else min(delivered, expected)
            deadline = time.monotonic() + timeout
            while len(waiter["replies"]) < want:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                waiter["event"].wait(min(remaining, 0.25))
                waiter["event"].clear()
            return list(waiter["replies"]), delivered
        finally:
            with self._pending_lock:
                self._pending.pop(request_id, None)

    def request(self, process_id: str, op: str, payload: Dict[str, Any],
                timeout: Optional[float] = None) -> Any:
        """Run ``op`` in ``process_id`` and return its result (blocking; call
        from a worker thread, or use :meth:`arequest` on the loop)."""
        if not self._started:
            raise CoordinationError("coordination is not running in this process")
        timeout = float(timeout or self.request_timeout)
        replies, delivered = self._wait_replies(_process_channel(process_id), op, payload,
                                                timeout, expected=1)
        if not delivered:
            raise CoordinationError(f"process {process_id} is not reachable")
        if not replies:
            raise CoordinationTimeout(f"process {process_id} did not answer {op} in {timeout:.0f}s")
        reply = replies[0]
        if reply.get("ok"):
            return reply.get("result")
        error = reply.get("error") or {}
        raise RemoteError(str(error.get("type") or "Error"), str(error.get("message") or ""),
                          error.get("status"))

    async def arequest(self, process_id: str, op: str, payload: Dict[str, Any],
                       timeout: Optional[float] = None) -> Any:
        return await asyncio.to_thread(self.request, process_id, op, payload, timeout)

    def broadcast_request(self, op: str, payload: Dict[str, Any],
                          timeout: Optional[float] = None) -> List[Dict[str, Any]]:
        """Run ``op`` in every other live process; returns ``[{process_id, ok,
        result|error}]`` for the replies received within ``timeout``."""
        if not self.distributed or not self._started:
            return []
        timeout = float(timeout or self.request_timeout)
        replies, _ = self._wait_replies(ALL_CHANNEL, op, payload, timeout, expected=None)
        return [{"process_id": r.get("from"), "ok": bool(r.get("ok")),
                 "result": r.get("result"), "error": r.get("error")} for r in replies]

    async def abroadcast_request(self, op: str, payload: Dict[str, Any],
                                 timeout: Optional[float] = None) -> List[Dict[str, Any]]:
        if not self.distributed or not self._started:
            return []
        return await asyncio.to_thread(self.broadcast_request, op, payload, timeout)

    # -------------------------------------------------------------- relays

    def add_relay(self, relay_id: str, callback: Callable[[Dict[str, Any]], None]) -> None:
        self._relays[relay_id] = callback

    def remove_relay(self, relay_id: str) -> None:
        self._relays.pop(relay_id, None)

    def send_relay(self, process_id: str, relay_id: str, payload: Dict[str, Any]) -> bool:
        return self._publish(_process_channel(process_id),
                             {"t": "relay", "relay": relay_id, "payload": payload,
                              "from": self.process_id}) > 0

    # -------------------------------------------------------------- key/value

    def put_json(self, key: str, value: Any, ttl: Optional[float] = None, nx: bool = False) -> bool:
        if not self.distributed:
            return False
        data = json.dumps(value, default=str)
        return bool(self._safe("set", lambda: self.backend.set(PREFIX + key, data, ttl=ttl, nx=nx),
                               False))

    def get_json(self, key: str) -> Any:
        if not self.distributed:
            return None
        raw = self._safe("get", lambda: self.backend.get(PREFIX + key))
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return None

    def delete(self, key: str) -> None:
        if self.distributed:
            self._safe("delete", lambda: self.backend.delete(PREFIX + key))

    def incr(self, key: str, ttl: Optional[float] = None) -> Optional[int]:
        """Shared counter value after incrementing, or None (not distributed / failure)."""
        if not self.distributed:
            return None
        return self._safe("incr", lambda: self.backend.incr(PREFIX + key, ttl))

    def hput_json(self, name: str, field: str, value: Any, ttl: Optional[float] = None) -> None:
        if not self.distributed:
            return
        data = json.dumps(value, default=str)

        def write() -> None:
            self.backend.hset(PREFIX + name, field, data)
            if ttl:
                self.backend.expire(PREFIX + name, ttl)
        self._safe("hset", write)

    def hgetall_json(self, name: str) -> Dict[str, Any]:
        if not self.distributed:
            return {}
        raw = self._safe("hgetall", lambda: self.backend.hgetall(PREFIX + name), {}) or {}
        out = {}
        for field, value in raw.items():
            try:
                out[field] = json.loads(value)
            except (TypeError, ValueError):
                continue
        return out

    def hdel(self, name: str, field: str) -> None:
        if self.distributed:
            self._safe("hdel", lambda: self.backend.hdel(PREFIX + name, field))

    # -------------------------------------------------------------- read models

    def mark_dirty(self, name: str, key: Optional[str]) -> None:
        if not self.distributed or not key:
            return
        with self._dirty_lock:
            self._dirty.setdefault(name, set()).add(str(key))

    def _write_model(self, name: str, key: str, data: Any, ttl: float) -> None:
        self.backend.hset(_rm_key(name, key), self.process_id,
                          json.dumps({"ts": time.time(), "data": data}, default=str))
        self.backend.expire(_rm_key(name, key), ttl)

    def flush_read_models(self) -> None:
        self._flush_read_models()

    def _flush_read_models(self) -> None:
        if not self.distributed:
            return
        with self._dirty_lock:
            dirty = {name: set(keys) for name, keys in self._dirty.items()}
            self._dirty.clear()
        for name, spec in list(_READ_MODELS.items()):
            provider, ttl = spec["provider"], spec["ttl"]
            if spec["periodic"]:
                snapshots = self._safe(f"read model {name}", lambda p=provider: p(None), {}) or {}
                for key, data in snapshots.items():
                    self._safe(f"publish {name}", lambda k=key, d=data: self._write_model(name, str(k), d, ttl))
                continue
            for key in dirty.get(name, ()):
                data = self._safe(f"read model {name}", lambda p=provider, k=key: p(k))
                if data is not None:
                    self._safe(f"publish {name}", lambda k=key, d=data: self._write_model(name, k, d, ttl))

    def read_model(self, name: str, key: str, *, include_self: bool = False) -> List[Dict[str, Any]]:
        """Fresh snapshots of ``name``/``key`` from every process, newest first:
        ``[{"process_id", "ts", "data"}]``."""
        if not self.distributed:
            return []
        ttl = float((_READ_MODELS.get(name) or {}).get("ttl") or 30.0)
        raw = self._safe("read model", lambda: self.backend.hgetall(_rm_key(name, str(key))), {}) or {}
        cutoff = time.time() - ttl
        out = []
        for pid, value in raw.items():
            if pid == self.process_id and not include_self:
                continue
            try:
                item = json.loads(value)
            except (TypeError, ValueError):
                continue
            if not isinstance(item, dict) or float(item.get("ts") or 0) < cutoff:
                continue
            out.append({"process_id": pid, "ts": item.get("ts"), "data": item.get("data")})
        out.sort(key=lambda r: -float(r["ts"] or 0))
        return out


# ---------------------------------------------------------------- process-wide instance

_coordinator: Optional[Coordinator] = None
_coordinator_lock = threading.Lock()
_override: contextvars.ContextVar[Optional[Coordinator]] = contextvars.ContextVar(
    "coordination_override", default=None)


def redis_url() -> str:
    try:
        from app.core.config import settings

        url = str(getattr(settings, "REDIS_URL", "") or "")
    except Exception:
        url = ""
    return url or os.environ.get("REDIS_URL", "")


def configured_backend() -> str:
    """``memory`` | ``redis`` from COORDINATION_BACKEND, else from REDIS_URL."""
    try:
        from app.core.config import settings

        explicit = str(getattr(settings, "COORDINATION_BACKEND", "") or "").strip().lower()
    except Exception:
        explicit = ""
    explicit = explicit or os.environ.get("COORDINATION_BACKEND", "").strip().lower()
    if explicit == "postgres":
        logger.error("COORDINATION_BACKEND=postgres is not implemented (the stack ships Redis); "
                     "using process-local state")
        return "memory"
    if explicit in ("memory", "redis"):
        if explicit == "redis" and not redis_url():
            logger.error("COORDINATION_BACKEND=redis without REDIS_URL; using process-local state")
            return "memory"
        return explicit
    if explicit:
        logger.error("Unknown COORDINATION_BACKEND=%r; using process-local state", explicit)
        return "memory"
    return "redis" if redis_url() else "memory"


def _setting(name: str, default: float) -> float:
    try:
        from app.core.config import settings

        return float(getattr(settings, name, default) or default)
    except Exception:
        return default


def build_default() -> Coordinator:
    owner_ttl = max(2.0, _setting("COORDINATION_OWNER_TTL_SECONDS", 20.0))
    timeout = max(0.5, _setting("COORDINATION_REQUEST_TIMEOUT_SECONDS", 5.0))
    if configured_backend() == "redis":
        try:
            return Coordinator(RedisBackend(url=redis_url()), owner_ttl=owner_ttl,
                               request_timeout=timeout)
        except Exception:
            logger.exception("coordination: Redis client could not be built; using process-local state")
    return Coordinator(MemoryBackend(), distributed=False, owner_ttl=owner_ttl,
                       request_timeout=timeout)


def get() -> Coordinator:
    """The coordinator of this process (or of the current ``as_process`` block)."""
    override = _override.get()
    if override is not None:
        return override
    global _coordinator
    if _coordinator is None:
        with _coordinator_lock:
            if _coordinator is None:
                _coordinator = build_default()
    return _coordinator


def set_coordinator(coordinator: Optional[Coordinator]) -> Optional[Coordinator]:
    """Replace the process-wide coordinator (tests); returns the previous one."""
    global _coordinator
    with _coordinator_lock:
        previous, _coordinator = _coordinator, coordinator
    return previous


@contextlib.contextmanager
def as_process(coordinator: Coordinator) -> Iterator[Coordinator]:
    """Route calls made in this block through ``coordinator`` (tests simulate a
    second process with it). Propagates into ``asyncio.to_thread``."""
    token = _override.set(coordinator)
    try:
        yield coordinator
    finally:
        _override.reset(token)


def start(loop: Optional[asyncio.AbstractEventLoop] = None) -> Coordinator:
    """Start this process's coordinator (FastAPI startup, worker main)."""
    coordinator = get()
    try:
        coordinator.start(loop or asyncio.get_running_loop())
    except RuntimeError:
        coordinator.start(loop)
    return coordinator


def shutdown() -> None:
    coordinator = _coordinator
    if coordinator is not None:
        coordinator.stop()


def distributed() -> bool:
    return get().distributed


def remote_owner(kind: str, key: Optional[str]) -> Optional[str]:
    if not key:
        return None
    coordinator = get()
    if not coordinator.distributed:
        return None
    return coordinator.remote_owner(kind, str(key))


def status() -> Dict[str, Any]:
    coordinator = get()
    return {"backend": coordinator.backend_name, "distributed": coordinator.distributed,
            "process_id": coordinator.process_id, "running": coordinator.running,
            "processes": coordinator.live_processes() if coordinator.running else
            [coordinator.process_id]}
