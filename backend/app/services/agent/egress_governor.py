"""Per-host egress governor shared by every specialist in one agent run.

Specialist contracts pace their own requests (``request_rate_per_second``,
``specialist_interval_ms``), but nothing capped the combined load several
parallel specialists put on one host. This module does, modeled on ARTEX's
``egress`` package:

* a token bucket per host (requests per second, with a small burst),
* a cap on concurrent in-flight requests per host,
* random jitter before each send,
* a cooldown after 429/503 that honors ``Retry-After`` and otherwise backs off
  exponentially up to a cap,
* an optional short-TTL cache for GETs that callers opt into per request.

Hosts are keyed by scheme + host + port. Governors are keyed by
(organization, session, run), so state never crosses tenants or runs; every
specialist task in a run inherits those context variables and shares one
governor.

The governor sits in the transport layer (``assessment_proxy.py``), so it runs
after the scope, RoE and pilot checks each tool already performs and never
replaces them. It never retries: a 429 or 503 is returned to the caller as is
(a probe may be measuring exactly that) and only delays the next request.

Profiles come from the organization's traffic settings (``egress_profile``,
changeable at runtime) or else ``settings.AGENT_EGRESS_PROFILE``;
``passthrough`` (the default) disables the governor entirely.

d4 depth:

* Per-host state (bucket, concurrency, cooldown) is shared by every run of an
  organization (``AGENT_EGRESS_PACE_SCOPE=org``), so two parallel runs against
  one host get the profile's rate between them, not each.
* With ``AGENT_EGRESS_DISTRIBUTED_PACING`` and a Redis coordination backend the
  org's per-host rate also holds across processes: each request claims a
  time slot (``SET NX PX``) and a cooldown is published to every process.
* Bot checkpoints (``bot_checkpoint.py``) in a response cool the host down and
  halve its rate for a while; the signal is returned to the caller.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import random
import sys
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

# Upper bound on a server-supplied Retry-After, so one response cannot park a
# run for hours. Larger values are clamped and recorded as such.
RETRY_AFTER_MAX_SECONDS = 300.0
# Poll interval while a host is at its concurrency cap.
_SLOT_POLL_SECONDS = 0.02
# Cache bounds per governor.
CACHE_MAX_ENTRIES = 256
CACHE_MAX_BODY_BYTES = 512 * 1024
# Governors for runs idle longer than this are dropped.
_IDLE_EVICT_SECONDS = 3600.0
# Headers that carry identity or a per-attempt marker; a request carrying one
# of the latter is never cached.
_NO_CACHE_REQUEST_HEADERS = ("x-aegis-verify",)


@dataclass(frozen=True)
class EgressProfile:
    name: str
    rate_per_second: float = 0.0     # 0 = no token bucket
    burst: int = 1
    max_concurrent: int = 0          # 0 = no concurrency cap
    jitter_ms: int = 0
    backoff_base_seconds: float = 0.0
    backoff_cap_seconds: float = 0.0
    cache_ttl_seconds: float = 0.0   # 0 = GET cache off

    @property
    def enabled(self) -> bool:
        return self.name != "passthrough"


PROFILES: dict[str, EgressProfile] = {
    "passthrough": EgressProfile("passthrough"),
    "quiet": EgressProfile("quiet", rate_per_second=2.0, burst=2, max_concurrent=2,
                           jitter_ms=250, backoff_base_seconds=2.0,
                           backoff_cap_seconds=120.0, cache_ttl_seconds=30.0),
    "balanced": EgressProfile("balanced", rate_per_second=8.0, burst=8, max_concurrent=4,
                              jitter_ms=100, backoff_base_seconds=1.0,
                              backoff_cap_seconds=60.0, cache_ttl_seconds=15.0),
    "aggressive": EgressProfile("aggressive", rate_per_second=25.0, burst=25,
                                max_concurrent=10, jitter_ms=0, backoff_base_seconds=0.5,
                                backoff_cap_seconds=30.0, cache_ttl_seconds=0.0),
}


def _env_profile_name() -> str:
    try:
        from app.core.config import settings

        return str(getattr(settings, "AGENT_EGRESS_PROFILE", "passthrough") or "passthrough")
    except Exception:  # settings unavailable (e.g. a bare script)
        return "passthrough"


_UNSET = object()
# Per-org profile override (agent_traffic_settings.egress_profile), cached:
# org -> (monotonic time, name or None). Refreshed off the event loop.
ORG_PROFILE_TTL = 10.0
_org_profiles: dict[str, tuple[float, str | None]] = {}
_org_refreshing: set = set()
_org_lock = threading.Lock()


def _load_org_profile(organization_id) -> str | None:
    try:
        from app.db.database import SessionLocal
        from app.models.agent_traffic_shaping import AgentTrafficSettings

        db = SessionLocal()
        try:
            row = db.get(AgentTrafficSettings, int(organization_id))
            value = getattr(row, "egress_profile", None) if row is not None else None
            return str(value) if value else None
        finally:
            db.close()
    except Exception:
        logger.debug("org egress profile unavailable", exc_info=True)
        return None


def _refresh_org_profile(key: str) -> None:
    try:
        value = _load_org_profile(key)
        with _org_lock:
            _org_profiles[key] = (time.monotonic(), value)
    finally:
        with _org_lock:
            _org_refreshing.discard(key)


def org_profile_name(organization_id) -> str | None:
    """The org's chosen profile name (None = the environment default).

    Never touches the database on the event loop: there a missing or stale
    entry is refreshed on a thread and the cached value (or None) is used.
    """
    if organization_id in (None, ""):
        return None
    key = str(organization_id)
    now = time.monotonic()
    with _org_lock:
        hit = _org_profiles.get(key)
    if hit and now - hit[0] < ORG_PROFILE_TTL:
        return hit[1]
    if _on_event_loop():
        with _org_lock:
            start = key not in _org_refreshing
            _org_refreshing.add(key)
        if start:
            threading.Thread(target=_refresh_org_profile, args=(key,), daemon=True,
                             name="egress-org-profile").start()
        return hit[1] if hit else None
    value = _load_org_profile(key)
    with _org_lock:
        _org_profiles[key] = (now, value)
    return value


def set_org_profile(organization_id, name: str | None) -> None:
    """Called after the org's setting changes, so this process applies it now."""
    with _org_lock:
        _org_profiles[str(organization_id)] = (time.monotonic(), name or None)


def active_profile(organization_id=_UNSET) -> EgressProfile:
    """The profile for an org (default: the current run's org), else the env's."""
    if organization_id is _UNSET:
        organization_id = current_scope()[0]
    name = org_profile_name(organization_id) or _env_profile_name()
    profile = PROFILES.get(str(name).strip().lower())
    if profile is None:
        logger.warning("Unknown egress profile %r; using passthrough", name)
        return PROFILES["passthrough"]
    return profile


def pace_scope() -> str:
    try:
        from app.core.config import settings

        value = str(getattr(settings, "AGENT_EGRESS_PACE_SCOPE", "org") or "org").strip().lower()
    except Exception:
        value = "org"
    return value if value in ("org", "run") else "org"


def checkpoint_cooldown_seconds() -> float:
    try:
        from app.core.config import settings

        value = float(getattr(settings, "AGENT_EGRESS_CHECKPOINT_COOLDOWN_SECONDS", 30.0))
    except Exception:
        value = 30.0
    return max(1.0, min(value, RETRY_AFTER_MAX_SECONDS))


def checkpoint_backoff_enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_EGRESS_CHECKPOINT_BACKOFF", True))
    except Exception:
        return True


def _distributed_pacing() -> bool:
    try:
        from app.core.config import settings

        if not getattr(settings, "AGENT_EGRESS_DISTRIBUTED_PACING", False):
            return False
        from app.services import coordination

        return coordination.distributed()
    except Exception:
        return False


def _background(fn, *args) -> None:
    threading.Thread(target=fn, args=args, daemon=True, name="egress-coord").start()


# Cross-process slots: a rate of r/s splits time into slots of 1/r s; each
# request claims the first free slot from now on with SET NX (64 ahead at
# most) and waits for it. A cooldown is a key every process checks.
_SLOT_LOOKAHEAD = 64


def global_slot_delay(key: str, rate: float, *, now: float | None = None) -> float:
    if rate <= 0:
        return 0.0
    try:
        from app.services import coordination

        coord = coordination.get()
        backend = coord.backend
        prefix = coordination.PREFIX
        now = time.time() if now is None else now
        blocked = backend.get(f"{prefix}egress:block:{key}")
        start = now
        if blocked:
            try:
                start = max(now, float(blocked))
            except ValueError:
                pass
        quantum = 1.0 / rate
        first = int(start / quantum)
        ttl = (_SLOT_LOOKAHEAD + 2) * quantum + (start - now) + 2.0
        for index in range(first, first + _SLOT_LOOKAHEAD):
            if backend.set(f"{prefix}egress:slot:{key}:{index}", "1", ttl=ttl, nx=True):
                return max(0.0, index * quantum - now)
        return max(0.0, (first + _SLOT_LOOKAHEAD) * quantum - now)
    except Exception:
        logger.debug("distributed egress pacing unavailable; local pacing only", exc_info=True)
        return 0.0


def publish_cooldown(key: str, delay: float) -> None:
    try:
        from app.services import coordination

        coord = coordination.get()
        until = time.time() + delay
        coord.backend.set(f"{coordination.PREFIX}egress:block:{key}", repr(until),
                          ttl=max(1.0, delay))
    except Exception:
        logger.debug("egress cooldown publish failed", exc_info=True)


def host_key(url: str) -> str:
    parts = urlsplit(str(url))
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        port = None
    port = port or (443 if scheme == "https" else 80)
    return f"{scheme}://{host}:{port}"


def parse_retry_after(value: str | None, *, now: float | None = None) -> float | None:
    """Seconds from a Retry-After header (delta-seconds or HTTP-date)."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.isdigit():
        return float(text)
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None:
        return None
    return max(0.0, when.timestamp() - (time.time() if now is None else now))


@dataclass
class _HostState:
    tokens: float
    updated: float
    in_flight: int = 0
    blocked_until: float = 0.0
    failures: int = 0
    # A bot checkpoint halves the rate until this time (monotonic).
    slow_until: float = 0.0
    checkpoint: dict | None = None
    checkpoints: int = 0


class _HostTable:
    """Per-host state shared by the governors of one pacing scope."""

    def __init__(self, key: tuple) -> None:
        self.key = key
        self.lock = threading.Lock()
        self.hosts: dict[str, _HostState] = {}
        self.last_used = time.monotonic()


@dataclass
class _CacheEntry:
    expires: float
    status: int
    headers: list[tuple[str, str]]
    body: bytes


@dataclass
class EgressGovernor:
    """Thread-safe: urllib probes run in worker threads, httpx on the loop."""

    profile: EgressProfile
    scope: tuple = ()
    events: deque = field(default_factory=lambda: deque(maxlen=100))
    stats: dict = field(default_factory=lambda: {"requests": 0, "waited_seconds": 0.0,
                                                 "backoffs": 0, "cache_hits": 0,
                                                 "checkpoints": 0})
    table: _HostTable | None = None

    def __post_init__(self) -> None:
        if self.table is None:
            self.table = _HostTable(("run", *self.scope))
        # The lock and host map belong to the pacing scope (org or run).
        self._lock = self.table.lock
        self._hosts: dict[str, _HostState] = self.table.hosts
        self._cache: OrderedDict[str, _CacheEntry] = OrderedDict()
        self.last_used = time.monotonic()

    def _rate(self, state: _HostState, now: float) -> float:
        rate = self.profile.rate_per_second
        return rate / 2.0 if rate > 0 and state.slow_until > now else rate

    # -- admission ---------------------------------------------------------
    def _try_admit(self, host: str) -> float:
        """Admit one request (0.0) or return how long to wait before retrying."""
        profile = self.profile
        now = time.monotonic()
        with self._lock:
            self.last_used = now
            state = self._hosts.get(host)
            if state is None:
                state = self._hosts[host] = _HostState(tokens=float(profile.burst), updated=now)
            if state.blocked_until > now:
                return state.blocked_until - now
            if profile.max_concurrent and state.in_flight >= profile.max_concurrent:
                return _SLOT_POLL_SECONDS
            rate = self._rate(state, now)
            if rate > 0:
                state.tokens = min(float(profile.burst), state.tokens + (now - state.updated) * rate)
                state.updated = now
                if state.tokens < 1.0:
                    return (1.0 - state.tokens) / rate
                state.tokens -= 1.0
            state.in_flight += 1
            self.stats["requests"] += 1
            self.table.last_used = now
            return 0.0

    # -- cross-process pacing (G1 coordination) ------------------------------
    def _distributed_key(self, host: str) -> str | None:
        if not _distributed_pacing():
            return None
        org = self.scope[0] if self.scope else None
        return hashlib.sha256(f"{org}|{host}".encode()).hexdigest()[:24]

    def global_delay(self, host: str) -> float:
        """Blocking: seconds to wait for this org's next slot on ``host``
        across processes (0 when not distributed or on any store error)."""
        key = self._distributed_key(host)
        if key is None:
            return 0.0
        state = self._hosts.get(host)
        rate = self._rate(state, time.monotonic()) if state else self.profile.rate_per_second
        return global_slot_delay(key, rate)

    def _publish_cooldown(self, host: str, delay: float) -> None:
        key = self._distributed_key(host)
        if key is not None and delay > 0:
            publish_cooldown(key, delay)

    def _jitter(self) -> float:
        return random.uniform(0, self.profile.jitter_ms / 1000) if self.profile.jitter_ms else 0.0

    async def acquire_async(self, url: str) -> float:
        host = host_key(url)
        started = time.monotonic()
        jitter = self._jitter()
        if jitter:
            await asyncio.sleep(jitter)
        while True:
            wait = self._try_admit(host)
            if wait <= 0:
                break
            await asyncio.sleep(wait)
        if _distributed_pacing():
            extra = await asyncio.to_thread(self.global_delay, host)
            if extra > 0:
                await asyncio.sleep(extra)
        waited = time.monotonic() - started
        self._add_wait(waited)
        return waited

    def acquire_sync(self, url: str) -> float:
        """Blocking acquire; only for worker threads, never the event loop."""
        host = host_key(url)
        started = time.monotonic()
        jitter = self._jitter()
        if jitter:
            time.sleep(jitter)
        while True:
            wait = self._try_admit(host)
            if wait <= 0:
                break
            time.sleep(wait)
        extra = self.global_delay(host)
        if extra > 0:
            time.sleep(extra)
        waited = time.monotonic() - started
        self._add_wait(waited)
        return waited

    def _add_wait(self, waited: float) -> None:
        with self._lock:
            self.stats["waited_seconds"] += waited

    def release(self, url: str, status: int | None,
                retry_after: str | None = None) -> dict | None:
        """Free the slot; on 429/503 start a cooldown. Returns the backoff event."""
        host = host_key(url)
        now = time.monotonic()
        with self._lock:
            state = self._hosts.get(host)
            if state is None:
                return None
            state.in_flight = max(0, state.in_flight - 1)
            if status not in (429, 503):
                if status is not None:
                    state.failures = 0
                return None
            state.failures += 1
            parsed = parse_retry_after(retry_after)
            if parsed is not None:
                delay, source = min(parsed, RETRY_AFTER_MAX_SECONDS), "retry-after"
            else:
                delay = min(self.profile.backoff_cap_seconds,
                            self.profile.backoff_base_seconds * (2 ** (state.failures - 1)))
                source = "exponential"
            state.blocked_until = max(state.blocked_until, now + delay)
            self.stats["backoffs"] += 1
            event = {"host": host, "status": status, "delay_seconds": round(delay, 3),
                     "source": source, "consecutive": state.failures, "at": time.time()}
            self.events.append(event)
        logger.warning("egress backoff host=%s status=%s delay=%.2fs source=%s",
                       host, status, delay, source)
        if _distributed_pacing():
            _background(self._publish_cooldown, host, delay)
        return event

    def note_checkpoint(self, url: str, checkpoint: dict) -> dict:
        """A bot checkpoint answered: cool the host down and halve its rate.

        Returns the event (also kept in ``events``) for the caller's signal.
        """
        host = host_key(url)
        now = time.monotonic()
        cooldown = checkpoint_cooldown_seconds()
        with self._lock:
            state = self._hosts.get(host)
            if state is None:
                state = self._hosts[host] = _HostState(tokens=0.0, updated=now)
            state.blocked_until = max(state.blocked_until, now + cooldown)
            state.slow_until = max(state.slow_until, now + cooldown * 10)
            state.tokens = 0.0
            state.checkpoint = {**checkpoint, "at": time.time()}
            state.checkpoints += 1
            self.stats["checkpoints"] = self.stats.get("checkpoints", 0) + 1
            event = {"host": host, "status": checkpoint.get("status"),
                     "delay_seconds": round(cooldown, 3), "source": "bot_checkpoint",
                     "vendor": checkpoint.get("vendor"), "marker": checkpoint.get("marker"),
                     "consecutive": state.checkpoints, "at": time.time()}
            self.events.append(event)
        logger.warning("egress bot checkpoint host=%s vendor=%s cooldown=%.0fs",
                       host, checkpoint.get("vendor"), cooldown)
        if _distributed_pacing():
            _background(self._publish_cooldown, host, cooldown)
        return {"vendor": checkpoint.get("vendor"), "marker": checkpoint.get("marker"),
                "host": host, "cooldown_seconds": round(cooldown, 1),
                "note": (f"{checkpoint.get('vendor')} bot checkpoint on {host}: the host is "
                         f"cooling down for {cooldown:.0f}s and paced at half rate; slow down, "
                         "do not retry in a loop.")}

    # -- GET cache ---------------------------------------------------------
    def cache_key(self, method: str, url: str, headers: dict | list) -> str | None:
        """Key over URL and every request header (identity included), or None."""
        if not self.profile.cache_ttl_seconds or str(method).upper() != "GET":
            return None
        items = sorted((str(k).lower(), str(v)) for k, v in
                       (headers.items() if isinstance(headers, dict) else headers))
        if any(name in _NO_CACHE_REQUEST_HEADERS for name, _ in items):
            return None
        if _verification_active():
            return None
        digest = hashlib.sha256()
        digest.update(str(url).encode())
        for name, value in items:
            digest.update(b"\0" + name.encode() + b"\0" + value.encode())
        return digest.hexdigest()

    def cache_get(self, key: str | None) -> _CacheEntry | None:
        if not key:
            return None
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            if entry.expires <= time.monotonic():
                self._cache.pop(key, None)
                return None
            self._cache.move_to_end(key)
            self.stats["cache_hits"] += 1
            return entry

    def cache_put(self, key: str | None, status: int, headers: list[tuple[str, str]],
                  body: bytes) -> bool:
        if not key or not cacheable_response(status, headers, body):
            return False
        with self._lock:
            self._cache[key] = _CacheEntry(time.monotonic() + self.profile.cache_ttl_seconds,
                                           status, list(headers), bytes(body))
            self._cache.move_to_end(key)
            while len(self._cache) > CACHE_MAX_ENTRIES:
                self._cache.popitem(last=False)
        return True


def cacheable_response(status: int, headers: list[tuple[str, str]], body: bytes) -> bool:
    if status != 200 or len(body) > CACHE_MAX_BODY_BYTES:
        return False
    for name, value in headers:
        lname = name.lower()
        if lname == "set-cookie":
            return False
        if lname == "cache-control" and any(token in value.lower()
                                            for token in ("no-store", "private")):
            return False
        if lname == "vary" and value.strip() == "*":
            return False
    return True


def _verification_active() -> bool:
    module = sys.modules.get("app.services.agent.evidence_store")
    run_var = getattr(module, "verification_run", None)
    try:
        return bool(run_var is not None and run_var.get())
    except Exception:
        return False


def _context_value(module_name: str, attribute: str):
    # Read context without importing heavy modules: if the module isn't loaded,
    # nothing has set the variable either.
    module = sys.modules.get(module_name)
    var = getattr(module, attribute, None)
    try:
        return var.get() if var is not None else None
    except Exception:
        return None


def current_scope() -> tuple:
    return (
        _context_value("app.services.agent.tools", "current_organization_id"),
        _context_value("app.services.agent.tools", "current_session_id"),
        _context_value("app.services.agent.action_ledger", "active_run_id"),
    )


_registry: dict[tuple, EgressGovernor] = {}
_tables: dict[tuple, _HostTable] = {}
_registry_lock = threading.Lock()


def current_governor() -> EgressGovernor | None:
    """The governor for this run, or None under ``passthrough``."""
    profile = active_profile()
    if not profile.enabled:
        return None
    scope = current_scope()
    key = (profile.name, *scope)
    now = time.monotonic()
    with _registry_lock:
        governor = _registry.get(key)
        if governor is None:
            for stale in [k for k, g in _registry.items()
                          if now - g.last_used > _IDLE_EVICT_SECONDS]:
                _registry.pop(stale, None)
            for stale in [k for k, t in _tables.items()
                          if now - t.last_used > _IDLE_EVICT_SECONDS]:
                _tables.pop(stale, None)
            table = None
            if pace_scope() == "org" and scope[0] is not None:
                table_key = ("org", profile.name, str(scope[0]))
                table = _tables.get(table_key)
                if table is None:
                    table = _tables[table_key] = _HostTable(table_key)
            governor = _registry[key] = EgressGovernor(profile=profile, scope=scope, table=table)
        governor.last_used = now
        return governor


def reset() -> None:
    with _registry_lock:
        _registry.clear()
        _tables.clear()
    with _org_lock:
        _org_profiles.clear()


def record_backoff(event: dict | None) -> None:
    """Write a backoff to the run's action ledger, best effort."""
    if not event:
        return
    run_id = _context_value("app.services.agent.action_ledger", "active_run_id")
    if not run_id:
        return
    try:
        import uuid

        from app.services.agent.action_ledger import append_action

        append_action(run_id, uuid.uuid4().hex, "backoff", "egress_governor",
                      target=event["host"], phase="egress",
                      detail=(f"status={event['status']} delay={event['delay_seconds']}s "
                              f"source={event['source']} consecutive={event['consecutive']}"))
    except Exception:
        logger.debug("egress backoff ledger write failed", exc_info=True)


# -- httpx adapter ------------------------------------------------------------
try:
    import httpx as _httpx

    class GovernedAsyncTransport(_httpx.AsyncBaseTransport):
        """Wraps the real transport; the governor is looked up per request so a
        client created in one context still uses the sender's run scope.

        Per-request opt-in to the GET cache: ``extensions={"egress_cache": True}``.
        The time spent waiting is reported as ``response.extensions["egress_wait_s"]``
        so callers that time requests can subtract it.
        """

        def __init__(self, inner: _httpx.AsyncBaseTransport):
            self._inner = inner

        async def handle_async_request(self, request: _httpx.Request) -> _httpx.Response:
            governor = current_governor()
            if governor is None:
                return await self._inner.handle_async_request(request)
            url = str(request.url)
            key = (governor.cache_key(request.method, url, list(request.headers.items()))
                   if request.extensions.get("egress_cache") else None)
            hit = governor.cache_get(key)
            if hit is not None:
                return _httpx.Response(hit.status, headers=hit.headers, content=hit.body,
                                       request=request,
                                       extensions={"egress_cache_hit": True, "egress_wait_s": 0.0})
            waited = await governor.acquire_async(url)
            status = None
            retry_after = None
            try:
                response = await self._inner.handle_async_request(request)
                status = response.status_code
                retry_after = response.headers.get("retry-after")
                if key and status == 200:
                    length = response.headers.get("content-length", "")
                    if length.isdigit() and int(length) <= CACHE_MAX_BODY_BYTES:
                        body = await response.aread()
                        await response.aclose()
                        governor.cache_put(key, status, list(response.headers.items()), body)
                        response = _httpx.Response(status, headers=response.headers, content=body,
                                                   request=request,
                                                   extensions=dict(response.extensions))
                checkpoint = None
                if _may_be_checkpoint(status, response.headers):
                    body = await response.aread()
                    await response.aclose()
                    checkpoint = _checkpoint_for(status, list(response.headers.items()), body)
                    response = _httpx.Response(status, headers=response.headers, content=body,
                                               request=request,
                                               extensions=dict(response.extensions))
                response.extensions = {**response.extensions, "egress_wait_s": waited}
                if checkpoint:
                    signal = governor.note_checkpoint(url, checkpoint)
                    response.extensions["bot_checkpoint"] = signal
                    await asyncio.to_thread(record_backoff, governor.events[-1])
                return response
            finally:
                event = governor.release(url, status, retry_after)
                if event:
                    await asyncio.to_thread(record_backoff, event)

        async def aclose(self) -> None:
            await self._inner.aclose()
except ImportError:  # pragma: no cover - httpx is a hard dependency
    GovernedAsyncTransport = None  # type: ignore[assignment,misc]


# -- urllib adapter -----------------------------------------------------------
class GovernedOpener:
    """Wraps an ``OpenerDirector``; ``open`` is governed, the rest delegates.

    Per-request opt-in to the GET cache: set ``request.egress_cache = True``.
    The response (or raised ``HTTPError``) carries ``egress_wait_s`` and, for a
    cache hit, ``egress_cache_hit = True``. Only call from worker threads.
    """

    def __init__(self, opener):
        self._opener = opener

    def __getattr__(self, name):
        return getattr(self._opener, name)

    def open(self, request, data=None, timeout=None, **kwargs):
        from urllib.error import HTTPError
        from urllib.request import Request

        if timeout is not None:
            kwargs["timeout"] = timeout
        governor = current_governor()
        if governor is None or _on_event_loop():
            # Never sleep on the event loop; callers are expected to use
            # asyncio.to_thread, and a stray synchronous call goes unpaced.
            if governor is not None:
                logger.warning("governed urllib open called on the event loop; not paced")
            return self._opener.open(request, data, **kwargs)
        if not isinstance(request, Request):
            request = Request(request)
        url = request.full_url
        key = (governor.cache_key(request.get_method(), url, request.header_items())
               if getattr(request, "egress_cache", False) and data is None
               and request.data is None else None)
        hit = governor.cache_get(key)
        if hit is not None:
            return _cached_urllib_response(url, hit)
        waited = governor.acquire_sync(url)
        status = None
        retry_after = None
        try:
            try:
                response = self._opener.open(request, data, **kwargs)
            except HTTPError as error:
                status, retry_after = error.code, error.headers.get("Retry-After")
                error.egress_wait_s = waited
                raise
            status = getattr(response, "status", None) or response.getcode()
            retry_after = response.headers.get("Retry-After")
            if _may_be_checkpoint(status, response.headers):
                with response:
                    body = response.read()
                entry = _CacheEntry(0.0, status, list(response.headers.items()), body)
                response = _cached_urllib_response(response.geturl(), entry, hit=False)
                checkpoint = _checkpoint_for(status, entry.headers, body)
                if checkpoint:
                    response.bot_checkpoint = governor.note_checkpoint(url, checkpoint)
                    record_backoff(governor.events[-1])
            if key and status == 200:
                length = response.headers.get("Content-Length", "")
                if length.isdigit() and int(length) <= CACHE_MAX_BODY_BYTES:
                    with response:
                        body = response.read()
                    entry = _CacheEntry(0.0, status, list(response.headers.items()), body)
                    governor.cache_put(key, status, entry.headers, body)
                    response = _cached_urllib_response(response.geturl(), entry, hit=False)
            response.egress_wait_s = waited
            return response
        finally:
            record_backoff(governor.release(url, status, retry_after))


_CHECKPOINT_READ_LIMIT = 256 * 1024


def _may_be_checkpoint(status, headers) -> bool:
    """Worth reading the body to look for a bot checkpoint?

    Only HTML-ish answers with a challenge status, and on a 200 only a small
    page with a declared length, so normal downloads are never buffered here.
    """
    if not checkpoint_backoff_enabled():
        return False
    from app.services.agent.bot_checkpoint import CHALLENGE_STATUSES, SMALL_PAGE

    if status not in CHALLENGE_STATUSES:
        return False
    ctype = str(headers.get("content-type") or headers.get("Content-Type") or "").lower()
    if ctype and "html" not in ctype and "text/plain" not in ctype:
        return False
    length = str(headers.get("content-length") or headers.get("Content-Length") or "")
    if status == 200:
        return length.isdigit() and int(length) < SMALL_PAGE
    return not length or (length.isdigit() and int(length) <= _CHECKPOINT_READ_LIMIT)


def _checkpoint_for(status, headers, body) -> dict | None:
    from app.services.agent.bot_checkpoint import detect

    try:
        return detect(status, headers, body)
    except Exception:
        return None


def checkpoint_signal(status, headers, body, extension=None) -> dict | None:
    """The bot-checkpoint signal for a tool result: the governor's (with its
    cooldown) when it saw one, else a detection without a slow-down
    (passthrough profile)."""
    if isinstance(extension, dict) and extension:
        return extension
    if not checkpoint_backoff_enabled():
        return None
    found = _checkpoint_for(status, headers, body)
    if not found:
        return None
    return {**found, "note": (f"{found['vendor']} bot checkpoint: the response is a challenge "
                              "page, not the application; slow down and do not retry in a loop.")}


def sandbox_pace(organization_id) -> dict | None:
    """Pacing for a sandbox job, enforced per host by probe-egress (d4).

    The key is a hash of the org, so every job of the org shares the host
    buckets in probe-egress; nothing identifying leaves the backend."""
    profile = active_profile(organization_id)
    if not profile.enabled and not checkpoint_backoff_enabled():
        return None
    out = {"key": hashlib.sha256(f"org:{organization_id}".encode()).hexdigest()[:16],
           "checkpoint_backoff": checkpoint_backoff_enabled(),
           "checkpoint_cooldown_seconds": checkpoint_cooldown_seconds()}
    if profile.enabled:
        out.update(profile=profile.name, rate_per_second=profile.rate_per_second,
                   burst=profile.burst, max_concurrent=profile.max_concurrent,
                   backoff_base_seconds=profile.backoff_base_seconds,
                   backoff_cap_seconds=profile.backoff_cap_seconds)
    return out


def _on_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def _cached_urllib_response(url: str, entry: _CacheEntry, *, hit: bool = True):
    import io
    from http.client import HTTPMessage
    from urllib.response import addinfourl

    message = HTTPMessage()
    for name, value in entry.headers:
        message[name] = value
    response = addinfourl(io.BytesIO(entry.body), message, url, entry.status)
    response.egress_cache_hit = hit
    response.egress_wait_s = 0.0
    return response


# -- noise status (T48) -------------------------------------------------------
def snapshot(organization_id, session_id) -> dict:
    """The active profile and live per-host counters of a session's governors."""
    profile = active_profile(organization_id)
    now = time.monotonic()
    runs = []
    with _registry_lock:
        governors = [(key, g) for key, g in _registry.items()
                     if len(key) >= 3 and str(key[1]) == str(organization_id)
                     and str(key[2]) == str(session_id)]
    for key, governor in governors:
        with governor._lock:
            hosts = []
            for host, state in governor._hosts.items():
                tokens = state.tokens
                if governor.profile.rate_per_second > 0:
                    tokens = min(float(governor.profile.burst),
                                 tokens + (now - state.updated) * governor.profile.rate_per_second)
                hosts.append({
                    "host": host, "in_flight": state.in_flight,
                    "tokens": round(tokens, 2),
                    "cooldown_seconds": round(max(0.0, state.blocked_until - now), 2),
                    "consecutive_backoffs": state.failures,
                    "slowed_seconds": round(max(0.0, state.slow_until - now), 1),
                    "checkpoints": state.checkpoints,
                    **({"last_checkpoint": dict(state.checkpoint)} if state.checkpoint else {}),
                })
            stats = dict(governor.stats)
            events = list(governor.events)[-20:]
            idle = now - governor.last_used
            cache_entries = len(governor._cache)
        stats["waited_seconds"] = round(float(stats.get("waited_seconds") or 0.0), 3)
        runs.append({"run_id": key[3] if len(key) > 3 else None, "profile": key[0],
                     "stats": stats, "hosts": sorted(hosts, key=lambda h: h["host"]),
                     "recent_backoffs": events, "idle_seconds": round(idle, 1),
                     "cache_entries": cache_entries})
    return {
        "pace_scope": pace_scope(),
        "distributed_pacing": _distributed_pacing(),
        "org_profile": org_profile_name(organization_id),
        "profile": {"name": profile.name, "enabled": profile.enabled,
                    "rate_per_second": profile.rate_per_second, "burst": profile.burst,
                    "max_concurrent": profile.max_concurrent, "jitter_ms": profile.jitter_ms,
                    "backoff_base_seconds": profile.backoff_base_seconds,
                    "backoff_cap_seconds": profile.backoff_cap_seconds,
                    "cache_ttl_seconds": profile.cache_ttl_seconds},
        "runs": runs,
    }


# -- shared read model (G1) ---------------------------------------------------
# Every process publishes the live counters of its governors per session on
# each coordination heartbeat (``noise`` read model, short TTL), so the noise
# panel works from any API replica while the run is elsewhere.

NOISE_READ_MODEL_TTL = 15.0


def _published_noise(_key=None) -> dict:
    with _registry_lock:
        scopes = {(str(k[1]), str(k[2])) for k in _registry
                  if len(k) >= 3 and k[1] is not None and k[2]}
    out = {}
    for org, session in scopes:
        runs = snapshot(org, session)["runs"]
        if runs:
            out[f"{org}:{session}"] = runs
    return out


def shared_runs(organization_id, session_id) -> list:
    """Governor runs of this session published by other processes."""
    try:
        from app.services import coordination

        rows = coordination.get().read_model("noise", f"{organization_id}:{session_id}")
    except Exception:
        return []
    runs = []
    for row in rows:
        for run in row.get("data") or []:
            if isinstance(run, dict):
                runs.append(dict(run, process_id=row["process_id"]))
    return runs


def _register_read_model() -> None:
    from app.services.coordination import read_model

    read_model("noise", ttl=NOISE_READ_MODEL_TTL, periodic=True)(_published_noise)


_register_read_model()


def purge_session(organization_id, session_id: str) -> int:
    """Drop a deleted session's governors (pacing, backoff), any run id (sec3)."""
    dropped = 0
    with _registry_lock:
        for key in [k for k in _registry
                    if len(k) >= 3 and k[2] == session_id
                    and (organization_id is None or k[1] in (organization_id, str(organization_id)))]:
            _registry.pop(key, None)
            dropped += 1
    return dropped


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("egress_governor", lambda ctx: purge_session(ctx.organization_id, ctx.session_id))
