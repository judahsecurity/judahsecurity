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

Profiles come from ``settings.AGENT_EGRESS_PROFILE``; ``passthrough`` (the
default) disables the governor entirely.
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


def active_profile() -> EgressProfile:
    try:
        from app.core.config import settings

        name = str(getattr(settings, "AGENT_EGRESS_PROFILE", "passthrough") or "passthrough")
    except Exception:  # settings unavailable (e.g. a bare script)
        name = "passthrough"
    profile = PROFILES.get(name.strip().lower())
    if profile is None:
        logger.warning("Unknown AGENT_EGRESS_PROFILE %r; using passthrough", name)
        return PROFILES["passthrough"]
    return profile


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
                                                 "backoffs": 0, "cache_hits": 0})

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._hosts: dict[str, _HostState] = {}
        self._cache: OrderedDict[str, _CacheEntry] = OrderedDict()
        self.last_used = time.monotonic()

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
            if profile.rate_per_second > 0:
                state.tokens = min(float(profile.burst),
                                   state.tokens + (now - state.updated) * profile.rate_per_second)
                state.updated = now
                if state.tokens < 1.0:
                    return (1.0 - state.tokens) / profile.rate_per_second
                state.tokens -= 1.0
            state.in_flight += 1
            self.stats["requests"] += 1
            return 0.0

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
        return event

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
            governor = _registry[key] = EgressGovernor(profile=profile, scope=scope)
        governor.last_used = now
        return governor


def reset() -> None:
    with _registry_lock:
        _registry.clear()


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
                response.extensions = {**response.extensions, "egress_wait_s": waited}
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
    profile = active_profile()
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
