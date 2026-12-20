"""Target outage detection for agent traffic (x2, T80).

When a target goes down mid-run, specialists keep spending budget, and the
gateway errors and connection failures they collect read like negatives
("tested clean", killed hypotheses, "not injectable" facts). This module
watches the run's own traffic per host and turns a real outage into a
paused host and ``target_unavailable`` outcomes instead.

* **Streak.** Per (organization, session) and per origin
  (``scheme://host:port``), consecutive gateway/unavailable answers (502,
  503, 504, 520-524, 530) and transport failures (connect/read errors and
  timeouts). Any other answer, 500 included (payloads routinely cause 500s),
  resets the streak.
* **Suspect.** A host that answered normally earlier in the run and then
  fails ``AGENT_TARGET_OUTAGE_THRESHOLD`` times in a row on at least two
  routes is suspected down. The planner gets a warning block.
* **Liveness probe.** The next request to that host first runs one light,
  in-scope ``GET /`` on the origin. A normal answer clears the suspicion (the
  failures were route-specific). A failure marks the host ``down``.
* **Pause.** While a host is down, agent requests to it wait (re-probing every
  ``AGENT_TARGET_OUTAGE_PROBE_SECONDS``) up to
  ``AGENT_TARGET_OUTAGE_WAIT_SECONDS`` and then fail with
  :class:`TargetUnavailable`. Other hosts and the run itself keep going. Any
  normal answer (probe or traffic) ends the outage; work resumes on its own.
* **Outcomes.** Outage windows are kept (bounded), so writers can ask
  :func:`outcome_during_outage` whether a negative was observed while the host
  was down and record ``target_unavailable`` instead.

Bounded everywhere: monitors per process, hosts per monitor, routes per
streak, windows and notes per host. Never raises into the transport.

Idea from ARTEX (per-task target health with a delayed liveness probe);
independent implementation over Prowl's transport hooks.
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Deque, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

OUTCOME = "target_unavailable"
FAILURE_STATUSES = frozenset({502, 503, 504, 520, 521, 522, 523, 524, 530})
DEFAULT_THRESHOLD = 15
DEFAULT_PROBE_SECONDS = 15.0
DEFAULT_WAIT_SECONDS = 60.0
MIN_ROUTES = 2
MAX_MONITORS = 128
MAX_HOSTS = 256
MAX_ROUTES = 16
MAX_WINDOWS = 20
MAX_NOTES = 20
PROBE_TIMEOUT_SECONDS = 10.0
# Recovered outages stay visible to the planner this long.
RECOVERED_NOTE_SECONDS = 600.0

HEADER = (
    "## Target health (planner only)\n"
    "Hosts that stopped answering during this run. Work on a host that is down is paused "
    "until it answers again; results from that window are target_unavailable, not "
    "negatives. Plan on other hosts, or re-check what was tested during the outage once "
    "the host is back."
)


class TargetUnavailable(RuntimeError):
    """The request's host is in an outage; nothing was sent."""

    outcome = OUTCOME


def _setting(name: str, default: Any) -> Any:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return default
    return getattr(settings, name, default)


def enabled() -> bool:
    return bool(_setting("AGENT_TARGET_HEALTH", False))


def threshold() -> int:
    try:
        return max(3, int(_setting("AGENT_TARGET_OUTAGE_THRESHOLD", DEFAULT_THRESHOLD)))
    except (TypeError, ValueError):
        return DEFAULT_THRESHOLD


def probe_seconds() -> float:
    try:
        return max(0.0, float(_setting("AGENT_TARGET_OUTAGE_PROBE_SECONDS", DEFAULT_PROBE_SECONDS)))
    except (TypeError, ValueError):
        return DEFAULT_PROBE_SECONDS


def wait_seconds() -> float:
    try:
        return max(0.0, float(_setting("AGENT_TARGET_OUTAGE_WAIT_SECONDS", DEFAULT_WAIT_SECONDS)))
    except (TypeError, ValueError):
        return DEFAULT_WAIT_SECONDS


def origin_key(url: str) -> str:
    """``scheme://host:port`` of ``url`` ("" when it has no host)."""
    try:
        parts = urlsplit(str(url or ""))
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            return ""
        scheme = (parts.scheme or "http").lower()
        try:
            port = parts.port
        except ValueError:
            port = None
        port = port or (443 if scheme == "https" else 80)
        if ":" in host:
            host = f"[{host}]"
        return f"{scheme}://{host}:{port}"
    except Exception:
        return ""


def _route(url: str) -> str:
    try:
        return urlsplit(str(url or "")).path or "/"
    except Exception:
        return "/"


def is_failure_status(status: Any) -> bool:
    try:
        return int(status) in FAILURE_STATUSES
    except (TypeError, ValueError):
        return False


def is_transport_failure(exc: BaseException) -> bool:
    """A failure of the target's network path (not our own guard or the proxy)."""
    if isinstance(exc, (TargetUnavailable, asyncio.CancelledError)):
        return False
    try:
        import httpx

        if isinstance(exc, httpx.TransportError):
            return not isinstance(exc, (httpx.UnsupportedProtocol, httpx.ProxyError))
    except Exception:  # pragma: no cover
        pass
    return isinstance(exc, (ConnectionError, TimeoutError, asyncio.TimeoutError))


@dataclass
class HostHealth:
    origin: str
    seen_ok: bool = False
    streak: int = 0
    streak_started: float = 0.0
    routes: List[str] = field(default_factory=list)
    state: str = "up"  # up | suspect | down
    since: float = 0.0
    last_probe: float = 0.0
    probes: int = 0
    generation: int = 0
    last_failure: str = ""
    windows: Deque[Tuple[float, Optional[float]]] = field(
        default_factory=lambda: deque(maxlen=MAX_WINDOWS))
    unavailable: int = 0
    recovered_at: float = 0.0
    lock: Optional[asyncio.Lock] = None

    def brief(self) -> Dict[str, Any]:
        return {"origin": self.origin, "state": self.state, "streak": self.streak,
                "routes": list(self.routes[:6]), "since": round(self.since, 3),
                "probes": self.probes, "last_failure": self.last_failure,
                "requests_refused": self.unavailable, "generation": self.generation,
                "recovered_at": round(self.recovered_at, 3) if self.recovered_at else None,
                "outages": [{"start": round(s, 3), "end": round(e, 3) if e else None}
                            for s, e in list(self.windows)[-5:]]}


Prober = Callable[[str], Awaitable[bool]]


class TargetHealth:
    """Per-run host health. Thread-safe; the async gate runs on the run's loop."""

    def __init__(self, organization_id: Any = None, session_id: Any = None) -> None:
        self.organization_id = organization_id
        self.session_id = session_id
        self.hosts: "OrderedDict[str, HostHealth]" = OrderedDict()
        self.notes: Deque[Dict[str, Any]] = deque(maxlen=MAX_NOTES)
        self._lock = threading.Lock()
        self.last_used = time.monotonic()

    # -- observation ---------------------------------------------------------
    def _host(self, origin: str) -> HostHealth:
        found = self.hosts.get(origin)
        if found is None:
            found = self.hosts[origin] = HostHealth(origin=origin)
            while len(self.hosts) > MAX_HOSTS:
                # Never evict a host that is in an outage.
                victim = next((k for k, h in self.hosts.items() if h.state == "up"), None)
                if victim is None:
                    break
                self.hosts.pop(victim)
        return found

    def observe(self, url: str, *, status: Any = None, error: Optional[str] = None,
                at: Optional[float] = None) -> Optional[str]:
        """Record one response (``status``) or transport failure (``error``).

        Returns ``"suspect"`` when this observation opened an outage,
        ``"recovered"`` when it ended one, else None."""
        origin = origin_key(url)
        if not origin:
            return None
        now = time.time() if at is None else at
        failed = error is not None or is_failure_status(status)
        with self._lock:
            self.last_used = time.monotonic()
            host = self._host(origin)
            if not failed:
                return self._mark_ok(host, now)
            if host.streak == 0:
                host.streak_started = now
                host.routes = []
            host.streak += 1
            route = _route(url)
            if route not in host.routes and len(host.routes) < MAX_ROUTES:
                host.routes.append(route)
            host.last_failure = (f"status {int(status)}" if error is None
                                 else f"transport: {str(error)[:80]}")
            if (host.state == "up" and host.seen_ok and host.streak >= threshold()
                    and len(host.routes) >= MIN_ROUTES):
                host.state = "suspect"
                host.since = host.streak_started
                host.generation += 1
                host.windows.append((host.streak_started, None))
                self.notes.append({"kind": "suspect", "origin": origin, "at": now,
                                   "streak": host.streak, "routes": list(host.routes[:4]),
                                   "last_failure": host.last_failure,
                                   "generation": host.generation})
                logger.warning("target health: %s suspected down after %d failures on %d routes",
                               origin, host.streak, len(host.routes))
                return "suspect"
        return None

    def _mark_ok(self, host: HostHealth, now: float) -> Optional[str]:
        host.seen_ok = True
        host.streak = 0
        host.routes = []
        if host.state == "up":
            return None
        previous = host.state
        host.state = "up"
        host.recovered_at = now
        if host.windows and host.windows[-1][1] is None:
            start, _ = host.windows[-1]
            host.windows[-1] = (start, now)
        self.notes.append({"kind": "recovered", "origin": host.origin, "at": now,
                           "was": previous, "generation": host.generation})
        logger.info("target health: %s answers again", host.origin)
        return "recovered"

    # -- queries ---------------------------------------------------------------
    def state(self, url: str) -> str:
        host = self.hosts.get(origin_key(url))
        return host.state if host is not None else "up"

    def in_outage(self, url: str, at: Optional[float] = None) -> bool:
        """True when ``url``'s host is in an outage now, or was at time ``at``."""
        host = self.hosts.get(origin_key(url))
        if host is None:
            return False
        if at is None:
            return host.state != "up"
        for start, end in list(host.windows):
            if start <= at and (end is None or at <= end):
                return True
        return False

    def overlaps(self, url: str, start: float, end: Optional[float] = None) -> bool:
        """True when an outage of ``url``'s host overlaps ``[start, end]``."""
        host = self.hosts.get(origin_key(url))
        if host is None:
            return False
        end = time.time() if end is None else end
        for w_start, w_end in list(host.windows):
            if w_start <= end and (w_end is None or w_end >= start):
                return True
        return False

    # -- the gate ----------------------------------------------------------------
    async def _probe(self, host: HostHealth, prober: Optional[Prober]) -> bool:
        host.last_probe = time.monotonic()
        host.probes += 1
        if prober is None:
            return False
        try:
            ok = bool(await asyncio.wait_for(prober(host.origin + "/"),
                                             timeout=PROBE_TIMEOUT_SECONDS + 1))
        except asyncio.CancelledError:
            raise
        except Exception:
            ok = False
        if ok:
            with self._lock:
                self._mark_ok(host, time.time())
        return ok

    async def gate(self, url: str, prober: Optional[Prober] = None, *,
                   wait: Optional[float] = None) -> None:
        """Wait while ``url``'s host is in an outage; raise TargetUnavailable
        when it is still down after ``wait`` seconds."""
        host = self.hosts.get(origin_key(url))
        if host is None or host.state == "up":
            return
        if host.lock is None:
            host.lock = asyncio.Lock()
        budget = wait_seconds() if wait is None else max(0.0, float(wait))
        deadline = time.monotonic() + budget
        interval = probe_seconds()
        while host.state != "up":
            async with host.lock:
                if host.state == "up":
                    return
                due = host.probes == 0 or time.monotonic() - host.last_probe >= interval
                if due:
                    ok = await self._probe(host, prober)
                    if ok:
                        return
                    if host.state == "suspect":
                        with self._lock:
                            host.state = "down"
                            self.notes.append({"kind": "down", "origin": host.origin,
                                               "at": time.time(), "generation": host.generation})
                        logger.warning("target health: %s did not answer the liveness probe; "
                                       "pausing work on it", host.origin)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            next_probe = max(0.05, interval - (time.monotonic() - host.last_probe))
            await asyncio.sleep(min(remaining, next_probe))
        if host.state != "up":
            host.unavailable += 1
            raise TargetUnavailable(
                f"{OUTCOME}: {host.origin} is not answering (last: {host.last_failure or 'n/a'}); "
                "work on this host is paused until it answers again. Record results from this "
                "window as target_unavailable, not as negatives.")

    # -- planner -------------------------------------------------------------------
    def planner_rows(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        now = time.time() if now is None else now
        rows = []
        for host in list(self.hosts.values()):
            if host.state != "up":
                rows.append({"origin": host.origin, "state": host.state,
                             "for_seconds": int(max(0.0, now - host.since)),
                             "routes": list(host.routes[:4]), "last_failure": host.last_failure})
            elif host.recovered_at and now - host.recovered_at <= RECOVERED_NOTE_SECONDS:
                rows.append({"origin": host.origin, "state": "recovered",
                             "ago_seconds": int(now - host.recovered_at)})
        return rows

    def snapshot(self) -> Dict[str, Any]:
        return {"hosts": [h.brief() for h in list(self.hosts.values())
                          if h.state != "up" or h.windows],
                "notes": list(self.notes)}


_MONITORS: "OrderedDict[Tuple[str, str], TargetHealth]" = OrderedDict()
_MONITORS_LOCK = threading.Lock()


def _context() -> Tuple[Any, Any]:
    import sys

    module = sys.modules.get("app.services.agent.tools")
    if module is None:
        return None, None
    try:
        return module.current_organization_id.get(), module.current_session_id.get()
    except Exception:
        return None, None


def monitor(organization_id: Any = None, session_id: Any = None, *,
            create: bool = True) -> Optional[TargetHealth]:
    """The run's monitor (from the tool context when ids are not given)."""
    if organization_id is None and session_id is None:
        organization_id, session_id = _context()
    if not session_id:
        return None
    key = (str(organization_id), str(session_id))
    with _MONITORS_LOCK:
        found = _MONITORS.get(key)
        if found is None:
            if not create:
                return None
            found = _MONITORS[key] = TargetHealth(organization_id, session_id)
            while len(_MONITORS) > MAX_MONITORS:
                _MONITORS.popitem(last=False)
        else:
            _MONITORS.move_to_end(key)
        return found


def observe(url: str, *, status: Any = None, error: Optional[str] = None) -> Optional[str]:
    """Record an observation for the current run. Never raises."""
    if not enabled():
        return None
    try:
        found = monitor()
        if found is None:
            return None
        return found.observe(url, status=status, error=error)
    except Exception:
        logger.debug("target health observe failed", exc_info=True)
        return None


def observe_exception(url: str, exc: BaseException) -> Optional[str]:
    if not is_transport_failure(exc):
        return None
    return observe(url, error=type(exc).__name__)


async def httpx_response_hook(response) -> None:
    """httpx response hook for every assessment client: record the status."""
    try:
        if response.request.extensions.get("prowl_target_health_probe"):
            return
        observe(str(response.request.url), status=response.status_code)
    except Exception:
        logger.debug("target health hook failed", exc_info=True)


def in_outage(url: str, at: Optional[float] = None, *, organization_id: Any = None,
              session_id: Any = None) -> bool:
    if not enabled():
        return False
    found = monitor(organization_id, session_id, create=False)
    return bool(found and found.in_outage(url, at))


def outcome_during_outage(url: str, *, at: Optional[float] = None, start: Optional[float] = None,
                          end: Optional[float] = None, status: Any = None,
                          organization_id: Any = None, session_id: Any = None) -> str:
    """``"target_unavailable"`` when a result for ``url`` cannot count as a
    negative: the host is (or was, at ``at`` / during ``[start, end]``) in an
    outage, or the cited response itself was a gateway/unavailable answer.
    "" otherwise."""
    if is_failure_status(status):
        return OUTCOME
    if not enabled():
        return ""
    found = monitor(organization_id, session_id, create=False)
    if found is None:
        return ""
    if start is not None:
        return OUTCOME if found.overlaps(url, start, end) else ""
    return OUTCOME if found.in_outage(url, at) else ""


def host_in_outage(hostname: str, *, organization_id: Any = None, session_id: Any = None) -> bool:
    """True when any origin of ``hostname`` is in an outage now."""
    if not enabled() or not hostname:
        return False
    found = monitor(organization_id, session_id, create=False)
    if found is None:
        return False
    name = str(hostname).lower().strip("[]")
    for host in list(found.hosts.values()):
        if host.state == "up":
            continue
        try:
            if (urlsplit(host.origin).hostname or "").lower() == name:
                return True
        except ValueError:
            continue
    return False


async def liveness_probe(manager: Any, origin_url: str) -> bool:
    """One light, in-scope ``GET /`` on the origin; True for a normal answer."""
    try:
        from app.services.agent.assessment_scope import assert_url_in_scope

        assert_url_in_scope(manager, origin_url)
    except Exception:
        return False  # out of scope: never probe it; recovery comes from traffic
    try:
        import httpx

        from app.services.agent.assessment_proxy import (
            assessment_httpx_options, pin_assessment_options,
        )

        async with httpx.AsyncClient(
            timeout=PROBE_TIMEOUT_SECONDS, follow_redirects=False,
            **pin_assessment_options(assessment_httpx_options()),
        ) as client:
            request = client.build_request("GET", origin_url)
            request.extensions["prowl_target_health_probe"] = True
            request.extensions["prowl_write_recorded"] = True
            response = await client.send(request)
            return not is_failure_status(response.status_code)
    except Exception:
        return False


async def gate(manager: Any, url: str) -> None:
    """Pause a request to a host in an outage (raises TargetUnavailable)."""
    if not enabled():
        return
    found = monitor()
    if found is None or found.state(url) == "up":
        return

    async def prober(origin_url: str) -> bool:
        return await liveness_probe(manager, origin_url)

    await found.gate(url, prober)


def planner_block(organization_id: Any = None, session_id: Any = None, env: Any = None) -> str:
    """Planner-only data block about hosts in (or just out of) an outage."""
    if not enabled():
        return ""
    try:
        found = monitor(organization_id, session_id, create=False)
        rows = found.planner_rows() if found is not None else []
        if not rows:
            return ""
        from app.services.agent.content_shield import DataEnvelope, neutralize_markers

        env = env or DataEnvelope()
        lines = []
        for row in rows[:8]:
            if row["state"] == "recovered":
                lines.append(f"{row['origin']}: answering again ({row['ago_seconds']}s ago); "
                             "re-check work that ended target_unavailable")
            else:
                lines.append(f"{row['origin']}: {row['state']} for {row['for_seconds']}s "
                             f"(last: {row['last_failure'] or '-'}; routes: "
                             f"{', '.join(row['routes']) or '-'}); paused, do not plan work on it")
        body = neutralize_markers("\n".join(lines))[:1500]
        return f"{HEADER}\n{env.intro()}\n{env.wrap(body, 'target_health')}"
    except Exception:
        logger.debug("target health block skipped", exc_info=True)
        return ""


def forget(organization_id: Any, session_id: Any) -> None:
    with _MONITORS_LOCK:
        _MONITORS.pop((str(organization_id), str(session_id)), None)


def reset_for_tests() -> None:
    with _MONITORS_LOCK:
        _MONITORS.clear()


def _purge_hook(ctx) -> None:
    forget(ctx.organization_id, ctx.session_id)


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("target_health", _purge_hook, durable=False)
