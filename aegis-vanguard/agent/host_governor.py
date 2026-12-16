"""
Per-host request governor — pacing, in-flight caps, and 429/503 backoff.

Hunters run in parallel threads and all send through
``scanners.run_send_http_request``. Without a shared governor, a fireteam can
hammer one host from several hunters at once, trip the target's rate limiter,
and then read 429 pages as application behaviour. That costs evidence quality
(time-based probes are meaningless against a throttled or overloaded host) and
is unkind to client infrastructure.

The governor is process-wide and keyed by ``host[:port]``:

  * **min interval + jitter** between request starts to the same host
  * **in-flight cap** per host (a semaphore)
  * **cooldown** after a 429 / 503: honours ``Retry-After`` (capped), otherwise
    exponential backoff; the cooldown applies to every hunter hitting that host
    and decays after a success

Profile is chosen with ``AEGIS_NOISE_PROFILE`` = ``quiet`` | ``balanced``
(default) | ``aggressive``. Pure stdlib, thread-safe, never raises into the
caller.
"""
from __future__ import annotations

import email.utils
import os
import random
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Dict, Iterator, Optional
from urllib.parse import urlparse


@dataclass(frozen=True)
class NoiseProfile:
    name: str
    min_interval_s: float      # minimum gap between request starts per host
    jitter_s: float            # extra random delay added to each start
    max_in_flight: int         # concurrent requests per host
    backoff_base_s: float      # first backoff when no Retry-After is given
    backoff_max_s: float       # cap for backoff and for honoured Retry-After
    max_retries: int           # retries of a single throttled request


PROFILES: Dict[str, NoiseProfile] = {
    "quiet": NoiseProfile("quiet", 1.0, 0.5, 1, 5.0, 120.0, 2),
    "balanced": NoiseProfile("balanced", 0.2, 0.1, 4, 2.0, 60.0, 2),
    "aggressive": NoiseProfile("aggressive", 0.0, 0.0, 16, 1.0, 30.0, 1),
}

THROTTLE_STATUSES = frozenset({429, 503})


def profile_from_env() -> NoiseProfile:
    name = (os.environ.get("AEGIS_NOISE_PROFILE") or "balanced").strip().lower()
    return PROFILES.get(name, PROFILES["balanced"])


def host_key(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        return f"{host}:{parsed.port}" if parsed.port else host
    except ValueError:
        return ""


def parse_retry_after(value: Optional[str], now: Optional[float] = None) -> Optional[float]:
    """Seconds to wait from a Retry-After header (delta-seconds or HTTP-date)."""
    if not value:
        return None
    value = value.strip()
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    return max(0.0, dt.timestamp() - (now if now is not None else time.time()))


class _HostState:
    __slots__ = ("sem", "lock", "next_start", "cooldown_until", "strikes")

    def __init__(self, max_in_flight: int) -> None:
        self.sem = threading.BoundedSemaphore(max(1, max_in_flight))
        self.lock = threading.Lock()
        self.next_start = 0.0
        self.cooldown_until = 0.0
        self.strikes = 0


class HostGovernor:
    def __init__(
        self,
        profile: Optional[NoiseProfile] = None,
        clock=time.monotonic,
        sleep=time.sleep,
        rng: Optional[random.Random] = None,
    ) -> None:
        self.profile = profile or profile_from_env()
        self._clock = clock
        self._sleep = sleep
        self._rng = rng or random.Random()
        self._hosts: Dict[str, _HostState] = {}
        self._lock = threading.Lock()

    def _state(self, key: str) -> _HostState:
        with self._lock:
            st = self._hosts.get(key)
            if st is None:
                st = _HostState(self.profile.max_in_flight)
                self._hosts[key] = st
            return st

    def _reserve_start(self, st: _HostState) -> float:
        """Reserve this request's start time; returns seconds to wait."""
        p = self.profile
        with st.lock:
            now = self._clock()
            start = max(now, st.next_start, st.cooldown_until)
            if p.jitter_s > 0:
                start += self._rng.uniform(0, p.jitter_s)
            st.next_start = start + p.min_interval_s
            return max(0.0, start - now)

    @contextmanager
    def slot(self, url: str) -> Iterator[None]:
        """Hold a paced, in-flight-limited slot for one request to ``url``."""
        key = host_key(url)
        if not key:
            yield
            return
        st = self._state(key)
        st.sem.acquire()
        try:
            wait = self._reserve_start(st)
            if wait > 0:
                self._sleep(wait)
            yield
        finally:
            st.sem.release()

    def report(self, url: str, status: Optional[int], retry_after: Optional[str] = None) -> float:
        """Record a response. Returns the backoff (s) applied, 0 if none."""
        key = host_key(url)
        if not key:
            return 0.0
        st = self._state(key)
        p = self.profile
        with st.lock:
            if status in THROTTLE_STATUSES:
                st.strikes += 1
                hinted = parse_retry_after(retry_after)
                if hinted is not None:
                    delay = hinted
                else:
                    delay = p.backoff_base_s * (2 ** (st.strikes - 1))
                delay = min(delay, p.backoff_max_s)
                st.cooldown_until = max(st.cooldown_until, self._clock() + delay)
                return delay
            if status is not None and st.strikes:
                st.strikes = max(0, st.strikes - 1)
            return 0.0

    def cooldown_remaining(self, url: str) -> float:
        st = self._state(host_key(url))
        with st.lock:
            return max(0.0, st.cooldown_until - self._clock())


_GOVERNOR: Optional[HostGovernor] = None
_GOVERNOR_LOCK = threading.Lock()


def get_governor() -> HostGovernor:
    global _GOVERNOR
    with _GOVERNOR_LOCK:
        if _GOVERNOR is None:
            _GOVERNOR = HostGovernor()
        return _GOVERNOR


def reset_governor(governor: Optional[HostGovernor] = None) -> None:
    """Replace the process-wide governor (tests, or a profile change)."""
    global _GOVERNOR
    with _GOVERNOR_LOCK:
        _GOVERNOR = governor


__all__ = [
    "NoiseProfile",
    "PROFILES",
    "THROTTLE_STATUSES",
    "HostGovernor",
    "get_governor",
    "reset_governor",
    "host_key",
    "parse_retry_after",
    "profile_from_env",
]
