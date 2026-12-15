"""Per-profile LLM request rate limits (f6, parity P1 note / ARTEX profile limits).

An LLM profile may set ``rate_per_second`` and/or ``rate_per_minute``. Every
call the model router makes on that profile first takes a slot here:

* **Shared** when the G1 coordination layer is distributed (Redis): slots are
  counted with one shared counter per profile and fixed window, so every API
  replica and worker draws from the same budget.
* **Per process** otherwise (or when Redis fails mid-call): the same
  fixed-window counters, kept in memory.

A call that cannot get a slot waits until the window rolls over, at most
``LLM_PROFILE_RATE_LIMIT_MAX_WAIT_SECONDS`` in total, then raises
:class:`ProfileRateLimited`. The model router treats that like a busy member:
it fails over to the next profile in the chain without tripping the breaker;
on the last member the error reaches the caller.

A fractional per-second rate (``0.5``) becomes one call per ``1 / rate``
seconds. Windows are fixed, so a burst at a window edge can reach twice the
limit over one window length; that is the usual fixed-window trade-off.
"""

from __future__ import annotations

import asyncio
import math
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

_local: Dict[str, Tuple[int, float]] = {}
_local_lock = threading.Lock()


class ProfileRateLimited(RuntimeError):
    """No slot within the wait budget for this profile."""

    def __init__(self, profile_id, waited: float):
        super().__init__(f"LLM profile {profile_id} is at its rate limit "
                         f"(waited {waited:.1f}s)")
        self.profile_id = profile_id
        self.waited = waited


def windows(rate_per_second: Optional[float], rate_per_minute: Optional[int]) -> List[Tuple[str, int, float]]:
    """``[(name, limit, window_seconds)]`` for the configured limits."""
    out: List[Tuple[str, int, float]] = []
    if rate_per_second:
        rps = float(rate_per_second)
        if rps >= 1:
            out.append(("s", int(math.floor(rps)), 1.0))
        elif rps > 0:
            out.append(("s", 1, 1.0 / rps))
    if rate_per_minute:
        rpm = int(rate_per_minute)
        if rpm > 0:
            out.append(("m", rpm, 60.0))
    return out


def limits_of(meta: dict) -> List[Tuple[str, int, float]]:
    return windows(meta.get("rate_per_second"), meta.get("rate_per_minute"))


def _local_incr(key: str, ttl: float, now: float) -> int:
    with _local_lock:
        for stale in [k for k, (_, exp) in _local.items() if exp <= now]:
            _local.pop(stale, None)
        count, expires = _local.get(key, (0, now + ttl))
        count += 1
        _local[key] = (count, expires)
        return count


def _incr(key: str, ttl: float, now: float) -> int:
    from app.services import coordination

    try:
        shared = coordination.get().incr(key, ttl)
    except Exception:
        shared = None
    if shared is not None:
        return int(shared)
    return _local_incr(key, ttl, now)


def _try(profile_id, limits, now: float) -> float:
    """0.0 when a slot was taken in every window; else seconds until a retry."""
    for name, limit, window in limits:
        index = int(now // window)
        key = f"llmrl:{profile_id}:{name}:{window:g}:{index}"
        count = _incr(key, window * 2, now)
        if count > limit:
            return max(0.01, (index + 1) * window - now)
    return 0.0


def acquire(profile_id, limits, *, max_wait: Optional[float] = None,
            clock: Callable[[], float] = time.time,
            sleep: Callable[[float], None] = time.sleep) -> float:
    """Take a slot (blocking). Returns seconds waited; raises ProfileRateLimited."""
    if not limits:
        return 0.0
    budget = _max_wait() if max_wait is None else float(max_wait)
    start = clock()
    while True:
        now = clock()
        retry = _try(profile_id, limits, now)
        if retry == 0.0:
            return now - start
        waited = now - start
        if waited + retry > budget:
            raise ProfileRateLimited(profile_id, waited)
        sleep(retry)


async def acquire_async(profile_id, limits, *, max_wait: Optional[float] = None,
                        clock: Callable[[], float] = time.time) -> float:
    """Async variant: waits with ``asyncio.sleep``; counter calls run off the loop
    only when the shared (Redis) layer is in use."""
    if not limits:
        return 0.0
    from app.services import coordination

    budget = _max_wait() if max_wait is None else float(max_wait)
    shared = False
    try:
        shared = coordination.distributed()
    except Exception:
        shared = False
    start = clock()
    while True:
        now = clock()
        retry = (await asyncio.to_thread(_try, profile_id, limits, now) if shared
                 else _try(profile_id, limits, now))
        if retry == 0.0:
            return now - start
        waited = now - start
        if waited + retry > budget:
            raise ProfileRateLimited(profile_id, waited)
        await asyncio.sleep(retry)


def _max_wait() -> float:
    from app.core.config import settings

    return max(0.0, float(getattr(settings, "LLM_PROFILE_RATE_LIMIT_MAX_WAIT_SECONDS", 10.0) or 0.0))


def reset_local() -> None:
    with _local_lock:
        _local.clear()


__all__ = ["ProfileRateLimited", "acquire", "acquire_async", "limits_of", "reset_local", "windows"]
