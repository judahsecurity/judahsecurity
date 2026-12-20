"""Hard per-run ceiling on requests sent to the assessment target.

An operator's request ceiling used to be advisory outside the bounded pilot:
a standard run on ginandjuice.shop spent ~713 browser requests crawling 12
pages against a 500-request ceiling and never reached the input checks.

One ``RequestBudget`` per session counts every target request Aegis sends
itself: the shared httpx/urllib helpers (replays, mutations, probes, the
kickoff), both browsers' request routes, and the deep crawl. Discovery
(kickoff, crawls, maps, JS inspection) may use only ``limit - reserve``; the
reserve is kept for input testing and verification, so a long crawl can no
longer spend the whole ceiling. When discovery's share is gone, crawls stop
and the pipeline moves on to testing.

Tools whose traffic Aegis cannot count (subprocess scanners, background recon
workers, the external Interceptor, MCP calls) are refused while a ceiling is
active and reported as not run. The probe sandbox is metered: each job
reserves a block (``reserve_block``), probe-egress refuses requests past it
and reports what it sent, and the unused part is refunded.

Async callers must use ``acquire_async``: ``acquire`` sleeps the thread while
the per-second rate is full, which on the event loop stalls every session.

The budget lives in-process, keyed by organization and session, so a resumed
session keeps counting. A backend restart resets it.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Deque, Dict, Optional, Tuple

DISCOVERY = "discovery"
TESTING = "testing"
_clock = time.monotonic
_sleep = time.sleep

# Tools that send target traffic outside the counted transports. The probe
# sandbox is metered (reserve_block + probe-egress's per-job cap), so
# sandbox_shell and run_custom_probe are not listed.
UNMETERED_TOOLS = frozenset({
    "spawn_recon_workers", "wait_recon_workers", "execute_interceptor",
    "mcp_call", "mcp_connect",
})
# Requests one sandbox job may spend (probe-egress refuses the rest).
SANDBOX_JOB_REQUESTS = 100
# execute_* tools that do go through counted transports.
METERED_EXECUTE_TOOLS = frozenset({"execute_deep_crawl", "execute_browser"})


class RequestBudgetExhausted(RuntimeError):
    """The operator's request ceiling (or discovery's share of it) is spent."""


# Set only while final_verification.py runs: it may spend final_reserve.
final_phase: ContextVar[bool] = ContextVar("request_budget_final_phase", default=False)


def final_reserve_for(limit: int) -> int:
    from app.core.config import settings

    wanted = max(0, int(getattr(settings, "AGENT_FINAL_VERIFY_REQUESTS", 60) or 0))
    return min(wanted, max(0, int(limit)) // 20)


@dataclass
class RequestBudget:
    limit: int
    reserve: int
    rate_per_second: int = 0
    used: int = 0
    discovery_used: int = 0
    refused: int = 0
    # Held back for the final verification step (final_verification.py):
    # ordinary work stops this many requests short of the ceiling, so a run
    # that hits it can still replay and verify what it found. Never exceeds
    # the operator's limit.
    final_reserve: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _recent: Deque[float] = field(default_factory=deque, repr=False)

    def _cap(self) -> int:
        if final_phase.get():
            return self.limit
        return max(0, self.limit - self.final_reserve)

    @property
    def discovery_limit(self) -> int:
        return max(0, self.limit - self.reserve)

    @property
    def exhausted(self) -> bool:
        return self.used >= self._cap()

    @property
    def discovery_exhausted(self) -> bool:
        return self.discovery_used >= self.discovery_limit or self.exhausted

    def acquire(self, phase: str = TESTING) -> int:
        """Reserve one outbound request, respecting the ceiling and peak rate.

        Blocks the calling thread while the rate limit is full. Never call it
        from async code: use ``acquire_async``, or the event loop stalls.
        """
        while True:
            used, delay = self._try_acquire(phase)
            if used:
                return used
            _sleep(delay)

    async def acquire_async(self, phase: str = TESTING) -> int:
        """``acquire`` for async callers: waits with asyncio.sleep, so a full
        rate window delays only this request, not every task on the loop."""
        import asyncio

        while True:
            used, delay = self._try_acquire(phase)
            if used:
                return used
            await asyncio.sleep(delay)

    def _try_acquire(self, phase: str) -> Tuple[int, float]:
        """(used, 0.0) when a request was reserved, else (0, seconds to wait)."""
        if True:
            with self._lock:
                if self.used >= self._cap():
                    self.refused += 1
                    raise RequestBudgetExhausted(
                        f"Request ceiling reached: {self.used}/{self.limit} target requests used. "
                        "No further target traffic is sent in this run.")
                if phase == DISCOVERY and self.discovery_used >= self.discovery_limit:
                    self.refused += 1
                    raise RequestBudgetExhausted(
                        f"Discovery share of the request ceiling is spent ({self.discovery_used}/"
                        f"{self.discovery_limit}); the remaining {self.limit - self.used} requests are "
                        "reserved for input testing and verification.")
                delay = 0.0
                if self.rate_per_second > 0:
                    now = _clock()
                    while self._recent and now - self._recent[0] >= 1.0:
                        self._recent.popleft()
                    if len(self._recent) >= self.rate_per_second:
                        delay = max(0.001, 1.0 - (now - self._recent[0]))
                    else:
                        self._recent.append(now)
                if not delay:
                    self.used += 1
                    if phase == DISCOVERY:
                        self.discovery_used += 1
                    return self.used, 0.0
                return 0, delay

    def reserve_block(self, wanted: int, phase: str = TESTING) -> int:
        """Reserve up to ``wanted`` requests at once for a job that counts its
        own traffic (the probe sandbox). Returns how many were granted, 0 when
        the ceiling (or discovery's share) is spent. Refund the unused part."""
        with self._lock:
            room = self._cap() - self.used
            if phase == DISCOVERY:
                room = min(room, self.discovery_limit - self.discovery_used)
            granted = max(0, min(int(wanted), room))
            if not granted:
                self.refused += 1
                return 0
            self.used += granted
            if phase == DISCOVERY:
                self.discovery_used += granted
            return granted

    def refund(self, unused: int, phase: str = TESTING) -> None:
        """Return the part of a reserved block a job did not send."""
        unused = max(0, int(unused))
        with self._lock:
            self.used = max(0, self.used - unused)
            if phase == DISCOVERY:
                self.discovery_used = max(0, self.discovery_used - unused)

    def snapshot(self) -> Dict[str, int]:
        with self._lock:
            return {"limit": self.limit, "used": self.used, "reserve": self.reserve,
                    "discovery_limit": self.discovery_limit,
                    "discovery_used": self.discovery_used, "refused": self.refused,
                    "rate_per_second": self.rate_per_second,
                    "final_reserve": self.final_reserve}


current_request_budget: ContextVar[Optional[RequestBudget]] = ContextVar(
    "current_request_budget", default=None)
_budgets: Dict[Tuple[int, str], RequestBudget] = {}
_budgets_lock = threading.Lock()


def reserve_fraction() -> float:
    from app.core.config import settings

    try:
        value = float(getattr(settings, "AGENT_TESTING_RESERVE_FRACTION", 0.6))
    except (TypeError, ValueError):
        value = 0.6
    return min(max(value, 0.0), 0.95)


def budget_for_session(organization_id: int, session_id: str, limit: int) -> RequestBudget:
    """The session's budget, created on first use and kept across resumes.

    Raising the limit on a later turn extends the same counter; nothing resets
    what earlier turns already sent.
    """
    key = (int(organization_id or 0), str(session_id))
    with _budgets_lock:
        budget = _budgets.get(key)
        reserve = int(round(limit * reserve_fraction()))
        from app.core.config import settings
        rate = max(0, int(getattr(settings, "AGENT_TARGET_REQUESTS_PER_SECOND", 0)))
        final = final_reserve_for(limit)
        if budget is None:
            budget = RequestBudget(limit=limit, reserve=reserve, rate_per_second=rate,
                                   final_reserve=final)
            _budgets[key] = budget
        elif limit != budget.limit or rate != budget.rate_per_second:
            with budget._lock:
                budget.limit, budget.reserve, budget.rate_per_second = limit, reserve, rate
                budget.final_reserve = final
        return budget


def existing_budget(organization_id: int, session_id: str) -> Optional[RequestBudget]:
    """The session's budget if an earlier turn created one (resume paths)."""
    with _budgets_lock:
        return _budgets.get((int(organization_id or 0), str(session_id)))


def resolve_limit(policy: Optional[dict]) -> int:
    """Operator policy wins; otherwise the deployment default (0 = no ceiling)."""
    from app.core.config import settings

    value = (policy or {}).get("max_target_requests")
    if value in (None, ""):
        value = getattr(settings, "AGENT_MAX_TARGET_REQUESTS", 0)
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def active() -> Optional[RequestBudget]:
    return current_request_budget.get()


class RequestTally:
    """Counts target requests in a run without a ceiling (for the scorecard).

    Fed by the same hooks a ceiling uses for in-process HTTP: acquire(),
    acquire_async(), httpx_event_hooks() and urllib_handler(). Paths that only
    count against a ceiling (sandbox jobs, scoped sessions) are not included,
    so without a ceiling this is a lower bound.
    """

    def __init__(self) -> None:
        self.sent = 0
        self._lock = threading.Lock()

    def add(self, n: int = 1) -> None:
        with self._lock:
            self.sent += int(n)


current_request_tally: ContextVar[Optional[RequestTally]] = ContextVar(
    "current_request_tally", default=None)
_tallies: Dict[Tuple[int, str], RequestTally] = {}


def tally_for_session(organization_id: int, session_id: str) -> RequestTally:
    key = (int(organization_id or 0), str(session_id))
    with _budgets_lock:
        tally = _tallies.get(key)
        if tally is None:
            tally = _tallies[key] = RequestTally()
        return tally


def existing_tally(organization_id: int, session_id: str) -> Optional[RequestTally]:
    with _budgets_lock:
        return _tallies.get((int(organization_id or 0), str(session_id)))


def _count_uncapped(n: int = 1) -> None:
    tally = current_request_tally.get()
    if tally is not None:
        tally.add(n)


def acquire(phase: str = TESTING) -> None:
    budget = current_request_budget.get()
    if budget is not None:
        budget.acquire(phase)
    else:
        _count_uncapped()


async def acquire_async(phase: str = TESTING) -> None:
    budget = current_request_budget.get()
    if budget is not None:
        await budget.acquire_async(phase)
    else:
        _count_uncapped()


def is_unmetered_tool(tool_name: str) -> bool:
    name = str(tool_name or "")
    return name in UNMETERED_TOOLS or (
        name.startswith("execute_") and name not in METERED_EXECUTE_TOOLS)


def unmetered_refusal(tool_name: str) -> Optional[dict]:
    """Tool result for an uncountable tool under an active ceiling, else None."""
    budget = current_request_budget.get()
    if budget is None or not is_unmetered_tool(tool_name):
        return None
    return {
        "success": False,
        "error": "request_ceiling_unmetered_tool",
        "output": (
            f"{tool_name} was not run: it sends target requests Aegis cannot count against "
            f"this run's request ceiling ({budget.used}/{budget.limit} used). Report it as "
            "not run because of the ceiling, not as clean coverage."
        ),
    }


def httpx_event_hooks(phase: str = TESTING) -> dict:
    """httpx event hooks that count each request against the run's budget."""
    budget = current_request_budget.get()
    if budget is None:
        tally = current_request_tally.get()
        if tally is None:
            return {}

        async def tally_count(_request) -> None:
            tally.add(1)

        return {"request": [tally_count]}

    async def count(_request) -> None:
        await budget.acquire_async(phase)

    return {"request": [count]}


def urllib_handler(phase: str = TESTING):
    """A urllib handler that counts each request, or None without a budget."""
    budget = current_request_budget.get()
    tally = current_request_tally.get()
    if budget is None and tally is None:
        return None
    from urllib.request import BaseHandler

    class RequestBudgetHandler(BaseHandler):
        handler_order = 100

        def http_request(self, request):
            if budget is not None:
                budget.acquire(phase)
            else:
                tally.add(1)
            return request

        https_request = http_request

    return RequestBudgetHandler()


def reset_for_tests() -> None:
    with _budgets_lock:
        _budgets.clear()
        _tallies.clear()
