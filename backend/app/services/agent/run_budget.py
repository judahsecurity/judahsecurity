"""Hierarchical run budgets: a specialist spends from what the run has left.

The run has token and cost ceilings (``AGENT_RUN_TOKEN_BUDGET``,
``AGENT_RUN_COST_BUDGET_USD`` and the session price limit). Each fireteam
specialist has its own limits (directive spend, turns), set without knowing
what the run already spent, so a wave of specialists could each start with a
full allowance and together blow through the run ceiling, leaving nothing for
the final commander/settlement round.

With ``AGENT_HIERARCHICAL_BUDGET`` on:

* a ``wrap-up reserve`` (``AGENT_BUDGET_WRAPUP_RESERVE`` of each ceiling) is
  held back for one final commander/settlement round: the planner's spend
  stop fires at ceiling minus reserve, and specialists never draw from it;
* each specialist's spend, token and turn limits are clamped to
  ``min(own, run remaining - reserve)`` (turns via the run's average cost per
  specialist model call);
* admission control: a specialist is not started when the spendable
  remainder is below the running average cost of a finished specialist;
* specialist spend is charged to the run as it happens (several specialists
  run in parallel inside one planner step), and the run's spend is restored
  from the persisted ``token_usage`` (including ``specialist_runs``, the
  count and total cost of finished specialists) after a resume.

The run budget lives on the tools manager per session; the orchestrator
syncs it from state before each step.
"""

from __future__ import annotations

import math
import threading
from dataclasses import dataclass, field
from typing import Any, Optional


def hierarchical_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_HIERARCHICAL_BUDGET", False))


def reserve_share() -> float:
    from app.core.config import settings

    try:
        share = float(getattr(settings, "AGENT_BUDGET_WRAPUP_RESERVE", 0.1) or 0.0)
    except (TypeError, ValueError):
        share = 0.1
    return min(max(share, 0.0), 0.5)


@dataclass
class RunBudget:
    cost_cap_usd: float = 0.0        # 0 = no cost ceiling
    token_cap: int = 0               # 0 = no token ceiling
    spent_usd: float = 0.0
    spent_tokens: int = 0
    reserve: float = 0.1
    specialist_count: int = 0        # finished specialists
    specialist_cost_usd: float = 0.0
    call_count: int = 0              # specialist model calls
    call_cost_usd: float = 0.0
    call_tokens: int = 0
    # Live accounting (d2): estimates held by specialist model calls that
    # are in flight, the wrap-up latch and the hard breaker's reason.
    in_flight_usd: float = 0.0
    in_flight_tokens: int = 0
    wrapup: bool = False
    wrapup_reason: str = ""
    breaker_reason: str = ""
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    # -- limits -----------------------------------------------------------
    @property
    def bounded(self) -> bool:
        return self.cost_cap_usd > 0 or self.token_cap > 0

    def spendable_usd(self) -> Optional[float]:
        """Cost a specialist may still draw (None = unbounded)."""
        if self.cost_cap_usd <= 0:
            return None
        return max(0.0, self.cost_cap_usd * (1.0 - self.reserve) - self.spent_usd)

    def spendable_tokens(self) -> Optional[int]:
        if self.token_cap <= 0:
            return None
        return max(0, int(self.token_cap * (1.0 - self.reserve)) - self.spent_tokens)

    def average_specialist_cost(self) -> float:
        if self.specialist_count <= 0:
            return 0.0
        return self.specialist_cost_usd / self.specialist_count

    def average_call_cost(self) -> float:
        if self.call_count <= 0:
            return 0.0
        return self.call_cost_usd / self.call_count

    def planner_exhausted(self) -> Optional[str]:
        """Completion reason once only the wrap-up reserve is left."""
        tokens = self.spendable_tokens()
        if tokens is not None and tokens <= 0:
            return (f"Token budget reached ({self.token_cap:,} tokens, keeping "
                    f"{self.reserve:.0%} for the final round); reporting partial coverage")
        cost = self.spendable_usd()
        if cost is not None and cost <= 0:
            return (f"Cost budget reached (${self.cost_cap_usd:.2f}, keeping "
                    f"{self.reserve:.0%} for the final round); reporting partial coverage")
        return None

    def admit_specialist(self) -> tuple[bool, str]:
        """Whether the run can afford to start one more specialist."""
        if self.breaker_reason:
            return False, self.breaker_reason
        if self.wrapup:
            return False, f"run budget is in wrap-up ({self.wrapup_reason})"
        cost = self.spendable_usd()
        tokens = self.spendable_tokens()
        if cost is not None and cost <= 0:
            return False, "run spend budget exhausted (only the final-round reserve is left)"
        if tokens is not None and tokens <= 0:
            return False, "run token budget exhausted (only the final-round reserve is left)"
        average = self.average_specialist_cost()
        if cost is not None and average > 0 and cost < average:
            return False, (f"run has ${cost:.4f} spendable, below the average specialist "
                           f"cost ${average:.4f}")
        return True, ""

    def clamp(self, *, spend_usd: float = 0.0, tokens: int = 0,
              turns: int = 0) -> tuple[float, int, int]:
        """Clamp a specialist's own limits (0 = none) to the run remainder."""
        cost_left = self.spendable_usd()
        # A bounded run never returns 0 (= "no limit") for an empty remainder.
        if cost_left is not None:
            spend_usd = max(1e-9, min(spend_usd, cost_left) if spend_usd > 0 else cost_left)
        tokens_left = self.spendable_tokens()
        if tokens_left is not None:
            tokens = max(1, min(tokens, tokens_left) if tokens > 0 else tokens_left)
        if turns > 0 and cost_left is not None and self.average_call_cost() > 0:
            affordable = max(1, math.floor(cost_left / self.average_call_cost()))
            turns = min(turns, affordable)
        return spend_usd, tokens, turns

    # -- accounting --------------------------------------------------------
    def charge(self, *, tokens: int = 0, cost_usd: float = 0.0) -> None:
        with self._lock:
            self.spent_tokens += max(0, int(tokens or 0))
            self.spent_usd += max(0.0, float(cost_usd or 0.0))
            self.call_count += 1
            self.call_cost_usd += max(0.0, float(cost_usd or 0.0))
            self.call_tokens += max(0, int(tokens or 0))
            self._latch_locked()

    # -- live checks (d2: E19) ---------------------------------------------
    def _latch_locked(self) -> None:
        """Enter wrap-up once only the reserve is left; trip the breaker past the ceiling."""
        if not self.wrapup and self.planner_exhausted():
            self.wrapup = True
            self.wrapup_reason = "only the final-round reserve is left"
        if not self.breaker_reason:
            self.breaker_reason = self.lifetime_exceeded() or ""

    def lifetime_exceeded(self) -> Optional[str]:
        """Reason once the full ceiling (reserve included) is spent."""
        if self.cost_cap_usd > 0 and self.spent_usd >= self.cost_cap_usd:
            return (f"hard budget breaker: ${self.spent_usd:.4f} spent of the "
                    f"${self.cost_cap_usd:.2f} run ceiling (wrap-up reserve used up)")
        if self.token_cap > 0 and self.spent_tokens >= self.token_cap:
            return (f"hard budget breaker: {self.spent_tokens:,} tokens spent of the "
                    f"{self.token_cap:,} run ceiling (wrap-up reserve used up)")
        return None

    def enter_wrapup(self, reason: str = "") -> None:
        """Latch wrap-up: running specialists see an exhausted budget."""
        with self._lock:
            if not self.wrapup:
                self.wrapup = True
                self.wrapup_reason = str(reason or "run entered wrap-up")[:200]

    def _call_estimate_locked(self) -> tuple[float, int]:
        """What one more specialist model call is expected to cost.

        The running per-call average; before any call was priced, 2% of
        each ceiling, so a first parallel wave still cannot all start at once
        on an almost-empty remainder.
        """
        if self.call_count > 0:
            usd = self.call_cost_usd / self.call_count
            tokens = self.call_tokens // self.call_count
        else:
            usd = self.cost_cap_usd * 0.02
            tokens = int(self.token_cap * 0.02)
        return max(0.0, usd), max(0, tokens)

    def begin_specialist_call(self) -> tuple[Optional[tuple[float, int]], str]:
        """Check the live remainder before a specialist model call.

        Returns ``(ticket, "")`` when the call may run (the ticket holds the
        estimate reserved for it; give it back with ``end_specialist_call``),
        or ``(None, reason)`` when the specialist must stop: the run is in
        wrap-up, the hard breaker tripped, or the spendable remainder (minus
        what calls already in flight are expected to cost) cannot pay for one
        more call. Check and reservation happen under one lock, so N parallel
        specialists cannot all pass on the same remainder.
        """
        with self._lock:
            self._latch_locked()
            if self.breaker_reason:
                return None, self.breaker_reason
            if self.wrapup:
                return None, f"run budget is in wrap-up ({self.wrapup_reason})"
            est_usd, est_tokens = self._call_estimate_locked()
            cost = self.spendable_usd()
            if cost is not None:
                left = cost - self.in_flight_usd
                if left <= 0 or (est_usd > 0 and left < est_usd):
                    return None, (f"run has ${max(left, 0.0):.4f} spendable after calls in "
                                  f"flight, below one model call (${est_usd:.4f})")
            tokens = self.spendable_tokens()
            if tokens is not None:
                left_t = tokens - self.in_flight_tokens
                if left_t <= 0 or (est_tokens > 0 and left_t < est_tokens):
                    return None, (f"run has {max(left_t, 0):,} spendable tokens after calls in "
                                  f"flight, below one model call ({est_tokens:,})")
            self.in_flight_usd += est_usd
            self.in_flight_tokens += est_tokens
            return (est_usd, est_tokens), ""

    def end_specialist_call(self, ticket: Optional[tuple[float, int]]) -> None:
        if not ticket:
            return
        with self._lock:
            self.in_flight_usd = max(0.0, self.in_flight_usd - ticket[0])
            self.in_flight_tokens = max(0, self.in_flight_tokens - ticket[1])

    def record_specialist(self, cost_usd: float) -> None:
        with self._lock:
            self.specialist_count += 1
            self.specialist_cost_usd += max(0.0, float(cost_usd or 0.0))

    def sync_from_usage(self, token_usage: Optional[dict]) -> None:
        """Adopt the persisted run totals; never lowers in-flight charges."""
        usage = token_usage if isinstance(token_usage, dict) else {}
        runs = usage.get("specialist_runs") if isinstance(usage.get("specialist_runs"), dict) else {}
        with self._lock:
            self.spent_usd = max(self.spent_usd, float(usage.get("cost_usd") or 0.0))
            self.spent_tokens = max(self.spent_tokens, int(usage.get("total_tokens") or 0))
            if int(runs.get("count") or 0) > self.specialist_count:
                self.specialist_count = int(runs.get("count") or 0)
                self.specialist_cost_usd = float(runs.get("cost_usd") or 0.0)
            if int(runs.get("calls") or 0) > self.call_count:
                self.call_count = int(runs.get("calls") or 0)
                self.call_cost_usd = float(runs.get("call_cost_usd") or 0.0)
                self.call_tokens = int(runs.get("call_tokens") or 0)
            # A raised ceiling (or a fresh run) leaves wrap-up; spending past
            # the ceiling latches it.
            if self.wrapup and not self.planner_exhausted():
                self.wrapup, self.wrapup_reason = False, ""
            if self.breaker_reason and not self.lifetime_exceeded():
                self.breaker_reason = ""
            self._latch_locked()

    def specialist_runs(self) -> dict:
        return {"count": self.specialist_count,
                "cost_usd": round(self.specialist_cost_usd, 6),
                "calls": self.call_count,
                "call_cost_usd": round(self.call_cost_usd, 6),
                "call_tokens": self.call_tokens}


def run_caps(session_price_limit: Optional[float] = None) -> tuple[float, int]:
    """(cost cap, token cap) for the run: the smaller non-zero cost ceiling."""
    from app.core.config import settings

    caps = [float(getattr(settings, "AGENT_RUN_COST_BUDGET_USD", 0) or 0)]
    if session_price_limit:
        caps.append(float(session_price_limit))
    caps = [c for c in caps if c > 0]
    return (min(caps) if caps else 0.0,
            int(getattr(settings, "AGENT_RUN_TOKEN_BUDGET", 0) or 0))


def sync_run_budget(manager: Any, token_usage: Optional[dict], *,
                    price_limit_usd: Optional[float] = None) -> Optional[RunBudget]:
    """Create or refresh the manager's run budget from orchestrator state."""
    if not hierarchical_enabled() or manager is None:
        return None
    budget = getattr(manager, "_run_budget", None)
    if not isinstance(budget, RunBudget):
        budget = RunBudget()
        try:
            manager._run_budget = budget
        except Exception:
            return None
    cost_cap, token_cap = run_caps(price_limit_usd)
    budget.cost_cap_usd, budget.token_cap = cost_cap, token_cap
    budget.reserve = reserve_share()
    budget.sync_from_usage(token_usage)
    return budget


def current_run_budget(manager: Any) -> Optional[RunBudget]:
    if not hierarchical_enabled() or manager is None:
        return None
    budget = getattr(manager, "_run_budget", None)
    return budget if isinstance(budget, RunBudget) and budget.bounded else None


ADMISSION_DENIED_HINT = "run_budget_admission_denied"
LIVE_BUDGET_HINT = "run_budget_live_exhausted"


def hard_breaker_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_BUDGET_HARD_BREAKER", True))


def hard_breaker_reason(manager: Any, token_usage: Optional[dict], *,
                        price_limit_usd: Optional[float] = None) -> Optional[str]:
    """Reason to stop the run outright: the whole ceiling, reserve included, is spent.

    Uses the larger of the persisted usage and the manager's live budget, so
    specialist spend that has not been folded into ``token_usage`` yet counts.
    """
    if not hierarchical_enabled() or not hard_breaker_enabled():
        return None
    live = getattr(manager, "_run_budget", None) if manager is not None else None
    if isinstance(live, RunBudget) and live.bounded:
        # The live budget already folds in the session price limit.
        cost_cap, token_cap = live.cost_cap_usd, live.token_cap
    else:
        cost_cap, token_cap = run_caps(price_limit_usd)
    if cost_cap <= 0 and token_cap <= 0:
        return None
    probe = RunBudget(cost_cap_usd=cost_cap, token_cap=token_cap, reserve=reserve_share())
    probe.sync_from_usage(token_usage)
    if isinstance(live, RunBudget):
        probe.spent_usd = max(probe.spent_usd, live.spent_usd)
        probe.spent_tokens = max(probe.spent_tokens, live.spent_tokens)
    return probe.lifetime_exceeded()
