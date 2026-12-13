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

    def specialist_runs(self) -> dict:
        return {"count": self.specialist_count,
                "cost_usd": round(self.specialist_cost_usd, 6),
                "calls": self.call_count,
                "call_cost_usd": round(self.call_cost_usd, 6)}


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
