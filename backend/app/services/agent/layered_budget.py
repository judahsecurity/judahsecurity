"""Layered spend budgets for the commander and its fireteam specialists.

Levels: the run (``AGENT_RUN_COST_BUDGET_USD`` and the session price limit
``AGENT_PRICE_LIMIT_USD``, less the share held back for final verification)
and each specialist (its directive's ``max_spend_usd``). A specialist's
effective cap is ``min(own cap, run remaining - wrap-up reserve)``, and every
specialist model call is charged to the shared run budget as it happens, so
parallel specialists see each other's spend.

When the run can no longer afford another specialist (the larger of
``AGENT_MIN_WORKER_BUDGET_USD`` and the average spend of the specialists that
already finished in this wave), the worker pool stops claiming work and the
fireteam asks the commander to wrap up: the run goes straight to its final
report, which the reserve pays for, instead of planning until the hard cap
cuts it off.

With no run cap configured nothing here applies and behavior is unchanged.

Idea borrowed from ARTEX's hierarchical budgets and wrap-up reserve
(github.com/BaaRai/ARTEX, agent/budget.go, agent/wrapup.go); this is an
independent implementation, in USD rather than tokens/turns.
"""

from __future__ import annotations

import contextvars
import threading
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from app.core.config import settings


def layered_budget_enabled() -> bool:
    return bool(getattr(settings, "AGENT_LAYERED_BUDGET", True))


def _setting_float(name: str, default: float) -> float:
    try:
        return max(0.0, float(getattr(settings, name, default) or 0.0))
    except (TypeError, ValueError):
        return default


def wrapup_reserve_usd(cap_usd: float) -> float:
    """max(pct of the cap, floor), never more than half the cap."""
    if cap_usd <= 0:
        return 0.0
    pct = min(_setting_float("AGENT_BUDGET_WRAPUP_RESERVE_PCT", 0.05), 0.5)
    floor = _setting_float("AGENT_BUDGET_WRAPUP_RESERVE_MIN_USD", 0.25)
    return min(max(cap_usd * pct, floor), cap_usd * 0.5)


@dataclass(frozen=True)
class ParentBudget:
    """What the commander has left when it dispatches a fireteam."""
    cap_usd: float
    remaining_usd: float


def parent_budget(
    token_usage: Optional[Mapping[str, Any]], *, price_limit_usd: float = 0.0,
) -> Optional[ParentBudget]:
    """The tightest run cap and what is left of it, or None without a cap.

    ``price_limit_usd`` is the session's resolved price limit; the share the
    orchestrator holds back for final verification is taken off it, exactly
    as its planning check does.
    """
    if not layered_budget_enabled():
        return None
    caps = []
    cost_cap = _setting_float("AGENT_RUN_COST_BUDGET_USD", 0.0)
    if cost_cap > 0:
        caps.append(cost_cap)
    if price_limit_usd and price_limit_usd > 0:
        planning = float(price_limit_usd)
        if getattr(settings, "AGENT_FINAL_VERIFY", True):
            share = min(max(_setting_float("AGENT_FINAL_VERIFY_SPEND_SHARE", 0.1), 0.0), 0.5)
            planning *= 1.0 - share
        caps.append(planning)
    if not caps:
        return None
    cap = min(caps)
    spent = float((token_usage or {}).get("cost_usd") or 0.0)
    return ParentBudget(cap_usd=cap, remaining_usd=max(0.0, cap - spent))


@dataclass
class RunBudget:
    """The run's spend as seen from inside one fireteam wave."""
    cap_usd: float
    remaining_at_start: float
    reserve_usd: float = 0.0
    min_worker_usd: float = 0.0
    spent_usd: float = 0.0
    finished_costs: list = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @classmethod
    def from_parent(cls, parent: ParentBudget) -> "RunBudget":
        return cls(
            cap_usd=parent.cap_usd,
            remaining_at_start=parent.remaining_usd,
            reserve_usd=wrapup_reserve_usd(parent.cap_usd),
            min_worker_usd=_setting_float("AGENT_MIN_WORKER_BUDGET_USD", 0.10),
        )

    def charge(self, cost_usd: float) -> None:
        if cost_usd > 0:
            with self._lock:
                self.spent_usd += cost_usd

    def remaining(self) -> float:
        return max(0.0, self.remaining_at_start - self.spent_usd)

    def available(self) -> float:
        """What workers may still spend; the reserve pays for the wrap-up."""
        return max(0.0, self.remaining() - self.reserve_usd)

    def note_finished(self, cost_usd: float) -> None:
        with self._lock:
            self.finished_costs.append(max(0.0, float(cost_usd or 0.0)))

    def worker_estimate(self) -> float:
        costs = [c for c in self.finished_costs if c > 0]
        average = sum(costs) / len(costs) if costs else 0.0
        return max(self.min_worker_usd, average)

    def can_afford_worker(self) -> bool:
        return self.available() >= max(self.worker_estimate(), 1e-9)

    def effective_cap(self, own_cap_usd: float = 0.0) -> float:
        """min(own cap, what the run can still give a worker)."""
        avail = self.available()
        return min(own_cap_usd, avail) if own_cap_usd and own_cap_usd > 0 else avail


# The commander's remaining budget, set before each tool call so a fireteam
# dispatched by that tool sees it without a signature change at the call site.
current_parent_budget: contextvars.ContextVar[Optional[ParentBudget]] = contextvars.ContextVar(
    "prowl_parent_budget", default=None,
)
# The wave's shared run budget; specialist tasks inherit it from run_fireteam.
current_run_budget: contextvars.ContextVar[Optional[RunBudget]] = contextvars.ContextVar(
    "prowl_run_budget", default=None,
)

# Wrap-up requests from a fireteam back to its commander, by session. A
# context variable cannot carry a value back out of the tool's task.
_WRAPUP: dict[str, str] = {}
_WRAPUP_LOCK = threading.Lock()


def request_wrapup(session_id: Optional[str], reason: str) -> None:
    if not session_id:
        return
    with _WRAPUP_LOCK:
        _WRAPUP.setdefault(str(session_id), reason)
        if len(_WRAPUP) > 4096:
            _WRAPUP.pop(next(iter(_WRAPUP)))


def wrapup_reason(session_id: Optional[str]) -> str:
    if not session_id:
        return ""
    with _WRAPUP_LOCK:
        return _WRAPUP.get(str(session_id), "")


def clear_wrapup(session_id: Optional[str]) -> None:
    if not session_id:
        return
    with _WRAPUP_LOCK:
        _WRAPUP.pop(str(session_id), None)


__all__ = [
    "ParentBudget",
    "RunBudget",
    "clear_wrapup",
    "current_parent_budget",
    "current_run_budget",
    "layered_budget_enabled",
    "parent_budget",
    "request_wrapup",
    "wrapup_reason",
    "wrapup_reserve_usd",
]


# The commander turn's wall-clock window (monotonic start, deadline), set when
# the orchestrator arms its turn budget. None means no time budget.
current_turn_window: contextvars.ContextVar[Optional[tuple]] = contextvars.ContextVar(
    "prowl_turn_window", default=None,
)


def endgame_fraction() -> float:
    """Share of time or spend left below which only follow-through work runs.

    ``AGENT_ENDGAME_FRACTION`` (default 0.25, after ARTEX's planner rule; at
    most 0.9); 0 turns the endgame rule off.
    """
    return min(max(_setting_float("AGENT_ENDGAME_FRACTION", 0.25), 0.0), 0.9)


def endgame_reason(*, now: Optional[float] = None) -> str:
    """Why the run is in its endgame, or "" when it is not.

    Spend: the wave's live run budget when one is active, else the commander's
    parent budget. Time: the turn window armed by the orchestrator.
    """
    fraction = endgame_fraction()
    if fraction <= 0:
        return ""
    run = current_run_budget.get()
    if run is not None and run.cap_usd > 0:
        left = run.remaining() / run.cap_usd
    else:
        parent = current_parent_budget.get()
        left = parent.remaining_usd / parent.cap_usd if parent and parent.cap_usd > 0 else 1.0
    if left < fraction:
        return f"spend: {left:.0%} of the run budget left"
    window = current_turn_window.get()
    if window:
        import time as _time

        start, deadline = window
        total = float(deadline) - float(start)
        current = _time.monotonic() if now is None else float(now)
        if total > 0 and (float(deadline) - current) / total < fraction:
            remaining = max(0.0, float(deadline) - current)
            return f"time: {remaining:.0f}s of {total:.0f}s left"
    return ""
