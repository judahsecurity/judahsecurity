"""Nested token/turn budgets for a David run.

Three levels nest: the whole run, one planner round, and one worker intent.
A child's budget is the smaller of what it asked for and what the parent has
left above a reserve, so a single intent can never spend the run dry and
leave nothing for the planner to wrap up. The reserve is the larger of a
fraction of the parent and an absolute floor.

Budgets here are advisory accounting: they decide whether to *start* the next
unit of work. The hard per-call spend ceiling (``AGENT_PRICE_LIMIT_USD``) and
the provider wrapper that refuses an over-budget LLM call still apply
underneath, through the shared ``ASMToolsManager`` / ``model_router`` path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

RESERVE_FRACTION = 0.05
RESERVE_TOKEN_FLOOR = 20_000
RESERVE_TURN_FLOOR = 2


@dataclass
class Budget:
    """A spendable allowance in tokens and turns."""

    tokens: int
    turns: int
    spent_tokens: int = 0
    spent_turns: int = 0

    @property
    def tokens_left(self) -> int:
        return max(0, self.tokens - self.spent_tokens)

    @property
    def turns_left(self) -> int:
        return max(0, self.turns - self.spent_turns)

    def exhausted(self) -> bool:
        return self.tokens_left <= 0 or self.turns_left <= 0

    def spend(self, tokens: int = 0, turns: int = 0) -> None:
        self.spent_tokens += max(0, int(tokens))
        self.spent_turns += max(0, int(turns))


def _reserve_tokens(parent_tokens_left: int) -> int:
    return max(RESERVE_TOKEN_FLOOR, int(parent_tokens_left * RESERVE_FRACTION))


def child_budget(
    parent: Budget,
    *,
    want_tokens: int,
    want_turns: int,
) -> Budget:
    """Carve a child budget out of ``parent``, keeping a reserve on the parent.

    The child gets the smaller of what it wants and what the parent can spare
    above the reserve. A child may come back with zero room (see ``affordable``)
    when the parent is nearly spent; the caller then does not start it.
    """
    spare_tokens = max(0, parent.tokens_left - _reserve_tokens(parent.tokens_left))
    spare_turns = max(0, parent.turns_left - RESERVE_TURN_FLOOR)
    return Budget(
        tokens=min(int(want_tokens), spare_tokens),
        turns=min(int(want_turns), spare_turns),
    )


def affordable(budget: Budget, *, est_tokens: int, est_turns: int) -> bool:
    """Whether a unit estimated at this size fits in ``budget``."""
    return budget.tokens_left >= int(est_tokens) and budget.turns_left >= int(est_turns)


WORKER_ESTIMATE_WINDOW = 5


@dataclass
class RunBudget:
    """The whole run's allowance, plus the current round's sub-budget."""

    run: Budget
    # Defaults sized for a worker intent and a planner round; overridable from
    # config so a deep run can be given more without touching the loop.
    worker_tokens: int = 50_000
    worker_turns: int = 10
    round_tokens: int = 40_000
    round_turns: int = 6
    wrapup_turns: int = 4
    _wrapup_done: bool = field(default=False)
    # What finished workers actually spent (most recent last). A worker is
    # started only if the run can pay for a typical one, as in ARTEX's rolling
    # estimate; before any worker finishes, a full worker allowance is assumed.
    _worker_spend: List[Tuple[int, int]] = field(default_factory=list)

    def observe_worker(self, tokens: int, turns: int) -> None:
        if tokens > 0 or turns > 0:
            self._worker_spend = (self._worker_spend + [(int(tokens), int(turns))])[-WORKER_ESTIMATE_WINDOW:]

    def worker_estimate(self) -> Tuple[int, int]:
        if not self._worker_spend:
            return self.worker_tokens, self.worker_turns
        n = len(self._worker_spend)
        tokens = sum(t for t, _ in self._worker_spend) // n
        turns = -(-sum(u for _, u in self._worker_spend) // n)
        return max(1, min(tokens, self.worker_tokens)), max(1, min(turns, self.worker_turns))

    def round_budget(self) -> Budget:
        return child_budget(
            self.run, want_tokens=self.round_tokens, want_turns=self.round_turns
        )

    def worker_budget(self, fraction: float = 0.0) -> Budget:
        """A worker's allowance; ``fraction`` > 0 sizes it as a share of the run
        (the seed intent may use up to 20% of the run, more than one worker)."""
        if fraction > 0:
            return child_budget(
                self.run,
                want_tokens=max(self.worker_tokens, int(self.run.tokens * fraction)),
                want_turns=max(self.worker_turns, int(self.run.turns * fraction)),
            )
        return child_budget(
            self.run, want_tokens=self.worker_tokens, want_turns=self.worker_turns
        )

    def can_start_worker(self) -> bool:
        tokens, turns = self.worker_estimate()
        return affordable(self.worker_budget(), est_tokens=tokens, est_turns=turns)

    def can_plan(self) -> bool:
        b = self.round_budget()
        return affordable(b, est_tokens=1, est_turns=1)

    def near_limit(self) -> bool:
        """True once only the wrap-up reserve remains."""
        return not self.can_start_worker() and not self.can_plan()

    def take_wrapup(self) -> bool:
        """Claim the single forced wrap-up round near the limit. Once only."""
        if self._wrapup_done:
            return False
        self._wrapup_done = True
        return True

    def snapshot(self) -> Dict[str, int]:
        return {
            "run_tokens": self.run.tokens,
            "run_tokens_left": self.run.tokens_left,
            "run_turns": self.run.turns,
            "run_turns_left": self.run.turns_left,
        }
