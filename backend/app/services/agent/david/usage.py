"""Real model spend for a David run: tokens and estimated USD.

Two sources, both measured rather than estimated:

* David's own calls (goal intake, planner) are recorded from each response
  with ``observability.record_llm_usage``, the same accounting the
  orchestrator uses.
* Fireteam specialists (workers, and the independent verifier) queue one
  record per model call on ``tools_manager._pending_llm_usage``. The meter
  drains that queue, as the orchestrator does after each tool step.

The engine charges the run budget from these totals and stops at the
session's price limit (``run_control.set_price_limit``), so a David run and
an agent run can be compared at an equal spend.
"""

from __future__ import annotations

import contextvars
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


@dataclass
class UsageMeter:
    price_limit_usd: Optional[float] = None
    bucket: Dict[str, Any] = field(default_factory=dict)
    # Tokens a resumed run had already spent before this process (the price
    # limit applies to this invoke's spend, as in agent mode).
    baseline_tokens: int = 0

    @property
    def token_usage(self) -> Dict[str, Any]:
        from app.services.agent.observability import empty_token_usage

        return self.bucket.get("token_usage") or empty_token_usage()

    @property
    def total_tokens(self) -> int:
        return int(self.token_usage.get("total_tokens") or 0)

    @property
    def cost_usd(self) -> float:
        return float(self.token_usage.get("cost_usd") or 0.0)

    def record_response(self, response: Any, *, task: str, llm: Any = None) -> None:
        """Account one of David's own model calls."""
        from app.services.agent.observability import record_llm_usage

        model = ""
        try:
            from app.services.agent.model_router import resolved_model_label

            model = resolved_model_label(llm) if llm is not None else ""
        except Exception:
            logger.debug("david: model label unavailable", exc_info=True)
        try:
            record_llm_usage(self.bucket, response, task=task, model=model)
        except Exception:
            logger.debug("david: usage record skipped", exc_info=True)

    def drain(self, tools_manager: Any) -> int:
        """Fold specialist model calls queued on the tools manager. Returns count."""
        from app.services.agent.observability import add_usage_records

        try:
            pending = getattr(tools_manager, "_pending_llm_usage", None)
            if not isinstance(pending, list) or not pending:
                return 0
            records = list(pending)
            pending.clear()
            return add_usage_records(self.bucket, records)
        except Exception:
            logger.debug("david: specialist usage drain skipped", exc_info=True)
            return 0

    def over_price_limit(self) -> bool:
        return self.price_limit_usd is not None and self.cost_usd >= float(self.price_limit_usd)


_current: contextvars.ContextVar[Optional[UsageMeter]] = contextvars.ContextVar(
    "david_usage_meter", default=None
)


def set_current(meter: Optional[UsageMeter]) -> contextvars.Token:
    return _current.set(meter)


def reset_current(token: contextvars.Token) -> None:
    _current.reset(token)


def record_response(response: Any, *, task: str, llm: Any = None) -> None:
    """Record a David model call on the run's meter; no-op outside a run."""
    meter = _current.get()
    if meter is not None:
        meter.record_response(response, task=task, llm=llm)
