"""A spent request ceiling is "not run", never a retryable request failure.

Regression for a Deep run on ginandjuice.shop that hit 1500/1500 requests:
every later sweep raised RequestBudgetExhausted, was reported as the retryable
``sweep_request_failed``, and re-queued cells that could never run.
"""

import asyncio

from app.services.agent import request_budget
from app.services.agent.observed_input_batch import (
    pending_first_pass_cells,
    run_observed_input_batch,
)
from app.services.agent.request_budget import RequestBudget, RequestBudgetExhausted
from app.services.agent.tools import _is_request_ceiling, _request_ceiling_result

from tests.test_observed_input_batch import _brain


def test_ceiling_error_is_recognised_directly_and_when_wrapped():
    assert _is_request_ceiling(RequestBudgetExhausted("Request ceiling reached: 5/5"))
    try:
        try:
            raise RequestBudgetExhausted("spent")
        except RequestBudgetExhausted as inner:
            raise RuntimeError("httpx hook failed") from inner
    except RuntimeError as outer:
        assert _is_request_ceiling(outer)
    assert not _is_request_ceiling(TimeoutError("read timed out"))
    result = _request_ceiling_result(RequestBudgetExhausted("spent"), baseline_evidence_id="b1")
    assert result["error"] == "request_ceiling_reached" and result["baseline_evidence_id"] == "b1"


class _Manager:
    def __init__(self, error=None):
        self._engagement_brain = _brain().to_dict()
        self._capability_map = {"target": "https://app.test"}
        self.calls = 0
        self.error = error

    async def scoped_input_probe_assigned(self, **_kwargs):
        self.calls += 1
        if self.error:
            return {"success": False, "error": self.error, "reason": "RequestBudgetExhausted"}
        return {"success": True, "evidence_id": "receipt", "proof_confirmed": False}


def test_batch_sends_nothing_once_the_ceiling_is_spent():
    manager = _Manager()
    before = len(pending_first_pass_cells(manager._engagement_brain))
    token = request_budget.current_request_budget.set(RequestBudget(limit=10, reserve=0, used=10))
    try:
        result = asyncio.run(run_observed_input_batch(manager, max_checks=4))
    finally:
        request_budget.current_request_budget.reset(token)
    assert manager.calls == 0
    assert result["processed"] == 0
    assert result["request_ceiling_reached"] is True
    # Untouched cells stay open (untested), not marked failed.
    assert len(pending_first_pass_cells(manager._engagement_brain)) == before


def test_ceiling_hit_mid_batch_stops_and_is_not_retried():
    manager = _Manager(error="request_ceiling_reached")
    result = asyncio.run(run_observed_input_batch(manager, max_checks=4))
    assert result["request_ceiling_reached"] is True
    assert result["processed"] == 1
    tried = [row for row in manager._engagement_brain["coverage_cells"] if row.get("first_pass_attempts")]
    assert len(tried) == 1
    tried[0]["first_pass_retry_at"] = 0
    # Not in the retryable set: a later batch must not re-queue it.
    assert tried[0]["id"] not in {c["id"] for c in pending_first_pass_cells(manager._engagement_brain)}
