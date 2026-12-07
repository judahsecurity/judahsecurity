"""Every operator run is deep; scheduled autonomy runs use the bounded profile."""

from types import SimpleNamespace

import pytest

from app.services.agent import assessment_depth as depth_module
from app.services.agent import limits as agent_limits
from app.services.agent.assessment_depth import (
    BOUNDED,
    DEEP,
    assessment_depth,
    fireteam_dispatch_cap,
    hunter_budget,
)


@pytest.fixture
def bounded():
    from app.services.agent.autonomy_limits import AutonomyLimits, current_autonomy_limits

    token = current_autonomy_limits.set(AutonomyLimits())
    try:
        yield
    finally:
        current_autonomy_limits.reset(token)


def test_operator_runs_are_deep():
    assert assessment_depth() is DEEP


def test_deep_scales_hunter_budgets_and_dispatch_cap():
    assert hunter_budget(64) == 64 * DEEP.hunter_budget_factor
    assert fireteam_dispatch_cap(600) == DEEP.fireteam_timeout_seconds
    assert fireteam_dispatch_cap(5000) == 5000


def test_scheduled_autonomy_stays_bounded(bounded):
    assert assessment_depth() is BOUNDED
    assert hunter_budget(64) == 64
    assert fireteam_dispatch_cap(600) == 600


def test_specialist_turns_scale_with_depth(monkeypatch):
    from app.services.agent.fireteam_service import _scaled_turns

    monkeypatch.setattr(agent_limits, "SPECIALIST_TURN_MULTIPLIER", 1.0)
    assert _scaled_turns(8) == 8 * int(DEEP.specialist_turn_factor)
    monkeypatch.setattr(agent_limits, "SPECIALIST_TURN_MULTIPLIER", 4.0)
    assert _scaled_turns(8) == 8 * int(DEEP.specialist_turn_cap)


def test_bounded_specialist_turns_unchanged(monkeypatch, bounded):
    from app.services.agent.fireteam_service import _scaled_turns

    monkeypatch.setattr(agent_limits, "SPECIALIST_TURN_MULTIPLIER", 1.0)
    assert _scaled_turns(8) == 8
    monkeypatch.setattr(agent_limits, "SPECIALIST_TURN_MULTIPLIER", 9.0)
    assert _scaled_turns(8) == 32


def test_hunter_post_budget_scales_but_verifier_budget_does_not():
    from app.services.agent.evidence_store import verification_run
    from app.services.agent.scoped_assessment_tools import (
        HUNTER_POST_BUDGET, VERIFIER_POST_BUDGET, ScopedAssessmentTools,
    )

    manager = SimpleNamespace()
    claim = ScopedAssessmentTools._scoped_claim_posts
    claim(manager, HUNTER_POST_BUDGET + 1)  # over the bounded hunter budget
    with pytest.raises(ValueError):
        claim(manager, HUNTER_POST_BUDGET * DEEP.hunter_budget_factor)

    token = verification_run.set("verify-1")
    try:
        claim(manager, VERIFIER_POST_BUDGET)
        with pytest.raises(ValueError):
            claim(manager, 1)
    finally:
        verification_run.reset(token)


def test_specialist_opening_is_seeded_unless_bounded():
    from app.services.agent.autonomy_limits import AutonomyLimits, current_autonomy_limits
    from app.services.agent.fireteam_service import (
        PeerTraceBoard, ToolInvocation, _specialist_opening,
    )

    board = PeerTraceBoard()
    board.record("run-a", "web_recon", [ToolInvocation(
        tool="execute_curl", args={}, success=True,
        summary="GET /api/v2/users returns 200 with an internal_id field",
    )])
    manager = SimpleNamespace(_peer_trace_board=board, _engagement_brain={})
    opening = _specialist_opening(manager, "api_authz")
    assert "internal_id" in opening
    assert opening.endswith("Begin.")
    # A specialist is not shown its own results.
    assert "internal_id" not in _specialist_opening(manager, "web_recon")

    token = current_autonomy_limits.set(AutonomyLimits())
    try:
        assert _specialist_opening(manager, "api_authz") == "Begin."
    finally:
        current_autonomy_limits.reset(token)


def test_depth_module_documents_unchanged_gates():
    doc = depth_module.__doc__ or ""
    for phrase in ("scope enforcement", "proof policy", "Scheduled autonomy"):
        assert phrase in doc
