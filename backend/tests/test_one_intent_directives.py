"""An unleased specialist directive carries one hypothesis and its parent fact."""

from types import SimpleNamespace

from app.core.config import settings
from app.services.agent.engagement_brain import Hypothesis
from app.services.agent.operation_directive import directives_from_hypotheses


def _hyp(hid, priority="medium", status="open", **extra):
    return Hypothesis(id=hid, title=f"title {hid}", assumption=f"assume {hid}",
                      test=f"test {hid}", pass_criteria="p", kill_criteria="k",
                      specialist="api_authz", priority=priority, status=status, **extra)


class _Profile:
    name = "api_authz"
    epithet = "Authz"
    role = "Authorization specialist."
    allowed_tools = ["compare_requests"]
    max_iterations = 6


def _directive(hyps):
    brain = SimpleNamespace(hypotheses=hyps, coverage_cells=[], proof_escalations=[])
    return directives_from_hypotheses(
        brain=brain, profiles_by_name={"api_authz": _Profile()},
        specialists=["api_authz"], default_target="https://app.example.com",
    )["api_authz"]


def test_directive_takes_the_single_best_open_hypothesis():
    directive = _directive([
        _hyp("h-low", "low"),
        _hyp("h-high", "high", evidence="GET /api/orders/12 returned another tenant's row",
             observation_id="obs-7", source="map"),
        _hyp("h-high-2", "high"),
        _hyp("h-done", "critical", status="killed"),
    ])
    assert directive.hypothesis_ids == ["h-high"]
    assert directive.goal == "title h-high"
    assert "more methodologies" not in directive.goal
    assert directive.parent_fact.startswith("[map] GET /api/orders/12")
    assert "observation obs-7" in directive.parent_fact
    assert "- Parent fact: [map] GET /api/orders/12" in directive.to_prompt_block()


def test_in_progress_card_is_resumed_first_at_equal_priority():
    directive = _directive([_hyp("fresh", "high"), _hyp("resume", "high", status="in_progress")])
    assert directive.hypothesis_ids == ["resume"]


def test_bundling_is_restored_when_disabled(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_ONE_INTENT_DIRECTIVES", False, raising=False)
    directive = _directive([_hyp("a", "high"), _hyp("b", "low")])
    assert directive.hypothesis_ids == ["a", "b"]
    assert directive.parent_fact == ""
    assert "- Parent fact:" not in directive.to_prompt_block()
