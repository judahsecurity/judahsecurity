"""Reassessment advisory: repeated kills on one route point to other work."""

from app.services.agent.engagement_brain import (
    EngagementBrain, Hypothesis, format_engagement_brain_for_prompt,
)
from app.services.agent.reassessment import advisory, fixated_route


def _hyp(i, target, status="killed"):
    return Hypothesis(id=f"h{i}", title=f"idea {i}", assumption="a", test="t",
                      pass_criteria="p", kill_criteria="k", specialist="injection",
                      status=status, target=target, updated_at=f"2026-12-22T00:00:{i:02d}")


def _brain(**kw):
    brain = EngagementBrain(target="https://shop.test")
    brain.hypotheses = [_hyp(i, "https://shop.test/login") for i in range(4)] + [
        _hyp(9, "https://shop.test/search", status="open")]
    brain.coverage_cells = [
        {"path": "/login", "method": "POST", "parameter": "user", "test_type": "sqli",
         "status": "untested"},
        {"path": "/api/orders", "method": "GET", "parameter": "id", "test_type": "idor",
         "status": "untested"},
        {"path": "/cart", "method": "POST", "parameter": "qty", "test_type": "logic",
         "status": "tested"},
    ]
    for key, value in kw.items():
        setattr(brain, key, value)
    return brain


def test_fixation_on_one_route_points_elsewhere():
    brain = _brain()
    assert fixated_route(brain) == (("shop.test", "/login"), 4)
    text = advisory(brain)
    assert "last 4 killed hypotheses were all on /login" in text
    assert "GET /api/orders id [idor]" in text
    assert "hypothesis h9" in text
    assert "/login user" not in text and "/cart" not in text   # same route, or tested
    assert len(text) <= 800
    assert "Reassessment:" in format_engagement_brain_for_prompt(brain.to_dict())


def test_no_advisory_when_the_route_is_producing_results_or_kills_are_spread():
    assert advisory(_brain(candidates=[{"target": "https://shop.test/login", "id": "c1"}])) == ""
    spread = _brain()
    spread.hypotheses = [_hyp(i, f"https://shop.test/p{i}") for i in range(6)]
    assert advisory(spread) == ""
    few = _brain()
    few.hypotheses = few.hypotheses[:2]
    assert advisory(few) == ""
