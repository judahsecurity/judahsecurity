"""Phase 7b: scoped kills, blindspots, close reasons and the killed-variant guard."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from app.services.agent.engagement_brain import (
    EngagementBrain,
    Hypothesis,
    engagement_brain_from_dict,
    format_engagement_brain_for_prompt,
    update_hypothesis,
)
from app.services.agent.penetration_task_graph import (
    NODE_KILLED,
    ExecutorSummary,
    apply_executor_summary,
    sync_graph_from_brain,
)
from app.services.agent.scoped_negatives import (
    blindspots,
    normalize_close_reason,
    normalize_observation_scope,
    reopen_error,
    suppress_killed_variants,
)


def _card(hid="h1", **kw):
    base = dict(id=hid, title=f"card {hid}", assumption="a", test="t", pass_criteria="p",
                kill_criteria="k", specialist="authz", target="https://app.example.com/admin")
    base.update(kw)
    return Hypothesis(**base)


def _brain(*cards):
    return EngagementBrain(target="https://app.example.com", hypotheses=list(cards))


def test_scope_and_reason_normalisation():
    scope = normalize_observation_scope({
        "url": "https://App.example.com/admin?x=1", "method": "get", "actor": "anonymous",
        "status_code": "403", "untested_dimensions": "identity:admin",
    })
    assert scope == {"host": "app.example.com", "path": "/admin", "method": "GET",
                     "identity": "anonymous", "status_code": 403,
                     "untested_dimensions": ["identity:admin"]}
    assert normalize_observation_scope("nope") == {}
    assert normalize_close_reason("WAF block") == "waf_block"
    assert normalize_close_reason("whatever") == "unspecified"


def test_scoped_kill_records_coverage_for_that_identity_and_method_only():
    brain = _brain(_card())
    update_hypothesis(brain, "h1", status="killed", evidence="403",
                      close_reason="auth_wall",
                      observation_scope={"host": "app.example.com", "path": "/admin",
                                         "method": "GET", "identity": "anonymous",
                                         "status_code": 403,
                                         "untested_dimensions": ["identity:admin", "method:POST"]})
    card = brain.hypotheses[0]
    assert card.close_reason == "auth_wall" and card.closed_at
    row = next(r for r in brain.coverage if r.get("hypothesis_id") == "h1")
    assert row["method"] == "GET"
    assert row["checks"][-1]["identity"] == "anonymous"
    assert "untested: identity:admin, method:POST" in row["reason"]
    spots = blindspots(brain)
    assert spots and spots[0]["untested"] == ["identity:admin", "method:POST"]
    text = format_engagement_brain_for_prompt(brain.to_dict())
    assert "Blindspots" in text and "identity:admin" in text


def test_unscoped_kill_keeps_old_coverage_behaviour():
    brain = _brain(_card())
    update_hypothesis(brain, "h1", status="killed", evidence="clean")
    row = next(r for r in brain.coverage if r.get("hypothesis_id") == "h1")
    assert row["status"] == "tested_clean" and row.get("checks") == []
    assert brain.hypotheses[0].close_reason == "unspecified"
    assert blindspots(brain) == []


def test_round_trip_keeps_new_fields():
    brain = _brain(_card())
    update_hypothesis(brain, "h1", status="killed", evidence="x", close_reason="not_present",
                      observation_scope={"path": "/admin", "method": "GET"})
    again = engagement_brain_from_dict(json.loads(json.dumps(brain.to_dict())))
    assert again.hypotheses[0].close_reason == "not_present"
    assert again.hypotheses[0].observation_scope["method"] == "GET"


def _later(card, seconds=5):
    card.created_at = (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()
    return card


def test_variant_created_after_a_kill_is_closed():
    brain = _brain(_card())
    update_hypothesis(brain, "h1", status="killed", evidence="clean", close_reason="negative_sweep")
    brain.hypotheses.append(_later(_card("h2", source="threat_model")))
    assert suppress_killed_variants(brain) == ["h2"]
    h2 = brain.hypotheses[1]
    assert h2.status == "killed" and h2.close_reason == "variant_of_killed"
    graph = sync_graph_from_brain(brain)
    assert graph.nodes["h2"].status == NODE_KILLED


@pytest.mark.parametrize("change", [
    {"identity": "admin"},
    {"parameter": "id"},
    {"target": "https://app.example.com/other"},
    {"methodology_id": "m_other"},
    {"parent_finding": "F1"},
    {"source": "chain"},
])
def test_different_or_evidenced_cards_are_not_variants(change):
    brain = _brain(_card(methodology_id="m_authz"))
    update_hypothesis(brain, "h1", status="killed", evidence="clean")
    brain.hypotheses.append(_later(_card("h2", **{"methodology_id": "m_authz", **change})))
    assert suppress_killed_variants(brain) == []


def test_kill_with_untested_dimensions_does_not_suppress_variants():
    brain = _brain(_card())
    update_hypothesis(brain, "h1", status="killed", evidence="403",
                      observation_scope={"identity": "anonymous",
                                         "untested_dimensions": ["identity:user"]})
    brain.hypotheses.append(_later(_card("h2")))
    assert suppress_killed_variants(brain) == []


def test_card_older_than_the_kill_is_left_alone():
    sibling = _card("h2")
    brain = _brain(_card(), sibling)
    update_hypothesis(brain, "h1", status="killed", evidence="clean")
    assert suppress_killed_variants(brain) == []


def test_guard_can_be_disabled(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_KILLED_VARIANT_GUARD", False)
    brain = _brain(_card())
    update_hypothesis(brain, "h1", status="killed", evidence="clean")
    brain.hypotheses.append(_later(_card("h2")))
    assert suppress_killed_variants(brain) == []


def test_reopen_needs_reason_and_new_evidence():
    card = _card(status="killed", close_reason="waf_block")
    assert "reopen_reason" in reopen_error(card, "open", "", "")
    assert reopen_error(card, "open", "WAF bypass found", "evidence ev-9") is None
    assert reopen_error(_card(), "open", "", "") is None
    brain = _brain(card)
    update_hypothesis(brain, "h1", status="open", reopen_reason="WAF bypass found")
    assert card.status == "open" and card.reopen_reason == "WAF bypass found"
    assert card.close_reason == ""


@pytest.mark.asyncio
async def test_update_hypothesis_tool_refuses_a_bare_reopen():
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    manager._engagement_brain = _brain(_card(status="killed")).to_dict()
    out = json.loads(await manager.update_hypothesis("h1", "open"))
    assert "reopen_reason" in out["error"]
    out = json.loads(await manager.update_hypothesis(
        "h1", "open", reopen_reason="new admin route", new_evidence="ev-12 shows /admin/v2"))
    assert out["updated"]["status"] == "open"
    assert out["updated"]["reopen_reason"] == "new admin route"


def test_specialist_kill_passes_scope_and_reason():
    brain = _brain(_card())
    graph = sync_graph_from_brain(brain)
    node = graph.nodes["h1"]
    node.status, node.lease_id = "running", "L1"
    summary = ExecutorSummary(
        specialist="authz", lease_id="L1", tools_run=["replay_http_request", "compare_requests"],
        hypothesis_results=[{
            "hypothesis_id": "h1", "verdict": "killed", "evidence_ids": ["e1", "e2"],
            "evidence": "403 for anonymous", "close_reason": "auth_wall",
            "observation_scope": {"path": "/admin", "method": "GET", "identity": "anonymous",
                                  "untested_dimensions": ["identity:admin"]},
        }],
    )
    apply_executor_summary(graph, brain, summary)
    card = brain.hypotheses[0]
    assert card.status == "killed" and card.close_reason == "auth_wall"
    assert card.observation_scope["untested_dimensions"] == ["identity:admin"]
