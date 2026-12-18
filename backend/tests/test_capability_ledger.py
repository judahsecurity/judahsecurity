"""Phase 7c (second row): capability ledger, chain rules, host stagnation."""
import json
import types

import pytest

from app.services.agent.capability_ledger import (
    format_capabilities,
    from_candidate,
    from_credential,
    record_capability,
)
from app.services.agent.engagement_brain import (
    EngagementBrain,
    Hypothesis,
    add_credential,
    engagement_brain_from_dict,
    format_engagement_brain_for_prompt,
    update_hypothesis,
)
from app.services.agent.penetration_task_graph import (
    NODE_READY,
    ExecutorSummary,
    PenetrationTaskGraph,
    TaskNode,
    apply_executor_summary,
    claim_next,
    format_graph_for_scheduler,
    graph_from_dict,
    stagnant_hosts,
    summary_has_gain,
    sync_graph_from_brain,
)


def _brain():
    return EngagementBrain(target="https://app.example.com")


def test_unverified_capability_unlocks_nothing():
    brain = _brain()
    cap, cards = record_capability(brain, verb="read_database", host="app.example.com")
    assert cap["verified"] is False and cards == []
    assert brain.capabilities[0]["verb"] == "read_database"


def test_verified_capability_unlocks_its_chain_once():
    brain = _brain()
    cap, cards = record_capability(brain, verb="read_server_files",
                                   host="https://app.example.com/download", verified=True,
                                   proving="Path traversal in /download")
    assert [c.specialist for c in cards] == ["secrets_hunter"]
    card = cards[0]
    assert card.source == "chain" and card.parent_finding == "Path traversal in /download"
    assert "app.example.com" in card.title
    # Recording it again neither duplicates the capability nor the card.
    _, again = record_capability(brain, verb="read_server_files", host="app.example.com",
                                 verified=True)
    assert again == [] and len(brain.capabilities) == 1
    # The card is schedulable and counts as follow-through.
    graph = sync_graph_from_brain(brain)
    assert graph.nodes[card.id].status == NODE_READY


def test_unknown_verb_or_host_is_refused():
    assert record_capability(_brain(), verb="fly", host="a.example.com") == (None, [])
    assert record_capability(_brain(), verb="authenticate", host="") == (None, [])
    assert record_capability(_brain(), verb="authenticate", host="a", status="maybe") == (None, [])


def test_upgrade_to_verified_unlocks_later():
    brain = _brain()
    record_capability(brain, verb="forge_token", host="app.example.com")
    cap, cards = record_capability(brain, verb="forge_token", host="app.example.com",
                                   verified=True, evidence_ids=["e1"])
    assert cap["verified"] and cards and cards[0].specialist == "auth_logic"


def test_chains_can_be_disabled(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_CAPABILITY_CHAINS", False)
    brain = _brain()
    cap, cards = record_capability(brain, verb="execute_code", host="a.example.com", verified=True)
    assert cap and cards == []


def test_login_credential_unlocks_authz_and_blindspot_retests():
    brain = _brain()
    killed = Hypothesis(id="h1", title="Admin API is protected", assumption="a", test="t",
                        pass_criteria="p", kill_criteria="k", specialist="api_authz",
                        target="https://app.example.com/admin")
    brain.hypotheses.append(killed)
    update_hypothesis(brain, "h1", status="killed", evidence="403",
                      observation_scope={"identity": "anonymous", "method": "GET",
                                         "untested_dimensions": ["identity:user"]})
    add_credential(brain, username="alice", secret="pw", source="operator",
                   valid_on=["https://app.example.com"])
    titles = [h.title for h in brain.hypotheses if h.source == "chain"]
    assert "Authorization matrix as alice on app.example.com" in titles
    assert "Re-test as alice: Admin API is protected" in titles
    retest = next(h for h in brain.hypotheses if h.title.startswith("Re-test as alice"))
    assert retest.identity == "alice" and retest.status == "open"


def test_bundle_secret_is_not_a_login():
    brain = _brain()
    add_credential(brain, username="client", secret="s3cr3t", source="js_bundle",
                   secret_type="client_secret", valid_on=["https://app.example.com"])
    cap = brain.capabilities[0]
    assert cap["verb"] == "obtain_secret" and cap["verified"] is False
    assert not any(h.source == "chain" for h in brain.hypotheses)


def test_verified_candidate_maps_class_to_capability():
    brain = _brain()
    cand = types.SimpleNamespace(vulnerability_class="authorization", target="https://app.example.com/api/orders/7",
                                 identity="bob", parameter="order_id", evidence_ids=["e1"],
                                 title="IDOR on orders")
    cap, cards = from_candidate(brain, cand)
    assert cap["verb"] == "read_other_user_data" and cap["holder"] == "bob"
    assert cards and "order_id" in cards[0].title
    xss = types.SimpleNamespace(vulnerability_class="xss", target="https://a.example.com",
                                identity="", parameter="", evidence_ids=[], title="XSS")
    assert from_candidate(brain, xss) == (None, [])


def test_brain_round_trip_and_prompt():
    brain = _brain()
    record_capability(brain, verb="admin_access", host="app.example.com", holder="alice",
                      verified=True, proving="Role param tampering")
    again = engagement_brain_from_dict(json.loads(json.dumps(brain.to_dict())))
    assert again.capabilities[0]["verb"] == "admin_access"
    assert "alice admin_access" in format_engagement_brain_for_prompt(brain.to_dict())
    assert format_capabilities(_brain()) == []


@pytest.mark.asyncio
async def test_record_capability_tool_verifies_from_evidence(monkeypatch):
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.tools import ASMToolsManager

    monkeypatch.delenv("AEGIS_EVIDENCE_DIR", raising=False)
    manager = ASMToolsManager()
    eid = evidence_store(manager).record(
        "http_exchange", {"request": {"url": "https://a.example.com/x", "method": "GET"},
                          "response": {"status": 200, "body": "ok"}},
        target="https://a.example.com/x")
    out = json.loads(await manager.record_capability(
        "reach_internal_network", "https://a.example.com/fetch", evidence_ids=[eid]))
    assert out["capability"]["verified"] and out["unlocked"][0]["specialist"] == "ssrf"
    out = json.loads(await manager.record_capability(
        "execute_code", "https://a.example.com/run", evidence_ids=["nope"]))
    assert out["capability"]["verified"] is False and out["unlocked"] == [] and "note" in out
    assert "error" in json.loads(await manager.record_capability("teleport", "a.example.com"))


# --- host stagnation -----------------------------------------------------------

def test_stagnant_hosts_need_a_trailing_zero_gain_streak():
    graph = PenetrationTaskGraph(host_runs={
        "dead.example.com": [1] + [0] * 8,
        "alive.example.com": [0] * 7 + [1],
        "short.example.com": [0] * 5,
    })
    assert stagnant_hosts(graph, runs=8) == {"dead.example.com": 8}
    again = graph_from_dict(graph.to_dict())
    assert again.host_runs == graph.host_runs
    assert "stagnant hosts" in format_graph_for_scheduler(graph)


def test_claim_puts_stagnant_hosts_last_except_follow_through():
    graph = PenetrationTaskGraph(
        nodes={
            "a": TaskNode(id="a", title="a", specialist="xss", status=NODE_READY,
                          priority="critical", host="dead.example.com"),
            "b": TaskNode(id="b", title="b", specialist="sqli", status=NODE_READY,
                          priority="low", host="fresh.example.com"),
        },
        host_runs={"dead.example.com": [0] * 8},
    )
    assert claim_next(graph).hypothesis_id == "b"
    graph2 = PenetrationTaskGraph(
        nodes={
            "a": TaskNode(id="a", title="a", specialist="xss", status=NODE_READY,
                          priority="critical", host="dead.example.com", source="chain"),
            "b": TaskNode(id="b", title="b", specialist="sqli", status=NODE_READY,
                          priority="low", host="fresh.example.com"),
        },
        host_runs={"dead.example.com": [0] * 8},
    )
    assert claim_next(graph2).hypothesis_id == "a"


def test_apply_summary_logs_gain_per_host():
    brain = _brain()
    brain.hypotheses.append(Hypothesis(id="h1", title="t", assumption="a", test="t",
                                       pass_criteria="p", kill_criteria="k", specialist="xss",
                                       target="https://dead.example.com/x"))
    graph = sync_graph_from_brain(brain)
    node = graph.nodes["h1"]
    assert node.host == "dead.example.com"
    node.status, node.lease_id = "running", "L1"
    apply_executor_summary(graph, brain, ExecutorSummary(
        specialist="xss", lease_id="L1",
        hypothesis_results=[{"hypothesis_id": "h1", "verdict": "killed", "evidence_ids": ["e1"],
                             "evidence": "clean"}]))
    assert graph.host_runs["dead.example.com"] == [0]
    assert summary_has_gain(ExecutorSummary(specialist="x", leads=[{"url": "u"}]))
    assert not summary_has_gain(ExecutorSummary(
        specialist="x", facts=[{"summary": "clean", "negative": True, "confidence": "observed"}]))
