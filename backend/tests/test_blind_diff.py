"""Blind differential leads across recorded exchanges (zero extra requests)."""

from types import SimpleNamespace
from urllib.parse import quote

from app.services.agent.blind_diff import differential_leads
from app.services.agent.engagement_brain import EngagementBrain, engagement_brain_from_dict
from app.services.agent.evidence_store import EvidenceStore
from app.services.agent.passive_signals import queue_differential_leads

BASE = "https://shop.test/catalog"


def _rec(rid, value, *, status=200, length=5000, elapsed=0.2, extra="", method="GET"):
    url = f"{BASE}?category={quote(value)}{extra}"
    return {"id": rid, "identity": "anonymous", "test_type": "probe", "payload": {
        "request": {"method": method, "url": url, "headers": {}},
        "response": {"status": status, "length": length, "elapsed_s": elapsed},
    }}


def _signals(records):
    return [(lead["signal"], lead["parameter"], lead["evidence_id"])
            for lead in differential_leads(records)]


def test_boolean_pair_that_tracks_the_baseline_is_a_lead():
    records = [_rec("plain", "Gin", length=5000),
               _rec("t", "Gin' AND '1'='1", length=5004),
               _rec("f", "Gin' AND '1'='2", length=900)]
    assert _signals(records) == [("boolean_differential", "category", "t")]


def test_boolean_pair_where_any_payload_breaks_the_page_is_not():
    records = [_rec("plain", "Gin", length=5000),
               _rec("t", "Gin' AND '1'='1", status=500, length=300),
               _rec("f", "Gin' AND '1'='2", length=900)]
    assert "boolean_differential" not in [s for s, *_ in _signals(records)]


def test_identical_true_and_false_responses_are_not_a_lead():
    records = [_rec("t", "1 OR 1=1", length=5000), _rec("f", "1 OR 1=2", length=5001)]
    assert _signals(records) == []


def test_timing_needs_a_plain_baseline_and_a_clear_margin():
    slow = _rec("slow", "Gin' AND SLEEP(6)-- -", elapsed=6.3)
    assert _signals([slow]) == []  # no plain value to compare with
    assert _signals([_rec("p", "Gin", elapsed=0.3), slow]) == [
        ("timing_differential", "category", "slow")]
    # A slow plain value explains the delay.
    assert _signals([_rec("p", "Gin", elapsed=3.0), slow]) == []


def test_shell_delay_routes_to_the_injection_specialist():
    leads = differential_leads([_rec("p", "a", elapsed=0.2),
                                _rec("s", "a; sleep 8", elapsed=8.4)])
    assert [(lead["signal"], lead["specialist"]) for lead in leads] == [
        ("timing_differential", "injection")]


def test_quote_turning_success_into_500_is_a_lead():
    records = [_rec("p", "Gin", status=200), _rec("q", "Gin'", status=500, length=200)]
    assert _signals(records) == [("quote_error_differential", "category", "q")]


def test_only_exchanges_differing_in_that_parameter_are_compared():
    records = [_rec("p", "Gin", extra="&page=1"),
               _rec("q", "Gin'", status=500, extra="&page=2")]
    assert _signals(records) == []


def test_leads_become_hypotheses_once():
    store = EvidenceStore()
    for rid, value, status in (("p", "Gin", 200), ("q", "Gin'", 500)):
        rec = _rec(rid, value, status=status)
        store.record("http_exchange", rec["payload"], target=BASE)
    brain = EngagementBrain(target="https://shop.test")
    records = list(store.records.values())
    added = queue_differential_leads(brain, records)
    assert [h.source for h in added] == ["passive_signal"]
    assert added[0].parameter == "category" and added[0].specialist == "sqli"
    assert queue_differential_leads(brain, records) == []
    assert brain.gate_events["differential_leads_queued"] == 1


def test_orchestrator_pass_reads_old_records_for_new_pairs(monkeypatch):
    from app.core.config import settings
    from app.services.agent import orchestrator
    from app.services.agent.evidence_store import evidence_store

    monkeypatch.setattr(settings, "AGENT_PASSIVE_SIGNALS", True)
    manager = SimpleNamespace()
    store = evidence_store(manager)
    store.record("http_exchange", _rec("p", "Gin")["payload"], target=BASE)
    hook = orchestrator.AgentOrchestrator._queue_passive_signals
    me = SimpleNamespace(tool_manager=manager)
    brain = EngagementBrain(target="https://shop.test").to_dict()
    assert hook(me, brain) is None
    # The twin arrives later; the plain record was already scanned.
    store.record("http_exchange", _rec("q", "Gin'", status=500)["payload"], target=BASE)
    me._passive_signals_at = 0.0
    updated = hook(me, brain)
    titles = [h.title for h in engagement_brain_from_dict(updated).hypotheses]
    assert any("quote in category" in t for t in titles)
