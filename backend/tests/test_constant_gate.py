"""Constant-response gate (E32): stop probing a route that answers every input alike."""

import asyncio

import pytest

from app.core.config import settings
from app.services.agent import constant_gate
from app.services.agent.constant_gate import (
    ConstantResponseGate,
    apply_event_to_brain,
    normalize_body,
    refusal_for,
    request_values,
    route_key,
)
from app.services.agent.engagement_brain import EngagementBrain, Hypothesis, engagement_brain_from_dict
from app.services.agent.evidence_store import EvidenceStore

WAF = "<html><h1>Request blocked</h1><p>Incident id 8f3a9c2e11d04b7a9f00 at 1712345678</p></html>"


def _waf(payload):
    # The block page echoes the payload and carries a per-request incident id.
    return f"<html><h1>Request blocked</h1><p>You sent {payload}</p><p>Incident {payload}{len(payload)}abcdef0123456789</p></html>"


def _feed(gate, n, *, path="/search", status=403, body_fn=_waf, method="GET"):
    events = []
    for i in range(n):
        payload = f"' or {i}=={i} --"
        events.append(gate.observe(
            method=method, url=f"https://app.example.test{path}?q={payload}",
            status=status, body=body_fn(payload), length=len(body_fn(payload)),
            evidence_id=f"ev{i}",
        ))
    return events


def test_trips_after_n_distinct_inputs_with_identical_normalized_response():
    gate = ConstantResponseGate(threshold=6)
    events = _feed(gate, 6)
    assert events[:5] == [None] * 5
    assert events[5] is not None and events[5].kind == "tripped"
    assert events[5].sample_count == 6 and events[5].status == 403
    assert (events[5].host, events[5].method, events[5].path) == ("app.example.test", "GET", "/search")
    assert gate.is_tripped(route_key("GET", "https://app.example.test/search"))


def test_same_input_repeated_does_not_count():
    gate = ConstantResponseGate(threshold=3)
    for _ in range(10):
        event = gate.observe(method="GET", url="https://h.test/a?q=1", status=403,
                             body="blocked", length=7)
    assert event is None


def test_distinct_paths_with_identical_404_never_trip():
    gate = ConstantResponseGate(threshold=3)
    for i in range(20):
        event = gate.observe(method="GET", url=f"https://h.test/page{i}?x={i}",
                             status=404, body="Not Found", length=9)
        assert event is None


def test_different_response_resets_and_clears():
    gate = ConstantResponseGate(threshold=3)
    _feed(gate, 3)
    reset = gate.observe(method="GET", url="https://app.example.test/search?q=hello",
                         status=200, body="<ul><li>result</li></ul>", length=24)
    assert reset is not None and reset.kind == "reset"
    assert not gate.is_tripped(route_key("GET", "https://app.example.test/search"))
    # The counter restarts from the new signature.
    assert _feed(gate, 2) == [None, None]


def test_method_is_part_of_the_route():
    gate = ConstantResponseGate(threshold=3)
    _feed(gate, 3, method="POST")
    assert not gate.is_tripped(route_key("GET", "https://app.example.test/search"))
    assert gate.is_tripped(route_key("POST", "https://app.example.test/search"))


def test_reflection_and_volatile_tokens_are_ignored():
    values = request_values("https://h.test/x?q=<script>alert(1)</script>", None)
    a = normalize_body("echo &lt;script&gt;alert(1)&lt;/script&gt; id=550e8400-e29b-41d4-a716-446655440000",
                       values)
    b = normalize_body("echo  id=123e4567-e89b-12d3-a456-426614174000", [])
    assert a == b


def test_varying_real_content_does_not_trip():
    gate = ConstantResponseGate(threshold=3)
    for i in range(6):
        event = gate.observe(method="GET", url=f"https://h.test/item?id={i}",
                             status=200, body=f"<h1>Item name-{chr(97 + i)}</h1>", length=20)
        assert event is None


def _brain():
    brain = EngagementBrain()
    brain.hypotheses = [
        Hypothesis(id="h1", title="sqli in search", assumption="", test="", pass_criteria="",
                   kill_criteria="", specialist="injection", target="https://app.example.test/search"),
        Hypothesis(id="h2", title="other", assumption="", test="", pass_criteria="",
                   kill_criteria="", specialist="injection", target="https://app.example.test/other"),
    ]
    brain.coverage_cells = [
        {"id": "c1", "method": "GET", "path": "/search", "host": "app.example.test",
         "status": "untested", "parameter": "q"},
        {"id": "c2", "method": "GET", "path": "/search", "host": "app.example.test",
         "status": "tested_clean", "parameter": "page"},
        {"id": "c3", "method": "POST", "path": "/search", "host": "app.example.test",
         "status": "untested", "parameter": "q"},
    ]
    return brain


def test_brain_records_gate_and_blocks_matching_cells_and_hypotheses():
    gate = ConstantResponseGate(threshold=3)
    event = _feed(gate, 3)[-1]
    brain = _brain()
    entry = apply_event_to_brain(brain, event)
    assert entry["status"] == "active" and entry["kind"] == "gate_constant"
    assert entry["http_status"] == 403
    cells = {c["id"]: c for c in brain.coverage_cells}
    assert cells["c1"]["status"] == "blocked" and "constant_response_gate" in cells["c1"]["reason"]
    assert cells["c2"]["status"] == "tested_clean"  # terminal cells untouched
    assert cells["c3"]["status"] == "untested"      # other method
    hyps = {h.id: h for h in brain.hypotheses}
    assert hyps["h1"].status == "blocked" and hyps["h2"].status == "open"
    # Durable: survives the dict round trip.
    again = engagement_brain_from_dict(brain.to_dict())
    assert again.gate_constants[0]["id"] == entry["id"]

    reset = gate.observe(method="GET", url="https://app.example.test/search?q=x",
                         status=200, body="results", length=7)
    apply_event_to_brain(brain, reset)
    assert brain.gate_constants[0]["status"] == "cleared"
    assert {c["id"]: c for c in brain.coverage_cells}["c1"]["status"] == "untested"
    assert {h.id: h for h in brain.hypotheses}["h1"].status == "open"


class _Manager:
    def __init__(self, brain):
        self._engagement_brain = brain.to_dict()


def test_refusal_only_for_probes_of_the_gated_route(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CONSTANT_RESPONSE_GATE", True, raising=False)
    gate = ConstantResponseGate(threshold=3)
    brain = _brain()
    apply_event_to_brain(brain, _feed(gate, 3)[-1])
    manager = _Manager(brain)

    refused = refusal_for(manager, "replay_http_request",
                          {"url": "https://app.example.test/search?q=new", "method": "GET"})
    assert refused and refused["error"] == "constant_response_gate"
    assert "Change approach" in refused["output"]
    # Other route, other method, a read-only tool, or a named identity: allowed.
    assert refusal_for(manager, "replay_http_request",
                       {"url": "https://app.example.test/other"}) is None
    assert refusal_for(manager, "replay_http_request",
                       {"url": "https://app.example.test/search", "method": "POST"}) is None
    assert refusal_for(manager, "read_evidence",
                       {"url": "https://app.example.test/search"}) is None
    assert refusal_for(manager, "replay_http_request",
                       {"url": "https://app.example.test/search", "identity": "alice"}) is None
    assert refusal_for(manager, "sandbox_shell",
                       {"command": "curl 'https://app.example.test/search?q=1'"})["error"] \
        == "constant_response_gate"


def test_refusal_off_when_flag_off(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CONSTANT_RESPONSE_GATE", False, raising=False)
    gate = ConstantResponseGate(threshold=3)
    brain = _brain()
    apply_event_to_brain(brain, _feed(gate, 3)[-1])
    assert refusal_for(_Manager(brain), "replay_http_request",
                       {"url": "https://app.example.test/search"}) is None


def test_evidence_store_feeds_the_gate_and_updates_manager_brain(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CONSTANT_RESPONSE_GATE", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_CONSTANT_RESPONSE_GATE_N", 3, raising=False)
    manager = _Manager(_brain())
    store = EvidenceStore(namespace="gate-test")
    monkeypatch.setattr(store, "_root", lambda: None)
    store._manager_ref = lambda: manager

    async def run():
        for i in range(3):
            payload = f"x{i}yz"
            store.record("http_exchange", {
                "request": {"method": "GET", "url": f"https://app.example.test/search?q={payload}"},
                "response": {"status": 403, "body": _waf(payload), "length": 100},
            }, target="https://app.example.test/search")

    asyncio.run(run())
    gates = constant_gate.active_gates(manager._engagement_brain)
    assert len(gates) == 1 and gates[0]["path"] == "/search"
    assert refusal_for(manager, "execute_curl",
                       {"url": "https://app.example.test/search?q=again"}) is not None


def test_threaded_records_are_applied_on_next_check(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CONSTANT_RESPONSE_GATE", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_CONSTANT_RESPONSE_GATE_N", 3, raising=False)
    manager = _Manager(_brain())
    store = EvidenceStore(namespace="gate-thread-test")
    monkeypatch.setattr(store, "_root", lambda: None)
    store._manager_ref = lambda: manager
    manager._evidence_store = store
    for i in range(3):  # no running loop: queued
        store.record("http_exchange", {
            "request": {"method": "GET", "url": f"https://app.example.test/search?q=v{i}"},
            "response": {"status": 403, "body": "blocked", "length": 7},
        })
    assert not constant_gate.active_gates(manager._engagement_brain)
    assert refusal_for(manager, "execute_curl",
                       {"url": "https://app.example.test/search?q=z"}) is not None


@pytest.mark.parametrize("url", ["", "not a url", "/relative"])
def test_unusable_urls_are_ignored(url):
    assert ConstantResponseGate(2).observe(method="GET", url=url, status=200, body="x") is None
