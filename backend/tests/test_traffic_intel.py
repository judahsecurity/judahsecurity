"""Access gaps, cross-identity object use and AI surfaces from recorded traffic."""

import json

from app.services.agent.engagement_brain import EngagementBrain
from app.services.agent.passive_signals import queue_differential_leads
from app.services.agent.traffic_intel import (
    access_gaps, ai_surfaces, cross_identity_objects, traffic_leads, _row,
)


def _rec(rid, url, *, identity="anonymous", method="GET", status=200, body="", req_body="",
         ctype="application/json", test_type=""):
    return {"id": rid, "identity": identity, "test_type": test_type, "payload": {
        "request": {"method": method, "url": url, "body": req_body},
        "response": {"status": status, "body": body, "headers": {"Content-Type": ctype}},
    }}


def _rows(records):
    return [r for r in (_row(x) for x in records) if r]


def test_access_gap_names_the_identity_that_never_tried_the_route():
    records = [
        _rec("a1", "https://shop.test/api/orders/1001", identity="alice"),
        _rec("b1", "https://shop.test/api/profile", identity="bob"),
        _rec("b2", "https://shop.test/api/profile", identity="alice"),
    ]
    leads = access_gaps(_rows(records))
    details = [(lead["identity"], lead["detail"]) for lead in leads]
    assert ("bob", "GET /api/orders/{id} succeeded as alice and was never tried as bob") in details
    assert any(i == "anonymous" for i, _ in details) is False      # anonymous was never seen
    # The order route (carries an id) ranks before the profile route.
    assert "/api/orders/{id}" in leads[0]["detail"]


def test_no_gaps_with_a_single_identity_or_failed_requests():
    assert access_gaps(_rows([_rec("x", "https://s.test/a", identity="alice")])) == []
    records = [_rec("a", "https://s.test/admin", identity="alice", status=403),
               _rec("b", "https://s.test/home", identity="bob")]
    assert all("/admin" not in lead["detail"] for lead in access_gaps(_rows(records)))


def test_object_returned_to_one_identity_and_used_by_another_is_a_bola_lead():
    records = [
        _rec("p", "https://shop.test/api/orders", identity="alice", method="POST",
             body=json.dumps({"order_id": 48213, "total": 10})),
        _rec("c", "https://shop.test/api/orders/48213", identity="bob", status=200),
        _rec("self", "https://shop.test/api/orders/48213", identity="alice"),
    ]
    leads = cross_identity_objects(_rows(records))
    assert len(leads) == 1 and leads[0]["identity"] == "bob"
    assert "returned to alice was used by bob" in leads[0]["detail"]


def test_ai_surfaces_need_more_than_a_path_name():
    records = [
        _rec("c", "https://app.test/v1/chat/completions", method="POST",
             req_body=json.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}),
             body=json.dumps({"choices": [{"message": {"content": "hello"}}]})),
        _rec("m", "https://app.test/mcp", method="POST",
             req_body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})),
        _rec("s", "https://app.test/api/assistant", ctype="text/event-stream", body="data: x"),
        _rec("n", "https://app.test/chat", ctype="text/html", body="<h1>Support chat</h1>"),
    ]
    details = [lead["detail"] for lead in ai_surfaces(_rows(records))]
    assert any(d.startswith("LLM/AI endpoint at POST /v1/chat/completions") for d in details)
    assert any(d.startswith("MCP tool server at POST /mcp") for d in details)
    assert any("/api/assistant" in d for d in details)
    assert not any(d.endswith("/chat (path)") or " /chat " in d for d in details)


def test_leads_become_hypotheses_for_the_right_specialists():
    brain = EngagementBrain(target="https://shop.test")
    records = [
        _rec("p", "https://shop.test/api/orders", identity="alice", method="POST",
             body=json.dumps({"id": 777001})),
        _rec("c", "https://shop.test/api/orders/777001", identity="bob"),
        _rec("ai", "https://shop.test/v1/chat/completions", method="POST",
             req_body=json.dumps({"messages": [{"role": "user", "content": "x"}]})),
    ]
    added = queue_differential_leads(brain, records)
    by_specialist = {h.specialist for h in added}
    assert {"api_authz", "agent_tools"} <= by_specialist
    assert queue_differential_leads(brain, records) == []          # once only
    assert len(traffic_leads(records)) <= 10
