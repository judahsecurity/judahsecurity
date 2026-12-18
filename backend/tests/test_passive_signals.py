"""Phase 7c: deterministic leads from recorded traffic."""
import base64
import json

import pytest

from app.services.agent.passive_signals import (
    PassiveSignalBoard,
    analyze_exchange,
    format_leads,
    new_leads,
    route_template,
)
from app.services.agent.round_delta import format_round_delta, round_marks


def _rec(url, *, method="GET", status=200, body="", headers=None, req_body="",
         req_headers=None, rid="ev1"):
    return {"id": rid, "kind": "http_exchange", "target": url, "payload": {
        "request": {"url": url, "method": method, "body": req_body,
                    "headers": req_headers or {}},
        "response": {"status": status, "body": body, "headers": headers or {}},
    }}


def _kinds(record):
    return {(s.kind, s.severity) for s in analyze_exchange(record)}


def _jwt(alg):
    head = base64.urlsafe_b64encode(json.dumps({"alg": alg}).encode()).decode().rstrip("=")
    return f"{head}.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlc2lnbmF0dXJl"


def test_route_template():
    assert route_template("/api/users/42/orders/9f1c2b3a-1111-2222-3333-444455556666") == \
        "/api/users/{id}/orders/{id}"
    assert route_template("/static/app.js") == "/static/app.js"


def test_sql_error_stack_trace_and_path():
    body = ("You have an error in your SQL syntax; check the manual near ''' "
            "Traceback (most recent call last): File \"/var/www/app/views.py\"")
    kinds = _kinds(_rec("https://a.example.com/search?q=1'", status=500, body=body))
    assert ("sql_error", "high") in kinds
    assert ("stack_trace", "medium") in kinds
    assert ("path_disclosure", "low") in kinds


def test_headers():
    kinds = _kinds(_rec("https://a.example.com/", headers={
        "X-Debug-Token-Link": "https://a.example.com/_profiler/abc",
        "Server": "Apache/2.4.49 (Unix)", "X-Powered-By": "Express"}))
    assert ("debug_header", "medium") in kinds
    assert ("version_header", "low") in kinds
    # An unversioned X-Powered-By is not a version lead.
    assert sum(1 for s in analyze_exchange(_rec("https://a.example.com/", headers={
        "X-Powered-By": "Express"})) if s.kind == "version_header") == 0


def test_redirect_params_and_open_redirect():
    plain = _kinds(_rec("https://a.example.com/login?next=/home"))
    assert ("redirect_param", "medium") in plain
    echoed = _kinds(_rec("https://a.example.com/go?to=https://evil.example.net/",
                         status=302, headers={"Location": "https://evil.example.net/"}))
    assert ("redirect_param", "high") in echoed
    json_body = _kinds(_rec("https://a.example.com/api/fetch", method="POST",
                            req_body='{"image_url": "https://x.example.org/a.png"}',
                            req_headers={"Content-Type": "application/json"}))
    assert ("redirect_param", "medium") in json_body


def test_object_id_jwt_and_internal_host():
    assert ("object_id", "medium") in _kinds(_rec("https://a.example.com/api/orders/1234"))
    assert ("jwt", "medium") in _kinds(_rec("https://a.example.com/login",
                                            body=f'{{"token": "{_jwt("HS256")}"}}'))
    assert ("jwt", "high") in _kinds(_rec("https://a.example.com/login",
                                          body=f'{{"token": "{_jwt("none")}"}}'))
    sig = next(s for s in analyze_exchange(_rec("https://a.example.com/login",
                                                 body=f'"{_jwt("HS256")}"')) if s.kind == "jwt")
    assert "eyJ" not in sig.detail and "alg=HS256" in sig.detail
    assert ("internal_host", "medium") in _kinds(_rec(
        "https://a.example.com/", status=301, headers={"Location": "http://10.0.3.7:8080/"}))
    assert ("internal_host", "medium") in _kinds(_rec(
        "https://a.example.com/", body="upstream api.svc.cluster.local timed out"))


def test_clean_page_has_no_leads():
    assert analyze_exchange(_rec("https://a.example.com/about", body="<h1>About us</h1>")) == []
    assert analyze_exchange({"id": "x", "payload": "nope"}) == []


def test_board_dedupes_counts_and_escalates():
    board = PassiveSignalBoard()
    first = board.observe(_rec("https://a.example.com/login?next=/a", rid="e1"))
    assert [s.kind for s in first] == ["redirect_param"]
    assert board.observe(_rec("https://a.example.com/login?next=/b", rid="e2")) == []
    sig = board.all()[0]
    assert sig.hits == 2 and sig.evidence_ids == ["e1", "e2"]
    seen = board.ranks()
    raised = board.observe(_rec("https://a.example.com/login?next=https://evil.example.net/",
                                status=302, headers={"Location": "https://evil.example.net/"},
                                rid="e3"))
    assert raised and raised[0].severity == "high"
    assert [s.severity for s in new_leads(board, seen)] == ["high"]
    assert new_leads(board, board.ranks()) == []


def test_low_leads_are_not_pushed_to_the_commander():
    board = PassiveSignalBoard()
    board.observe(_rec("https://a.example.com/", headers={"Server": "nginx/1.18.0"}))
    assert new_leads(board, {}) == []
    assert "version_header" not in format_leads(new_leads(board, {}))


def test_round_delta_lists_new_leads_once():
    board = PassiveSignalBoard()
    brain = {"hypotheses": []}
    marks = round_marks([], brain, signals=board)
    board.observe(_rec("https://a.example.com/api/orders/7", rid="e9"))
    delta = format_round_delta(marks, [], brain, signals=board)
    assert "object_id" in delta and "api_authz" in delta and "UNTRUSTED_DATA" in delta
    marks = round_marks([], brain, signals=board)
    assert "object_id" not in format_round_delta(marks, [], brain, signals=board)


def test_evidence_store_records_feed_the_board(monkeypatch):
    from app.services.agent.evidence_store import EvidenceStore
    from app.services.agent.passive_signals import board_for

    monkeypatch.delenv("AEGIS_EVIDENCE_DIR", raising=False)
    store = EvidenceStore()
    store.record("http_exchange", _rec("https://a.example.com/q?id=1", status=500,
                                       body="ORA-00933: SQL command not properly ended")["payload"],
                 target="https://a.example.com/q?id=1")
    kinds = {s.kind for s in board_for(store).all()}
    assert "sql_error" in kinds


@pytest.mark.asyncio
async def test_list_passive_signals_tool(monkeypatch):
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.tools import ASMToolsManager

    monkeypatch.delenv("AEGIS_EVIDENCE_DIR", raising=False)
    manager = ASMToolsManager()
    evidence_store(manager).record(
        "http_exchange",
        _rec("https://a.example.com/api/orders/5", headers={"Server": "Apache/2.4.49"})["payload"],
        target="https://a.example.com/api/orders/5",
    )
    out = await manager.list_passive_signals(min_severity="medium")
    assert "UNTRUSTED_DATA" in out
    data = json.loads(out[out.index("{"):out.rindex("}") + 1])
    assert data["total"] == 1 and data["signals"][0]["kind"] == "object_id"


def test_error_deep_in_a_large_body_is_found():
    body = ("<p>catalog row</p>\n" * 9000) + "ORA-01756: quoted string not properly terminated"
    assert ("sql_error", "high") in _kinds(_rec("https://a.example.com/q?id=1'", body=body))
