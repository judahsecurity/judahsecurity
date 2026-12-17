"""AntiFox parity: less tool friction, proof captured at submission, and a
verification pass before a budget stop.

* stale coverage leases are adopted instead of failing the action;
* the receipt (the exchange that showed the bug) is attached at submission,
  replay starts from it, and the verifier is handed it verbatim;
* evidence a candidate cites survives memory eviction;
* the request budget holds back a reserve for final verification;
* input-testing specialists get sandbox_shell and recorded-traffic search.
"""

import asyncio
import json
import time

import pytest

from app.core.config import settings
from app.services.agent import final_verification, proof_receipt, replay_verify, request_budget
from app.services.agent.coverage_cells import adopt_coverage_lease, record_coverage_cell
from app.services.agent.engagement_brain import EngagementBrain, engagement_brain_from_dict
from app.services.agent.evidence_store import evidence_store
from app.services.agent.independent_verify import candidate_from_dict
from app.services.agent.tools import ASMToolsManager

T = "https://shop.test"


def _exchange(manager, url, body="", method="GET", status=200, headers=None, req_body=None,
              preview=False):
    response = {"status": status, "url": url, "headers": headers or {}}
    response["body_preview" if preview else "body"] = body
    request = {"method": method, "url": url, "headers": {"Cookie": "session=secret",
                                                         "X-Test": "1"}}
    if req_body:
        request["body"] = req_body
    return evidence_store(manager).record("http_exchange", {"request": request, "response": response},
                                          target=url, success=True)


# -- leases ------------------------------------------------------------------

def test_adopt_lease_takes_over_open_cells_and_reports_closed_ones():
    now = time.time()
    expired = {"id": "c1", "status": "leased", "lease_id": "old", "lease_deadline": now - 5}
    lease, settled = adopt_coverage_lease(expired, "mine", now=now)
    assert (lease, settled) == ("mine", "") and expired["lease_id"] == "mine"
    assert expired["status"] == "leased" and expired["lease_deadline"] > now

    sibling = {"id": "c2", "status": "leased", "lease_id": "theirs", "lease_deadline": now + 600}
    assert adopt_coverage_lease(sibling, "stale", now=now) == ("stale", "")
    assert sibling["lease_id"] == "stale"

    untested = {"id": "c3", "status": "untested"}
    lease, settled = adopt_coverage_lease(untested, "", now=now)
    assert lease and not settled and untested["lease_id"] == lease

    done = {"id": "c4", "status": "tested_clean", "evidence_ids": ["e1"]}
    assert adopt_coverage_lease(done, "x", now=now) == ("x", "tested_clean")
    assert done["status"] == "tested_clean"
    assert adopt_coverage_lease(None, "x") == ("x", "missing_cell")


def test_stale_lease_receipt_is_recorded_not_refused():
    brain = EngagementBrain(target=T)
    cell = record_coverage_cell(brain, method="GET", path="/catalog", host="shop.test",
                                status="untested", parameter="query:category", test_type="sqli")
    updated = record_coverage_cell(brain, method="GET", path="/catalog", host="shop.test",
                                   status="tested_clean", parameter="query:category",
                                   test_type="sqli", evidence_id="ev1",
                                   coverage_cell_id_value=cell["id"], coverage_lease_id="stale")
    assert updated["status"] == "tested_clean" and updated["evidence_ids"] == ["ev1"]


# -- receipts ----------------------------------------------------------------

def test_receipt_from_cited_exchange_strips_credentials():
    manager = ASMToolsManager()
    ev = _exchange(manager, T + "/blog?search=prowlx91ab", "<p>Results for prowlx91ab</p>")
    receipt = proof_receipt.find_receipt(evidence_store(manager), vulnerability_class="xss",
                                         target=T + "/blog", proof_marker="prowlx91ab",
                                         evidence_ids=[ev])
    assert receipt["evidence_id"] == ev and receipt["source"] == "cited"
    assert receipt["marker"] == "prowlx91ab" and receipt["where"] == "body"
    assert "Cookie" not in receipt["request"].get("headers", {})
    assert receipt["request"]["headers"]["X-Test"] == "1"


def test_receipt_found_in_recorded_traffic_when_hunter_cited_the_wrong_exchange():
    manager = ASMToolsManager()
    wrong = _exchange(manager, T + "/", "home page")
    _exchange(manager, T + "/blog?search=other", "no marker here")
    right = _exchange(manager, T + "/blog?search=zq7canary42", "<b>zq7canary42</b>", preview=True)
    receipt = proof_receipt.find_receipt(evidence_store(manager), vulnerability_class="xss",
                                         target=T + "/blog", proof_marker="zq7canary42",
                                         evidence_ids=[wrong])
    assert receipt["evidence_id"] == right and receipt["source"] == "recorded_traffic"


def test_uncited_traffic_needs_the_hunters_canary_except_for_error_classes():
    manager = ASMToolsManager()
    _exchange(manager, T + "/blog?search=abc12345xyz", "abc12345xyz reflected")
    store = evidence_store(manager)
    assert proof_receipt.find_receipt(store, vulnerability_class="xss", target=T + "/blog") is None
    control = _exchange(manager, T + "/catalog?category=Gin", "12 products")
    error = _exchange(manager, T + "/catalog?category=Gin'",
                      "You have an error in your SQL syntax near ''Gin''")
    receipt = proof_receipt.find_receipt(store, vulnerability_class="sql_injection",
                                         target=T + "/catalog")
    assert receipt["evidence_id"] == error
    assert receipt["marker"] == "You have an error in your SQL syntax"
    assert receipt["control_evidence_id"] == control
    assert proof_receipt.receipt_ids(receipt) == [error, control]


def test_receipt_marker_in_location_header():
    manager = ASMToolsManager()
    ev = _exchange(manager, T + "/redirect?url=https://evil.test/pr0wlmark", "", status=302,
                   headers={"Location": "https://evil.test/pr0wlmark"})
    receipt = proof_receipt.find_receipt(evidence_store(manager), vulnerability_class="open_redirect",
                                         target=T + "/redirect", proof_marker="evil.test/pr0wlmark",
                                         evidence_ids=[ev])
    assert receipt["where"] == "headers"


def test_submission_attaches_receipt_and_pins_it(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SELF_CHALLENGE", False, raising=False)
    monkeypatch.setattr(settings, "AGENT_PROOF_PACKET", True, raising=False)
    manager = ASMToolsManager()
    manager._engagement_brain = {}
    _exchange(manager, T + "/", "home")
    hit = _exchange(manager, T + "/blog?search=prowlq7canary", "<b>prowlq7canary</b>")
    out = json.loads(asyncio.run(manager.submit_finding_candidate(
        title="Reflected XSS in search", target=T + "/blog", evidence="reflected",
        vulnerability_class="xss", proof_marker="prowlq7canary")))
    # No evidence cited at all: the receipt fills it, so the packet is complete.
    assert out["receipt"]["evidence_id"] == hit
    raw = engagement_brain_from_dict(manager._engagement_brain).candidates[0]
    assert raw["receipt"]["evidence_id"] == hit and hit in raw["evidence_ids"]
    assert raw["proof_packet"]["complete"] is True
    assert hit in evidence_store(manager)._pinned


def test_verifier_brief_carries_the_exact_request():
    cand = candidate_from_dict({
        "id": "c1", "title": "x",
        "receipt": {"evidence_id": "e1", "status": 200, "marker": "zz9", "where": "body",
                    "excerpt": "...zz9...",
                    "request": {"method": "POST", "url": T + "/search", "body": "q=zz9"}},
        "reproduction": {"status": "reproduced", "replay_evidence_id": "e2"}})
    brief = proof_receipt.brief_for_verifier(cand)
    assert "POST https://shop.test/search" in brief and "body: q=zz9" in brief
    assert "reproduced" in brief and "Start by sending this exact request" in brief


def test_replay_starts_from_receipt_and_checks_headers_without_following(monkeypatch):
    manager = ASMToolsManager()
    other = _exchange(manager, T + "/a?x=plain", "plain")
    hit = _exchange(manager, T + "/redirect?url=//evil.test/mk7mark", "", status=302,
                    headers={"Location": "//evil.test/mk7mark"})
    manager._engagement_brain = {"candidates": [{
        "id": "c1", "title": "redirect", "status": "pending", "evidence_ids": [other, hit],
        "proof_marker": "evil.test/mk7mark", "receipt": {"evidence_id": hit}}]}
    sent = []

    async def fake_exchange(**kwargs):
        sent.append(kwargs)
        return {"_body_text": "", "evidence_id": "replay1",
                "response": {"status": 302, "headers": {"Location": "//evil.test/mk7mark"}}}

    monkeypatch.setattr(manager, "_http_exchange", fake_exchange)
    record = asyncio.run(replay_verify.reproduce_candidate(manager, "c1"))
    assert record["status"] == "reproduced" and record["hunter_evidence_id"] == hit
    assert sent[0]["follow_redirects"] is False


def test_mutate_accepts_an_evidence_id_as_reference():
    manager = ASMToolsManager()
    ev = _exchange(manager, T + "/catalog?category=Gin", "ok", req_body=None)
    sample = manager._sample_from_evidence(ev)
    assert sample["url"] == T + "/catalog?category=Gin" and "Cookie" not in sample["headers"]
    assert manager._sample_from_evidence("req-" + ev)["evidence_id"] == ev
    assert manager._sample_from_evidence("nope") is None


# -- final verification ------------------------------------------------------

def test_request_budget_holds_back_a_final_reserve(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_FINAL_VERIFY_REQUESTS", 60, raising=False)
    assert request_budget.final_reserve_for(5000) == 60
    assert request_budget.final_reserve_for(100) == 5
    assert request_budget.final_reserve_for(10) == 0
    budget = request_budget.RequestBudget(limit=10, reserve=0, final_reserve=2)
    for _ in range(8):
        budget.acquire()
    assert budget.exhausted
    with pytest.raises(request_budget.RequestBudgetExhausted):
        budget.acquire()
    token = request_budget.final_phase.set(True)
    try:
        assert not budget.exhausted
        budget.acquire()
        budget.acquire()
        with pytest.raises(request_budget.RequestBudgetExhausted):
            budget.acquire()
    finally:
        request_budget.final_phase.reset(token)


def test_final_verification_applies_to_budget_stops_only():
    assert final_verification.applies("Request ceiling reached: 5000/5000")
    assert final_verification.applies("Planning stalled: 4 planning steps in a row")
    assert final_verification.applies("Spend cap reached")
    assert not final_verification.applies("Stopped by operator")
    assert not final_verification.applies("Task completed")


def test_final_verification_replays_then_verifies_best_supported(monkeypatch):
    manager = ASMToolsManager()
    manager._capability_map = {"target": T}
    manager._engagement_brain = {"candidates": [
        {"id": "rec", "title": "a", "status": "pending", "evidence_ids": ["e1"],
         "receipt": {"evidence_id": "e1"}},
        {"id": "bare", "title": "b", "status": "pending", "vulnerability_class": "authorization"},
        {"id": "done", "title": "c", "status": "confirmed", "evidence_ids": ["e3"]},
    ]}
    replayed, verified = [], []

    async def fake_reproduce(tm, ids):
        replayed.extend(ids)
        return [{"candidate_id": i, "status": "reproduced"} for i in ids]

    async def fake_verify(cands, **kwargs):
        verified.extend(c.id for c in cands)
        assert request_budget.final_phase.get() is True
        return [{"candidate_id": c.id} for c in cands]

    monkeypatch.setattr(replay_verify, "reproduce_open_candidates", fake_reproduce)
    monkeypatch.setattr("app.services.agent.independent_verify.run_independent_verifiers",
                        fake_verify)
    monkeypatch.setattr(manager, "_cheap_llm", lambda: object())
    summary = asyncio.run(final_verification.verify_before_stop(manager, "Request ceiling reached"))
    assert replayed == ["rec"] and verified == ["rec"]
    assert summary["replayed"] == 1 and summary["reproduced"] == 1 and summary["verified"] == 1
    # Once per run.
    again = asyncio.run(final_verification.verify_before_stop(manager, "Request ceiling reached"))
    assert again["verified"] == 0
    assert "FINAL VERIFICATION" in final_verification.report_note(summary)


# -- sandbox first -----------------------------------------------------------

def test_sandbox_guidance_and_http_tool_set():
    from app.services.agent.fireteam_service import SENDS_HTTP_TOOLS, sandbox_first_guidance

    assert {"execute_curl", "replay_http_request", "mutate_captured_request"} <= SENDS_HTTP_TOOLS
    text = sandbox_first_guidance(["sandbox_shell", "sandbox_browser", "search_evidence"])
    assert "sandbox_shell first" in text and "rather than execute_browser" in text
    assert "search_evidence" in text
    assert "sandbox_browser" not in sandbox_first_guidance(["sandbox_shell"])
