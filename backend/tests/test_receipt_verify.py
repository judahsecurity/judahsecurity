"""Code verification from the receipt: candidates from any tool (sandbox, curl,
replay) are confirmed by a fresh differential replay, without a model."""

import asyncio
from urllib.parse import parse_qs, urlsplit

from app.services.agent import receipt_verify
from app.services.agent.engagement_brain import engagement_brain_from_dict
from app.services.agent.evidence_store import evidence_store
from app.services.agent.independent_verify import (
    candidate_from_dict, run_independent_verifiers, submit_candidate,
)
from app.services.agent.proof_policy import validate_proof
from app.services.agent.tools import ASMToolsManager

T = "https://shop.test"
SQL_ERROR = "You have an error in your SQL syntax near ''Gin''"


def _site(path_query: str) -> tuple:
    """A small vulnerable app: (status, body, content type)."""
    parts = urlsplit(T + path_query)
    q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
    if parts.path == "/blog":
        return 200, f"<html><h1>Results for {q.get('search', '')}</h1></html>", "text/html"
    if parts.path == "/safe":
        value = q.get("search", "").replace("<", "&lt;")
        return 200, f"<html><textarea>{q.get('search', '')}</textarea>{value}</html>", "text/html"
    if parts.path == "/catalog":
        cat = q.get("category", "")
        if cat.count("'") % 2:
            if "OR 1=1" in cat:
                return 200, "<html>Hidden product</html>", "text/html"
            if "AND 1=2" in cat:
                return 200, "<html>No products</html>", "text/html"
            return 500, SQL_ERROR, "text/html"
        return 200, "<html>Gin products</html>", "text/html"
    if parts.path == "/greet":
        name = q.get("name", "")
        if name.startswith("{{") and "*" in name:
            a, b = name.strip("{} ").split("*")
            return 200, f"<p>Hello {int(a) * int(b)}</p>", "text/html"
        return 200, f"<p>Hello {name}</p>", "text/html"
    return 404, "not found", "text/html"


def _manager(*, fixed=False):
    manager = ASMToolsManager()
    manager._engagement_brain = {}
    sent = []

    async def exchange(method, url, headers=None, body=None, **kwargs):
        sent.append(url)
        status, text, ctype = _site(url[len(T):])
        if fixed:
            status, text = 200, "<html>patched</html>"
        eid = evidence_store(manager).record("http_exchange", {
            "request": {"method": method, "url": url, "headers": dict(headers or {}), "body": body},
            "response": {"status": status, "body": text, "url": url,
                         "headers": {"Content-Type": ctype}}}, target=url)
        return {"evidence_id": eid, "response": {"status": status}, "_body_text": text}

    manager._http_exchange = exchange
    return manager, sent


def _hunter(manager, url):
    status, text, ctype = _site(url[len(T):])
    return evidence_store(manager).record("http_exchange", {
        "request": {"method": "GET", "url": url, "headers": {}},
        "response": {"status": status, "body": text, "url": url,
                     "headers": {"Content-Type": ctype}}}, target=url)


def _candidate(manager, *, title, cls, target, ids, receipt):
    brain = engagement_brain_from_dict(manager._engagement_brain)
    cand = submit_candidate(brain, title=title, target=target, evidence="seen",
                            evidence_ids=ids, vulnerability_class=cls)
    for raw in brain.candidates:
        if raw["id"] == cand.id:
            raw["receipt"] = receipt
    manager._engagement_brain = brain.to_dict()
    return cand.id


def _verify(manager, cid):
    brain = engagement_brain_from_dict(manager._engagement_brain)
    cands = [candidate_from_dict(r) for r in brain.candidates if r["id"] == cid]
    return asyncio.run(run_independent_verifiers(cands, llm=None, tools_manager=manager))[0]


def test_reflected_xss_from_a_sandbox_receipt_is_confirmed_with_a_fresh_marker():
    manager, sent = _manager()
    hunter = _hunter(manager, T + "/blog?search=%3Cb%3Ezq9mark1%3C/b%3E")
    cid = _candidate(manager, title="Reflected XSS in blog search", cls="xss",
                     target=T + "/blog", ids=[hunter],
                     receipt={"evidence_id": hunter, "marker": "zq9mark1"})
    result = _verify(manager, cid)
    assert result["status"] == "confirmed" and result["proof_kind"] == "receipt_differential"
    assert len(sent) == 1 and "zq9mark1" not in sent[0] and "%3Cb%3Epv" in sent[0]


def test_reflection_inside_textarea_is_not_confirmed_by_code():
    manager, sent = _manager()
    hunter = _hunter(manager, T + "/safe?search=%3Cb%3Ezq9mark1%3C/b%3E")
    cid = _candidate(manager, title="Reflected XSS", cls="xss", target=T + "/safe", ids=[hunter],
                     receipt={"evidence_id": hunter, "marker": "zq9mark1"})
    cand = candidate_from_dict(engagement_brain_from_dict(manager._engagement_brain).candidates[0])
    assert receipt_verify.plan(cand, evidence_store(manager)) is None and not sent
    assert cid


def test_sql_error_needs_the_quote():
    manager, sent = _manager()
    hunter = _hunter(manager, T + "/catalog?category=Gin%27")
    cid = _candidate(manager, title="SQL injection in catalog category", cls="sql_injection",
                     target=T + "/catalog", ids=[hunter],
                     receipt={"evidence_id": hunter, "marker": "SQL syntax"})
    result = _verify(manager, cid)
    assert result["status"] == "confirmed"
    assert sent == [T + "/catalog?category=Gin%27", T + "/catalog?category=Gin"]


def test_boolean_pair_is_replayed_twice_each():
    manager, sent = _manager()
    true_id = _hunter(manager, T + "/catalog?category=Gin%27%20OR%201%3D1--")
    false_id = _hunter(manager, T + "/catalog?category=Gin%27%20AND%201%3D2--")
    cid = _candidate(manager, title="Boolean SQL injection in category", cls="sql_injection",
                     target=T + "/catalog", ids=[true_id, false_id],
                     receipt={"evidence_id": true_id, "marker": "Hidden product",
                              "control_evidence_id": false_id})
    assert _verify(manager, cid)["status"] == "confirmed" and len(sent) == 4


def test_ssti_uses_fresh_factors():
    manager, sent = _manager()
    hunter = _hunter(manager, T + "/greet?name=%7B%7B7*7%7D%7D")
    cid = _candidate(manager, title="SSTI in greeting name", cls="ssti", target=T + "/greet",
                     ids=[hunter], receipt={"evidence_id": hunter, "marker": "49"})
    assert _verify(manager, cid)["status"] == "confirmed"
    assert "7*7" not in sent[0]


def test_a_fixed_app_is_not_confirmed(monkeypatch):
    manager, _ = _manager(fixed=True)
    hunter = _hunter(manager, T + "/catalog?category=Gin%27")
    cid = _candidate(manager, title="SQL injection in catalog category", cls="sql_injection",
                     target=T + "/catalog", ids=[hunter],
                     receipt={"evidence_id": hunter, "marker": "SQL syntax"})
    cand = candidate_from_dict(engagement_brain_from_dict(manager._engagement_brain).candidates[0])
    from app.services.agent.evidence_store import VerificationRun, verification_run

    token = verification_run.set(VerificationRun("run-fixed", cand.id, cand.revision, cand.nonce))
    try:
        assert asyncio.run(receipt_verify.verify_from_receipt(manager, cand, None)) is None
    finally:
        verification_run.reset(token)
    live = candidate_from_dict(engagement_brain_from_dict(manager._engagement_brain).candidates[0])
    assert live.status == "pending" and cid


def test_policy_rechecks_stored_exchanges_not_claims():
    manager, _ = _manager()
    hunter = _hunter(manager, T + "/catalog?category=Gin%27")
    _candidate(manager, title="SQL injection in catalog category", cls="sql_injection",
               target=T + "/catalog", ids=[hunter],
               receipt={"evidence_id": hunter, "marker": "SQL syntax"})
    cand = candidate_from_dict(engagement_brain_from_dict(manager._engagement_brain).candidates[0])
    clean = _hunter(manager, T + "/catalog?category=Gin")
    # A model claiming the kind with exchanges that do not show it is refused.
    ok, why = validate_proof(evidence_store(manager), cand, {
        "kind": "receipt_differential", "check": "sql_injection", "rule": "sql_error",
        "hunter_artifact_id": hunter, "attack_ids": [clean], "control_ids": [clean]},
        [clean])
    assert not ok and "quote" in why
