"""Generic quoted-replay proof (parity j1, G1): classes without a validator,
in-band SSRF/XXE, account enumeration and anonymous PII exposure confirm only
on a fresh replay whose response carries the hunter's quotes while a fresh
control does not. Every missing piece fails closed."""

import asyncio
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from app.core.config import settings
from app.services.agent import generic_replay_proof as grp
from app.services.agent.capability_primitives import SERVER_FETCH, USER_LIST, brain_primitives
from app.services.agent.engagement_brain import engagement_brain_from_dict
from app.services.agent.evidence_store import evidence_store
from app.services.agent.independent_verify import (
    candidate_from_dict, run_independent_verifiers, submit_candidate,
)
from app.services.agent.proof_policy import proof_kind_allowed, validate_proof
from app.services.agent.tools import ASMToolsManager

T = "https://shop.test"


@pytest.fixture(autouse=True)
def _flag(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_GENERIC_REPLAY_PROOF", True, raising=False)


def _site(method, path_query, body):
    parts = urlsplit(T + path_query)
    q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
    form = {k: v[0] for k, v in parse_qs(body or "", keep_blank_values=True).items()}
    if parts.path == "/api/cart":
        qty = int(form.get("qty", "1"))
        if qty < 0:
            return 200, f"Order accepted. Store credit issued: {abs(qty) * 10}.00 to your wallet"
        return 200, f"Order accepted. Charged {qty * 10}.00"
    if parts.path.startswith("/api/users/"):
        uid = parts.path.rsplit("/", 1)[-1]
        if uid == "2":
            return 200, json.dumps({"id": 2, "email": "bob.private@example.test",
                                    "phone": "+1 555 0100 222"})
        return 404, json.dumps({"error": "not found"})
    if parts.path == "/fetch":
        if q.get("url", "").startswith("http://intranet.shop.test"):
            return 200, "<html><h1>Intranet build console v3</h1></html>"
        return 200, "<html>could not fetch</html>"
    if parts.path == "/login":
        if form.get("user") == "alice":
            return 200, "Incorrect password for this account"
        return 200, "Unknown username or password"
    if parts.path == "/token":
        if q.get("x") == "1":
            return 200, "session token 1234567890abcdef1234567890abcdef"
        return 200, "session token fedcba0987654321fedcba0987654321"
    if parts.path == "/echo":
        return 200, f"you said {q.get('v', '')} and nothing else happened"
    return 404, "nope"


def _manager(*, fixed=False, control_leaks=False):
    manager = ASMToolsManager()
    manager._engagement_brain = {}
    sent = []

    async def exchange(method, url, headers=None, body=None, identity=None, **kwargs):
        sent.append((method, url, body))
        status, text = _site(method, url[len(T):], body)
        if fixed:
            status, text = 200, "patched"
        if control_leaks:
            status, text = _site(method, "/api/cart", "qty=-5")
        label = identity or "anonymous"
        eid = evidence_store(manager).record("http_exchange", {
            "request": {"method": method, "url": url, "headers": dict(headers or {}), "body": body},
            "response": {"status": status, "body": text, "url": url, "headers": {}}},
            target=url, identity=label)
        return {"evidence_id": eid, "response": {"status": status}, "_body_text": text}

    manager._http_exchange = exchange
    return manager, sent


def _hunter(manager, method, path, body=None, identity="anonymous", headers=None):
    status, text = _site(method, path, body)
    url = T + path
    return evidence_store(manager).record("http_exchange", {
        "request": {"method": method, "url": url, "headers": dict(headers or {}), "body": body},
        "response": {"status": status, "body": text, "url": url, "headers": {}}},
        target=url, identity=identity)


def _candidate(manager, *, title, cls, target, ids, quotes, control="", severity="medium"):
    brain = engagement_brain_from_dict(manager._engagement_brain)
    cand = submit_candidate(brain, title=title, target=target, evidence="seen",
                            evidence_ids=ids, vulnerability_class=cls, severity=severity,
                            proof_quotes=quotes, control_evidence_id=control)
    manager._engagement_brain = brain.to_dict()
    return cand.id


def _verify(manager, cid):
    brain = engagement_brain_from_dict(manager._engagement_brain)
    cands = [candidate_from_dict(r) for r in brain.candidates if r["id"] == cid]
    return asyncio.run(run_independent_verifiers(cands, llm=None, tools_manager=manager))[0]


def _live(manager, cid):
    brain = engagement_brain_from_dict(manager._engagement_brain)
    return candidate_from_dict(next(r for r in brain.candidates if r["id"] == cid))


def _business(manager, **kw):
    attack = _hunter(manager, "POST", "/api/cart", "qty=-5")
    control = _hunter(manager, "POST", "/api/cart", "qty=1")
    args = dict(title="Business logic: negative quantity issues store credit",
                cls="business_logic", target=T + "/api/cart", ids=[attack, control],
                quotes=["Store credit issued: 50.00"], control=control)
    args.update(kw)
    return _candidate(manager, **args), attack, control


# --- positives -----------------------------------------------------------------

def test_business_logic_is_confirmed_by_quoted_replay_and_capped_at_high(monkeypatch):
    # Capped at high, this candidate would also need the final re-check
    # (AGENT_PUBLISH_RECHECK, ARTEX profile): a second verifier model session,
    # which this model-free test has none of. test_publish_recheck.py covers it.
    monkeypatch.setattr(settings, "AGENT_PUBLISH_RECHECK", False, raising=False)
    manager, sent = _manager()
    cid, _a, _c = _business(manager, severity="critical")
    result = _verify(manager, cid)
    assert result["status"] == "confirmed" and result["proof_kind"] == "quoted_replay"
    assert result["proof_basis"] == "generic_quoted_replay"
    assert [b for _m, _u, b in sent] == ["qty=-5", "qty=1"]
    assert _live(manager, cid).verified_severity == "high"


def test_unauthenticated_pii_read_worded_as_idor_is_confirmable():
    manager, _sent = _manager()
    attack = _hunter(manager, "GET", "/api/users/2")
    control = _hunter(manager, "GET", "/api/users/999999")
    cid = _candidate(manager, title="Unauthenticated IDOR exposes other users' PII",
                     cls="pii_exposure", target=T + "/api/users/2", ids=[attack, control],
                     quotes=["bob.private@example.test"], control=control)
    assert _verify(manager, cid)["status"] == "confirmed"


def test_inband_ssrf_needs_two_and_two_and_confirms():
    manager, sent = _manager()
    attack = _hunter(manager, "GET", "/fetch?url=http%3A%2F%2Fintranet.shop.test%2F")
    control = _hunter(manager, "GET", "/fetch?url=http%3A%2F%2Fprowl-ab12.invalid%2F")
    cid = _candidate(manager, title="In-band SSRF in fetch url", cls="ssrf",
                     target=T + "/fetch", ids=[attack, control],
                     quotes=["Intranet build console v3"], control=control)
    manager._assessment_scope_hosts = None
    import app.services.agent.assessment_scope as scope

    orig = scope.assert_url_in_scope
    scope.assert_url_in_scope = lambda m, u: "ok"
    try:
        assert _verify(manager, cid)["status"] == "confirmed"
    finally:
        scope.assert_url_in_scope = orig
    assert len(sent) == 4


def test_account_enumeration_is_confirmed_with_a_repeated_difference():
    manager, sent = _manager()
    attack = _hunter(manager, "POST", "/login", "user=alice&pass=x")
    control = _hunter(manager, "POST", "/login", "user=nobody9&pass=x")
    cid = _candidate(manager, title="Account enumeration on login", cls="account_enumeration",
                     target=T + "/login", ids=[attack, control],
                     quotes=["Incorrect password for this account"], control=control)
    assert _verify(manager, cid)["status"] == "confirmed" and len(sent) == 4


def test_confirmed_generic_candidates_feed_chaining():
    manager, _sent = _manager()
    attack = _hunter(manager, "POST", "/login", "user=alice&pass=x")
    control = _hunter(manager, "POST", "/login", "user=nobody9&pass=x")
    cid = _candidate(manager, title="Account enumeration on login", cls="account_enumeration",
                     target=T + "/login", ids=[attack, control],
                     quotes=["Incorrect password for this account"], control=control)
    _verify(manager, cid)
    held = brain_primitives(engagement_brain_from_dict(manager._engagement_brain))
    assert f"candidate:{cid}" in held[USER_LIST]
    assert SERVER_FETCH not in held


# --- fail closed -------------------------------------------------------------

def test_flag_off_refuses_the_kind(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_GENERIC_REPLAY_PROOF", False)
    manager, sent = _manager()
    cid, _a, _c = _business(manager)
    assert _verify(manager, cid)["status"] != "confirmed"
    ok, why = proof_kind_allowed(_live(manager, cid), "quoted_replay")
    assert not ok and "disabled" in why


def test_missing_control_fails_closed():
    manager, sent = _manager()
    attack = _hunter(manager, "POST", "/api/cart", "qty=-5")
    cid = _candidate(manager, title="Business logic negative quantity", cls="business_logic",
                     target=T + "/api/cart", ids=[attack], quotes=["Store credit issued: 50.00"])
    assert _verify(manager, cid)["status"] != "confirmed"


def test_missing_quotes_fail_closed():
    manager, sent = _manager()
    cid, _a, _c = _business(manager, quotes=[])
    assert _verify(manager, cid)["status"] != "confirmed"


def test_short_quote_fails_closed():
    manager, sent = _manager()
    cid, _a, _c = _business(manager, quotes=["credit"])
    assert _verify(manager, cid)["status"] != "confirmed"


def test_quote_echoed_from_the_request_is_refused():
    manager, sent = _manager()
    attack = _hunter(manager, "GET", "/echo?v=prowlcanary42x")
    control = _hunter(manager, "GET", "/echo?v=other")
    cid = _candidate(manager, title="Business logic echo", cls="business_logic",
                     target=T + "/echo", ids=[attack, control],
                     quotes=["prowlcanary42x"], control=control)
    assert _verify(manager, cid)["status"] != "confirmed"


def test_quote_already_in_the_hunter_control_is_refused():
    manager, sent = _manager()
    attack = _hunter(manager, "POST", "/api/cart", "qty=-5")
    control = _hunter(manager, "POST", "/api/cart", "qty=-5&note=x")
    cid = _candidate(manager, title="Business logic negative quantity", cls="business_logic",
                     target=T + "/api/cart", ids=[attack, control],
                     quotes=["Store credit issued: 50.00"], control=control)
    assert _verify(manager, cid)["status"] != "confirmed"


def test_replay_that_does_not_reproduce_is_not_confirmed():
    manager, sent = _manager(fixed=True)
    cid, _a, _c = _business(manager)
    assert _verify(manager, cid)["status"] != "confirmed" and sent


def test_control_replay_that_carries_the_quote_is_not_confirmed():
    manager, sent = _manager(control_leaks=True)
    cid, _a, _c = _business(manager)
    assert _verify(manager, cid)["status"] != "confirmed" and sent


def test_constant_route_with_only_volatile_differences_is_refused():
    manager, _sent = _manager()
    attack = _hunter(manager, "GET", "/token?x=1")
    control = _hunter(manager, "GET", "/token?x=2")
    cid = _candidate(manager, title="Business logic token", cls="business_logic",
                     target=T + "/token", ids=[attack, control],
                     quotes=["1234567890abcdef1234567890abcdef"], control=control)
    assert _verify(manager, cid)["status"] != "confirmed"


def test_active_constant_gate_blocks_the_route():
    manager, sent = _manager()
    cid, _a, _c = _business(manager)
    brain = engagement_brain_from_dict(manager._engagement_brain)
    data = brain.to_dict()
    data["gate_constants"] = [{"id": "g1", "host": "shop.test", "method": "POST",
                               "path": "/api/cart", "status": "active", "active": True}]
    manager._engagement_brain = data
    from app.services.agent import constant_gate

    assert constant_gate.gate_for_target(manager._engagement_brain, T + "/api/cart")
    assert _verify(manager, cid)["status"] != "confirmed"


def test_class_with_its_own_validator_does_not_use_the_generic_route():
    manager, sent = _manager()
    attack = _hunter(manager, "POST", "/api/cart", "qty=-5")
    control = _hunter(manager, "POST", "/api/cart", "qty=1")
    cid = _candidate(manager, title="SQL injection in cart", cls="sql_injection",
                     target=T + "/api/cart", ids=[attack, control],
                     quotes=["Store credit issued: 50.00"], control=control)
    cand = _live(manager, cid)
    steps, why = grp.plan(cand, evidence_store(manager))
    assert steps is None and "own validator" in why
    assert not proof_kind_allowed(cand, "quoted_replay")[0]


def test_authorization_class_keeps_its_validator():
    manager, _sent = _manager()
    attack = _hunter(manager, "GET", "/api/users/2", identity="user_a")
    control = _hunter(manager, "GET", "/api/users/999999", identity="user_a")
    cid = _candidate(manager, title="IDOR reads user 2", cls="authorization",
                     target=T + "/api/users/2", ids=[attack, control],
                     quotes=["bob.private@example.test"], control=control)
    assert not proof_kind_allowed(_live(manager, cid), "quoted_replay")[0]


def test_pii_exposure_with_an_identity_is_refused():
    manager, sent = _manager()
    attack = _hunter(manager, "GET", "/api/users/2", identity="user_a")
    control = _hunter(manager, "GET", "/api/users/999999", identity="user_a")
    cid = _candidate(manager, title="PII exposure of user 2", cls="pii_exposure",
                     target=T + "/api/users/2", ids=[attack, control],
                     quotes=["bob.private@example.test"], control=control)
    assert _verify(manager, cid)["status"] != "confirmed"


def test_pii_exposure_with_credential_header_is_refused():
    manager, sent = _manager()
    attack = _hunter(manager, "GET", "/api/users/2", headers={"Authorization": "Bearer test-key-123"})
    control = _hunter(manager, "GET", "/api/users/999999")
    cid = _candidate(manager, title="PII exposure of user 2", cls="pii_exposure",
                     target=T + "/api/users/2", ids=[attack, control],
                     quotes=["bob.private@example.test"], control=control)
    assert _verify(manager, cid)["status"] != "confirmed"


@pytest.mark.parametrize("planted", [
    "http://169.254.169.254/latest/meta-data/", "http://metadata.google.internal/",
    "http://127.0.0.1:8080/", "http://localhost/", "http://2852039166/",
    "http://[fd00:ec2::254]/"])
def test_ssrf_metadata_and_never_list_targets_are_never_replayed(planted):
    from urllib.parse import quote

    manager, sent = _manager()
    attack = _hunter(manager, "GET", "/fetch?url=" + quote(planted, safe=""))
    control = _hunter(manager, "GET", "/fetch?url=http%3A%2F%2Fprowl-ab12.invalid%2F")
    cid = _candidate(manager, title="In-band SSRF", cls="ssrf", target=T + "/fetch",
                     ids=[attack, control], quotes=["could not fetch"], control=control)
    assert _verify(manager, cid)["status"] != "confirmed" and not sent


def test_validator_rejects_substituted_quotes_and_reused_hunter_ids():
    manager, _sent = _manager()
    cid, attack, control = _business(manager)
    cand = _live(manager, cid)
    store = evidence_store(manager)
    base = {"kind": "quoted_replay", "hunter_artifact_id": attack, "control_artifact_id": control,
            "attack_ids": [attack], "control_ids": [control],
            "quotes": ["Store credit issued: 50.00"]}
    ok, why = validate_proof(store, cand, base, [attack, control])
    assert not ok and "fresh" in why
    ok, why = validate_proof(store, cand, {**base, "quotes": ["Order accepted. Charged"]},
                             [attack, control])
    assert not ok and "declared quotes" in why


def test_validator_needs_two_and_two_for_account_enumeration():
    manager, _sent = _manager()
    attack = _hunter(manager, "POST", "/login", "user=alice&pass=x")
    control = _hunter(manager, "POST", "/login", "user=nobody9&pass=x")
    cid = _candidate(manager, title="Account enumeration on login", cls="account_enumeration",
                     target=T + "/login", ids=[attack, control],
                     quotes=["Incorrect password for this account"], control=control)
    a2 = _hunter(manager, "POST", "/login", "user=alice&pass=x")
    c2 = _hunter(manager, "POST", "/login", "user=nobody9&pass=x")
    ok, why = validate_proof(evidence_store(manager), _live(manager, cid), {
        "kind": "quoted_replay", "hunter_artifact_id": attack, "control_artifact_id": control,
        "attack_ids": [a2], "control_ids": [c2],
        "quotes": ["Incorrect password for this account"]}, [a2, c2])
    assert not ok and "2 fresh" in why


def test_response_match_still_refuses_idor_wording():
    manager, _sent = _manager()
    attack = _hunter(manager, "GET", "/api/users/2")
    cid = _candidate(manager, title="Unauthenticated IDOR exposure of user data",
                     cls="exposure", target=T + "/api/users/2", ids=[attack], quotes=[])
    ok, _why = validate_proof(evidence_store(manager), _live(manager, cid),
                              {"kind": "response_match", "artifact_id": attack,
                               "contains": "bob.private@example.test"}, [attack])
    assert not ok


def test_new_classes_are_inferred_only_when_no_older_class_matches():
    from types import SimpleNamespace

    from app.services.agent.proof_policy import inferred_vulnerability_class as infer

    assert infer(SimpleNamespace(title="HTTP request smuggling CL.TE on /", description="")) \
        == "request_smuggling"
    assert infer(SimpleNamespace(title="Web cache poisoning via X-Forwarded-Host",
                                 description="")) == "cache_poisoning"
    assert infer(SimpleNamespace(title="Stored XSS via cache poisoning", description="")) == "xss"
