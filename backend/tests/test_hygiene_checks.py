"""Deterministic hygiene checks: HSTS, HttpOnly cookies, password autocomplete,
request URL override; submitted as candidates and confirmed by a fresh recheck."""

import asyncio

from app.services.agent import hygiene_checks as hc
from app.services.agent.engagement_brain import engagement_brain_from_dict
from app.services.agent.evidence_store import evidence_store
from app.services.agent.independent_verify import candidate_from_dict, run_independent_verifiers
from app.services.agent.proof_policy import validate_proof
from app.services.agent.tools import ASMToolsManager

T = "https://shop.test"
LOGIN = ('<form action="/login" method="post"><input name="username">'
         '<input type="password" name="password"></form>')


def _site(manager, *, hsts=False, httponly=False, autocomplete_off=False, override=True,
          admin=False):
    """A fake site behind _http_exchange that records evidence like the real one."""
    calls = []

    async def exchange(method, url, headers=None, **kwargs):
        calls.append((url, dict(headers or {})))
        path = url[len(T):] or "/"
        override_to = next((v for k, v in (headers or {}).items()
                            if k.lower() in ("x-original-url", "x-rewrite-url")), None)
        if override and override_to:
            path = override_to
        status, body, resp_headers, cookies = 200, "<html>home</html>", {}, []
        if path == "/":
            cookies = ["session=abc123; Secure; Path=/" + ("; HttpOnly" if httponly else ""),
                       "TrackingId=xyz; Path=/; HttpOnly"]
        elif path == "/admin" and admin:
            # A front end refuses /admin; the application behind it serves it.
            status, body = (200, "<html>admin panel</html>") if override and override_to \
                else (403, "Forbidden")
        elif path == "/login":
            body = LOGIN.replace('name="password"', 'name="password" autocomplete="off"') \
                if autocomplete_off else LOGIN
        else:
            status, body = 404, "Not Found"
        if hsts:
            resp_headers["Strict-Transport-Security"] = "max-age=31536000"
        record = {"request": {"method": method, "url": url, "identity": "anonymous",
                              "headers": dict(headers or {})},
                  "response": {"status": status, "url": url, "headers": resp_headers, "body": body,
                               "jar_flags": hc.cookie_flags(cookies)}}
        eid = evidence_store(manager).record("http_exchange", record, target=url,
                                             success=status < 400)
        return {"evidence_id": eid, "response": {"status": status}, "_body_text": body}

    manager._http_exchange = exchange
    return calls


def _manager():
    manager = ASMToolsManager()
    manager._engagement_brain = {}
    manager._capability_map = {"target": T + "/", "pages_visited": [T + "/", T + "/login"]}
    return manager


def test_cookie_flags_never_keep_values():
    rows = hc.cookie_flags(["session=SECRETVALUE; Secure; HttpOnly; SameSite=Lax", "t=1; Path=/", "junk"])
    assert rows == [{"name": "session", "httponly": True, "secure": True, "samesite": "Lax"},
                    {"name": "t", "httponly": False, "secure": False, "samesite": ""}]
    assert "SECRETVALUE" not in str(rows)


def test_password_autocomplete_rules():
    def rec(body):
        return {"payload": {"response": {"body": body}}}

    assert hc.password_fields_with_autocomplete(rec(LOGIN)) == ["password"]
    assert hc.password_fields_with_autocomplete(rec(LOGIN.replace("<input type", '<input autocomplete="off" type'))) == []
    assert hc.password_fields_with_autocomplete(
        rec('<form autocomplete="off"><input type="password" name="p"></form>')) == []
    assert hc.password_fields_with_autocomplete(
        rec('<input type="password" autocomplete="new-password">')) == []
    assert hc.password_fields_with_autocomplete(
        rec('<input type="password" name="pw" autocomplete="current-password">')) == ["pw"]


def test_checks_find_all_four_issues_and_submit_candidates():
    manager = _manager()
    calls = _site(manager)
    result = asyncio.run(hc.run_hygiene_checks(manager, T + "/", manager._capability_map))
    found = {row["check"]: row["issue"] for row in result["issues"]}
    # The override changes routing, but no restricted path exists here, so
    # no access-control bypass is claimed.
    assert set(found) == set(hc.HYGIENE_CLASSES) - {"url_override_access_bypass"}
    assert found["cookie_httponly"] == "cookies set without HttpOnly: session"
    assert "X-Original-URL" in found["request_url_override"]
    brain = engagement_brain_from_dict(manager._engagement_brain)
    classes = {c["vulnerability_class"] for c in brain.candidates}
    assert classes == set(hc.HYGIENE_CLASSES) - {"url_override_access_bypass"}
    assert all(c["test_type"] == c["vulnerability_class"] for c in brain.candidates)
    # About six anonymous GETs plus one per restricted path tried, never with cookies.
    assert len(calls) <= 6 + hc.MAX_BYPASS_PATHS and not any("Cookie" in h for _, h in calls)


def test_override_reaching_a_refused_admin_path_is_an_access_bypass():
    manager = _manager()
    _site(manager, admin=True)
    result = asyncio.run(hc.run_hygiene_checks(manager, T + "/", manager._capability_map))
    found = {row["check"]: row["issue"] for row in result["issues"]}
    assert found["url_override_access_bypass"] == \
        "GET /admin -> 403; GET / with X-Original-URL: /admin -> 200"
    brain = engagement_brain_from_dict(manager._engagement_brain)
    bypass = [c for c in brain.candidates
              if c["vulnerability_class"] == "url_override_access_bypass"]
    assert bypass and bypass[0]["severity"] == "high"
    candidates = [candidate_from_dict(c) for c in bypass]
    results = asyncio.run(run_independent_verifiers(candidates, llm=None, tools_manager=manager))
    assert {r["status"] for r in results} == {"confirmed"}


def test_no_bypass_is_claimed_when_the_override_is_not_honoured():
    manager = _manager()
    _site(manager, admin=True, override=False)
    result = asyncio.run(hc.run_hygiene_checks(manager, T + "/", manager._capability_map))
    assert "url_override_access_bypass" not in {row["check"] for row in result["issues"]}


def test_a_hardened_site_has_no_issues():
    manager = _manager()
    _site(manager, hsts=True, httponly=True, autocomplete_off=True, override=False)
    result = asyncio.run(hc.run_hygiene_checks(manager, T + "/", manager._capability_map))
    assert result["success"] and result["issues"] == []


def test_verifier_confirms_with_a_fresh_recheck_and_refuses_when_fixed():
    manager = _manager()
    _site(manager)
    asyncio.run(hc.run_hygiene_checks(manager, T + "/", manager._capability_map))
    candidates = [candidate_from_dict(c) for c in engagement_brain_from_dict(manager._engagement_brain).candidates]
    results = asyncio.run(run_independent_verifiers(candidates, llm=None, tools_manager=manager))
    assert {r["status"] for r in results} == {"confirmed"}

    # Fixed before verification: the recheck no longer shows it, so not confirmed.
    manager = _manager()
    _site(manager)
    asyncio.run(hc.run_hygiene_checks(manager, T + "/", manager._capability_map))
    _site(manager, hsts=True, httponly=True, autocomplete_off=True, override=False)
    candidates = [candidate_from_dict(c) for c in engagement_brain_from_dict(manager._engagement_brain).candidates]
    results = asyncio.run(run_independent_verifiers(candidates, llm=None, tools_manager=manager))
    assert {r["status"] for r in results} == {"inconclusive"}


def test_proof_rules():
    manager = _manager()
    store = evidence_store(manager)
    ok_id = store.record("http_exchange", {"request": {"method": "GET", "url": T + "/", "headers": {}},
                                           "response": {"status": 200, "url": T + "/", "headers": {}}},
                         target=T + "/")
    with_cookie = store.record("http_exchange", {"request": {"method": "GET", "url": T + "/",
                                                             "headers": {"Cookie": "s=1"}},
                                                 "response": {"status": 200, "url": T + "/", "headers": {}}},
                               target=T + "/")

    class Cand:
        vulnerability_class = "missing_hsts"
        title = "Strict transport security not enforced on shop.test"
        description = ""
        evidence_ids = []

    proof = {"kind": "hygiene_recheck", "check": "missing_hsts", "artifact_ids": [ok_id]}
    assert validate_proof(store, Cand(), proof, [ok_id]) == (True, "")
    assert not validate_proof(store, Cand(), {**proof, "check": "cookie_httponly"}, [ok_id])[0]
    assert not validate_proof(store, Cand(), {**proof, "artifact_ids": [with_cookie]}, [with_cookie])[0]
    assert not validate_proof(store, Cand(), proof, [])[0]  # not cited


def test_code_checks_submit_with_self_challenge_on_but_models_still_cannot(monkeypatch):
    """The box runs AGENT_SELF_CHALLENGE=true. Code-side checks (exposure,
    hygiene, library) were refused there for lacking a hunter self-review."""
    import json

    from app.core.config import settings
    from app.services.agent import client_first_pass as cfp

    monkeypatch.setattr(settings, "AGENT_SELF_CHALLENGE", True, raising=False)
    manager = _manager()
    _site(manager, admin=True)
    result = asyncio.run(hc.run_hygiene_checks(manager, T + "/", manager._capability_map))
    assert {row["check"] for row in result["issues"]} == set(hc.HYGIENE_CLASSES)
    assert len(engagement_brain_from_dict(manager._engagement_brain).candidates) == 5

    hit = {"name": "AngularJS", "version": "1.7.7", "banner": "AngularJS v1.7.7",
           "url": T + "/a.js", "evidence_id": result["issues"][0]["evidence_ids"][0],
           "advisories": [{"id": "CVE-2019-10768", "summary": "x"}]}
    assert asyncio.run(cfp._submit_library(manager, hit)) == "submitted"

    # A tool call from the model, with evidence but no self-review: refused.
    refused = json.loads(asyncio.run(manager.submit_finding_candidate(
        title="SQL injection in category", target=T + "/catalog", evidence="trust me",
        evidence_ids=[hit["evidence_id"]], vulnerability_class="sql_injection")))
    assert refused["error"] == "self_challenge_required"
