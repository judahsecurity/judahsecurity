"""Passive traffic signals (docs/PROWL_PLANNER_WORKER_GAPS.md, Phase 5): leads, zero requests."""

import base64
import json

from app.services.agent.engagement_brain import EngagementBrain, update_hypothesis
from app.services.agent.evidence_store import EvidenceStore
from app.services.agent.passive_signals import queue_passive_leads, raw_markers, record_signals


def _b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def _jwt(header, claims=None):
    return f"{_b64(header)}.{_b64(claims or {'sub': 'alice'})}.sig"


def _exchange(url="https://app.test/api/me", *, req_headers=None, resp_headers=None,
              body="{}", status=200, method="GET"):
    return {
        "request": {"method": method, "url": url, "headers": req_headers or {}, "body": ""},
        "response": {"status": status, "url": url, "headers": resp_headers or {},
                     "body": body, "length": len(body)},
    }


def _signals(payload, **record):
    return [s["signal"] for s in record_signals({"id": "e1", "payload": payload, **record})]


def test_jwt_and_secret_markers_survive_redaction_without_values():
    store = EvidenceStore()
    none_token = _jwt({"alg": "none", "typ": "JWT"})
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    rid = store.record("http_exchange", _exchange(
        resp_headers={"Set-Cookie": f"session={none_token}; Path=/"},
        body=json.dumps({"note": f"key {aws}"}),
    ))
    record = store.records[rid]
    stored = json.dumps(record)
    assert none_token not in stored and aws not in stored
    details = {(m["signal"], m["detail"]) for m in record["passive"]}
    assert ("jwt_weak_header", "alg=none") in details
    assert ("secret_in_response", "aws_access_key") in details
    assert {"jwt_weak_header", "secret_in_response"} <= set(_signals(record["payload"], **{
        k: v for k, v in record.items() if k != "payload"}))


def test_normal_and_self_sent_jwts_are_not_signals():
    assert raw_markers(_exchange(body=_jwt({"alg": "RS256", "kid": "k1"}))) == []
    # A forged token Prowl sent itself (jwt_probe) is not the target's weakness.
    assert raw_markers(_exchange(
        req_headers={"Authorization": "Bearer " + _jwt({"alg": "none"})})) == []
    kinds = {m["detail"] for m in raw_markers(_exchange(
        body=_jwt({"alg": "HS256", "jku": "https://evil.test/k", "kid": "../../dev/null"})))}
    assert kinds == {"jku key URL", "path-like kid"}


def test_cors_reflection_needs_credentials_and_a_foreign_origin():
    cors = {"Access-Control-Allow-Origin": "https://evil.test",
            "Access-Control-Allow-Credentials": "true"}
    assert _signals(_exchange(req_headers={"Origin": "https://evil.test"}, resp_headers=cors)) \
        == ["cors_credentialed"]
    no_creds = {"Access-Control-Allow-Origin": "https://evil.test"}
    assert _signals(_exchange(req_headers={"Origin": "https://evil.test"}, resp_headers=no_creds)) == []
    same = {**cors, "Access-Control-Allow-Origin": "https://app.test"}
    assert _signals(_exchange(req_headers={"Origin": "https://app.test"}, resp_headers=same)) == []
    null = {**cors, "Access-Control-Allow-Origin": "null"}
    assert _signals(_exchange(resp_headers=null)) == ["cors_credentialed"]


def test_error_disclosure_and_reflection():
    trace = 'Traceback (most recent call last):\n  File "app.py", line 3'
    assert _signals(_exchange(body=trace, status=500)) == ["error_disclosure"]
    sql = record_signals({"id": "e", "payload": _exchange(
        body="You have an error in your SQL syntax near ''")})
    assert sql[0]["specialist"] == "sqli"
    html = {"Content-Type": "text/html"}
    assert _signals(_exchange("https://app.test/search?q=zebra42x", resp_headers=html,
                              body="<p>Results for zebra42x</p>")) == ["reflected_parameter"]
    assert _signals(_exchange("https://app.test/search?q=zebra42x", resp_headers=html,
                              body="<p>Results for zebra&lt;</p>")) == []
    assert _signals(_exchange("https://app.test/item?id=123456", resp_headers=html,
                              body="<p>123456</p>")) == []
    assert _signals(_exchange("https://app.test/search?q=zebra42x", resp_headers=html,
                              body="zebra42x"), test_type="xss") == []


def test_leads_become_open_hypotheses_once_and_respect_killed_ideas():
    brain = EngagementBrain(target="https://app.test")
    trace = 'Traceback (most recent call last):\n  File "app.py"'
    records = [
        {"id": "e1", "payload": _exchange(body=trace, status=500)},
        {"id": "e2", "payload": _exchange(body=trace, status=500)},
    ]
    scanned = set()
    added = queue_passive_leads(brain, records, scanned)
    assert len(added) == 1 and scanned == {"e1", "e2"}
    hyp = added[0]
    assert hyp.status == "open" and hyp.source == "passive_signal"
    assert "evidence_id=e1" in hyp.evidence
    assert queue_passive_leads(brain, records, scanned) == []

    # A reflected-XSS idea killed elsewhere (a map card, other wording) is
    # not re-queued by a passive lead on the same endpoint and parameter.
    from app.services.agent.engagement_brain import Hypothesis

    brain.hypotheses.append(Hypothesis(
        id="map-xss", title="Reflected XSS in search", assumption="", test="",
        pass_criteria="", kill_criteria="", specialist="xss",
        target="https://app.test/search", parameter="q",
    ))
    update_hypothesis(brain, "map-xss", status="killed", evidence="encoded",
                      evidence_ids=["ev-k"])
    html = {"Content-Type": "text/html"}
    xss = {"id": "e3", "payload": _exchange("https://app.test/search?q=zebra42x",
                                            resp_headers=html, body="zebra42x")}
    assert queue_passive_leads(brain, [xss], set()) == []
    other = {"id": "e4", "payload": _exchange("https://app.test/search?term=zebra42x",
                                              resp_headers=html, body="zebra42x")}
    assert len(queue_passive_leads(brain, [other], set())) == 1


def test_orchestrator_hook_queues_once_and_honours_the_flag(monkeypatch):
    from types import SimpleNamespace

    from app.core.config import settings
    from app.services.agent import orchestrator
    from app.services.agent.engagement_brain import engagement_brain_from_dict
    from app.services.agent.evidence_store import evidence_store

    manager = SimpleNamespace()
    evidence_store(manager).record("http_exchange", _exchange(
        body='Traceback (most recent call last):\n  File "x"', status=500))
    hook = orchestrator.AgentOrchestrator._queue_passive_signals
    me = SimpleNamespace(tool_manager=manager)
    brain = EngagementBrain(target="https://app.test").to_dict()

    monkeypatch.setattr(settings, "AGENT_PASSIVE_SIGNALS", False)
    assert hook(me, brain) is None
    monkeypatch.setattr(settings, "AGENT_PASSIVE_SIGNALS", True)
    updated = hook(me, brain)
    hyps = engagement_brain_from_dict(updated).hypotheses
    assert [h.source for h in hyps] == ["passive_signal"]
    assert updated["task_graph"]
    me._passive_signals_at = 0.0
    assert hook(me, updated) is None  # nothing new to read
