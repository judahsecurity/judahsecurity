"""d4 (T9): rewrite rule depth - matchers, method/path/status actions, trace,
per-rule stats, sensitive values."""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
from pathlib import Path

import httpx
import pytest

from app.services.agent import rewrite_rules, traffic_shaping
from app.services.agent import traffic_shaping_store as store
from app.services.agent.rewrite_rules import (
    SENSITIVE_MASK, CompiledRule, Message, apply_rules, fingerprint, validate_rule,
)


def rule(rule_id, **data):
    data.setdefault("name", f"r{rule_id}")
    return CompiledRule.from_dict(rule_id, validate_rule({"enabled": True, **data}))


def sha(value):
    return hashlib.sha256(value if isinstance(value, bytes) else value.encode()).hexdigest()


@pytest.fixture(autouse=True)
def clean_stats():
    rewrite_rules.take_stats()
    yield
    rewrite_rules.take_stats()


def test_header_and_body_matchers():
    r = rule(1, match={"headers": [{"name": "Content-Type", "regex": "json"}],
                       "body_regex": "\"role\":\\s*\"user\""},
             actions=[{"type": "replace_body", "pattern": "\"user\"", "value": "\"admin\""}])
    assert r.needs_body
    json_msg = Message("POST", "https://a.test/x", [("Content-Type", "application/json")],
                       b'{"role": "user"}')
    out, applied = apply_rules([r], json_msg, "request")
    assert applied == [1] and out.body == b'{"role": "admin"}'
    form = Message("POST", "https://a.test/x", [("Content-Type", "text/plain")], b'{"role": "user"}')
    assert apply_rules([r], form, "request")[1] == []
    # presence-only header matcher
    present = rule(2, match={"headers": [{"name": "X-Debug"}]},
                   actions=[{"type": "remove_header", "name": "X-Debug"}])
    assert apply_rules([present], Message("GET", "https://a.test/", [("X-Debug", "1")]),
                       "request")[1] == [2]
    assert apply_rules([present], Message("GET", "https://a.test/", []), "request")[1] == []


@pytest.mark.parametrize("bad", [
    {"phase": "request", "match": {"headers": [{"name": "A", "regex": "("}]},
     "actions": [{"type": "remove_header", "name": "X"}]},
    {"phase": "request", "match": {"headers": [{"name": f"H{i}"} for i in range(6)]},
     "actions": [{"type": "remove_header", "name": "X"}]},
    {"phase": "request", "actions": [{"type": "set_method", "method": "TRACE"}]},
    {"phase": "response", "actions": [{"type": "set_method", "method": "GET"}]},
    {"phase": "request", "actions": [{"type": "set_status", "status": 200}]},
    {"phase": "response", "actions": [{"type": "set_status", "status": 99}]},
    {"phase": "response", "actions": [{"type": "rewrite_path", "pattern": "a", "value": "b"}]},
    {"phase": "request", "actions": [{"type": "remove_header", "name": "X", "sensitive": True}]},
])
def test_invalid_depth_rules_are_refused(bad):
    with pytest.raises(ValueError):
        validate_rule({"name": "x", **bad})


def test_method_path_and_status_actions_with_trace():
    to_head = rule(1, actions=[{"type": "set_method", "method": "HEAD"}])
    path = rule(2, priority=1, actions=[{"type": "rewrite_path", "pattern": "^/v1/", "value": "/v2/"}])
    trace = []
    out, applied = apply_rules([to_head, path], Message("GET", "https://a.test/v1/users?x=1"),
                               "request", trace=trace, url_guard=lambda url: True)
    assert out.method == "HEAD" and out.url == "https://a.test/v2/users?x=1" and applied == [1, 2]
    assert trace == [
        {"rule": 1, "phase": "request", "part": "method", "before_sha256": sha("GET"),
         "after_sha256": sha("HEAD")},
        {"rule": 2, "phase": "request", "part": "path", "before_sha256": sha("/v1/users"),
         "after_sha256": sha("/v2/users")},
    ]
    status = rule(3, phase="response", actions=[{"type": "set_status", "status": 200}])
    trace = []
    out, _ = apply_rules([status], Message("GET", "https://a.test/", status=302), "response", trace=trace)
    assert out.status == 200 and trace[0]["part"] == "status"


def test_unsafe_method_and_path_changes_are_refused_and_recorded():
    write = rule(1, actions=[{"type": "set_method", "method": "DELETE"}])
    msg = Message("POST", "https://a.test/x", body=b"")
    assert apply_rules([write], msg, "request")[1] == []
    path = rule(2, actions=[{"type": "rewrite_path", "pattern": "x", "value": "y"}])
    assert apply_rules([path], msg, "request")[1] == []      # POST: no path rewrite
    assert "GET, HEAD and OPTIONS" in rewrite_rules.peek_stats(2)["last_error"]
    get = Message("GET", "https://a.test/x")
    assert apply_rules([path], get, "request", url_guard=lambda url: False)[1] == []
    escape = rule(3, actions=[{"type": "rewrite_path", "pattern": "^/x", "value": "x?y"}])
    assert apply_rules([escape], get, "request")[1] == []
    stats = rewrite_rules.take_stats()
    assert "cannot turn POST into DELETE" in stats[1]["last_error"]
    assert "outside the session's scope" in stats[2]["last_error"]  # the latest error wins
    assert stats[3]["last_error"] and stats[1]["hits"] == 0


def test_hit_counts_and_drafts_not_counted():
    r = rule(5, actions=[{"type": "set_header", "name": "X-A", "value": "1"}])
    draft = rule("draft", actions=[{"type": "set_header", "name": "X-B", "value": "1"}])
    for _ in range(3):
        apply_rules([r, draft], Message("GET", "https://a.test/"), "request")
    assert rewrite_rules.peek_stats(5)["hits"] == 3
    assert "draft" not in rewrite_rules.take_stats()


def test_sensitive_values_are_fingerprinted_in_the_trace():
    r = rule(1, actions=[{"type": "set_header", "name": "X-Api-Token", "value": "tok-" + "9" * 12,
                          "sensitive": True}])
    trace = []
    apply_rules([r], Message("GET", "https://a.test/"), "request", trace=trace)
    step = trace[0]
    assert step["sensitive"] is True
    assert step["after_sha256"] == "hmac:" + fingerprint("tok-" + "9" * 12)
    assert step["after_sha256"] != sha("tok-" + "9" * 12)


def test_transport_attaches_rewrite_trace(monkeypatch):
    from app.core.config import settings
    from app.services.agent.tools import current_organization_id, current_session_id

    policy = store.ShapingPolicy(rules=[
        rule(7, actions=[{"type": "set_method", "method": "HEAD"}]),
        rule(8, phase="response", actions=[{"type": "set_status", "status": 204}]),
    ])
    monkeypatch.setattr(settings, "AGENT_TRAFFIC_SHAPING", True)
    monkeypatch.setattr(store, "load_policy", lambda org, sid: policy)
    monkeypatch.setattr(store, "peek_policy", lambda org, sid: policy)
    monkeypatch.setattr(traffic_shaping, "scope_checker", lambda url: True)
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    seen = {}

    def handler(request):
        seen["method"] = request.method
        return httpx.Response(500, text="")

    async def run():
        from app.services.agent.assessment_proxy import assessment_httpx_options

        current_organization_id.set(7)
        current_session_id.set("s1")
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler),
                                     **assessment_httpx_options()) as client:
            return await client.get("https://a.test/")

    response = asyncio.run(run())
    assert seen["method"] == "HEAD" and response.status_code == 204
    provenance = traffic_shaping.provenance_of(response)
    assert [s["part"] for s in provenance["rewrite_trace"]] == ["method", "status"]


def _env(monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "shaping_routes_d4_rw", Path(__file__).with_name("test_traffic_shaping_routes.py"))
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    return helpers, next(helpers.env.__wrapped__(monkeypatch))


def test_sensitive_rule_storage_and_stats_flush(monkeypatch):
    helpers, env = _env(monkeypatch)
    secret = "v-" + "7" * 16
    body = {"name": "token", "enabled": True,
            "actions": [{"type": "set_header", "name": "X-Api-Token", "value": secret,
                         "sensitive": True}]}
    created = env.client.post("/agent/traffic-rules", json=body)
    assert created.status_code == 201, created.text
    shown = created.json()
    assert secret not in created.text
    action = shown["actions"][0]
    assert action["value"] == SENSITIVE_MASK and action["value_fingerprint"] == fingerprint(secret)
    # The stored row holds no plaintext either.
    from app.models.agent_traffic_shaping import AgentRewriteRule

    db = env.factory()
    row = db.get(AgentRewriteRule, shown["id"])
    assert secret not in str(row.actions) and secret not in (row.secrets_encrypted or "")
    db.close()
    # The policy sees the real value.
    store.invalidate()
    compiled = store.load_policy(helpers.ORG, "s1").rules[0]
    assert compiled.actions[0]["value"] == secret
    # Saving with the mask keeps the value; a new sensitive action needs one.
    kept = env.client.put(f"/agent/traffic-rules/{shown['id']}", json={**body, "actions": [action]})
    assert kept.status_code == 200 and kept.json()["actions"][0]["value_fingerprint"] == fingerprint(secret)
    store.invalidate()
    assert store.load_policy(helpers.ORG, "s1").rules[0].actions[0]["value"] == secret
    fresh = env.client.post("/agent/traffic-rules", json={**body, "actions": [
        {**action, "name": "X-Other"}]})
    assert fresh.status_code == 422
    # Hits and errors reach the row.
    rewrite_rules.record_hit(shown["id"])
    rewrite_rules.record_error(shown["id"], "boom")
    assert env.client.get("/agent/traffic-rules").json()["rules"][0]["hit_count"] == 1
    assert store.flush_rule_stats(env.factory()) == 1
    listed = env.client.get("/agent/traffic-rules").json()["rules"][0]
    assert listed["hit_count"] == 1 and listed["last_error"] == "boom" and listed["last_error_at"]
    # Rule test endpoint returns the trace.
    tested = env.client.post("/agent/traffic-rules/test", json={
        "rule": {"name": "m", "enabled": True,
                 "actions": [{"type": "set_method", "method": "HEAD"}]},
        "sample": {"url": "https://a.test/", "method": "GET"}}).json()
    assert tested["trace"][0]["part"] == "method"
