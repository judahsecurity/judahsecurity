"""T60: list approved-target pins and revoke one mid-run."""

import asyncio
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.api.deps import require_analyst
from app.api.routes import agent_scope_pins
from app.models.agent_traffic_shaping import AgentScopeRequest
from app.services.agent import scope_requests
from app.services.agent import traffic_shaping_store as store

from tests.test_traffic_shaping_routes import ORG, decide, env, file, tool_manager  # noqa: F401


@pytest.fixture
def pins(env):  # noqa: F811
    from fastapi.testclient import TestClient

    app = env.client.app
    app.include_router(agent_scope_pins.router)
    env.pins = TestClient(app)
    with scope_requests._revoked_lock:
        scope_requests._revoked.clear()
    yield env
    with scope_requests._revoked_lock:
        scope_requests._revoked.clear()


def _approve(ctx, host, session="s1"):
    request = file(host, session)
    assert decide(ctx, request["id"]).status_code == 200
    return request["id"]


def test_lists_pins_per_session_and_org(pins):
    a = _approve(pins, "api.partner.test", "s1")
    b = _approve(pins, "sso.partner.test", "s2")
    file("pending.partner.test", "s1")
    org_wide = pins.pins.get("/agent/scope-pins").json()["pins"]
    assert {p["id"] for p in org_wide} == {a, b}
    assert all(p["status"] == "approved" and p["pinned_addresses"] for p in org_wide)
    one = pins.pins.get("/agent/scope-pins", params={"session_id": "s1"}).json()["pins"]
    assert [p["id"] for p in one] == [a]


def test_other_org_rows_are_invisible_and_unrevocable(pins):
    db = pins.factory()
    try:
        row = AgentScopeRequest(organization_id=ORG + 1, session_id="x", host="h.other.test",
                                status="approved", pinned_addresses=["203.0.113.9"])
        db.add(row)
        db.commit()
        other_id = row.id
    finally:
        db.close()
    assert pins.pins.get("/agent/scope-pins").json()["pins"] == []
    assert pins.pins.post(f"/agent/scope-pins/{other_id}/revoke", json={}).status_code == 404


def test_revoke_is_audited_drops_the_pin_and_only_once(pins):
    request_id = _approve(pins, "api.partner.test", "s1")
    assert store.load_policy(ORG, "s1").pins == {"api.partner.test": ["93.184.216.34"]}
    resp = pins.pins.post(f"/agent/scope-pins/{request_id}/revoke", json={"note": "out of window"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "revoked" and body["revoked_by"] == "lead@example.test"
    assert body["revoke_note"] == "out of window" and body["revoked_at"]
    assert "organization_id" not in body
    # the policy cache was invalidated: the pin is gone at once
    assert store.load_policy(ORG, "s1").pins == {}
    assert scope_requests.is_revoked(request_id)
    action, detail = pins.audits[-1]
    assert action == "agent.scope.revoked" and detail["detail"]["request_id"] == request_id
    again = pins.pins.post(f"/agent/scope-pins/{request_id}/revoke", json={})
    assert again.status_code == 409 and "only an approved request" in again.json()["detail"]
    assert pins.audits[-1][0] == "agent.scope.revoke_refused"
    listed = pins.pins.get("/agent/scope-pins", params={"include_revoked": True}).json()["pins"]
    assert [p["status"] for p in listed] == ["revoked"]
    assert pins.pins.get("/agent/scope-pins").json()["pins"] == []


def test_pending_request_cannot_be_revoked(pins):
    request = file("pending.partner.test")
    assert pins.pins.post(f"/agent/scope-pins/{request['id']}/revoke", json={}).status_code == 409


def test_revoke_needs_the_approving_role(pins):
    request_id = _approve(pins, "api.partner.test")

    def deny():
        raise HTTPException(status_code=403, detail="nope")

    pins.client.app.dependency_overrides[require_analyst] = deny
    assert pins.pins.post(f"/agent/scope-pins/{request_id}/revoke", json={}).status_code == 403


def test_revocation_takes_effect_for_the_next_tool_call(pins, tool_manager):  # noqa: F811
    from app.services.agent.assessment_scope import allowed_hosts, assert_url_in_scope

    run = lambda host: asyncio.run(tool_manager.request_network_access(host, "SSO"))  # noqa: E731
    pending = run("api.partner.test")
    assert decide(pins, pending["request_id"]).status_code == 200
    assert run("api.partner.test")["status"] == "approved"
    assert_url_in_scope(tool_manager, "https://api.partner.test/v1")
    assert pins.pins.post(f"/agent/scope-pins/{pending['request_id']}/revoke",
                          json={}).status_code == 200
    assert "api.partner.test" not in allowed_hosts(tool_manager)
    with pytest.raises(ValueError, match="Out-of-scope"):
        assert_url_in_scope(tool_manager, "https://api.partner.test/v1")
    assert "app.test" in allowed_hosts(tool_manager)  # the operator's own scope stays
    # asking again files a new request instead of reusing the revoked approval
    again = run("api.partner.test")
    assert again["status"] == "pending" and again["request_id"] != pending["request_id"]
    assert decide(pins, again["request_id"]).status_code == 200
    assert run("api.partner.test")["status"] == "approved"
    assert "api.partner.test" in allowed_hosts(tool_manager)


def test_remote_revocation_via_coordination_handler(pins, tool_manager):  # noqa: F811
    from app.services import coordination
    from app.services.agent.assessment_scope import allowed_hosts

    pending = asyncio.run(tool_manager.request_network_access("api.partner.test", "x"))
    decide(pins, pending["request_id"])
    asyncio.run(tool_manager.request_network_access("api.partner.test", "x"))
    assert "api.partner.test" in allowed_hosts(tool_manager)
    handler, _is_async = coordination._HANDLERS["scope.pin_revoked"]
    assert handler({"request_id": pending["request_id"], "organization_id": ORG,
                    "session_id": "tool-session", "host": "api.partner.test"}) == {"ok": True}
    assert "api.partner.test" not in allowed_hosts(tool_manager)


def test_fresh_policy_without_the_pin_counts_as_revoked(pins, tool_manager):  # noqa: F811
    """A process that missed the broadcast still drops the host once a
    policy loaded after the grant no longer pins it."""
    from app.services.agent.assessment_scope import allowed_hosts

    pending = asyncio.run(tool_manager.request_network_access("api.partner.test", "x"))
    decide(pins, pending["request_id"])
    asyncio.run(tool_manager.request_network_access("api.partner.test", "x"))
    # A policy cached before the grant (stale) must not revoke anything.
    with store._lock:
        store._cache[("policy", ORG, "tool-session")] = (time.monotonic() - 1.0,
                                                          store.ShapingPolicy())
    assert "api.partner.test" in allowed_hosts(tool_manager)
    # Revoke directly in the database, as another process would.
    db = pins.factory()
    try:
        db.query(AgentScopeRequest).filter_by(id=pending["request_id"]).update({"status": "revoked"})
        db.commit()
    finally:
        db.close()
    store.invalidate()
    store.load_policy(ORG, "tool-session")
    assert "api.partner.test" not in allowed_hosts(tool_manager)


def test_broadcast_when_distributed(monkeypatch):
    from app.services import coordination

    sent = []
    fake = SimpleNamespace(distributed=True, broadcast=lambda op, payload: sent.append((op, payload)) or 2)
    monkeypatch.setattr(coordination, "get", lambda: fake)
    assert scope_requests.broadcast_revocation({"id": 5, "organization_id": 1, "session_id": "s",
                                                "host": "h.test"}) == 2
    assert sent == [("scope.pin_revoked", {"request_id": 5, "organization_id": 1,
                                           "session_id": "s", "host": "h.test"})]
