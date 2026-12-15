"""Approval API: turbo switch, always-allow, batch decide, durable history."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, require_admin, require_analyst
from app.api.routes import agent_confirmations, agent_interception
from app.models.agent_interception import AgentApprovalDecision, AgentSessionControl
from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.project_settings import ProjectSettings, default_agent_config
from app.models.user import UserRole
from app.services.agent import confirmation_service as confirmation
from app.services.agent import interception_store


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (Organization, ProjectSettings, AgentApprovalDecision, AgentSessionControl):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(interception_store, "_session", factory)
    interception_store.invalidate()
    with interception_store._cache_lock:
        interception_store._cache.clear()

    store = confirmation.ConfirmationStore(persist=True)
    monkeypatch.setattr(confirmation, "get_store", lambda: store)
    monkeypatch.setattr(agent_confirmations, "get_store", lambda: store)
    policy = default_agent_config()

    def load_policy(org_id):
        db = factory()
        try:
            return ProjectSettings.get_config(db, org_id, "agent") if org_id else {}
        finally:
            db.close()

    monkeypatch.setattr(confirmation, "_load_policy", load_policy)
    monkeypatch.setattr(confirmation, "_roe_requires_confirmation", lambda _org: False)
    monkeypatch.setattr(agent_interception, "_session_org", lambda db, user, sid: user.organization_id)

    import app.services.platform_audit as platform_audit
    monkeypatch.setattr(platform_audit, "record", lambda *a, **k: None)

    user = SimpleNamespace(id=1, email="analyst@example.test", username="analyst",
                           organization_id=7, is_superuser=False, role=UserRole.ANALYST)
    app = FastAPI()
    app.include_router(agent_confirmations.router)
    app.include_router(agent_interception.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_analyst] = lambda: user
    app.dependency_overrides[require_admin] = lambda: user
    return SimpleNamespace(client=TestClient(app), store=store, user=user, factory=factory,
                           policy=policy)


def flush_history():
    interception_store._executor().submit(lambda: None).result(timeout=5)


@pytest.mark.asyncio
async def test_turbo_switch_is_recorded_and_accepts_requests(env):
    resp = env.client.put("/agent/sessions/s1/turbo", json={"enabled": True})
    assert resp.status_code == 200 and resp.json()["enabled"] is True
    assert resp.json()["history"][-1]["to"] is True
    assert resp.json()["history"][-1]["by"] == "analyst@example.test"

    result = await confirmation.gate("execute_nuclei", {"args": "-t cves/ -u https://a.test"}, 7, "s1")
    assert result["decision"] == "auto" and result["decided_by_kind"] == "turbo"
    # The test engine is one shared sqlite connection: let the history writer
    # finish before the next gate or request uses it.
    flush_history()
    # Another session is unaffected.
    other = await confirmation.gate("execute_nuclei", {"args": "-t cves/"}, 7, "s2")
    assert other["decision"] == "confirm"
    flush_history()

    env.client.put("/agent/sessions/s1/turbo", json={"enabled": False})
    assert (await confirmation.gate("execute_nuclei", {}, 7, "s1"))["decision"] == "confirm"

    flush_history()
    history = env.client.get("/agent/confirmations/history", params={"kind": "turbo"}).json()
    assert len(history) == 1 and history[0]["status"] == "approved"
    assert history[0]["session_id"] == "s1"


@pytest.mark.asyncio
async def test_always_allow_approves_and_covers_only_similar_calls(env):
    # d1 (T28): an active scanner such as nmap can no longer be always allowed.
    nmap = await confirmation.gate("execute_nmap", {"args": "-sV -p 443 a.test"}, 7, "s1")
    resp = env.client.post(f"/agent/confirmations/{nmap['token']}/always-allow",
                           json={"scope": "session"})
    assert resp.status_code == 422 and "cannot be always allowed" in resp.text

    first = await confirmation.gate("execute_tlsx", {"args": "-u a.test -p 443"}, 7, "s1")
    assert first["decision"] == "confirm"
    resp = env.client.post(f"/agent/confirmations/{first['token']}/always-allow",
                           json={"scope": "session", "reason": "TLS grab is fine"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "approved"
    assert body["rule"]["match_type"] == "argv" and body["rule"]["pattern"] == ["tlsx"]
    assert env.store.get(first["token"]).decided_by_kind == "human"

    again = await confirmation.gate("execute_tlsx", {"args": "-u a.test -p 8443"}, 7, "s1")
    assert again["decision"] == "auto" and again["decided_by_kind"] == "rule"
    # Session rule only.
    assert (await confirmation.gate("execute_tlsx", {"args": "-u a.test"}, 7, "s9"))["decision"] == "confirm"
    rules = env.client.get("/agent/sessions/s1/interception-rules").json()["rules"]
    assert len(rules) == 1 and rules[0]["origin"] == "always_allow"


@pytest.mark.asyncio
async def test_always_allow_refuses_protected_tools_and_org_scope_needs_admin(env):
    env.policy_cfg = None
    pending = env.store.create("request_delete_approval", {"record": "x"}, 7, "s1")
    resp = env.client.post(f"/agent/confirmations/{pending.token}/always-allow", json={})
    assert resp.status_code == 422
    tlsx = await confirmation.gate("execute_tlsx", {"args": "-u a.test"}, 7, "s1")
    resp = env.client.post(f"/agent/confirmations/{tlsx['token']}/always-allow", json={"scope": "org"})
    assert resp.status_code == 403
    env.user.role = UserRole.ADMIN
    resp = env.client.post(f"/agent/confirmations/{tlsx['token']}/always-allow", json={"scope": "org"})
    assert resp.status_code == 200
    org_rules = env.client.get("/agent/interception/rules").json()["rules"]
    assert org_rules[0]["pattern"] == ["tlsx"]
    # The org rule applies to every session.
    assert (await confirmation.gate("execute_tlsx", {"args": "-u b.test"}, 7, "s5"))["decision"] == "auto"


@pytest.mark.asyncio
async def test_batch_decide_by_session_and_summary(env):
    for target in ("a.test", "b.test", "c.test"):
        await confirmation.gate("execute_nuclei", {"args": f"-u https://{target}"}, 7, "s1")
    other_org = env.store.create("execute_nuclei", {}, 99, "s1")
    summary = env.client.get("/agent/confirmations/summary").json()
    assert summary["total"] == 3 and summary["sessions"][0]["tools"] == {"execute_nuclei": 3}

    resp = env.client.post("/agent/confirmations/batch-decide",
                           json={"session_id": "s1", "approved": False, "reason": "not now"})
    assert resp.status_code == 200
    assert len(resp.json()["decided"]) == 3
    assert env.store.get(other_org.token).status == "pending"
    resp = env.client.post("/agent/confirmations/batch-decide",
                           json={"tokens": [other_org.token], "approved": True})
    assert resp.json()["skipped"] == [other_org.token]


def test_org_rules_validate_and_test_endpoint(env):
    bad = env.client.put("/agent/interception/rules", json={"rules": [{"action": "deny",
                                                                        "match_type": "regex",
                                                                        "pattern": "("}]})
    assert bad.status_code == 422
    ok = env.client.put("/agent/interception/rules", json={"rules": [
        {"action": "deny", "match_type": "argv", "tool": "sandbox_shell", "pattern": ["rm"]}]})
    assert ok.status_code == 200
    hit = env.client.post("/agent/interception/test",
                          json={"tool_name": "sandbox_shell", "tool_args": {"command": "rm -rf /tmp/x"}})
    assert hit.json()["action"] == "deny" and hit.json()["risk"]["level"] == "high"
    miss = env.client.post("/agent/interception/test",
                           json={"tool_name": "sandbox_shell", "tool_args": {"command": "ls"}})
    assert miss.json()["rule"] is None


# -- sec1: tenant binding of confirmations and session controls ---------------


def _as(env, **kw):
    user = SimpleNamespace(**{**vars(env.user), **kw})
    env.client.app.dependency_overrides[require_analyst] = lambda: user
    env.client.app.dependency_overrides[require_admin] = lambda: user
    return user


def test_org_less_user_cannot_see_or_decide_other_orgs_requests(env):
    theirs = env.store.create(tool_name="execute_nmap", tool_args={}, organization_id=8, session_id="sx")
    system = env.store.create(tool_name="execute_nmap", tool_args={}, organization_id=None, session_id="sy")
    _as(env, organization_id=None)
    assert env.client.get("/agent/confirmations/summary").status_code == 403
    assert env.client.get("/agent/confirmations").status_code == 403
    assert env.client.get("/agent/confirmations/history").status_code == 403
    assert env.client.post("/agent/confirmations/batch-decide",
                           json={"approved": True, "session_id": "sx"}).status_code == 403
    assert env.store.get(theirs.token).status == "pending"

    # An org user cannot touch an org-less (system) request; a superuser can.
    _as(env, organization_id=7)
    assert env.client.post(f"/agent/confirmations/{system.token}/decide",
                           json={"approved": True}).status_code == 403
    batch = env.client.post("/agent/confirmations/batch-decide",
                            json={"approved": True, "tokens": [system.token, theirs.token]}).json()
    assert batch["decided"] == [] and set(batch["skipped"]) == {system.token, theirs.token}
    assert all(p.organization_id == 7 for p in env.store.list_pending(organization_id=7))
    _as(env, organization_id=None, is_superuser=True)
    assert env.client.post(f"/agent/confirmations/{system.token}/decide",
                           json={"approved": True}).status_code == 200


@pytest.mark.asyncio
async def test_session_controls_are_bound_to_the_writing_org(env, monkeypatch):
    # Org 7 switches turbo on for a session id that has no conversation yet.
    assert env.client.put("/agent/sessions/shared-id/turbo", json={"enabled": True}).status_code == 200
    # Org 8 cannot read or overwrite those controls ...
    _as(env, organization_id=8)
    assert env.client.get("/agent/sessions/shared-id/turbo").json()["enabled"] is False
    assert env.client.put("/agent/sessions/shared-id/turbo", json={"enabled": False}).status_code == 404
    assert env.client.put("/agent/sessions/shared-id/interception-rules",
                          json={"rules": [{"action": "deny", "tool": "execute_nmap"}]}).status_code == 404
    # ... and a run of org 8 under that session id does not inherit org 7's turbo.
    interception_store.invalidate()
    result = await confirmation.gate("execute_nuclei", {"args": "-t cves/"}, 8, "shared-id")
    assert result["decision"] == "confirm"
    own = await confirmation.gate("execute_nuclei", {"args": "-t cves/"}, 7, "shared-id")
    assert own["decision"] == "auto" and own["decided_by_kind"] == "turbo"
