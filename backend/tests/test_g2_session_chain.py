"""g2: change a run's LLM chain after launch (P6): PUT /agent/sessions/{id}/llm."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.services.agent import llm_chain


@pytest.fixture
def env(monkeypatch):
    from app.api.deps import get_current_active_user, require_admin, require_analyst, require_viewer
    from app.api.routes import llm as routes
    from app.db.database import get_db
    from app.models.agent_autonomy_work import AgentRunSnapshot
    from app.models.agent_conversation import AgentConversation
    from app.models.agent_run_ledger import AgentRunLedger
    from app.models.llm_profile import LLMProfile
    from app.models.organization import Organization
    from app.models.user import UserRole

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (Organization, AgentConversation, AgentRunLedger, AgentRunSnapshot, LLMProfile):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", factory)
    audits = []
    monkeypatch.setattr(routes.platform_audit, "record", lambda action, **k: audits.append((action, k)))
    llm_chain.clear_cache()
    with factory() as db:
        db.add_all([Organization(id=1, name="Acme"), Organization(id=2, name="Other")])
        for pid, org, enabled, posture in ((11, 1, True, "pass"), (12, 1, True, "unknown"),
                                           (13, 1, False, "pass"), (21, 2, True, "pass")):
            db.add(LLMProfile(id=pid, organization_id=org, name=f"p{pid}", provider_format="openai",
                              model="m", enabled=enabled, posture_status=posture))
        db.add(AgentConversation(session_id="run-a", user_id=5, organization_id=1, mode="chat",
                                 llm_chain={"profile_ids": [11], "rotate": False}))
        db.add(AgentConversation(session_id="run-b", user_id=9, organization_id=2, mode="chat"))
        db.commit()
    app = FastAPI()
    app.include_router(routes.router)

    def db_dep():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    state = {"user": SimpleNamespace(id=5, organization_id=1, is_superuser=False,
                                     role=UserRole.ANALYST, email="a@acme.test", is_active=True)}
    app.dependency_overrides[get_db] = db_dep
    for dep in (get_current_active_user, require_admin, require_analyst, require_viewer):
        app.dependency_overrides[dep] = lambda: state["user"]
    yield SimpleNamespace(client=TestClient(app), factory=factory, audits=audits, state=state)
    llm_chain.clear_cache()


def _stored(factory, sid):
    from app.models.agent_conversation import AgentConversation

    with factory() as db:
        return db.query(AgentConversation).filter(AgentConversation.session_id == sid).one().llm_chain


def test_change_chain_validates_stores_audits_and_bumps_revision(env):
    before = llm_chain.chain_revision("run-a")
    r = env.client.put("/agent/sessions/run-a/llm",
                       json={"llm_profile_ids": [12, 11], "llm_rotate": True, "llm_rotation": "round_robin"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["chain"] == {"profile_ids": [12, 11], "rotate": True, "rotation": "round_robin"}
    assert body["previous"] == {"profile_ids": [11], "rotate": False}
    assert body["applies"] == "next_run" and body["running"] is False
    assert _stored(env.factory, "run-a")["profile_ids"] == [12, 11]
    assert llm_chain.get_session_chain(None, "run-a")["profile_ids"] == [12, 11]
    assert llm_chain.chain_revision("run-a") == before + 1
    action, detail = env.audits[-1]
    assert action == "llm.session_chain.update" and detail["organization_id"] == 1
    assert detail["detail"]["previous"] == {"profile_ids": [11], "rotate": False}

    # Clearing returns the run to the org's routing.
    r = env.client.put("/agent/sessions/run-a/llm", json={"llm_profile_ids": []})
    assert r.status_code == 200 and r.json()["chain"] is None
    assert _stored(env.factory, "run-a") is None


def test_rejects_disabled_and_other_org_profiles(env):
    for ids in ([13], [21], [11, 999]):
        r = env.client.put("/agent/sessions/run-a/llm", json={"llm_profile_ids": ids})
        assert r.status_code == 400, (ids, r.text)
    assert _stored(env.factory, "run-a") == {"profile_ids": [11], "rotate": False}
    assert all(k["outcome"] == "denied" for a, k in env.audits)
    assert env.client.put("/agent/sessions/run-a/llm",
                          json={"llm_profile_ids": [11], "llm_rotation": "random"}).status_code == 422


def test_other_orgs_run_is_not_found(env):
    r = env.client.put("/agent/sessions/run-b/llm", json={"llm_profile_ids": [11]})
    assert r.status_code == 404
    from app.models.user import UserRole

    env.state["user"] = SimpleNamespace(id=9, organization_id=2, is_superuser=False,
                                        role=UserRole.ANALYST, email="b@other.test", is_active=True)
    r = env.client.put("/agent/sessions/run-a/llm", json={"llm_profile_ids": [21]})
    assert r.status_code == 404
    assert _stored(env.factory, "run-a") == {"profile_ids": [11], "rotate": False}
    r = env.client.put("/agent/sessions/run-b/llm", json={"llm_profile_ids": [21]})
    assert r.status_code == 200 and _stored(env.factory, "run-b")["profile_ids"] == [21]


def test_autonomous_run_needs_posture_pass_when_gated(env, monkeypatch):
    from app.core.config import settings
    from app.models.agent_conversation import AgentConversation

    with env.factory() as db:
        db.query(AgentConversation).filter(AgentConversation.session_id == "run-a").update({"mode": "agent"})
        db.commit()
    monkeypatch.setattr(settings, "LLM_REQUIRE_POSTURE_CHECK", True)
    r = env.client.put("/agent/sessions/run-a/llm", json={"llm_profile_ids": [12]})
    assert r.status_code == 400 and "posture" in r.json()["detail"]
    assert env.client.put("/agent/sessions/run-a/llm", json={"llm_profile_ids": [11]}).status_code == 200


def test_running_run_resolves_again_on_next_call(monkeypatch):
    """The orchestrator's resolved-model cache honours a chain change at once."""
    from app.services.agent import model_router, orchestrator

    calls = []
    monkeypatch.setattr(model_router, "get_llm_for_task",
                        lambda db, org, task, **kw: calls.append(task) or f"llm-{len(calls)}")
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", lambda: SimpleNamespace(close=lambda: None))
    llm_chain.clear_cache()
    agent = orchestrator.AgentOrchestrator.__new__(orchestrator.AgentOrchestrator)
    state = {"organization_id": 1, "session_id": "live-1"}
    first = agent._resolve_llm(state, "plan")
    assert agent._resolve_llm(state, "plan") == first and len(calls) == 1  # cached
    llm_chain.propagate_chain_change("live-1", {"profile_ids": [11], "rotate": False})
    assert agent._resolve_llm(state, "plan") != first and len(calls) == 2
    llm_chain.clear_cache()


def test_owner_process_gets_the_change(monkeypatch):
    from app.services import coordination

    sent = []
    monkeypatch.setattr(coordination, "remote_owner", lambda kind, key: "proc-2")
    monkeypatch.setattr(coordination, "get", lambda: SimpleNamespace(
        request=lambda owner, op, payload: sent.append((owner, op, payload)) or {"revision": 1}))
    assert llm_chain.propagate_chain_change("s-9", {"profile_ids": [3], "rotate": False}) == "owner"
    assert sent == [("proc-2", "llm.chain", {"session_id": "s-9",
                                             "chain": {"profile_ids": [3], "rotate": False}})]
    # The handler applies it in the receiving process.
    fn, _ = coordination._HANDLERS["llm.chain"]
    before = llm_chain.chain_revision("s-10")
    fn({"session_id": "s-10", "chain": {"profile_ids": [4], "rotate": True}})
    assert llm_chain.chain_revision("s-10") == before + 1
    assert llm_chain.get_session_chain(None, "s-10")["profile_ids"] == [4]
    llm_chain.clear_cache()
