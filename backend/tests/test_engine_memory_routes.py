"""P13a engine-memory API: graph, facts, traces, frontier waivers (audited), Dreamer switch."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.api.deps import get_db, require_analyst, require_viewer
from app.api.routes import agent_engine_memory
from app.db.database import Base
from app.models import agent_engine_memory as m
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.user import UserRole
from app.services.agent import engine_store, exploration_graph, fact_store


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, Asset.__table__, m.AgentFact.__table__,
        m.AgentGraphNode.__table__, m.AgentGraphEdge.__table__,
        m.AgentSpecialistTrace.__table__, m.AgentCapability.__table__,
        m.AgentCoverageWaiver.__table__, m.AgentLessonUsage.__table__,
        m.AgentDreamerState.__table__])
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(engine_store, "_session", factory)
    exploration_graph._synced.clear()
    monkeypatch.setattr(agent_engine_memory, "_session_org", lambda db, user, sid: user.organization_id)
    monkeypatch.setattr(agent_engine_memory, "_user_org", lambda db, user: user.organization_id)
    audits = []
    import app.services.platform_audit as platform_audit
    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    db = factory()
    db.add(Organization(id=7, name="Acme"))
    db.add_all([Asset(id=1, name="app.example.test", value="app.example.test",
                      asset_type=AssetType.SUBDOMAIN, organization_id=7),
                Asset(id=2, name="api.example.test", value="api.example.test",
                      asset_type=AssetType.SUBDOMAIN, organization_id=7)])
    db.commit()
    db.close()
    user = SimpleNamespace(id=1, email="analyst@example.test", username="analyst",
                           organization_id=7, is_superuser=False, role=UserRole.ANALYST)
    api = FastAPI()
    api.include_router(agent_engine_memory.router)

    def db_dep():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    api.dependency_overrides[get_db] = db_dep
    api.dependency_overrides[require_analyst] = lambda: user
    api.dependency_overrides[require_viewer] = lambda: user
    return SimpleNamespace(client=TestClient(api), audits=audits)


def test_graph_and_facts_routes(env):
    c = env.client
    exploration_graph.upsert_node(7, "s1", ref="hyp:h1", kind="intent", title="IDOR",
                                  payload={"target": "https://app.example.test/x"}, asset_ids=[1])
    fact_store.record_fact(7, "s1", summary="403 on /admin", outcome="negative",
                           intent_ref="hyp:h1",
                           observation_scope={"actor": "anon", "method": "GET", "path": "/admin",
                                              "host": "app.example.test"})
    graph = c.get("/agent/sessions/s1/graph").json()
    assert len(graph["nodes"]) == 2 and len(graph["edges"]) == 1 and graph["counts"]["fact"]
    assert c.get("/agent/sessions/s1/graph?asset_id=1").json()["nodes"][0]["ref"] == "hyp:h1"
    node = c.get("/agent/sessions/s1/graph/nodes/hyp:h1").json()
    assert node["outgoing"][0]["edge"] == "yields"
    assert c.get("/agent/sessions/s1/graph/nodes/999").status_code == 404
    facts = c.get("/agent/sessions/s1/facts?outcome=negative").json()["facts"]
    assert facts[0]["scope"].startswith("as anon on GET")
    assert c.get("/agent/sessions/s1/capabilities").json()["strict"] is False
    assert c.get("/agent/sessions/s1/planning-waits").json() == {"waits": []}
    assert c.get("/agent/sessions/s1/specialist-traces").json() == {"runs": []}
    assert c.get("/agent/sessions/s1/specialist-traces/5").status_code == 404


def test_frontier_and_audited_waivers(env):
    c = env.client
    exploration_graph.upsert_node(7, "s1", ref="hyp:h1", kind="intent", title="x", status="killed",
                                  payload={"target": "https://app.example.test"})
    front = c.get("/agent/sessions/s1/frontier?scope=example.test").json()
    assert front["total"] == 2 and [a["asset_id"] for a in front["untested"]] == [2]
    assert c.post("/agent/sessions/s1/coverage-waivers",
                  json={"asset_id": 2, "reason": "short"}).status_code == 422
    assert c.post("/agent/sessions/s1/coverage-waivers",
                  json={"asset_id": 99, "reason": "not ours at all"}).status_code == 404
    made = c.post("/agent/sessions/s1/coverage-waivers",
                  json={"asset_id": 2, "reason": "Vendor-hosted API, out of contract"})
    assert made.status_code == 201 and made.json()["created_by"] == "analyst@example.test"
    assert c.get("/agent/sessions/s1/frontier?scope=example.test").json()["untested"] == []
    wid = made.json()["id"]
    assert c.delete(f"/agent/sessions/s1/coverage-waivers/{wid}").json()["revoked_by"]
    assert c.get("/agent/sessions/s1/coverage-waivers").json()["waivers"] == []
    actions = [a for a, _ in env.audits]
    assert actions == ["agent.coverage_waiver_added", "agent.coverage_waiver_revoked"]
    assert env.audits[0][1]["detail"]["reason"].startswith("Vendor-hosted")


def test_dreamer_toggle_and_lesson_usage(env):
    c = env.client
    state = c.get("/agent/sessions/s1/dreamer").json()
    assert state["enabled"] is False and state["global_enabled"] is False
    on = c.put("/agent/sessions/s1/dreamer", json={"enabled": True}).json()
    assert on["enabled"] is True and on["generation"] == 1
    assert c.put("/agent/sessions/s1/dreamer", json={"enabled": True}).json()["generation"] == 1
    assert ("agent.dreamer_toggled") in [a for a, _ in env.audits]
    usage = c.get("/agent/lessons/usage").json()
    assert usage["modes"] == {} and usage["current_mode"] in ("off", "shadow", "inject")
