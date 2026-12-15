"""f7 (E17): per-run asset set, its API (org-scoped, audited) and the run's frontier."""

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
from app.core.config import settings
from app.db.database import Base
from app.models import agent_engine_memory as m
from app.models.agent_run_asset import AgentRunAsset
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.user import UserRole
from app.services.agent import asset_frontier, engine_store, exploration_graph, run_assets


class _Index:
    def __init__(self, hosts):
        self._hosts = hosts

    def hosts(self, limit=500):
        return [{"host": h, "count": n, "last_seen": None} for h, n in self._hosts.items()]


class _Store:
    def __init__(self, hosts):
        self._index = _Index(hosts)

    def index(self):
        return self._index


@pytest.fixture
def factory(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, Asset.__table__, AgentRunAsset.__table__,
        m.AgentFact.__table__, m.AgentGraphNode.__table__, m.AgentGraphEdge.__table__,
        m.AgentCoverageWaiver.__table__])
    make = sessionmaker(bind=engine)
    monkeypatch.setattr(engine_store, "_session", make)
    monkeypatch.setattr(settings, "AGENT_RUN_ASSET_SET", True, raising=False)
    exploration_graph._synced.clear()
    db = make()
    db.add_all([Organization(id=7, name="Acme"), Organization(id=8, name="Other")])
    db.add_all([Asset(id=1, name="app.example.test", value="app.example.test",
                      asset_type=AssetType.SUBDOMAIN, organization_id=7),
                Asset(id=2, name="api.example.test", value="api.example.test",
                      asset_type=AssetType.SUBDOMAIN, organization_id=7),
                Asset(id=3, name="secret.other.test", value="secret.other.test",
                      asset_type=AssetType.SUBDOMAIN, organization_id=8)])
    db.commit()
    db.close()
    return make


def test_sync_sources_precedence_and_inventory_match(factory):
    run_assets.sync(7, "s1", scope_hosts=["https://app.example.test/"],
                    touched={"app.example.test": 4, "cdn.thirdparty.test": 2})
    run_assets.note_agent_added(7, "s1", "cdn.thirdparty.test", summary="add_asset: run scope")
    rows = {r["host"]: r for r in run_assets.list_assets(7, "s1")}
    assert rows["app.example.test"]["source"] == "scope"
    assert rows["app.example.test"]["asset_id"] == 1
    assert rows["app.example.test"]["touch_count"] == 4
    assert rows["cdn.thirdparty.test"]["source"] == "agent_added"
    assert rows["cdn.thirdparty.test"]["asset_id"] is None
    # a lower-precedence source does not downgrade; touches only grow
    run_assets.sync(7, "s1", touched={"cdn.thirdparty.test": 1})
    row = {r["host"]: r for r in run_assets.list_assets(7, "s1")}["cdn.thirdparty.test"]
    assert row["source"] == "agent_added" and row["touch_count"] == 2
    # per session and per organization
    assert run_assets.list_assets(7, "s2") == []
    assert run_assets.list_assets(8, "s1") == []


def test_detach_survives_sync_and_attach_revives(factory):
    run_assets.sync(7, "s1", scope_hosts=["app.example.test"])
    row = run_assets.list_assets(7, "s1")[0]
    assert run_assets.detach(8, "s1", row["id"]) is None  # other org cannot touch it
    detached = run_assets.detach(7, "s1", row["id"], detached_by="ana")
    assert detached["detached"] and detached["detached_by"] == "ana"
    run_assets.sync(7, "s1", scope_hosts=["app.example.test"], touched={"app.example.test": 9})
    assert run_assets.list_assets(7, "s1", include_detached=False) == []
    again = run_assets.attach(7, "s1", value="https://app.example.test/login", attached_by="ana")
    assert not again["detached"] and again["source"] == "operator" and again["id"] == row["id"]


def test_attach_checks_organization_and_input(factory):
    with pytest.raises(LookupError):
        run_assets.attach(7, "s1", asset_id=3)  # asset of org 8
    with pytest.raises(ValueError):
        run_assets.attach(7, "s1", value="   ")
    row = run_assets.attach(7, "s1", asset_id=2, summary="operator wants the API covered")
    assert row["host"] == "api.example.test" and row["asset_id"] == 2


def test_frontier_widened_by_run_set(factory):
    run_assets.sync(7, "s1", scope_hosts=["example.test"],
                    touched={"app.example.test": 3})
    run_assets.note_agent_added(7, "s1", "staging.partner.test")
    rows = run_assets.list_assets(7, "s1")
    result = asset_frontier.frontier(7, "s1", scope_hosts=["example.test"],
                                     tested_hosts=["app.example.test"], run_assets=rows)
    untested = {a["host"] for a in result["untested"]}
    # api (inventory, in scope) and staging (run set only) are untested;
    # the bare scope host example.test is listed as a run-set entry too
    assert {"api.example.test", "staging.partner.test", "example.test"} <= untested
    staging = [a for a in result["untested"] if a["host"] == "staging.partner.test"][0]
    assert staging["asset_id"] is None and staging["run_source"] == "agent_added"
    assert "(run) staging.partner.test" in asset_frontier.frontier_block(result, limit=20)
    # detached hosts leave the run's frontier
    api = run_assets.attach(7, "s1", asset_id=2)
    run_assets.detach(7, "s1", api["id"])
    result = asset_frontier.frontier(7, "s1", scope_hosts=["example.test"],
                                     tested_hosts=["app.example.test"],
                                     run_assets=run_assets.list_assets(7, "s1"))
    assert "api.example.test" not in {a["host"] for a in result["untested"]}


def test_frontier_for_manager_syncs_run_set(factory, monkeypatch):
    from app.services.agent import evidence_store as es

    monkeypatch.setattr(es, "evidence_store", lambda manager: _Store({"app.example.test": 5}))
    manager = SimpleNamespace(_assessment_scope={"app.example.test"}, _engagement_brain={},
                              _fallback_target="")
    result = asset_frontier.frontier_for_manager(manager, 7, "s1")
    assert result["tested"] == 1
    rows = run_assets.list_assets(7, "s1")
    assert [(r["host"], r["source"], r["touch_count"]) for r in rows] == [
        ("app.example.test", "scope", 5)]


def test_flag_off_keeps_frontier_inventory_only(factory, monkeypatch):
    from app.services.agent import evidence_store as es

    monkeypatch.setattr(settings, "AGENT_RUN_ASSET_SET", False, raising=False)
    monkeypatch.setattr(es, "evidence_store", lambda manager: _Store({"x.partner.test": 1}))
    manager = SimpleNamespace(_assessment_scope={"example.test"}, _engagement_brain={},
                              _fallback_target="")
    result = asset_frontier.frontier_for_manager(manager, 7, "s1")
    assert result["total"] == 2
    assert run_assets.list_assets(7, "s1") == []
    run_assets.note_agent_added(7, "s1", "x.partner.test")
    assert run_assets.list_assets(7, "s1") == []


@pytest.fixture
def api_env(factory, monkeypatch):
    from app.services.agent import traffic_workbench

    monkeypatch.setattr(agent_engine_memory, "_session_org",
                        lambda db, user, sid: user.organization_id)
    monkeypatch.setattr(traffic_workbench, "session_store",
                        lambda org, sid, manager=None: _Store({"app.example.test": 2}))
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    users = {7: SimpleNamespace(id=1, email="ana@example.test", username="ana",
                                organization_id=7, is_superuser=False, role=UserRole.ANALYST)}
    current = {"user": users[7]}
    api = FastAPI()
    api.include_router(agent_engine_memory.router)

    def db_dep():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    api.dependency_overrides[get_db] = db_dep
    api.dependency_overrides[require_analyst] = lambda: current["user"]
    api.dependency_overrides[require_viewer] = lambda: current["user"]
    return SimpleNamespace(client=TestClient(api), audits=audits, current=current)


def test_routes_list_attach_detach_audited(api_env):
    c = api_env.client
    body = c.get("/agent/sessions/s1/run-assets").json()
    assert body["enabled"] and [(a["host"], a["source"]) for a in body["assets"]] == [
        ("app.example.test", "touched")]
    resp = c.post("/agent/sessions/s1/run-assets", json={"value": "https://new.partner.test/a"})
    assert resp.status_code == 201 and resp.json()["source"] == "operator"
    assert c.post("/agent/sessions/s1/run-assets", json={}).status_code == 422
    rid = resp.json()["id"]
    out = c.delete(f"/agent/sessions/s1/run-assets/{rid}")
    assert out.status_code == 200 and out.json()["detached"]
    assert [a[0] for a in api_env.audits] == ["agent.run_asset_attached",
                                              "agent.run_asset_detached"]
    active = c.get("/agent/sessions/s1/run-assets?include_detached=false").json()
    assert [a["host"] for a in active["assets"]] == ["app.example.test"]
    frontier = c.get("/agent/sessions/s1/frontier?scope=example.test").json()
    assert "new.partner.test" not in {a["host"] for a in frontier["untested"]}


def test_routes_cross_org_isolation(api_env):
    run_assets.sync(8, "s1", scope_hosts=["secret.other.test"])
    other_row = run_assets.list_assets(8, "s1")[0]
    c = api_env.client
    hosts = {a["host"] for a in c.get("/agent/sessions/s1/run-assets").json()["assets"]}
    assert "secret.other.test" not in hosts
    assert c.delete(f"/agent/sessions/s1/run-assets/{other_row['id']}").status_code == 404
    assert c.post("/agent/sessions/s1/run-assets", json={"asset_id": 3}).status_code == 404
    assert not run_assets.list_assets(8, "s1")[0]["detached"]
    assert api_env.audits == []
