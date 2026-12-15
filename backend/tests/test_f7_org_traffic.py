"""f7: organization-wide traffic list (strictly org-scoped)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.agent_conversation import AgentConversation
from app.models.user import UserRole
from app.services.agent import traffic_workbench as tw
from app.services.agent.evidence_store import EvidenceStore

_spec = importlib.util.spec_from_file_location(
    "agent_traffic_t_helpers_f7_org", Path(__file__).with_name("test_agent_traffic.py"))
helpers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(helpers)
ORG, SID = helpers.ORG, helpers.SID
OTHER = 99


@pytest.fixture
def env(monkeypatch, tmp_path):
    out = helpers.env.__wrapped__(monkeypatch, tmp_path)
    # A second session of the org, on disk only (no live runtime).
    second = EvidenceStore(namespace=tw.session_namespace(ORG, "s2"), organization_id=ORG)
    out.ids["s2"] = second.record("http_exchange", helpers._exchange(
        "DELETE", "https://api.example.com/v1/items/3", 204), target="https://api.example.com/v1/items/3")
    # Another org: its own session, and a namespace for the same session id "s1".
    foreign = EvidenceStore(namespace=tw.session_namespace(OTHER, "foreign"), organization_id=OTHER)
    out.ids["foreign"] = foreign.record("http_exchange", helpers._exchange(
        "GET", "https://secret.other.test/admin", 200, "other-org-canary"),
        target="https://secret.other.test/admin")
    clash = EvidenceStore(namespace=tw.session_namespace(OTHER, SID), organization_id=OTHER)
    out.ids["clash"] = clash.record("http_exchange", helpers._exchange(
        "GET", "https://app.example.com/other-org", 200, "x"), target="https://app.example.com/other-org")
    tw._disk_cache.clear()
    return out


def _client(org=ORG, role=UserRole.ANALYST):
    from app.api.deps import get_current_active_user, get_current_user
    from app.api.routes import agent_traffic
    from app.db.database import get_db

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    AgentConversation.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(AgentConversation(session_id=SID, user_id=7, organization_id=ORG, title="Run one",
                                 messages=[], mode="agent"))
        db.add(AgentConversation(session_id="s2", user_id=7, organization_id=ORG, title="Run two",
                                 messages=[], mode="agent"))
        db.add(AgentConversation(session_id="foreign", user_id=9, organization_id=OTHER,
                                 messages=[], mode="agent"))
        db.commit()
    app = FastAPI()
    app.include_router(agent_traffic.router)

    def test_db():
        with factory() as db:
            yield db

    user = SimpleNamespace(id=7 if org == ORG else 9, organization_id=org, role=role,
                           is_superuser=False, email="analyst@example.com")
    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_current_active_user] = lambda: user
    return TestClient(app)


def _ids(client, **params):
    response = client.get("/agent/traffic", params=params)
    assert response.status_code == 200, response.text
    return response.json()


def test_org_list_spans_sessions_and_never_shows_another_org(env):
    body = _ids(_client())
    ids = {item["evidence_id"] for item in body["items"]}
    assert ids == {env.ids[k] for k in ("me", "orders", "missing", "big", "s2")}
    assert body["total"] == 5 and body["sessions_searched"] == 2
    assert env.ids["foreign"] not in ids and env.ids["clash"] not in ids
    assert "other-org-canary" not in str(body)
    rows = {item["evidence_id"]: item for item in body["items"]}
    assert rows[env.ids["s2"]]["session_id"] == "s2"
    assert rows[env.ids["s2"]]["session_title"] == "Run two"
    # Newest first.
    times = [item["created_at"] for item in body["items"]]
    assert times == sorted(times, reverse=True)

    other = _ids(_client(org=OTHER))
    assert {item["evidence_id"] for item in other["items"]} == {env.ids["foreign"]}
    # Naming the other org's session from org 12 yields nothing.
    assert _ids(_client(), session_id="foreign")["items"] == []
    # The other org cannot reach org 12's session through the filter either.
    assert _ids(_client(org=OTHER), session_id=SID)["items"] == []


def test_org_list_filters_and_pagination(env):
    client = _client()
    assert {i["evidence_id"] for i in _ids(client, host="api.example.com")["items"]} == {env.ids["s2"]}
    assert {i["evidence_id"] for i in _ids(client, method="post")["items"]} == {env.ids["orders"]}
    assert {i["evidence_id"] for i in _ids(client, status="4xx")["items"]} == {env.ids["missing"]}
    assert {i["evidence_id"] for i in _ids(client, session_id="s2")["items"]} == {env.ids["s2"]}
    assert _ids(client, since=0, until=1)["items"] == []
    first = _ids(client, limit=2, offset=0)
    second = _ids(client, limit=2, offset=2)
    third = _ids(client, limit=2, offset=4)
    seen = [i["evidence_id"] for page in (first, second, third) for i in page["items"]]
    assert len(seen) == 5 and len(set(seen)) == 5 and first["total"] == 5
    assert client.get("/agent/traffic", params={"status": "abc"}).status_code == 422
    assert client.get("/agent/traffic", params={"offset": 4990, "limit": 50}).status_code == 422


def test_org_list_needs_analyst(env):
    assert _client(role=UserRole.VIEWER).get("/agent/traffic").status_code == 403
