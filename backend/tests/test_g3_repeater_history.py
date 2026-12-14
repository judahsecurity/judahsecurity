"""G3: Repeater history (persisted, last N), re-open/resend, and exchange diff."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.models.agent_conversation import AgentConversation
from app.models.agent_replay_history import AgentReplayHistory
from app.models.user import UserRole
from tests.test_agent_traffic import ORG, SID, env, transport  # noqa: F401  (fixtures)


def _client(role=UserRole.ANALYST, org=ORG):
    from app.api.deps import get_current_active_user, get_current_user
    from app.api.routes import agent_traffic
    from app.db.database import get_db

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    AgentConversation.__table__.create(engine)
    AgentReplayHistory.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(AgentConversation(session_id=SID, user_id=7, organization_id=ORG, messages=[], mode="agent"))
        db.add(AgentConversation(session_id="foreign", user_id=9, organization_id=99, messages=[], mode="agent"))
        db.commit()
    app = FastAPI()
    app.include_router(agent_traffic.router)

    def test_db():
        with factory() as db:
            yield db

    user = SimpleNamespace(id=7, organization_id=org, role=role, is_superuser=False, email="analyst@example.com")
    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_current_active_user] = lambda: user
    client = TestClient(app)
    client.factory = factory
    return client


def _replay(client, env, **body):  # noqa: F811
    resp = client.post(f"/agent/sessions/{SID}/traffic/{env.ids['me']}/replay",
                       json={"url": "https://app.example.com/api/me", **body})
    assert resp.status_code == 201, resp.text
    return resp.json()


# Built at runtime so the source holds no provider-shaped key literal.
FAKE_API_KEY = "sk_" + "live_" + "abcdefghijklmnopqrstuvwx"

def test_history_is_persisted_redacted_and_reopenable(env, transport):  # noqa: F811
    client = _client()
    first = _replay(client, env, headers={"Accept": "application/json", "Authorization": "Bearer stolen",
                                          "X-Api-Key": FAKE_API_KEY},
                    label="me as anon")
    entry = first["history_entry"]
    assert entry["label"] == "me as anon" and entry["evidence_id"] == first["evidence_id"]
    assert entry["original_evidence_id"] == env.ids["me"] and entry["response_status"] == 200
    assert "Authorization" not in entry["headers"]  # dropped headers never stored
    assert FAKE_API_KEY not in str(entry)
    listed = client.get(f"/agent/sessions/{SID}/traffic-replays").json()
    assert [i["id"] for i in listed["items"]] == [entry["id"]]
    # Re-open and resend: the stored request goes back through the same replay route.
    again = client.post(f"/agent/sessions/{SID}/traffic/{entry['original_evidence_id']}/replay", json={
        "method": entry["method"], "url": entry["url"], "headers": entry["headers"], "body": entry["body"],
        "identity": "" if entry["identity"] == "anonymous" else entry["identity"]})
    assert again.status_code == 201
    assert len(client.get(f"/agent/sessions/{SID}/traffic-replays").json()["items"]) == 2


def test_history_keeps_last_n_and_is_tenant_scoped(env, transport, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "AGENT_REPLAY_HISTORY_MAX", 3)
    client = _client()
    ids = [_replay(client, env, url=f"https://app.example.com/api/me?n={n}")["history_entry"]["id"]
           for n in range(5)]
    listed = client.get(f"/agent/sessions/{SID}/traffic-replays").json()
    assert [i["id"] for i in listed["items"]] == ids[::-1][:3] and listed["keep"] == 3
    assert client.get("/agent/sessions/foreign/traffic-replays").status_code == 404
    viewer = _client(role=UserRole.VIEWER)
    assert viewer.get(f"/agent/sessions/{SID}/traffic-replays").status_code == 200
    assert client.delete(f"/agent/sessions/{SID}/traffic-replays/{ids[-1]}").status_code == 204
    assert client.delete(f"/agent/sessions/{SID}/traffic-replays/{ids[-1]}").status_code == 404
    assert len(client.get(f"/agent/sessions/{SID}/traffic-replays").json()["items"]) == 2


def test_diff_two_exchanges(env, transport):  # noqa: F811
    client = _client()
    replayed = _replay(client, env, headers={"Accept": "text/plain"})
    diff = client.get(f"/agent/sessions/{SID}/traffic-diff",
                      params={"a": env.ids["me"], "b": replayed["evidence_id"]})
    assert diff.status_code == 200, diff.text
    body = diff.json()
    assert body["a"]["status"] == 200 and body["b"]["status"] == 200 and body["status_equal"]
    assert body["request_line_equal"] is True
    accept = next(h for h in body["request_headers"] if h["name"].lower() == "accept")
    assert accept["change"] == "changed"
    assert body["response_body"]["equal"] is False
    lines = body["response_body"]["lines"]
    assert any(line.startswith("+replayed ok") for line in lines)
    assert any("zebrafish" in line and line.startswith("-") for line in lines)
    assert "supersecret" not in diff.text  # redacted views only
    same = client.get(f"/agent/sessions/{SID}/traffic-diff", params={"a": env.ids["me"], "b": env.ids["me"]})
    assert same.status_code == 422
    assert client.get(f"/agent/sessions/{SID}/traffic-diff",
                      params={"a": env.ids["me"], "b": "f" * 32}).status_code == 404
    assert client.get("/agent/sessions/foreign/traffic-diff",
                      params={"a": env.ids["me"], "b": replayed["evidence_id"]}).status_code == 404


def test_history_failure_never_fails_the_replay(env, transport, monkeypatch):  # noqa: F811
    from app.services.agent import replay_history

    def boom(*a, **k):
        raise RuntimeError("db down")

    monkeypatch.setattr(replay_history, "record", boom)
    client = _client()
    resp = client.post(f"/agent/sessions/{SID}/traffic/{env.ids['me']}/replay",
                       json={"url": "https://app.example.com/api/me"})
    assert resp.status_code == 201 and resp.json()["history_entry"] is None


@pytest.mark.parametrize("a,b,normalized", [('{"b": 1, "a": 2}', '{"a": 2,  "b": 1}', True),
                                             ("plain", "plain ", False)])
def test_body_diff_normalizes_json(a, b, normalized):
    from app.services.agent.replay_history import _body_diff

    out = _body_diff(a, b, "a", "b")
    assert out["equal"] is False and out["equal_normalized"] is normalized
    assert bool(out["lines"]) is (not normalized)
