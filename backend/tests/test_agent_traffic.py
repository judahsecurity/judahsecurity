"""Analyst traffic workbench: tenant scoping, filters, HAR, tail, replay refusals."""

from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.user import User, UserRole  # noqa: F401 - FK metadata
from app.models.agent_conversation import AgentConversation
from app.services.agent import operator_capture as oc
from app.services.agent import traffic_workbench as tw
from app.services.agent.assessment_scope import register_scope
from app.services.agent.assessment_sessions import identity_registry
from app.services.agent.evidence_store import evidence_store
from app.services.agent.tools import ASMToolsManager
from app.services.agent.traffic_index import TrafficIndex

ORG, SID = 12, "s1"


def _exchange(method, url, status, body="", req_headers=None, req_body="", elapsed=0.05):
    return {
        "request": {"method": method, "url": url, "headers": req_headers or {"Accept": "*/*"},
                    "body": req_body, "body_len": len(req_body)},
        "response": {"status": status, "url": url,
                     "headers": {"Content-Type": "application/json"},
                     "body": body, "body_preview": body[:4000], "length": len(body),
                     "elapsed_s": elapsed},
    }


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    tw._disk_cache.clear()
    manager = ASMToolsManager.__new__(ASMToolsManager)
    manager._engagement_brain = None
    with tw.session_context(ORG, SID):
        register_scope(manager, "https://app.example.com")
        store = evidence_store(manager)
        ids = {
            "me": store.record("http_exchange", _exchange(
                "GET", "https://app.example.com/api/me", 200, '{"id": 7, "canary": "zebrafish"}',
                req_headers={"Cookie": "sid=supersecret", "Accept": "application/json"}),
                target="https://app.example.com/api/me", identity="user_a"),
            "orders": store.record("http_exchange", _exchange(
                "POST", "https://app.example.com/api/orders", 201, '{"order": 1}',
                req_body='{"item": 2}'), target="https://app.example.com/api/orders"),
            "missing": store.record("http_exchange", _exchange(
                "GET", "https://cdn.example.com/static/app.js", 404, "nope"),
                target="https://cdn.example.com/static/app.js"),
            "big": store.record("http_exchange", _exchange(
                "GET", "https://app.example.com/api/export", 200, "x" * 5000),
                target="https://app.example.com/api/export"),
        }
    monkeypatch.setattr(tw, "_live_manager", lambda: manager)
    audits = []
    from app.services import platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    return SimpleNamespace(manager=manager, ids=ids, audits=audits, tmp_path=tmp_path)


def _client(role=UserRole.ANALYST):
    from app.api.deps import get_current_active_user, get_current_user
    from app.api.routes import agent_traffic
    from app.db.database import get_db

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    AgentConversation.__table__.create(engine)
    _create_run_owner_tables(engine)  # sec2: session owner lookup
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(AgentConversation(session_id=SID, user_id=7, organization_id=ORG,
                                 messages=[], mode="agent"))
        db.add(AgentConversation(session_id="foreign", user_id=9, organization_id=99,
                                 messages=[], mode="agent"))
        db.commit()
    app = FastAPI()
    app.include_router(agent_traffic.router)

    def test_db():
        with factory() as db:
            yield db

    user = SimpleNamespace(id=7, organization_id=ORG, role=role, is_superuser=False,
                           email="analyst@example.com")
    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_current_active_user] = lambda: user
    return TestClient(app)


@pytest.fixture
def client(env):
    return _client()


# --- index -----------------------------------------------------------------

def test_index_browse_filters_and_cursor():
    index = TrafficIndex(None)
    for n, (method, path, status) in enumerate([("GET", "/a/users", 200), ("POST", "/a/users", 403),
                                                 ("GET", "/b/items", 500)]):
        index.add({"id": f"{n:032x}", "created_at": 100 + n, "identity": "u" if n else "",
                   "payload": {"request": {"method": method, "url": f"https://h{n % 2}.test{path}"},
                               "response": {"status": status, "body": "hello world"}}})
    assert index.browse(status="4xx")["total"] == 1
    assert index.browse(path_contains="users")["total"] == 2
    assert index.browse(path_contains="%")["total"] == 0
    assert index.browse(since=101, until=101)["items"][0]["method"] == "POST"
    assert index.browse(identity="u")["total"] == 2
    assert index.browse(host="h0.test")["total"] == 2
    first = index.browse(limit=1, oldest_first=True)["items"][0]
    assert [r["path"] for r in index.browse(after_rowid=first["cursor"], oldest_first=True)["items"]] \
        == ["/a/users", "/b/items"]
    assert index.latest_cursor() == 3
    assert index.hosts()[0] == {"host": "h0.test", "count": 2, "last_seen": 102}


# --- scoping ---------------------------------------------------------------

def test_other_org_session_is_404(client, env):
    eid = env.ids["me"]
    assert client.get("/agent/sessions/foreign/traffic").status_code == 404
    assert client.get("/agent/sessions/foreign/traffic/hosts").status_code == 404
    assert client.get(f"/agent/sessions/foreign/traffic/{eid}").status_code == 404
    assert client.get("/agent/sessions/foreign/traffic/har").status_code == 404
    assert client.get("/agent/sessions/foreign/traffic/stream").status_code == 404
    assert client.post(f"/agent/sessions/foreign/traffic/{eid}/replay",
                       json={"url": "https://app.example.com/api/me"}).status_code == 404
    # A session id with no conversation row is not browsable either.
    assert client.get("/agent/sessions/nope/traffic").status_code == 404


def test_same_session_id_in_other_org_does_not_see_records(env):
    # The store is namespaced by (org, session): org 13 asking for "s1" sees nothing.
    assert tw.list_exchanges(tw.session_store(13, SID))["total"] == 0
    assert tw.list_exchanges(tw.session_store(ORG, SID))["total"] == 4


# --- list / detail / hosts ---------------------------------------------------

def test_list_filters(client, env):
    def ids(**params):
        resp = client.get(f"/agent/sessions/{SID}/traffic", params=params)
        assert resp.status_code == 200, resp.text
        return {item["evidence_id"] for item in resp.json()["items"]}

    assert len(ids()) == 4
    assert ids(host="cdn.example.com") == {env.ids["missing"]}
    assert ids(method="post") == {env.ids["orders"]}
    assert ids(status="4xx") == {env.ids["missing"]}
    assert ids(status="201") == {env.ids["orders"]}
    assert ids(path="/api/") == {env.ids["me"], env.ids["orders"], env.ids["big"]}
    assert ids(q="zebrafish") == {env.ids["me"]}
    assert ids(identity="user_a") == {env.ids["me"]}
    assert ids(since=0, until=1) == set()
    page = client.get(f"/agent/sessions/{SID}/traffic", params={"limit": 2, "offset": 2}).json()
    assert page["total"] == 4 and len(page["items"]) == 2 and page["cursor"] >= 4
    assert client.get(f"/agent/sessions/{SID}/traffic", params={"status": "abc"}).status_code == 422


def test_detail_is_redacted_capped_and_flags_truncation(client, env):
    resp = client.get(f"/agent/sessions/{SID}/traffic/{env.ids['me']}")
    assert resp.status_code == 200, resp.text
    detail = resp.json()
    assert detail["request"]["headers"]["Cookie"] != "sid=supersecret"
    assert "supersecret" not in json.dumps(detail)
    assert detail["identity"] == "user_a" and detail["timing"]["elapsed_s"] == 0.05
    assert detail["bound_to_finding"] is False and detail["response"]["truncated"] is False

    big = client.get(f"/agent/sessions/{SID}/traffic/{env.ids['big']}",
                     params={"max_body": 1024}).json()
    assert len(big["response"]["body"]) == 1024 and big["response"]["truncated"] is True
    assert big["response"]["length"] == 5000

    assert client.get(f"/agent/sessions/{SID}/traffic/{'0' * 32}").status_code == 404
    assert client.get(f"/agent/sessions/{SID}/traffic/not-an-id").status_code == 404


def test_hosts(client, env):
    body = client.get(f"/agent/sessions/{SID}/traffic/hosts").json()
    assert body["hosts"][0] == {"host": "app.example.com", "count": 3,
                                "last_seen": body["hosts"][0]["last_seen"]}
    assert body["total"] == 4 and "user_a" in body["identities"]


def test_disk_fallback_without_live_runtime(client, env, monkeypatch):
    monkeypatch.setattr(tw, "_live_manager", lambda: None)
    tw._disk_cache.clear()
    page = client.get(f"/agent/sessions/{SID}/traffic", params={"q": "zebrafish"}).json()
    assert [i["evidence_id"] for i in page["items"]] == [env.ids["me"]]
    detail = client.get(f"/agent/sessions/{SID}/traffic/{env.ids['orders']}").json()
    assert detail["request"]["body"] == '{"item": 2}'
    # Replay needs the session's scope, which lives in the runtime.
    resp = client.post(f"/agent/sessions/{SID}/traffic/{env.ids['me']}/replay",
                       json={"url": "https://app.example.com/api/me"})
    assert resp.status_code == 409


# --- HAR ---------------------------------------------------------------------

def test_har_export_shape_and_round_trip(client, env):
    resp = client.get(f"/agent/sessions/{SID}/traffic/har", params={"host": "app.example.com"})
    assert resp.status_code == 200, resp.text
    assert "attachment" in resp.headers["content-disposition"]
    har = resp.json()
    assert har["log"]["version"] == "1.2" and har["log"]["creator"]["name"] == "Prowl"
    entries = har["log"]["entries"]
    assert len(entries) == 3
    for entry in entries:
        assert {"startedDateTime", "time", "request", "response", "cache", "timings"} <= set(entry)
        assert entry["startedDateTime"].endswith("Z")
        assert isinstance(entry["request"]["headers"], list)
        assert entry["response"]["content"]["mimeType"] == "application/json"
    by_id = {e["_prowl_evidence_id"]: e for e in entries}
    assert set(by_id) == {env.ids["me"], env.ids["orders"], env.ids["big"]}
    assert by_id[env.ids["orders"]]["request"]["postData"]["text"] == '{"item": 2}'
    assert "supersecret" not in resp.text
    assert env.audits and env.audits[-1][0] == "agent.traffic.har_export"

    # It imports through the existing HAR upload path with its provenance, and
    # redacted credentials are not registered as an identity's session.
    rows = oc.normalize_batch(oc.har_entries(har))
    assert len(rows) == 3
    assert {r["origin_evidence_id"] for r in rows} == set(by_id)
    cookies, headers = oc._session_material(rows)
    assert cookies == [] and "Authorization" not in headers


# --- live tail -----------------------------------------------------------------

def test_stream_emits_new_exchanges(client, env, monkeypatch):
    from app.api.routes import agent_traffic

    monkeypatch.setattr(agent_traffic, "STREAM_POLL_SECONDS", 0.01)
    monkeypatch.setattr(agent_traffic, "STREAM_MAX_SECONDS", 0.2)
    resp = client.get(f"/agent/sessions/{SID}/traffic/stream", params={"cursor": 2})
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/event-stream")
    events = [block for block in resp.text.split("\n\n") if "event: exchanges" in block]
    assert events
    data = json.loads(events[0].split("data: ", 1)[1])
    assert [i["evidence_id"] for i in data["items"]] == [env.ids["missing"], env.ids["big"]]

    # Default start is "now": nothing old is replayed.
    resp = client.get(f"/agent/sessions/{SID}/traffic/stream")
    assert "event: exchanges" not in resp.text and "event: ready" in resp.text


# --- replay --------------------------------------------------------------------

@pytest.fixture
def transport(monkeypatch):
    sent = []

    def handler(request: httpx.Request):
        sent.append(request)
        return httpx.Response(200, headers={"Content-Type": "text/plain"}, text="replayed ok")

    from app.services.agent import assessment_proxy

    monkeypatch.setattr(assessment_proxy, "assessment_httpx_options",
                        lambda governed=True: {"transport": httpx.MockTransport(handler)})
    from app.services import roe_service

    monkeypatch.setattr(roe_service, "check_target", lambda db, org, target, scan_type=None: (True, None))
    return sent


def test_replay_refuses_out_of_scope(client, env, transport):
    resp = client.post(f"/agent/sessions/{SID}/traffic/{env.ids['me']}/replay",
                       json={"url": "https://evil.example.net/api/me"})
    assert resp.status_code == 403 and "Out-of-scope" in resp.json()["detail"]
    assert transport == []
    assert env.audits[-1][1]["outcome"] == "denied"


def test_replay_refuses_roe_block(client, env, transport, monkeypatch):
    from app.services import roe_service

    monkeypatch.setattr(roe_service, "check_target",
                        lambda db, org, target, scan_type=None: (False, "excluded"))
    resp = client.post(f"/agent/sessions/{SID}/traffic/{env.ids['me']}/replay",
                       json={"url": "https://app.example.com/api/me"})
    assert resp.status_code == 403 and "Rules of Engagement" in resp.json()["detail"]
    assert transport == []


def test_replay_refuses_state_change_without_flag_and_for_viewers(client, env, transport):
    url = f"/agent/sessions/{SID}/traffic/{env.ids['orders']}/replay"
    resp = client.post(url, json={"method": "POST", "url": "https://app.example.com/api/orders",
                                  "body": '{"item": 3}'})
    assert resp.status_code == 403 and "allow_state_change" in resp.json()["detail"]
    assert client.post(url, json={"method": "TRACE",
                                  "url": "https://app.example.com/"}).status_code == 422
    assert transport == []

    viewer = _client(role=UserRole.VIEWER)
    assert viewer.post(url, json={"method": "POST", "url": "https://app.example.com/api/orders",
                                  "allow_state_change": True}).status_code == 403
    assert viewer.get(f"/agent/sessions/{SID}/traffic").status_code == 200

    ok = client.post(url, json={"method": "POST", "url": "https://app.example.com/api/orders",
                                "body": '{"item": 3}', "allow_state_change": True})
    assert ok.status_code == 201, ok.text
    assert transport[-1].method == "POST" and transport[-1].content == b'{"item": 3}'


def test_replay_uses_identity_not_record_credentials_and_records_evidence(client, env, transport):
    with tw.session_context(ORG, SID):
        identity_registry(env.manager).register(
            "user_b", "https://app.example.com", cookies=[{"name": "sid", "value": "real-b"}])
    resp = client.post(f"/agent/sessions/{SID}/traffic/{env.ids['me']}/replay", json={
        "url": "https://app.example.com/api/me?x=1",
        "headers": {"Cookie": "sid=[redacted]", "Authorization": "Bearer stolen",
                    "X-Trace": "[redacted]", "Accept": "application/json"},
        "identity": "user_b",
    })
    assert resp.status_code == 201, resp.text
    result = resp.json()
    sent = transport[-1]
    assert sent.headers["cookie"] == "sid=real-b"
    assert "authorization" not in sent.headers and "x-trace" not in sent.headers
    assert sent.headers["accept"] == "application/json"
    assert set(result["dropped_headers"]) == {"Cookie", "Authorization", "X-Trace"}
    assert result["replay_of"] == env.ids["me"] and result["identity"] == "user_b"
    assert result["response"]["body"] == "replayed ok"
    assert "real-b" not in json.dumps(result)

    listed = client.get(f"/agent/sessions/{SID}/traffic", params={"source": "analyst_replay"}).json()
    assert [i["evidence_id"] for i in listed["items"]] == [result["evidence_id"]]
    action, audit = env.audits[-1]
    assert action == "agent.traffic.replay" and audit["detail"]["evidence_id"] == result["evidence_id"]

    unknown = client.post(f"/agent/sessions/{SID}/traffic/{env.ids['me']}/replay",
                          json={"url": "https://app.example.com/api/me", "identity": "ghost"})
    assert unknown.status_code == 422


def test_replay_unknown_original_is_404(client, env, transport):
    resp = client.post(f"/agent/sessions/{SID}/traffic/{'a' * 32}/replay",
                       json={"url": "https://app.example.com/api/me"})
    assert resp.status_code == 404 and transport == []


# --- retention -------------------------------------------------------------------

def test_retention_is_admin_only(env, monkeypatch):
    monkeypatch.setenv("AEGIS_EVIDENCE_RETENTION_SECONDS", "60")
    assert _client(role=UserRole.ANALYST).get("/agent/traffic/retention").status_code == 403
    body = _client(role=UserRole.ADMIN).get("/agent/traffic/retention").json()
    assert body["retention_seconds"] == 3600 and body["persisted"] is True


def _create_run_owner_tables(engine):
    from app.models.agent_autonomy_work import AgentRunSnapshot
    from app.models.agent_run_ledger import AgentRunLedger

    AgentRunLedger.__table__.create(engine)
    AgentRunSnapshot.__table__.create(engine)
