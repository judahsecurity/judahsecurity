"""David (the Rust agent service) behind the /agent page: start, callback, stop, steer."""

import asyncio
import json
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI, WebSocketDisconnect
from fastapi.testclient import TestClient

from app.api.routes import agent as agent_routes
from app.api.routes import david as david_routes
from app.services import david_bridge
from app.services.agent.run_control import clear_stop, unregister_run


@pytest.fixture(autouse=True)
def david_configured(monkeypatch):
    monkeypatch.setattr(david_bridge.settings, "DAVID_SERVICE_URL", "http://david:8790")
    monkeypatch.setattr(david_bridge.settings, "DAVID_SERVICE_TOKEN", "svc-token-0123456789-abcdef")
    david_bridge._runs.clear()
    yield
    david_bridge._runs.clear()


def test_target_host_accepts_hosts_and_urls():
    assert david_bridge.target_host("App.Example.com") == "app.example.com"
    assert david_bridge.target_host("https://app.example.com:8443/login?x=1") == "app.example.com"
    assert david_bridge.target_host("http://[2001:db8::1]/") == "2001:db8::1"
    assert david_bridge.target_host("") == ""
    assert david_bridge.target_host("http://") == ""


@pytest.mark.asyncio
async def test_start_sends_scope_token_and_authorization():
    seen = {}

    def handler(request: httpx.Request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(202, json={"run_id": "s1", "status": "started"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        run = await david_bridge.start(
            session_id="s1", organization_id=3, user_id=7,
            authorized_by="Judah user 7, organization 3",
            target="https://App.Example.com/login", goal="Find auth bugs",
            scope=["api.example.com", "https://cdn.example.com/x", ""], writes="deny",
            client=client,
        )
    assert seen["url"] == "http://david:8790/v1/runs"
    assert seen["auth"] == "Bearer svc-token-0123456789-abcdef"
    body = seen["body"]
    assert body["run_id"] == "s1"
    assert body["target"] == "app.example.com"
    assert body["scope"] == ["api.example.com", "app.example.com", "cdn.example.com"]
    assert body["writes"] == "deny"
    assert body["authorized_by"] == "Judah user 7, organization 3"
    assert body["callback_token"] == run.token and len(run.token) >= 32
    assert david_bridge.is_active("s1")


@pytest.mark.asyncio
async def test_start_reports_service_refusals_and_forgets_the_run():
    def handler(_request):
        return httpx.Response(400, json={"error": "target x is not inside the scope"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(david_bridge.DavidError, match="not inside the scope"):
            await david_bridge.start(
                session_id="s2", organization_id=3, user_id=7, authorized_by="u",
                target="a.example.com", goal="g", client=client,
            )
    assert not david_bridge.is_active("s2")

    with pytest.raises(david_bridge.DavidError, match="target host"):
        await david_bridge.start(session_id="s3", organization_id=1, user_id=1,
                                 authorized_by="u", target="  ", goal="g")
    with pytest.raises(david_bridge.DavidError, match="writes"):
        await david_bridge.start(session_id="s4", organization_id=1, user_id=1,
                                 authorized_by="u", target="a.com", goal="g", writes="ask")


def test_not_enabled_without_settings(monkeypatch):
    monkeypatch.setattr(david_bridge.settings, "DAVID_SERVICE_URL", "")
    assert not david_bridge.enabled()


def _register(session_id="s1", org=3, user=7, token="t" * 40):
    run = david_bridge.DavidRun(session_id=session_id, organization_id=org, user_id=user, token=token)
    david_bridge._runs[session_id] = run
    return run


@pytest.mark.asyncio
async def test_callback_forwards_page_events_files_findings_and_finishes(monkeypatch):
    run = _register(org=42)
    sent = []
    ingested = {}

    async def send(session_id, msg):
        sent.append((session_id, msg))

    def fake_ingest(db, request, organization_id):
        ingested["org"] = organization_id
        ingested["agent_type"] = request.agent_type.value
        ingested["titles"] = [f.title for f in request.findings]

    class FakeDB:
        def close(self):
            pass

    import app.db.database as database
    import app.services.ingestion_service as ingestion_service

    monkeypatch.setattr(ingestion_service, "process_ingestion_batch", fake_ingest)
    monkeypatch.setattr(database, "SessionLocal", FakeDB)

    finding = {
        "type": "vulnerability", "source": "david", "target": "app.example.com",
        "host": "app.example.com", "title": "[CONFIRMED] SQL injection in id",
        "severity": "high", "confidence": "confirmed",
        # A finding naming another organization is still filed under the session's.
        "organization_id": 999,
    }
    events = [
        {"type": "thinking", "phase": "planning", "thought": "Planner round 1"},
        {"type": "tool_start", "tool_name": "http_request", "tool_args": "{}"},
        {"type": "findings", "findings": [finding, {"not": "a finding"}]},
        {"type": "unknown_kind"},
        {"type": "done", "answer": "One confirmed SQL injection.", "task_complete": True, "cost_usd": 1.5},
    ]
    accepted = await david_bridge.handle_events("s1", run.token, events, send)
    assert accepted == 4
    assert [m["type"] for _, m in sent] == ["thinking", "tool_start"]
    assert ingested == {"org": 42, "agent_type": "david", "titles": ["[CONFIRMED] SQL injection in id"]}
    assert run.findings_ingested == 1
    done = await david_bridge.wait("s1", timeout_s=1)
    assert done["answer"] == "One confirmed SQL injection."
    assert not david_bridge.is_active("s1")

    payload = david_bridge.response_payload(done)
    assert payload["type"] == "response"
    assert payload["task_complete"] is True
    assert payload["cost_usd"] == 1.5


@pytest.mark.asyncio
async def test_callback_rejects_wrong_token_and_unknown_session():
    _register()
    with pytest.raises(david_bridge.CallbackRejected):
        await david_bridge.handle_events("s1", "wrong", [], None)
    with pytest.raises(david_bridge.CallbackRejected):
        await david_bridge.handle_events("s1", "", [], None)
    with pytest.raises(david_bridge.CallbackRejected):
        await david_bridge.handle_events("nope", "t" * 40, [], None)


def test_callback_route_returns_404_for_bad_token_and_forwards_good_ones(monkeypatch):
    run = _register(session_id="route-1")
    sent = []

    async def send(session_id, msg):
        sent.append((session_id, msg))

    monkeypatch.setattr(agent_routes.ws_manager, "send_message", send)
    app = FastAPI()
    app.include_router(david_routes.router, prefix="/api/v1")
    client = TestClient(app)
    url = "/api/v1/agent/david/callback/route-1"
    body = {"events": [{"type": "thinking", "thought": "hi"}]}
    assert client.post(url, json=body).status_code == 404
    assert client.post(url, json=body, headers={"X-David-Run-Token": "wrong"}).status_code == 404
    assert client.post("/api/v1/agent/david/callback/other", json=body,
                       headers={"X-David-Run-Token": run.token}).status_code == 404
    r = client.post(url, json=body, headers={"X-David-Run-Token": run.token})
    assert r.status_code == 200 and r.json() == {"accepted": 1}
    assert sent == [("route-1", {"type": "thinking", "thought": "hi"})]


@pytest.mark.asyncio
async def test_websocket_query_runs_david_and_saves_the_answer(monkeypatch):
    session_id = str(uuid4())
    started = asyncio.Event()
    calls = {}
    saved = []
    messages = []

    class FakeSocket:
        def __init__(self, script):
            self.script = list(script)

        async def accept(self):
            pass

        async def send_json(self, message):
            messages.append(message)

        async def receive_json(self):
            if self.script:
                item = self.script.pop(0)
                if callable(item):
                    return await item()
                return item
            await asyncio.sleep(3600)

    class FakeSession:
        def query(self, _model):
            return self

        def filter_by(self, **_kwargs):
            return self

        def first(self):
            return None

        def close(self):
            pass

    async def fake_start(**kwargs):
        calls["start"] = kwargs
        run = _register(session_id=kwargs["session_id"], org=kwargs["organization_id"])
        started.set()
        return run

    async def fake_steer(sid, message):
        calls["steer"] = (sid, message)
        return True

    async def fake_stop(sid):
        calls.setdefault("stop", []).append(sid)
        return True

    async def send(sid, msg):
        messages.append(msg)

    monkeypatch.setattr(david_bridge, "start", fake_start)
    monkeypatch.setattr(david_bridge, "steer", fake_steer)
    monkeypatch.setattr(david_bridge, "stop", fake_stop)
    monkeypatch.setattr(agent_routes.ws_manager, "send_message", send)
    monkeypatch.setattr(agent_routes, "SessionLocal", FakeSession)
    monkeypatch.setattr(
        agent_routes, "_authenticate_ws_token",
        lambda _token: (SimpleNamespace(id=7, email="analyst@example.com"), 3),
    )
    monkeypatch.setattr(agent_routes, "_check_pilot_session", lambda *_args: None)
    monkeypatch.setattr(agent_routes, "_save_conversation", lambda *args, **kwargs: saved.append((args, kwargs)))

    async def steer_once_started():
        await started.wait()
        return {"type": "steer", "message": "Look at /admin"}

    async def finish_then_disconnect():
        run = david_bridge._runs[session_id]
        await david_bridge.handle_events(session_id, run.token, [
            {"type": "done", "answer": "Done: nothing exploitable.", "task_complete": True},
        ], send)
        for _ in range(100):
            if any(m.get("type") == "response" for m in messages):
                break
            await asyncio.sleep(0.01)
        raise WebSocketDisconnect()

    socket = FakeSocket([
        {"type": "init", "token": "t"},
        {"type": "query", "question": "Find auth bugs", "mode": "david",
         "target": "https://app.example.com/", "scope": ["api.example.com"], "writes": "allow",
         "identities": [{"name": "Alice", "headers": {"Authorization": "Bearer secret-alice-123"},
                         "markers": ["alice@example.com"]}]},
        steer_once_started,
        finish_then_disconnect,
    ])
    try:
        await agent_routes.agent_websocket(socket, session_id)
        start = calls["start"]
        assert start["organization_id"] == 3 and start["user_id"] == 7
        assert start["target"] == "https://app.example.com/"
        assert start["scope"] == ["api.example.com"]
        assert start["writes"] == "allow"
        assert start["goal"] == "Find auth bugs"
        assert start["identities"] == [{
            "name": "alice", "headers": {"Authorization": "Bearer secret-alice-123"},
            "cookies": {}, "notes": "", "markers": ["alice@example.com"],
        }]
        assert "secret-alice-123" not in repr(saved), "session secrets are never saved"
        assert "analyst@example.com" in start["authorized_by"] and "organization id 3" in start["authorized_by"]
        assert calls["steer"] == (session_id, "Look at /admin")
        assert any(m.get("type") == "steer_queued" and m.get("queued") for m in messages)
        response = next(m for m in messages if m.get("type") == "response")
        assert response["answer"] == "Done: nothing exploitable."
        roles = [args[4] for args, _ in saved]
        assert roles == ["user", "agent"]
        assert all(kwargs.get("mode") == "david" for _, kwargs in saved)
    finally:
        unregister_run(session_id)
        clear_stop(session_id)


@pytest.mark.asyncio
async def test_websocket_refuses_david_without_target_or_config(monkeypatch):
    messages = []

    class FakeSocket:
        def __init__(self, script):
            self.script = list(script)

        async def accept(self):
            pass

        async def send_json(self, message):
            messages.append(message)

        async def receive_json(self):
            if self.script:
                return self.script.pop(0)
            raise WebSocketDisconnect()

    class FakeSession:
        def query(self, _model):
            return self

        def filter_by(self, **_kwargs):
            return self

        def first(self):
            return None

        def close(self):
            pass

    monkeypatch.setattr(agent_routes, "SessionLocal", FakeSession)
    monkeypatch.setattr(agent_routes, "_authenticate_ws_token", lambda _t: (SimpleNamespace(id=1), 1))
    query = {"type": "query", "question": "go", "mode": "david"}
    await agent_routes.agent_websocket(FakeSocket([{"type": "init", "token": "t"}, query]), str(uuid4()))
    assert any(m.get("message") == "David needs a target host" for m in messages)

    messages.clear()
    monkeypatch.setattr(david_bridge.settings, "DAVID_SERVICE_URL", "")
    await agent_routes.agent_websocket(
        FakeSocket([{"type": "init", "token": "t"}, {**query, "target": "a.com"}]), str(uuid4())
    )
    assert any(m.get("message") == "David is not configured on this server" for m in messages)


def test_identities_are_validated():
    ok = david_bridge.clean_identities([
        {"name": "Bob", "cookies": {"sid": "bob-session"}, "notes": "normal user", "markers": ["bob@x.com", " "]},
    ])
    assert ok == [{"name": "bob", "headers": {}, "cookies": {"sid": "bob-session"},
                   "notes": "normal user", "markers": ["bob@x.com"]}]
    assert david_bridge.clean_identities(None) == []
    for bad in (
        "alice",
        [{"name": "anonymous", "headers": {"A": "b"}}],
        [{"name": "a"}],
        [{"name": "a", "headers": {"Authorization": "env:HOME"}}],
        [{"name": "a", "headers": {"Authorization": 5}}],
        [{"name": f"u{i}", "headers": {"A": "b"}} for i in range(11)],
    ):
        with pytest.raises(david_bridge.DavidError):
            david_bridge.clean_identities(bad)


@pytest.mark.asyncio
async def test_start_passes_identities_to_david():
    seen = {}

    def handler(request: httpx.Request):
        seen["body"] = json.loads(request.content)
        return httpx.Response(202, json={"run_id": "s9", "status": "started"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        await david_bridge.start(
            session_id="s9", organization_id=1, user_id=1, authorized_by="u",
            target="a.example.com", goal="g", client=client,
            identities=[{"name": "alice", "headers": {"Authorization": "Bearer t-123456"}}],
        )
    assert seen["body"]["identities"][0]["name"] == "alice"

    with pytest.raises(david_bridge.DavidError, match="env:"):
        await david_bridge.start(
            session_id="s10", organization_id=1, user_id=1, authorized_by="u",
            target="a.example.com", goal="g",
            identities=[{"name": "alice", "headers": {"Authorization": "env:SECRET"}}],
        )
    assert not david_bridge.is_active("s10")


# ---------- resuming ----------


@pytest.fixture
def david_service(monkeypatch):
    """A stand-in David service: ``status`` is what GET answers, ``resume`` the
    status code of a resume. Records the resume requests."""
    svc = SimpleNamespace(status={}, resume=202, resumes=[])

    def handler(request: httpx.Request):
        assert request.headers["authorization"] == "Bearer svc-token-0123456789-abcdef"
        if request.method == "GET":
            if svc.status is None:
                raise httpx.ConnectError("down")
            return httpx.Response(200 if svc.status else 404, json=svc.status)
        assert request.url.path.endswith("/resume")
        svc.resumes.append(json.loads(request.content))
        return httpx.Response(svc.resume, json={"error": "the run is still in progress"})

    real = httpx.AsyncClient
    monkeypatch.setattr(
        david_bridge.httpx, "AsyncClient",
        lambda **kw: _AsyncClient(transport=httpx.MockTransport(handler), **kw),
    )
    monkeypatch.setattr(david_bridge, "STATUS_POLL_S", 0.02)
    return svc


async def _nothing(_sid, _msg):
    pass


@pytest.mark.asyncio
async def test_wait_resumes_a_run_that_davids_restart_cut_off(david_service):
    run = _register(session_id="r1")
    run.identities = [{"name": "alice", "headers": {"Authorization": "Bearer t-123456"}}]
    assert "t-123456" not in repr(run)
    david_service.status = None  # restarting: not reachable yet
    waiting = asyncio.create_task(david_bridge.wait("r1", timeout_s=10))
    await asyncio.sleep(0.1)
    assert not waiting.done() and not david_service.resumes

    david_service.status = {"status": "interrupted", "resumable": True, "done": None}
    while not david_service.resumes:
        await asyncio.sleep(0.005)
    david_service.status = {"status": "running"}
    assert david_service.resumes[0]["callback_token"] == run.token
    assert david_service.resumes[0]["identities"] == run.identities
    await david_bridge.handle_events("r1", run.token, [{"type": "done", "answer": "A"}], _nothing)
    assert (await waiting)["answer"] == "A"
    assert not david_bridge.is_active("r1")


@pytest.mark.asyncio
async def test_wait_gives_up_on_a_run_that_keeps_being_cut_off(david_service):
    _register(session_id="r2")
    david_service.status = {"status": "interrupted", "resumable": True}
    with pytest.raises(david_bridge.DavidError, match="resume it from the page"):
        await david_bridge.wait("r2", timeout_s=10)
    assert len(david_service.resumes) == david_bridge.MAX_AUTO_RESUMES


@pytest.mark.asyncio
async def test_wait_takes_the_saved_answer_when_the_event_was_lost(david_service):
    _register(session_id="r3")
    david_service.status = {"status": "finished", "done": {"answer": "Saved", "task_complete": True}}
    assert (await david_bridge.wait("r3", timeout_s=10))["answer"] == "Saved"
    assert not david_service.resumes


@pytest.mark.asyncio
async def test_wait_does_not_hang_on_a_run_that_ended_without_an_answer(david_service):
    _register(session_id="r5")
    david_service.status = {"status": "stopped", "resumable": True, "done": None}
    with pytest.raises(david_bridge.DavidError, match="without an answer"):
        await david_bridge.wait("r5", timeout_s=10)
    assert not david_service.resumes


@pytest.mark.asyncio
async def test_a_refused_resume_leaves_the_earlier_run_in_place(david_service):
    earlier = _register(session_id="r4")
    david_service.resume = 409
    with pytest.raises(david_bridge.DavidError, match="still in progress"):
        await david_bridge.resume(session_id="r4", organization_id=3, user_id=7, resumed_by="u")
    assert david_bridge._runs["r4"] is earlier

    david_service.resume = 202
    run = await david_bridge.resume(session_id="r4", organization_id=3, user_id=7, resumed_by="u")
    assert run.token != earlier.token
    assert david_bridge._runs["r4"] is run


@pytest.mark.parametrize("conv, allowed", [
    ({"user_id": 7, "organization_id": 3, "mode": "david"}, True),
    ({"user_id": 7, "organization_id": 3, "mode": "agent"}, False),
    (None, False),
])
@pytest.mark.asyncio
async def test_websocket_resume(monkeypatch, david_service, conv, allowed):
    session_id = str(uuid4())
    messages, saved = [], []
    david_service.status = {"status": "interrupted", "resumable": True, "identities": ["alice"]}
    alice = {"name": "alice", "headers": {"Authorization": "Bearer t-123456"}}

    class FakeSocket:
        def __init__(self):
            self.script = [{"type": "init", "token": "t"}, {"type": "david_resume", "identities": [alice]}]

        async def accept(self):
            pass

        async def send_json(self, message):
            messages.append(message)

        async def receive_json(self):
            if self.script:
                return self.script.pop(0)
            if allowed:
                while not david_service.resumes:
                    await asyncio.sleep(0.005)
                david_service.status = {}
                token = david_service.resumes[0]["callback_token"]
                await david_bridge.handle_events(
                    session_id, token,
                    [{"type": "done", "answer": "Resumed answer", "task_complete": True}], send,
                )
                while not any(m.get("type") == "response" for m in messages):
                    await asyncio.sleep(0.005)
            raise WebSocketDisconnect()

    class FakeSession:
        def query(self, _model):
            return self

        def filter_by(self, **_kwargs):
            return self

        def first(self):
            return SimpleNamespace(**conv) if conv else None

        def close(self):
            pass

    async def send(_sid, msg):
        messages.append(msg)

    monkeypatch.setattr(agent_routes.ws_manager, "send_message", send)
    monkeypatch.setattr(agent_routes, "SessionLocal", FakeSession)
    monkeypatch.setattr(
        agent_routes, "_authenticate_ws_token",
        lambda _token: (SimpleNamespace(id=7, email="analyst@example.com"), 3),
    )
    monkeypatch.setattr(agent_routes, "_save_conversation", lambda *a, **k: saved.append((a, k)))
    try:
        await asyncio.wait_for(agent_routes.agent_websocket(FakeSocket(), session_id), timeout=10)
        offered = any(m.get("type") == "david_resumable" for m in messages)
        if allowed:
            assert offered, "the page is told on connect"
            assert next(m for m in messages if m.get("type") == "david_resumable")["accounts"] == ["alice"]
            assert david_service.resumes[0]["identities"][0]["headers"] == alice["headers"]
            assert "t-123456" not in json.dumps([messages, [a[5] for a, _ in saved]])
            assert "analyst@example.com" in david_service.resumes[0]["resumed_by"]
            assert [a[5] for a, _ in saved] == ["Resumed answer"]
        else:
            assert not offered and not david_service.resumes and not saved
            assert any("no David run to resume" in m.get("message", "") for m in messages)
    finally:
        unregister_run(session_id)
        clear_stop(session_id)


_AsyncClient = httpx.AsyncClient


class _Service:
    """Stands in for David's service: records requests, answers by path."""

    def __init__(self, monkeypatch, answers):
        self.seen = []

        async def handler(request: httpx.Request):
            body = await request.aread()
            self.seen.append((request.method, request.url.path, body))
            code, reply = answers.get((request.method, request.url.path), (404, {"error": "no"}))
            return httpx.Response(code, json=reply)

        monkeypatch.setattr(david_bridge.httpx, "AsyncClient",
                            lambda **kw: _AsyncClient(transport=httpx.MockTransport(handler)))


@pytest.mark.asyncio
async def test_files_of_the_conversation_go_to_david_before_the_run(monkeypatch, tmp_path):
    import io

    from app.services.agent import session_artifacts

    monkeypatch.setenv("AGENT_ARTIFACT_DIR", str(tmp_path))
    save = session_artifacts.save
    save(3, "s1", io.BytesIO(b"PK\x03\x04source"), filename="shop src.zip", kind="source")
    save(3, "s1", io.BytesIO(b"\x7fELFx"), filename="agent", kind="binary")
    save(3, "s1", io.BytesIO(b"{}"), filename="a.har", kind="har")
    save(4, "s1", io.BytesIO(b"other"), filename="other-org.zip", kind="source")
    service = _Service(monkeypatch, {
        ("DELETE", "/v1/material/s1"): (200, {}),
        ("PUT", "/v1/material/s1/shop_src.zip"): (201, {}),
        ("PUT", "/v1/material/s1/agent"): (201, {}),
        ("POST", "/v1/runs"): (202, {}),
    })
    await david_bridge.start(session_id="s1", organization_id=3, user_id=7, authorized_by="u",
                             target="app.example.com", goal="g")
    assert [(m, p) for m, p, _ in service.seen] == [
        ("DELETE", "/v1/material/s1"), ("PUT", "/v1/material/s1/shop_src.zip"),
        ("PUT", "/v1/material/s1/agent"), ("POST", "/v1/runs")]
    assert service.seen[1][2] == b"PK\x03\x04source"
    assert json.loads(service.seen[-1][2])["material"] is True


@pytest.mark.asyncio
async def test_a_file_david_refuses_stops_the_start(monkeypatch, tmp_path):
    import io

    from app.services.agent import session_artifacts

    monkeypatch.setenv("AGENT_ARTIFACT_DIR", str(tmp_path))
    session_artifacts.save(3, "s1", io.BytesIO(b"x"), filename="a.zip", kind="source")
    _Service(monkeypatch, {})
    with pytest.raises(david_bridge.DavidError, match="does not take files"):
        await david_bridge.start(session_id="s1", organization_id=3, user_id=7, authorized_by="u",
                                 target="app.example.com", goal="g")
    assert not david_bridge.is_active("s1")


@pytest.mark.asyncio
async def test_only_the_owner_drives_the_live_browser(monkeypatch):
    path = "/v1/runs/s1/browser"
    service = _Service(monkeypatch, {("POST", path): (200, {"image": "eA=="})})
    david_bridge._runs["s1"] = david_bridge.DavidRun("s1", organization_id=3, user_id=7, token="t")
    command = {"action": "input", "events": [{"type": "text", "text": "pw"}]}
    assert (await david_bridge.browser("s1", 7, 3, command))["image"] == "eA=="
    assert json.loads(service.seen[0][2]) == command
    for user, org, session in ((8, 3, "s1"), (7, 4, "s1"), (7, 3, "s2")):
        with pytest.raises(david_bridge.DavidError, match="No David run of yours"):
            await david_bridge.browser(session, user, org, command)
    assert len(service.seen) == 1
    _Service(monkeypatch, {("POST", path): (409, {"error": "no browser is open"})})
    with pytest.raises(david_bridge.DavidError, match="no browser is open"):
        await david_bridge.browser("s1", 7, 3, command)


@pytest.mark.asyncio
async def test_a_request_to_sign_in_reaches_the_page():
    david_bridge._runs["s1"] = david_bridge.DavidRun("s1", organization_id=3, user_id=7, token="t")
    got = []

    async def send(sid, msg):
        got.append(msg)

    event = {"type": "browser_needed", "ask": {"url": "https://a", "reason": "2FA"}}
    assert await david_bridge.handle_events("s1", "t", [event], send) == 1
    assert got == [event]


def test_david_files_and_browser_belong_to_the_conversations_owner(monkeypatch, tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.api.deps import get_current_user
    from app.db.database import get_db
    from app.models.agent_conversation import AgentConversation

    monkeypatch.setenv("AGENT_ARTIFACT_DIR", str(tmp_path))
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    AgentConversation.__table__.create(engine)
    make = sessionmaker(bind=engine)

    def db():
        with make() as session:
            yield session

    user = SimpleNamespace(id=7, organization_id=3)
    monkeypatch.setattr(agent_routes, "_resolve_agent_organization_id", lambda u, _db: u.organization_id)
    app = FastAPI()
    app.include_router(david_routes.router)
    app.dependency_overrides[get_db] = db
    app.dependency_overrides[get_current_user] = lambda: user
    client = TestClient(app)
    sid = str(uuid4())
    url = f"/agent/david/{sid}"
    assert client.post(f"{url}/browser", json={"action": "close"}).status_code == 404
    kinds = [client.post(f"{url}/files", files={"file": (n, b)}).json()["kind"] for n, b in (
        ("shop.zip", b"PK\x03\x04"), ("App.apk", b"PK\x03\x04"), ("tool", b"\x7fELF"))]
    assert kinds == ["source", "apk", "binary"]
    assert [n for n, _ in david_bridge.material(3, sid)] == ["shop.zip", "App.apk", "tool"]
    assert client.post(f"{url}/browser", json={"action": "close"}).status_code == 409
    assert client.post(f"{url}/browser", json={"action": "run"}).status_code == 422
    user.id = 8
    assert client.post(f"{url}/files", files={"file": ("x", b"y")}).status_code == 404
    assert client.post(f"{url}/browser", json={"action": "close"}).status_code == 404
