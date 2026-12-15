"""N6 E63: orchestrator chat. Role and org enforcement, audit, disabled drafts."""

import json
from datetime import datetime
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, require_viewer
from app.models.agent_custom_tool import AgentCustomTool
from app.models.agent_orchestrator_chat import AgentOrchestratorChat
from app.models.agent_run_ledger import AgentRunLedger
from app.models.agent_skill_library import AgentOrgSkill
from app.models.llm_profile import LLMProfile
from app.models.mcp_server_registry import McpServerRegistration
from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.user import User, UserRole  # noqa: F401 - FK metadata
from app.services.agent import orchestrator_chat as chat

ORG, OTHER = 7, 8


@pytest.fixture
def env(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_MAIN_AGENT", True)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (AgentOrchestratorChat, AgentCustomTool, AgentOrgSkill, McpServerRegistration,
                  AgentRunLedger, LLMProfile):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(AgentRunLedger(id="run-mine", session_id="sess-mine-1234", organization_id=ORG,
                              user_id=1, status="running", started_at=datetime.utcnow()))
        db.add(AgentRunLedger(id="run-other", session_id="sess-other-9876", organization_id=OTHER,
                              user_id=9, status="running", started_at=datetime.utcnow()))
        db.add(LLMProfile(organization_id=ORG, name="primary", provider_format="openai",
                          model="m-1", api_key_encrypted="enc-secret", base_url="https://llm.internal.test"))
        db.commit()
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    launched, stopped = [], []

    async def fake_launch(ctx, **kw):
        launched.append((ctx.organization_id, kw))
        return {"session_id": "new-sess", "status": "running"}

    async def fake_stop(ctx, session_id):
        stopped.append(session_id)
        return {"cancelled": True}

    monkeypatch.setattr(chat, "launcher", fake_launch)
    monkeypatch.setattr(chat, "stopper", fake_stop)
    paused = []

    async def fake_pause(ctx, session_id, reason=""):
        paused.append(session_id)
        return {"state": "pausing"}

    async def fake_resume(ctx, session_id):
        paused.append("resume:" + session_id)
        return {"state": "running", "resume_mode": "live"}

    monkeypatch.setattr(chat, "pauser", fake_pause)
    monkeypatch.setattr(chat, "resumer", fake_resume)
    import app.services.mcp_platform_server as mps

    monkeypatch.setattr(mps, "in_scope_host", lambda db, org, target: "app.test" if (
        org == ORG and "app.test" in target) else "")
    import app.services.mcp_registry as reg

    monkeypatch.setattr(reg, "check_url", lambda url, allow_private=True: url)
    import app.services.agent.org_skills as org_skills

    monkeypatch.setattr(org_skills, "invalidate", lambda org=None: None)
    users = {
        "viewer": SimpleNamespace(id=2, email="v@example.test", organization_id=ORG,
                                  is_superuser=False, role=UserRole.VIEWER),
        "analyst": SimpleNamespace(id=1, email="a@example.test", organization_id=ORG,
                                   is_superuser=False, role=UserRole.ANALYST),
    }
    current = {"user": users["analyst"]}
    app = FastAPI()
    from app.api.routes import agent_orchestrator_chat as routes

    app.include_router(routes.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_viewer] = lambda: current["user"]
    yield SimpleNamespace(client=TestClient(app), factory=factory, audits=audits, users=users,
                          current=current, launched=launched, stopped=stopped, paused=paused)


def call(env, tool, **args):
    return env.client.post(f"/agent/orchestrator-chat/tools/{tool}", json={"args": args})


def test_flag_off_is_404(env, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_MAIN_AGENT", False)
    assert env.client.get("/agent/orchestrator-chat/tools").status_code == 404


def test_viewer_sees_and_may_use_only_read_tools(env):
    env.current["user"] = env.users["viewer"]
    names = {t["name"] for t in env.client.get("/agent/orchestrator-chat/tools").json()["tools"]}
    assert names == {"list_runs", "run_status", "search_run_traces", "list_llm_profiles"}
    for name, args in (("start_run", {"objective": "x", "target": "app.test"}),
                       ("stop_run", {"run_id": "sess-mine-1234"}),
                       ("steer_run", {"run_id": "sess-mine-1234", "message": "go"}),
                       ("draft_skill", {"name": "x", "description": "d", "body": "b"})):
        r = call(env, name, **args)
        assert r.status_code == 403, name
        assert env.audits[-1][0] == "agent.main.tool" and env.audits[-1][1]["outcome"] == "denied"
    assert not env.launched and not env.stopped
    assert call(env, "list_runs").json()["ok"] is True


def test_runs_are_org_scoped(env):
    runs = call(env, "list_runs").json()["result"]["runs"]
    assert [r["session_id"] for r in runs] == ["sess-mine-1234"]
    out = call(env, "stop_run", run_id="sess-other-9876").json()
    assert out["ok"] is False and "not found" in out["error"]
    assert not env.stopped
    out = call(env, "pause_run", run_id="sess-mine").json()  # unique prefix
    # f4b: pause holds the run, it no longer stops it.
    assert out["ok"] and env.stopped == [] and out["result"]["state"] == "pausing"
    assert env.paused == ["sess-mine-1234"]
    out = call(env, "resume_run", run_id="sess-mine").json()
    assert out["ok"] and out["result"]["resume_mode"] == "live"
    assert call(env, "pause_run", run_id="sess-other-9876").json()["ok"] is False


def test_start_run_needs_an_in_scope_target(env):
    r = call(env, "start_run", objective="Assess login", target="https://evil.test")
    assert r.status_code == 403 and "in-scope" in r.json()["detail"]
    assert not env.launched
    out = call(env, "start_run", objective="Assess login", target="https://app.test").json()
    assert out["ok"] and out["result"]["session_id"] == "new-sess"
    assert env.launched[0][0] == ORG


def test_llm_profiles_never_expose_keys_or_urls(env):
    text = json.dumps(call(env, "list_llm_profiles").json())
    assert "primary" in text and "enc-secret" not in text and "llm.internal.test" not in text


def test_drafts_are_created_disabled(env):
    r1 = call(env, "draft_custom_tool", name="ping_api", description="Ping the API", kind="http",
              config={"method": "GET", "url": "{{target}}/ping"}).json()
    r2 = call(env, "draft_skill", name="jwt-review", description="Review JWT handling",
              body="Check alg none and kid injection.").json()
    r3 = call(env, "draft_mcp_server", name="burp", url="https://mcp.example.test/rpc").json()
    for r in (r1, r2, r3):
        assert r["ok"], r
        assert r["result"]["enabled"] is False
    with env.factory() as db:
        assert db.query(AgentCustomTool).one().enabled is False
        assert db.query(AgentOrgSkill).one().enabled is False
        server = db.query(McpServerRegistration).one()
        assert server.enabled is False and server.headers_encrypted == ""
        assert db.query(AgentCustomTool).one().created_by.startswith("orchestrator-chat:")
    # A second draft with the same name is refused, not overwritten.
    again = call(env, "draft_skill", name="jwt-review", description="d", body="b").json()
    assert again["ok"] is False and "already exists" in again["error"]


class FakeLLM:
    def __init__(self, outputs):
        self.outputs = list(outputs)
        self.seen = []

    async def ainvoke(self, messages):
        self.seen.append(messages)
        return SimpleNamespace(content=self.outputs.pop(0))


def test_chat_loop_calls_tools_as_the_user_and_saves_the_chat(env, monkeypatch):
    fake = FakeLLM([
        json.dumps({"tool": "start_run", "args": {"objective": "x", "target": "app.test"}}),
        json.dumps({"tool": "list_runs", "args": {}}),
        json.dumps({"reply": "Done."}),
    ])
    monkeypatch.setattr(chat, "_resolve_llm", lambda org: fake)
    env.current["user"] = env.users["viewer"]
    r = env.client.post("/agent/orchestrator-chat", json={"message": "start a run on app.test"})
    body = r.json()
    assert r.status_code == 200 and body["reply"] == "Done."
    tools = [m for m in body["messages"] if m["role"] == "tool"]
    assert [(t["tool"], t["ok"]) for t in tools] == [("start_run", False), ("list_runs", True)]
    assert not env.launched  # the viewer's role held inside the chat too
    chat_id = body["chat_id"]
    assert len(env.client.get(f"/agent/orchestrator-chat/{chat_id}").json()["messages"]) == 4
    # Another user cannot read it.
    env.current["user"] = env.users["analyst"]
    assert env.client.get(f"/agent/orchestrator-chat/{chat_id}").status_code == 404


def test_parse_action():
    assert chat.parse_action('```json\n{"tool": "list_runs", "args": {}}\n```')["tool"] == "list_runs"
    assert chat.parse_action("plain words")["reply"] == "plain words"
    assert chat.parse_action('{"reply": "hi"}') == {"reply": "hi"}


def test_run_status_and_trace_search_refuse_other_orgs(env):
    for tool in ("run_status", "search_run_traces"):
        out = call(env, tool, run_id="sess-other-9876").json()
        assert out["ok"] is False and "not found" in out["error"], tool
    out = call(env, "run_status", run_id="sess-mine-1234").json()
    assert out["ok"] is True and "run" in out["result"]
