"""f5 routes: agent definitions + versions, tool overrides, reporter agent, custom assistants."""

import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_current_active_user, get_db
from app.models.agent_definition import (
    AgentAssistant, AgentAssistantChat, AgentDefinition, AgentDefinitionVersion, AgentToolOverride,
)
from app.models.agent_skill_library import AgentOrgSkill
from app.models.asset import Asset, AssetType
from app.models.llm_profile import LLMProfile
from app.models.mcp_server_registry import McpServerRegistration
from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.project_settings import ProjectSettings
from app.models.user import User, UserRole  # noqa: F401 - FK metadata
from app.models.vulnerability import Severity, Vulnerability
from app.services.agent import agent_definitions as defs
from app.services.agent import custom_assistants, reporter_agent, tool_overrides

ORG, OTHER = 7, 8


class FakeLLM:
    def __init__(self, replies):
        self.replies = list(replies)
        self.seen = []

    async def ainvoke(self, messages):
        self.seen.append(messages)
        return SimpleNamespace(content=self.replies.pop(0))


@pytest.fixture
def env(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_CUSTOM_ASSISTANTS", True)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (AgentDefinition, AgentDefinitionVersion, AgentToolOverride, AgentAssistant,
                  AgentAssistantChat, AgentOrgSkill, McpServerRegistration, LLMProfile, ProjectSettings,
                  Asset, Vulnerability):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(AgentOrgSkill(organization_id=ORG, name="graphql-notes", description="d", body="GraphQL tips",
                             files={}, enabled=True, override_bundled=False, visibility=["sqli"]))
        db.add(McpServerRegistration(organization_id=ORG, name="intel", url="https://mcp.example.test",
                                     transport="http", headers_encrypted="", enabled=True,
                                     allowed_specialists=["*"], tools_cache=[]))
        db.add(LLMProfile(id=3, organization_id=ORG, name="cheap", provider_format="openai", model="m",
                          api_key_encrypted="enc"))
        db.add(LLMProfile(id=4, organization_id=OTHER, name="theirs", provider_format="openai", model="m",
                          api_key_encrypted="enc"))
        mine = Asset(id=1, name="app.test", value="app.test", asset_type=AssetType.DOMAIN, organization_id=ORG)
        theirs = Asset(id=2, name="x.test", value="x.test", asset_type=AssetType.DOMAIN, organization_id=OTHER)
        db.add_all([mine, theirs])
        db.flush()
        db.add(Vulnerability(id=12, title="SQLi in login", severity=Severity.HIGH, asset_id=1,
                             description="POST /login", metadata_={}))
        db.add(Vulnerability(id=13, title="Other org", severity=Severity.LOW, asset_id=2, metadata_={}))
        db.commit()
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", factory)
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    import app.services.agent.org_skills as org_skills

    monkeypatch.setattr(org_skills, "invalidate", lambda org=None: None)
    import app.api.routes.vulnerabilities as vuln_routes

    monkeypatch.setattr(vuln_routes, "check_org_access", lambda db, user, asset_id: (
        db.query(Asset).filter(Asset.id == asset_id, Asset.organization_id == user.organization_id).first()
        is not None))
    users = {role: SimpleNamespace(id=i, email=f"{role}@example.test", organization_id=ORG,
                                   is_superuser=False, role=getattr(UserRole, role.upper()),
                                   is_active=True, must_change_password=False)
             for i, role in enumerate(("admin", "analyst", "viewer"), start=1)}
    users["other_admin"] = SimpleNamespace(id=9, email="o@example.test", organization_id=OTHER,
                                           is_superuser=False, role=UserRole.ADMIN, is_active=True,
                                           must_change_password=False)
    users["analyst2"] = SimpleNamespace(id=5, email="b@example.test", organization_id=ORG,
                                        is_superuser=False, role=UserRole.ANALYST, is_active=True,
                                        must_change_password=False)
    current = {"user": users["admin"]}
    app = FastAPI()
    from app.api.routes import agent_assistants, agent_definitions, agent_reporter, report_review

    for module in (agent_definitions, agent_assistants, agent_reporter, report_review):
        app.include_router(module.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[get_current_active_user] = lambda: current["user"]
    defs.invalidate()
    tool_overrides.invalidate()
    yield SimpleNamespace(client=TestClient(app), users=users, current=current, audits=audits,
                          factory=factory)
    defs.invalidate()
    tool_overrides.invalidate()


def _as(env, name):
    env.current["user"] = env.users[name]
    return env.client


# ------------------------------------------------------------- definitions


def test_definitions_are_admin_only_and_list_builtins(env):
    assert _as(env, "analyst").get("/agent/definitions").status_code == 403
    body = _as(env, "admin").get("/agent/definitions").json()
    keys = [a["key"] for a in body["agents"]]
    assert keys[0] == "commander" and "web_recon" in keys
    assert next(a for a in body["agents"] if a["key"] == "finding_judge")["protected"]


def test_create_custom_agent_versions_diff_restore(env):
    client = _as(env, "admin")
    r = client.post("/agent/definitions", json={
        "key": "graphql_hunter", "display_name": "GraphQL hunter", "description": "Maps GraphQL",
        "prompt_text": "Version one prompt.", "skills": ["graphql-notes"], "mcp_servers": []})
    assert r.status_code == 201, r.text
    view = r.json()
    assert view["effective"]["allowed_tools"] == list(defs.CUSTOM_DEFAULT_TOOLS)
    assert view["skills"] == ["graphql-notes"]
    assert client.post("/agent/definitions", json={"key": "sqli", "description": "x",
                                                   "prompt_text": "p"}).status_code == 409
    r = client.put("/agent/definitions/graphql_hunter", json={
        "display_name": "GraphQL hunter", "description": "Maps GraphQL", "prompt_text": "Version two prompt.",
        "max_turns": 8, "llm_profile_id": 3})
    assert r.status_code == 200, r.text
    assert r.json()["definition"]["version"] == 2
    # A profile of another org is refused.
    bad = client.put("/agent/definitions/graphql_hunter", json={
        "description": "Maps GraphQL", "prompt_text": "p", "llm_profile_id": 4})
    assert bad.status_code == 422
    versions = client.get("/agent/definitions/graphql_hunter/versions").json()["versions"]
    assert [v["version"] for v in versions] == [2, 1]
    diff = client.get("/agent/definitions/graphql_hunter/diff?from_version=1&to_version=2").json()["diff"]
    assert "-Version one prompt." in diff and "+Version two prompt." in diff
    restored = client.post("/agent/definitions/graphql_hunter/versions/1/restore").json()
    assert restored["definition"]["version"] == 3
    assert restored["definition"]["prompt_text"] == "Version one prompt."
    assert restored["definition"]["max_turns"] is None
    actions = [a for a, _ in env.audits]
    assert actions.count("agent.definition.create") == 1
    assert "agent.definition.update" in actions and "agent.definition.restore" in actions
    # The cache this process uses was refreshed on save.
    assert defs.cached(ORG)["graphql_hunter"]["prompt_text"] == "Version one prompt."
    # Delete removes it and its skill visibility.
    assert client.delete("/agent/definitions/graphql_hunter").status_code == 204
    with env.factory() as db:
        assert db.query(AgentOrgSkill).first().visibility == ["sqli"]
    assert "graphql_hunter" not in defs.cached(ORG)


def test_builtin_override_reset_and_protection(env):
    client = _as(env, "admin")
    assert client.put("/agent/definitions/finding_judge", json={"enabled": False}).status_code == 422
    r = client.put("/agent/definitions/sqli", json={
        "prompt_mode": "append", "prompt_text": "Only /api.", "wrapup_prompt": "Stop ({reason}).",
        "wrapup_turns": 3, "web_search": False})
    assert r.status_code == 200, r.text
    assert r.json()["effective"]["wrapup_turns"] == 3
    assert defs.cached(ORG)["sqli"]["prompt_mode"] == "append"
    r = client.put("/agent/definitions/commander", json={"wrapup_prompt": "Settle carefully.",
                                                         "wrapup_turns": 2})
    assert r.status_code == 200
    assert client.put("/agent/definitions/commander", json={"max_turns": 3}).status_code == 422
    assert client.delete("/agent/definitions/sqli").status_code == 204
    reset = client.get("/agent/definitions/sqli").json()
    assert reset["definition"]["prompt_mode"] == "default" and reset["definition"]["version"] == 2
    assert client.get("/agent/definitions/ghost").status_code == 404


def test_definitions_are_org_scoped(env):
    _as(env, "admin").post("/agent/definitions", json={"key": "graphql_hunter", "description": "d",
                                                       "prompt_text": "p"})
    other = _as(env, "other_admin")
    assert other.get("/agent/definitions/graphql_hunter").status_code == 404
    assert other.get("/agent/definitions/graphql_hunter/versions").status_code == 404
    keys = [a["key"] for a in other.get("/agent/definitions").json()["agents"]]
    assert "graphql_hunter" not in keys


# ------------------------------------------------------------- tool overrides


def test_tool_override_routes(env):
    assert _as(env, "analyst").put("/agent/tool-overrides/query_assets", json={}).status_code == 403
    client = _as(env, "admin")
    r = client.put("/agent/tool-overrides/query_assets", json={
        "description": "Look up org assets", "defaults": {"limit": 10}, "agents": ["commander", "sqli"]})
    assert r.status_code == 200, r.text
    assert tool_overrides.cached(ORG)["query_assets"]["defaults"] == {"limit": 10}
    assert client.put("/agent/tool-overrides/query_assets",
                      json={"defaults": {"limit": "x"}}).status_code == 422
    assert client.put("/agent/tool-overrides/nope_tool", json={}).status_code == 404
    assert client.put("/agent/tool-overrides/query_assets", json={"agents": ["ghost"]}).status_code == 422
    detail = client.get("/agent/tool-overrides/query_assets").json()
    assert detail["schema"]["limit"]["type"] == "integer"
    assert client.delete("/agent/tool-overrides/query_assets").status_code == 204
    assert "query_assets" not in tool_overrides.cached(ORG)
    assert "agent.tool_override.update" in [a for a, _ in env.audits]


# ------------------------------------------------------------- reporter agent


def test_reporter_tools_are_read_only_in_code():
    assert set(reporter_agent.REPORTER_TOOLS) == {"get_finding", "list_evidence", "read_evidence"}
    ctx = {"finding": {"id": 1}, "evidence": {"bindings": []}}
    for name in ("sandbox_shell", "execute_curl", "mcp_registry_call", "replay_http_request"):
        out = json.loads(reporter_agent.call_reporter_tool(ctx, name, {}))
        assert "not available" in out["error"]
    with pytest.raises(RuntimeError):
        reporter_agent.assert_read_only({"sandbox_shell": reporter_agent._t_get_finding})
    with pytest.raises(RuntimeError):
        reporter_agent.assert_read_only({"get_finding": json.dumps})


@pytest.mark.asyncio
async def test_reporter_writes_draft_and_refuses_other_tools(env):
    llm = FakeLLM([
        json.dumps({"tool": "sandbox_shell", "args": {"command": "curl evil"}}),
        json.dumps({"tool": "get_finding", "args": {}}),
        json.dumps({"report": "# SQLi in login\n\n## Summary\nDraft."}),
    ])
    draft = await reporter_agent.draft_for_finding(12, ORG, llm=llm)
    assert draft["status"] == "draft" and draft["markdown"].startswith("# SQLi in login")
    assert [c["tool"] for c in draft["tool_calls"]] == ["sandbox_shell", "get_finding"]
    assert draft["tool_calls"][0]["ok"] is False
    assert "SQLi in login" in llm.seen[2][-1].content
    # Another org's finding is never drafted.
    assert await reporter_agent.draft_for_finding(13, ORG, llm=FakeLLM(["{}"])) is None
    with env.factory() as db:
        meta = db.get(Vulnerability, 12).metadata_
    assert meta["report_draft"]["markdown"].startswith("# SQLi")


def test_reporter_setting_and_draft_review_feed_report_review(env, monkeypatch):
    assert _as(env, "analyst").put("/agent/reporter/settings", json={"enabled": True}).status_code == 403
    client = _as(env, "admin")
    assert client.put("/agent/reporter/settings", json={"enabled": True}).json() == {"enabled": True}
    assert reporter_agent.enabled_for(ORG) is True
    analyst = _as(env, "analyst")
    assert analyst.get("/agent/reporter/settings").json()["enabled"] is True
    with env.factory() as db:
        reporter_agent.store_draft(db, 12, ORG, {"status": "draft", "markdown": "# Drafted report",
                                                  "model": "m-draft"})
    r = analyst.put("/vulnerabilities/12/report-draft", json={"markdown": "# Edited report", "status": "accepted"})
    assert r.status_code == 200 and r.json()["report_draft"]["status"] == "accepted"
    assert analyst.put("/vulnerabilities/12/report-draft", json={"status": "bogus"}).status_code == 422
    assert analyst.get("/vulnerabilities/13/report-draft").status_code in (403, 404)
    from app.api.routes import report_review as routes
    from app.services import report_review

    seen = {}

    def fake_review(**kwargs):
        seen.update(kwargs)
        return {"status": "submit_ready", "reliable": True, "verdict": "ok", "blocking_issues": []}

    monkeypatch.setattr(routes, "_reviewer_fn", lambda db, org, pid: ((lambda p: ""), "reviewer-x"))
    monkeypatch.setattr(report_review, "review_report", fake_review)
    r = analyst.post("/vulnerabilities/12/report-review", json={"run_battery": False})
    assert r.status_code == 200, r.text
    assert seen["draft"] == "# Edited report" and seen["subject_model"] == "m-draft"


# ------------------------------------------------------------- custom assistants


def test_assistants_flag_off(env, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_CUSTOM_ASSISTANTS", False)
    assert _as(env, "analyst").get("/agent/assistants").status_code == 404


def test_assistant_policy_and_create(env):
    analyst = _as(env, "analyst")
    assert analyst.get("/agent/assistants/policy").json()["tools"] == custom_assistants.DEFAULT_ALLOWED_TOOLS
    assert analyst.put("/agent/assistants/policy", json={"tools": [], "skills": []}).status_code == 403
    assert _as(env, "viewer").post("/agent/assistants", json={"name": "a", "prompt": "p"}).status_code == 403
    admin = _as(env, "admin")
    assert admin.put("/agent/assistants/policy", json={"tools": ["start_run"], "skills": []}).status_code == 422
    assert admin.put("/agent/assistants/policy", json={"tools": ["list_runs", "load_skill"],
                                                        "skills": ["graphql-notes"]}).status_code == 200
    analyst = _as(env, "analyst")
    refused = analyst.post("/agent/assistants", json={"name": "a", "prompt": "p", "tools": ["run_status"]})
    assert refused.status_code == 422
    r = analyst.post("/agent/assistants", json={"name": "Run helper", "prompt": "Help with runs.",
                                                "tools": ["list_runs", "load_skill"], "skills": ["graphql-notes"]})
    assert r.status_code == 201, r.text
    assistant = r.json()
    assert assistant["start_run_granted"] is False
    # Only an admin grants start_run; another analyst cannot see it.
    assert analyst.put(f"/agent/assistants/{assistant['id']}/grant", json={"start_run": True}).status_code == 403
    assert _as(env, "analyst2").get(f"/agent/assistants/{assistant['id']}/chats").status_code == 404
    assert _as(env, "admin").put(f"/agent/assistants/{assistant['id']}/grant",
                                 json={"start_run": True}).json()["start_run_granted"] is True


@pytest.mark.asyncio
async def test_assistant_chat_tools_are_limited(env, monkeypatch):
    from app.services.agent import orchestrator_chat

    launched = []

    async def fake_launch(ctx, **kw):
        launched.append(kw)
        return {"session_id": "s1", "status": "running"}

    monkeypatch.setattr(orchestrator_chat, "launcher", fake_launch)
    import app.services.mcp_platform_server as mps

    monkeypatch.setattr(mps, "in_scope_host", lambda db, org, target: "app.test")
    with env.factory() as db:
        row = AgentAssistant(organization_id=ORG, owner_id=2, name="h", prompt="Be brief.",
                             tools=["list_runs"], skills=[], start_run_granted=False)
        db.add(row)
        db.commit()
        allowed = custom_assistants.policy(db, ORG)
        ctx = orchestrator_chat.ChatContext(db=db, user=env.users["analyst"], organization_id=ORG)
        llm = FakeLLM([json.dumps({"tool": "start_run", "args": {"objective": "x", "target": "app.test"}}),
                       json.dumps({"tool": "draft_skill", "args": {}}),
                       json.dumps({"reply": "Cannot do that."})])
        new = await custom_assistants.converse(ctx, row, allowed, [], "start a run", llm=llm)
        tools = [m for m in new if m["role"] == "tool"]
        assert [t["ok"] for t in tools] == [False, False] and not launched
        system = llm.seen[0][0].content
        assert system.startswith("Be brief.") and "list_runs" in system and "start_run" not in system
        from app.services.agent.content_shield import UNTRUSTED_DATA_RULE

        assert system.rstrip().endswith(UNTRUSTED_DATA_RULE)
        # Granted: an analyst may start a run; a viewer may not.
        row.start_run_granted = True
        db.commit()
        llm = FakeLLM([json.dumps({"tool": "start_run", "args": {"objective": "x", "target": "app.test"}}),
                       json.dumps({"reply": "Started."})])
        await custom_assistants.converse(ctx, row, allowed, [], "go", llm=llm)
        assert len(launched) == 1
        viewer_ctx = orchestrator_chat.ChatContext(db=db, user=env.users["viewer"], organization_id=ORG)
        llm = FakeLLM([json.dumps({"tool": "start_run", "args": {"objective": "x", "target": "app.test"}}),
                       json.dumps({"reply": "No."})])
        new = await custom_assistants.converse(viewer_ctx, row, allowed, [], "go", llm=llm)
        assert len(launched) == 1 and [m for m in new if m["role"] == "tool"][0]["ok"] is False
