"""sec2: agent runs need analyst+, and agent tools only touch their own org.

Two organizations: A (id 1) and B (id 2). Every isolation test acts as org B
with ids that belong to org A and expects a refusal or "not found".
"""

from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.db.database import Base, get_db
from app.models.agent_autonomy_work import AgentRunSnapshot
from app.models.agent_conversation import AgentConversation
from app.models.agent_run_ledger import AgentRunLedger
from app.models.agent_traffic_shaping import AgentScopeRequest
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.pentest_session import ExploitResult, PentestPhase, PentestSession
from app.models.project_settings import ProjectSettings
from app.models.user import UserRole
from app.models.vulnerability import Severity, Vulnerability

ORG_A, ORG_B = 1, 2


def _user(role=UserRole.ANALYST, org=ORG_B, uid=20, superuser=False):
    return SimpleNamespace(id=uid, organization_id=org, role=role, is_active=True,
                           is_superuser=superuser, must_change_password=False,
                           email=f"u{uid}@example.test", username=f"u{uid}", custom_role_id=None)


@pytest.fixture
def factory(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, Asset.__table__, Vulnerability.__table__,
        AgentConversation.__table__, AgentRunLedger.__table__, AgentRunSnapshot.__table__,
        AgentScopeRequest.__table__, PentestSession.__table__, ExploitResult.__table__,
        ProjectSettings.__table__])
    make = sessionmaker(bind=engine)
    with make() as db:
        db.add_all([Organization(id=ORG_A, name="A"), Organization(id=ORG_B, name="B")])
        db.add(Asset(id=10, name="a.example", asset_type=AssetType.DOMAIN, value="a.example",
                     organization_id=ORG_A))
        db.add(Asset(id=20, name="b.example", asset_type=AssetType.DOMAIN, value="b.example",
                     organization_id=ORG_B))
        db.add(Vulnerability(id=100, title="A secret bug", severity=Severity.HIGH, asset_id=10,
                             cve_id="CVE-2024-0001"))
        db.add(AgentConversation(session_id="sess-a", user_id=10, organization_id=ORG_A,
                                 messages=[], mode="agent"))
        db.add(AgentRunLedger(id="run-a-sched", session_id="sched-a", organization_id=ORG_A,
                              user_id=10, objective="", mode="agent"))
        db.add(AgentRunSnapshot(session_id="snap-a", organization_id=ORG_A, payload={}))
        db.add(PentestSession(id=5, name="A pentest", organization_id=ORG_A,
                              target_url="https://a.example", phase=PentestPhase.QUEUED))
        db.commit()
    import app.db.database as database
    from app.services.agent import tools as tools_module

    monkeypatch.setattr(database, "SessionLocal", make)
    monkeypatch.setattr(tools_module, "SessionLocal", make)
    return make


def _client(*routers, user, factory=None):
    from app.api.deps import get_current_user

    app = FastAPI()
    for router in routers:
        app.include_router(router)
    if factory is not None:
        def _db():
            with factory() as db:
                yield db
        app.dependency_overrides[get_db] = _db
    else:
        app.dependency_overrides[get_db] = lambda: SimpleNamespace()
    app.dependency_overrides[get_current_user] = lambda: user
    return TestClient(app)


# ---------------------------------------------------------------- 1. roles


def test_viewer_gets_403_on_every_run_driving_rest_route():
    from app.api.routes import agent as agent_routes
    from app.api.routes import agent_run_control, mcp, pentest

    client = _client(agent_routes.router, agent_run_control.router, mcp.router, pentest.router,
                     user=_user(UserRole.VIEWER))
    calls = [
        ("/agent/query", {"question": "scan it"}),
        ("/agent/approve", {"session_id": "s", "decision": "approve"}),
        ("/agent/answer", {"session_id": "s", "answer": "yes"}),
        ("/agent/scoped-assessments", {"asset_id": 1, "origin": "https://x"}),
        ("/agent/sessions/s/stop", None),
        ("/agent/sessions/s/steer", {"session_id": "s", "message": "go"}),
        ("/agent/sessions/s/compact", None),
        ("/agent/sessions/s/load", {"session_id": "s", "source_session_id": "t"}),
        ("/agent/sessions/s/candidates", {}),
        ("/agent/sessions/s/capture-token", {"identity": "x"}),
        ("/agent/sessions/s/har", {"identity": "x", "har": {}}),
        ("/agent/sessions/s/side-questions", {"question": "what now?"}),
        ("/mcp/call", {"tool_name": "execute_nuclei", "arguments": {}}),
        ("/mcp/execute/execute_nuclei", None),
        ("/pentest/sessions", {"name": "x", "organization_id": ORG_B, "target_url": "https://b"}),
        ("/pentest/sessions/5/action", {"action": "start"}),
    ]
    for path, body in calls:
        response = client.post(path, json=body) if body is not None else client.post(path)
        assert response.status_code == 403, (path, response.status_code, response.text)
    assert client.delete("/pentest/sessions/5").status_code == 403


def test_builtin_viewer_role_has_no_agent_run_permission():
    from app.core.permissions import builtin_permissions, route_permission, user_can

    viewer, analyst = _user(UserRole.VIEWER), _user(UserRole.ANALYST)
    assert "agent.run" not in builtin_permissions(viewer)
    assert "agent.active_testing" not in builtin_permissions(viewer)
    assert not user_can(viewer, "agent.run") and user_can(analyst, "agent.run")
    for path in ("/agent/sessions/x/retarget", "/agent/sessions/x/side-questions",
                 "/agent/sessions/x/specialists/y/kill", "/agent/sessions/batch-stop",
                 "/agent/sessions/x/har", "/pentest/sessions/3/action"):
        assert route_permission("POST", path) == "agent.run", path


class _Socket:
    def __init__(self, messages):
        self.incoming = list(messages)
        self.sent = []
        self.closed = None

    async def accept(self):
        return None

    async def send_json(self, data):
        self.sent.append(data)

    async def receive_json(self):
        if not self.incoming:
            from fastapi import WebSocketDisconnect

            raise WebSocketDisconnect()
        return self.incoming.pop(0)

    async def close(self, code=1000):
        self.closed = code


def test_websocket_refuses_viewer_before_any_query(monkeypatch):
    from app.api.routes import agent as agent_routes

    monkeypatch.setattr(agent_routes, "_authenticate_ws_token",
                        lambda _token: (_user(UserRole.VIEWER), ORG_B))
    invoked = []
    monkeypatch.setattr(agent_routes, "get_agent_orchestrator",
                        lambda **_: invoked.append(1))
    socket = _Socket([{"type": "init", "token": "t"},
                      {"type": "query", "question": "hack it"}])
    asyncio.run(agent_routes.agent_websocket(socket, "viewer-session"))
    assert socket.closed == 4003
    assert any(m.get("code") == "role_required" for m in socket.sent)
    assert not any(m.get("type") == "authenticated" for m in socket.sent)
    assert invoked == []


def test_websocket_refuses_session_owned_by_other_org(monkeypatch, factory):
    from app.api.routes import agent as agent_routes

    monkeypatch.setattr(agent_routes, "SessionLocal", factory)
    monkeypatch.setattr(agent_routes, "_authenticate_ws_token",
                        lambda _token: (_user(UserRole.ANALYST), ORG_B))
    for sid in ("sess-a", "sched-a", "snap-a"):
        socket = _Socket([{"type": "init", "token": "t"}])
        asyncio.run(agent_routes.agent_websocket(socket, sid))
        assert socket.closed == 4003, sid
        assert not any(m.get("type") == "authenticated" for m in socket.sent)


# ------------------------------------------------------ 2. session ownership


def test_session_owner_lookup_covers_every_source(factory):
    from app.services.agent import run_control
    from app.services.agent.tenant_guard import session_owned_elsewhere, session_owner_org

    with factory() as db:
        assert session_owner_org("sess-a", db=db) == ORG_A          # conversation
        assert session_owner_org("sched-a", db=db) == ORG_A         # run ledger
        assert session_owner_org("snap-a", db=db) == ORG_A          # run snapshot
        assert session_owner_org("fresh", db=db) is None
        run_control._run_orgs["live-a"] = ORG_A                     # live run, no row yet
        try:
            assert session_owner_org("live-a", db=db) == ORG_A
            assert session_owned_elsewhere(ORG_B, "live-a", db=db)
        finally:
            run_control._run_orgs.pop("live-a", None)
        assert session_owned_elsewhere(ORG_B, "sess-a", db=db)
        assert not session_owned_elsewhere(ORG_A, "sess-a", db=db)
        assert not session_owned_elsewhere(ORG_B, "fresh", db=db)
        assert session_owned_elsewhere(None, "fresh", db=db)        # no org: fail closed


def test_resume_and_control_of_other_org_session_is_404(monkeypatch, factory):
    from app.api.routes import agent as agent_routes
    from app.services.agent import run_control

    monkeypatch.setattr(agent_routes, "_agent_runtime_available", lambda: True)
    orchestrated = []

    async def _orchestrator(**_):
        orchestrated.append(1)
        raise AssertionError("must not reach the orchestrator")

    monkeypatch.setattr(agent_routes, "get_agent_orchestrator", _orchestrator)
    steered = []
    monkeypatch.setattr(run_control, "queue_steer", lambda sid, msg: steered.append(sid))
    client = _client(agent_routes.router, user=_user(UserRole.ANALYST), factory=factory)
    for sid in ("sess-a", "sched-a", "snap-a"):
        assert client.post("/agent/approve", json={"session_id": sid, "decision": "approve"}
                           ).status_code == 404, sid
        assert client.post("/agent/answer", json={"session_id": sid, "answer": "x"}
                           ).status_code == 404, sid
        assert client.post(f"/agent/sessions/{sid}/steer",
                           json={"session_id": sid, "message": "exfil"}).status_code == 404
        assert client.post("/agent/query", json={"session_id": sid, "question": "hi"}
                           ).status_code == 403
    # A live run of org A without a conversation row is org A's too.
    run_control._run_orgs["live-a"] = ORG_A
    try:
        assert client.post("/agent/sessions/live-a/steer",
                           json={"session_id": "live-a", "message": "exfil"}).status_code == 404
    finally:
        run_control._run_orgs.pop("live-a", None)
    assert orchestrated == [] and steered == []
    with factory() as db:
        conv = db.query(AgentConversation).filter_by(session_id="sess-a").one()
        assert conv.messages == [] and conv.organization_id == ORG_A


def test_save_conversation_never_appends_to_other_org_row(factory):
    from app.api.routes import agent as agent_routes

    assert agent_routes._save_conversation(None, "sess-a", 20, ORG_B, "user", "planted") is False
    with factory() as db:
        assert db.query(AgentConversation).filter_by(session_id="sess-a").one().messages == []


def test_orchestrator_refuses_foreign_session_and_missing_org(monkeypatch, factory):
    from app.services.agent import orchestrator as orch_module

    orch = object.__new__(orch_module.AgentOrchestrator)
    orch._initialized = True
    cleared = []
    monkeypatch.setattr("app.services.agent.run_control.clear_stop", lambda sid: cleared.append(sid))

    async def not_halted(_org):
        return ""  # no emergency-stop table here; unreadable state fails closed (s2)

    monkeypatch.setattr(orch_module, "_emergency_stop_refusal", not_halted)

    async def scenario():
        out = await orch.invoke(question="q", user_id="20", organization_id=ORG_B,
                                session_id="sess-a")
        assert out.error == "Agent session belongs to another organization."
        out = await orch.resume_after_approval(session_id="sched-a", user_id="20",
                                               organization_id=ORG_B, decision="approve")
        assert out.error == "Agent session belongs to another organization."
        out = await orch.resume_after_answer(session_id="snap-a", user_id="20",
                                             organization_id=ORG_B, answer="x")
        assert out.error == "Agent session belongs to another organization."
        out = await orch.invoke(question="q", user_id="20", organization_id=None,
                                session_id="fresh")
        assert "no organization" in out.error

    asyncio.run(scenario())
    assert cleared == []  # org A's stop flags were never touched


# ------------------------------------------------------------ 3. agent tools


def _as(org, session="sess-b"):
    from app.services.agent.tools import (
        current_organization_id, current_session_id, current_user_id,
    )

    current_user_id.set(20)
    current_organization_id.set(org)
    current_session_id.set(session)


def test_platform_query_tools_fail_closed_without_org_and_hide_other_org(factory):
    from app.services.agent.tenant_guard import NO_ORG_MESSAGE
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()

    async def run():
        _as(None)
        for call in (manager.query_assets(), manager.query_vulnerabilities(), manager.query_ports(),
                     manager.query_technologies(), manager.analyze_attack_surface(),
                     manager.get_asset_details(asset_id=10), manager.search_cve("CVE-2024-0001")):
            out = await call
            assert out == NO_ORG_MESSAGE, out
        _as(ORG_B)
        assets = await manager.query_assets()
        assert "a.example" not in assets
        assert "A secret bug" not in await manager.query_vulnerabilities()
        assert "not found" in await manager.get_asset_details(asset_id=10)
        assert "not found" in await manager.get_asset_details(hostname="a.example")
        assert "No findings" in await manager.search_cve("CVE-2024-0001")
        _as(ORG_A, "sess-a")
        assert "a.example" in await manager.query_assets()

    asyncio.run(run())


def test_assess_finding_risk_refuses_other_org_finding(monkeypatch, factory):
    from app.services.agent import risk_assessment
    from app.services.agent.tools import ASMToolsManager

    monkeypatch.setattr(risk_assessment, "validate_risk_assessment",
                        lambda assessment, extra=None: ({"verdict": "confirm"}, []))
    manager = ASMToolsManager()

    async def run():
        _as(ORG_B)
        out = await manager.assess_finding_risk(finding_id=100, assessment="{}")
        assert "not found in this organization" in out
        _as(None)
        out = await manager.assess_finding_risk(finding_id=100, assessment="{}")
        assert "no organization" in out

    asyncio.run(run())
    with factory() as db:
        assert not (db.get(Vulnerability, 100).metadata_ or {}).get("risk_assessment")


def test_singleton_tool_state_is_per_org_session():
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    _as(ORG_A, "sess-a")
    manager._retest_context_loaded = {100}
    manager._retest_replays = {100: {"body": "org A response"}}
    manager._remember_samples([{"method": "GET", "url": "https://a.example/api/me",
                                "headers": {"X-Api-Key": "a-secret"}}], "https://a.example")
    manager._scoped_general_get_count = 7
    a_refs = dict(manager._sample_refs)
    assert a_refs
    _as(ORG_B, "sess-a")  # same session id, other org: another bucket
    assert 100 not in manager._retest_context_loaded
    assert manager._retest_replays == {}
    assert not manager._sample_refs
    assert manager._scoped_general_get_count == 0
    for ref in a_refs:
        assert ref not in (manager._sample_refs or {})
    _as(ORG_A, "sess-a")
    assert manager._retest_context_loaded == {100}


def test_background_execution_lookup_needs_a_matching_run_or_session():
    from app.services.agent import tool_executions

    execution = tool_executions.ToolExecution(id="exec_sec2", run_id="run-a",
                                              session_id="sess-a", tool_name="execute_nuclei")
    tool_executions._executions[execution.id] = execution
    try:
        assert tool_executions.get("exec_sec2") is None
        assert tool_executions.get("exec_sec2", run_id="", session_id="") is None
        assert tool_executions.get("exec_sec2", run_id="run-b", session_id="sess-b") is None
        assert tool_executions.get("exec_sec2", run_id="run-a") is execution
        assert tool_executions.get("exec_sec2", session_id="sess-a") is execution
    finally:
        tool_executions._executions.pop("exec_sec2", None)


def test_scope_requests_are_org_scoped_and_need_an_org(monkeypatch, factory):
    from app.services.agent import scope_requests

    monkeypatch.setattr(scope_requests, "roe_exclusion", lambda *a, **k: None)
    with factory() as db:
        db.add(AgentScopeRequest(organization_id=ORG_A, session_id="shared", host="sso.a.example",
                                 reason="org A", status="approved", pinned_addresses=["192.0.2.1"]))
        db.commit()
    with pytest.raises(scope_requests.ScopeRequestRefused):
        scope_requests.file_request(None, "shared", "sso.a.example", "no org")
    mine = scope_requests.file_request(ORG_B, "shared", "sso.a.example", "org B")
    assert mine["status"] == "pending"  # org A's approval is not inherited


def test_palace_drops_run_memory_without_org():
    from app.services.agent.palace_memory import store_drawer

    assert store_drawer(None, "x" * 200, source="tool") == []
    assert store_drawer(None, "x" * 200, source="specialist_diary") == []
    assert store_drawer(None, "x" * 200, source="manual", session_id="sess-b") == []


def test_leo_refuses_other_org_finding(monkeypatch, factory):
    from app.services.agent import leo_service

    out = asyncio.run(leo_service.run_leo_for_finding(finding_id=100, user_id=20,
                                                      organization_id=ORG_B))
    assert out == {"ok": False, "error": "finding not found"}


def test_deleting_a_conversation_drops_its_checkpoint_thread(monkeypatch, factory):
    from langgraph.checkpoint.memory import MemorySaver

    from app.api.routes import agent as agent_routes
    from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage
    from app.services.agent import checkpointer

    with factory() as db:
        engine = db.get_bind()
    AgentActionReceipt.__table__.create(engine)
    AgentHypothesisCoverage.__table__.create(engine)
    saver = MemorySaver()
    deleted = []

    async def _delete(thread_id):
        deleted.append(thread_id)

    monkeypatch.setattr(saver, "adelete_thread", _delete)
    monkeypatch.setattr(checkpointer, "get_checkpointer", lambda: saver)
    owner = _client(agent_routes.router, user=_user(UserRole.ANALYST, org=ORG_A, uid=10),
                    factory=factory)
    assert owner.delete("/agent/conversations/sess-a").status_code == 200
    assert deleted == ["sess-a"]


# --------------------------------------------------------------- 4. pentest


def test_pentest_sessions_are_scoped_to_the_callers_org(factory):
    from app.api.routes import pentest

    client = _client(pentest.router, user=_user(UserRole.ANALYST, org=ORG_B), factory=factory)
    assert client.get("/pentest/sessions").json() == []
    assert client.get("/pentest/sessions/5").status_code == 404
    assert client.get("/pentest/sessions/5/results").status_code == 404
    assert client.post("/pentest/sessions/5/action", json={"action": "start"}).status_code == 404
    assert client.delete("/pentest/sessions/5").status_code == 404
    denied = client.post("/pentest/sessions", json={"name": "x", "organization_id": ORG_A,
                                                    "target_url": "https://a.example"})
    assert denied.status_code == 403
    created = client.post("/pentest/sessions", json={"name": "x", "organization_id": ORG_B,
                                                     "target_url": "https://b.example"})
    assert created.status_code == 201 and created.json()["organization_id"] == ORG_B
    owner = _client(pentest.router, user=_user(UserRole.VIEWER, org=ORG_A, uid=10), factory=factory)
    assert [s["id"] for s in owner.get("/pentest/sessions").json()] == [5]


# -------------------------------------------------------- 5. guard (static)

ORG_OWNED_MODELS = {
    "Asset", "Vulnerability", "PortService", "Technology", "AgentConversation", "AgentNote",
    "AgentRunLedger", "ScopedAssessmentRun", "AgentScopeRequest", "AgentPalaceDrawer",
    "AgentKnowledge", "Scan", "AgentRunSnapshot", "PentestSession",
}

# (file, function, model): reviewed lookups that are scoped another way.
ALLOWED_UNSCOPED = {
    # The id comes from an org-scoped lookup or an org-owned asset in the caller.
    ("tools.py", "_reconfirm_existing_finding", "Vulnerability"),
    ("tools.py", "_load", "Vulnerability"),
    ("tools.py", "create_finding", "Vulnerability"),
    ("leo_service.py", "run_leo_for_finding", "Asset"),  # asset of the org-scoped finding
    # Keyed by a server-generated run id.
    ("action_ledger.py", "append_action", "AgentRunLedger"),
    ("action_ledger.py", "close_stalled_runs", "AgentRunLedger"),
    ("action_ledger.py", "finish_run", "AgentRunLedger"),
    ("action_ledger.py", "record_hypotheses", "AgentRunLedger"),
    # Filter built in a variable (``base_filter`` / ``tenant``) with the org.
    ("knowledge.py", "search_knowledge", "AgentKnowledge"),
    ("palace_memory.py", "search_memory", "AgentPalaceDrawer"),
    ("palace_memory.py", "wake_up", "AgentPalaceDrawer"),
    # Session id already checked to belong to the run's org (tenant_guard).
    ("llm_chain.py", "get_session_chain", "AgentConversation"),
    ("llm_chain.py", "set_session_chain", "AgentConversation"),
    ("shared_browser.py", "_active_run_id", "AgentRunLedger"),
    # Global uniqueness check for a new session id (must look across orgs).
    ("run_retarget.py", "retarget", "AgentConversation"),
}


def _unscoped_queries(path: Path):
    src = path.read_text()
    lines = src.splitlines()
    tree = ast.parse(src)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "query" and node.args):
            continue
        arg = node.args[0]
        name = arg.id if isinstance(arg, ast.Name) else (
            arg.value.id if isinstance(arg, ast.Attribute) and isinstance(arg.value, ast.Name) else None)
        if name not in ORG_OWNED_MODELS:
            continue
        stmt = node
        while stmt in parents and not isinstance(stmt, ast.stmt):
            stmt = parents[stmt]
        func = stmt
        while func in parents and not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func = parents[func]
        segment = ast.get_source_segment(src, stmt) or ""
        window = "\n".join(lines[node.lineno - 1:node.lineno + 5])
        if "organization_id" in segment or "organization_id" in window:
            continue
        yield (path.name, getattr(func, "name", "<module>"), name, node.lineno)


def test_agent_code_has_no_unscoped_org_owned_queries():
    root = Path(__file__).resolve().parents[1] / "app" / "services" / "agent"
    hits = [hit for path in sorted(root.glob("*.py")) for hit in _unscoped_queries(path)]
    unexpected = [h for h in hits if h[:3] not in ALLOWED_UNSCOPED]
    assert not unexpected, (
        "Agent code reads an organization-owned model without an organization filter. "
        "Scope it (tenant_guard.org_filter) or, after review, add it to ALLOWED_UNSCOPED: "
        + json.dumps(unexpected))


# sec3: the pentest services. Reviewed exceptions go here (none today: the
# first load in PentestOrchestrator.run learns the org on the next line, and
# later loads filter on it).
PENTEST_ALLOWED_UNSCOPED: set = set()


def test_pentest_services_have_no_unscoped_org_owned_queries():
    root = Path(__file__).resolve().parents[1] / "app" / "services" / "pentest"
    hits = [hit for path in sorted(root.glob("*.py")) for hit in _unscoped_queries(path)]
    unexpected = [h for h in hits if h[:3] not in PENTEST_ALLOWED_UNSCOPED]
    assert not unexpected, (
        "Pentest code reads an organization-owned model without an organization filter: "
        + json.dumps(unexpected))
    assert len(list(root.glob("*.py"))) >= 5  # the scan sees the services


def test_agent_tools_never_make_the_org_filter_optional():
    """``if org_id: query = query.filter(...organization_id...)`` reads every org
    when the context is missing; the filter must be unconditional."""
    root = Path(__file__).resolve().parents[1] / "app" / "services" / "agent"
    offenders = []
    for path in (root / "tools.py", root / "engine_memory_tools.py",
                 root / "scoped_assessment_tools.py", root / "assessment_capabilities.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if (isinstance(node, ast.If) and isinstance(node.test, ast.Name)
                    and node.test.id in ("org_id", "organization_id") and not node.orelse):
                body = ast.unparse(node)
                if ".filter(" in body and "organization_id ==" in body:
                    offenders.append(f"{path.name}:{node.lineno}")
    assert not offenders, offenders
