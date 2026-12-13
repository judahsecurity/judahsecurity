"""MCP server exposing the platform: JSON-RPC handshake, auth, scopes, tenant scoping."""

import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.api.deps import get_db
from app.api.routes import mcp_platform
from app.db.database import Base
from app.models.agent_api_key import AgentAPIKey
from app.models.agent_run_ledger import AgentActionReceipt, AgentRunLedger
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.user import User, UserRole
from app.models.vulnerability import Severity, Vulnerability
from app.services import mcp_platform_server as mps
from app.services.agent import confirmation_service
from app.services.agent.confirmation_service import ConfirmationStore
from app.services.ingestion_service import create_agent_api_key


@pytest.fixture
def env(monkeypatch):
    import app.services.platform_audit as platform_audit

    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda *a, **k: audits.append((a, k)))
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, User.__table__, Asset.__table__, Vulnerability.__table__,
        AgentRunLedger.__table__, AgentActionReceipt.__table__, AgentAPIKey.__table__])
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add_all([Organization(id=7, name="Acme"), Organization(id=8, name="Other")])
        db.add_all([
            User(id=1, email="a@acme.test", username="a", hashed_password="x", organization_id=7,
                 role=UserRole.ANALYST, is_active=True),
            User(id=2, email="v@acme.test", username="v", hashed_password="x", organization_id=7,
                 role=UserRole.VIEWER, is_active=True),
        ])
        db.add(Asset(id=1, organization_id=7, name="example.com", value="example.com",
                     asset_type=AssetType.DOMAIN, in_scope=True))
        db.add(Asset(id=2, organization_id=8, name="other.test", value="other.test",
                     asset_type=AssetType.DOMAIN, in_scope=True))
        db.add(AgentRunLedger(id="run-7", session_id="sess-seven", organization_id=7, user_id=1,
                              objective="Assess example.com", status="completed"))
        db.add(AgentRunLedger(id="run-8", session_id="sess-eight", organization_id=8, user_id=1,
                              objective="Other org run", status="running"))
        db.add(Vulnerability(id=10, asset_id=1, title="IDOR on /api/orders", severity=Severity.HIGH,
                             detected_by="agent", proof_of_concept="GET /api/orders/2 Cookie: sid=SECRET",
                             metadata_={"session_id": "sess-seven", "evidence": {"bindings": [
                                 {"role": "proof", "snapshot": {"sha256": "a"}},
                                 {"role": "baseline", "snapshot": {"sha256": "b"}}]},
                                 "retests": [{"verdict": "reproduced", "basis": "replay"}]}))
        db.add(Vulnerability(id=20, asset_id=2, title="Other org finding", severity=Severity.CRITICAL,
                             detected_by="agent", metadata_={"session_id": "sess-eight"}))
        db.commit()
        keys = SimpleNamespace(
            read=create_agent_api_key(db, 7, "claude", scopes=["mcp:read"], created_by_user_id=1)[1],
            run=create_agent_api_key(db, 7, "claude-run", scopes=["mcp:run"], created_by_user_id=1)[1],
            viewer_run=create_agent_api_key(db, 7, "v-run", scopes=["mcp:run"], created_by_user_id=2)[1],
            ingest=create_agent_api_key(db, 7, "vanguard")[1],
        )
    app = FastAPI()
    app.include_router(mcp_platform.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    store = ConfirmationStore(persist=False)
    monkeypatch.setattr(confirmation_service, "get_store", lambda: store)
    return SimpleNamespace(client=TestClient(app), keys=keys, store=store, audits=audits)


def rpc(env, key, method, params=None, msg_id=1):
    body = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        body["params"] = params
    return env.client.post("/mcp/platform", json=body, headers={"Authorization": f"Bearer {key}"})


def call(env, key, name, args=None):
    resp = rpc(env, key, "tools/call", {"name": name, "arguments": args or {}})
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    text = result["content"][0]["text"]
    return result["isError"], (text if result["isError"] else json.loads(text))


# -- auth -------------------------------------------------------------------

def test_auth_refusals(env):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    missing = env.client.post("/mcp/platform", json=body)
    assert missing.status_code == 401 and "Bearer" in missing.headers["www-authenticate"]
    bad = env.client.post("/mcp/platform", json=body, headers={"X-API-Key": "tfasm_nope"})
    assert bad.status_code == 401
    no_scope = env.client.post("/mcp/platform", json=body, headers={"X-API-Key": env.keys.ingest})
    assert no_scope.status_code == 403 and "MCP scope" in no_scope.json()["error"]["message"]
    assert env.client.get("/mcp/platform").status_code == 405


# -- protocol ---------------------------------------------------------------

def test_initialize_handshake_and_tools_list(env):
    resp = rpc(env, env.keys.read, "initialize", {
        "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "claude", "version": "1"}})
    assert resp.status_code == 200
    result = resp.json()["result"]
    assert result["protocolVersion"] == "2025-03-26"
    assert result["serverInfo"]["name"] == "prowl-platform" and "tools" in result["capabilities"]
    assert resp.headers.get("mcp-session-id")
    note = env.client.post("/mcp/platform", json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                           headers={"X-API-Key": env.keys.read})
    assert note.status_code == 202 and note.content == b""
    unknown = rpc(env, env.keys.read, "initialize", {"protocolVersion": "1999-01-01"}).json()["result"]
    assert unknown["protocolVersion"] == mps.PROTOCOL_VERSIONS[0]
    read_tools = {t["name"] for t in rpc(env, env.keys.read, "tools/list").json()["result"]["tools"]}
    assert "list_findings" in read_tools and "start_run" not in read_tools
    run_tools = rpc(env, env.keys.run, "tools/list").json()["result"]["tools"]
    assert {"start_run", "start_retest", "get_finding"} <= {t["name"] for t in run_tools}
    assert all(t["inputSchema"]["type"] == "object" for t in run_tools)
    assert rpc(env, env.keys.read, "ping").json()["result"] == {}


def test_protocol_errors_and_batches(env):
    headers = {"X-API-Key": env.keys.read}
    assert rpc(env, env.keys.read, "resources/list").json()["error"]["code"] == mps.METHOD_NOT_FOUND
    parse = env.client.post("/mcp/platform", content=b"{not json", headers=headers)
    assert parse.json()["error"]["code"] == mps.PARSE_ERROR
    assert env.client.post("/mcp/platform", json={"id": 1, "method": "ping"}, headers=headers) \
        .json()["error"]["code"] == mps.INVALID_REQUEST
    batch = env.client.post("/mcp/platform", headers=headers, json=[
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "nope", "arguments": {}}},
    ]).json()
    assert [r["id"] for r in batch] == [1, 2] and batch[1]["error"]["code"] == mps.INVALID_PARAMS


# -- tenant scoping -----------------------------------------------------------

def test_reads_are_tenant_scoped(env):
    err, runs = call(env, env.keys.read, "list_runs")
    assert not err and [r["session_id"] for r in runs["runs"]] == ["sess-seven"]
    err, text = call(env, env.keys.read, "get_run", {"run_id": "sess-eight"})
    assert err and "not found" in text
    err, run = call(env, env.keys.read, "get_run", {"run_id": "sess-se"})
    assert not err and run["findings"]["high"] == 1
    err, findings = call(env, env.keys.read, "list_findings")
    assert [f["id"] for f in findings["findings"]] == [10]
    err, text = call(env, env.keys.read, "get_finding", {"finding_id": 20})
    assert err and "not found" in text
    err, finding = call(env, env.keys.read, "get_finding", {"finding_id": 10})
    summary = finding["evidence_summary"]
    assert summary["evidence_records"] == 2 and summary["evidence_roles"] == {"proof": 1, "baseline": 1}
    assert summary["retests"][0]["verdict"] == "reproduced"
    assert "SECRET" not in json.dumps(finding)  # raw PoC is not returned
    err, report = call(env, env.keys.read, "get_report_summary")
    assert report["by_severity"]["critical"] == 0 and report["total"] == 1
    err, text = call(env, env.keys.read, "list_findings", {"run_id": "sess-eight"})
    assert err


def test_pending_approvals_are_read_only_and_scoped(env):
    mine = env.store.create("execute_sqlmap", {"args": "--cookie sid=abc"}, 7, "sess-seven")
    env.store.create("execute_sqlmap", {}, 8, "sess-eight")
    err, data = call(env, env.keys.read, "list_pending_approvals")
    assert not err and len(data["pending"]) == 1
    item = data["pending"][0]
    assert item["ref"] == mine.token[:8] and mine.token not in json.dumps(data)
    assert {t["name"] for t in mps.TOOLS} & {"approve", "decide_approval"} == set()


# -- starting runs --------------------------------------------------------------

def test_start_run_needs_scope_scope_check_and_owner(env, monkeypatch):
    started = []

    async def fake_query_agent(request, current_user, db):
        started.append((request.question, request.target, request.mode, current_user.id))
        return SimpleNamespace(session_id="new-session")

    import app.api.routes.agent as agent_routes

    monkeypatch.setattr(agent_routes, "query_agent", fake_query_agent)
    err, text = call(env, env.keys.read, "start_run", {"target": "app.example.com", "objective": "test"})
    assert err and "mcp:run" in text
    err, text = call(env, env.keys.run, "start_run", {"target": "other.test", "objective": "test"})
    assert err and "not an in-scope asset" in text
    err, text = call(env, env.keys.viewer_run, "start_run", {"target": "app.example.com", "objective": "x"})
    assert err and "analyst or admin" in text
    err, data = call(env, env.keys.run, "start_run",
                     {"target": "https://app.example.com/login", "objective": "Check auth", "mode": "agent"})
    assert not err and data["session_id"] == "new-session"
    assert started == [("Check auth", "https://app.example.com/login", "agent", 1)]
    assert any(a[0][0] == "mcp.start_run" for a in env.audits)
    err, text = call(env, env.keys.run, "start_retest", {"finding_ids": [10, 20]})
    assert err and "20" in text
    err, data = call(env, env.keys.run, "start_retest", {"finding_ids": [10]})
    assert not err and started[-1][0].startswith("Retest finding #10")


def test_start_run_surfaces_gate_refusals(env, monkeypatch):
    from fastapi import HTTPException

    async def refusing(request, current_user, db):
        raise HTTPException(status_code=503, detail="AI agent not available")

    import app.api.routes.agent as agent_routes

    monkeypatch.setattr(agent_routes, "query_agent", refusing)
    err, text = call(env, env.keys.run, "start_run", {"target": "example.com", "objective": "x"})
    assert err and "AI agent not available" in text
