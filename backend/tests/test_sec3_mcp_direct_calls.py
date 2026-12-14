"""sec3: /mcp/call and /mcp/execute check scope, RoE and the org's tool policy."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.db.database import Base, get_db
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.platform_audit import PlatformAuditLog
from app.models.project_settings import (MODULE_AGENT, MODULE_RULES_OF_ENGAGEMENT,
                                         ProjectSettings)
from app.models.user import UserRole
from app.services.mcp_direct_guard import DirectCallRefused, extract_targets

ORG_A, ORG_B = 1, 2


def _user(role=UserRole.ANALYST, org=ORG_B, uid=20, superuser=False):
    return SimpleNamespace(id=uid, organization_id=org, role=role, is_active=True,
                           is_superuser=superuser, must_change_password=False,
                           email=f"u{uid}@example.test", username=f"u{uid}", custom_role_id=None)


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, Asset.__table__, ProjectSettings.__table__,
        PlatformAuditLog.__table__])
    make = sessionmaker(bind=engine)
    with make() as db:
        db.add_all([Organization(id=ORG_A, name="A"), Organization(id=ORG_B, name="B")])
        db.add(Asset(id=10, name="a.example", asset_type=AssetType.DOMAIN, value="a.example",
                     organization_id=ORG_A, in_scope=True))
        db.add(Asset(id=20, name="b.example", asset_type=AssetType.DOMAIN, value="b.example",
                     organization_id=ORG_B, in_scope=True))
        db.add(Asset(id=21, name="net", asset_type=AssetType.IP_RANGE, value="10.20.0.0/16",
                     organization_id=ORG_B, in_scope=True))
        db.add(Asset(id=22, name="off.b.example", asset_type=AssetType.SUBDOMAIN,
                     value="legacy.example", organization_id=ORG_B, in_scope=False))
        db.commit()
    import app.db.database as database
    from app.services.agent import confirmation_service

    monkeypatch.setattr(database, "SessionLocal", make)
    monkeypatch.setattr(confirmation_service, "SessionLocal", make)

    calls = []

    async def fake_call_tool(self, name, arguments):
        from app.services.agent.tools import current_organization_id
        calls.append((name, dict(arguments), current_organization_id.get()))
        return {"success": True, "output": "ok", "error": None, "exit_code": 0}

    from app.services.mcp.server import MCPServer
    monkeypatch.setattr(MCPServer, "call_tool", fake_call_tool)
    return SimpleNamespace(make=make, calls=calls)


def _client(env, user):
    from app.api.deps import get_current_user
    from app.api.routes import mcp

    app = FastAPI()
    app.include_router(mcp.router)

    def _db():
        with env.make() as db:
            yield db
    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[get_current_user] = lambda: user
    return TestClient(app)


def _set(env, module, config):
    with env.make() as db:
        ProjectSettings.set_config(db, ORG_B, module, config)
        db.commit()


def _audit_rows(env):
    with env.make() as db:
        return [(r.organization_id, r.action, r.target, r.outcome, r.detail)
                for r in db.query(PlatformAuditLog).order_by(PlatformAuditLog.id).all()]


def _call(client, tool, args):
    return client.post("/mcp/call", json={"tool_name": tool, "arguments": {"args": args}})


def test_in_scope_target_runs_under_callers_org_and_is_audited(env):
    client = _client(env, _user())
    r = _call(client, "execute_httpx", "-u https://api.b.example/login -silent")
    assert r.status_code == 200, r.text
    assert env.calls == [("execute_httpx", {"args": "-u https://api.b.example/login -silent"}, ORG_B)]
    rows = _audit_rows(env)
    assert rows[-1][:4] == (ORG_B, "mcp.direct_call", "execute_httpx", "success")
    assert rows[-1][4]["targets"] == ["api.b.example"]


@pytest.mark.parametrize("args", [
    "-u https://a.example",                 # another org's asset
    "-u https://b.example -u https://evil.test",  # one bad target among good ones
    "-u https://legacy.example",            # own asset marked out of scope
    "-host 10.30.0.5",                      # IP outside the in-scope range
    "-host 10.0.0.0/8",                     # range larger than the in-scope one
    "-H 'Host: evil.test' -u https://b.example",  # header names another host
    "-l targets.txt",                       # list file: cannot be checked
    "-u https://b.example -proxy http://b.example:8080",  # redirect flag
    "-silent",                              # no inline target at all
])
def test_out_of_scope_or_uncheckable_targets_are_403(env, args):
    client = _client(env, _user())
    r = _call(client, "execute_nuclei", args)
    assert r.status_code == 403, (args, r.text)
    assert env.calls == []
    assert _audit_rows(env)[-1][3] == "denied"


def test_execute_endpoint_uses_the_same_gate(env):
    # The default policy sends port scans for approval: an analyst's direct call is that approval.
    assert _client(env, _user()).post(
        "/mcp/execute/execute_naabu", params={"args": "-host 10.20.3.4 -p 443"}).status_code == 200
    client = _client(env, _user(UserRole.ADMIN))
    assert client.post("/mcp/execute/execute_naabu", params={"args": "-host a.example"}).status_code == 403
    r = client.post("/mcp/execute/execute_naabu", params={"args": "-host 10.20.3.4 -p 443"})
    assert r.status_code == 200, r.text
    assert env.calls[-1][2] == ORG_B


def test_roe_scope_out_and_restricted_tool_are_403(env):
    _set(env, MODULE_RULES_OF_ENGAGEMENT, {
        "enabled": True, "document_hash": "h", "scope_in": ["*.b.example", "b.example", "10.20.0.0/16"],
        "scope_out": ["admin.b.example", "10.20.9.0/24"], "restricted_scan_types": ["sqlmap"],
        "requires_agent_confirmation": False})
    client = _client(env, _user())
    assert _call(client, "execute_httpx", "-u https://www.b.example").status_code == 200
    assert _call(client, "execute_httpx", "-u https://admin.b.example").status_code == 403
    assert _call(client, "execute_naabu", "-host 10.20.9.0/25").status_code == 403
    r = _call(client, "execute_sqlmap", "-u https://www.b.example/?id=1")
    assert r.status_code == 403 and "Rules of Engagement" in r.json()["detail"]


def test_roe_without_accepted_document_refuses(env):
    _set(env, MODULE_RULES_OF_ENGAGEMENT, {"enabled": True, "document_hash": "", "document_text": ""})
    assert _call(_client(env, _user()), "execute_httpx", "-u https://b.example").status_code == 403


def test_policy_deny_and_confirm(env):
    _set(env, MODULE_AGENT, {"tool_confirmation_enabled": True,
                             "tool_confirmation_policy": {"execute_sqlmap": "confirm",
                                                          "execute_nikto": "deny"}})
    analyst, admin = _user(), _user(UserRole.ADMIN, uid=21)
    sqlmap = "-u https://b.example/?id=1"
    # deny: nobody
    assert _call(_client(env, admin), "execute_nikto", "-h https://b.example").status_code == 403
    # confirm from the tool policy: the analyst's own direct call is the person's decision
    r = _call(_client(env, analyst), "execute_sqlmap", sqlmap)
    assert r.status_code == 200, r.text
    assert _audit_rows(env)[-1][4]["approved_by_admin"] is False
    r = _call(_client(env, admin), "execute_sqlmap", sqlmap)
    assert r.status_code == 200, r.text
    assert _audit_rows(env)[-1][4]["approved_by_admin"] is True
    # an admin still cannot leave scope
    assert _call(_client(env, admin), "execute_sqlmap", "-u https://a.example/?id=1").status_code == 403


def test_roe_requiring_confirmation_makes_active_tools_admin_only(env):
    _set(env, MODULE_RULES_OF_ENGAGEMENT, {"enabled": True, "document_hash": "h",
                                           "requires_agent_confirmation": True})
    analyst = _client(env, _user())
    assert _call(analyst, "execute_httpx", "-u https://b.example").status_code == 200  # light recon
    assert _call(analyst, "execute_nuclei", "-u https://b.example").status_code == 403
    assert _call(_client(env, _user(UserRole.ADMIN)), "execute_nuclei",
                 "-u https://b.example").status_code == 200


def test_user_without_org_is_refused(env):
    r = _call(_client(env, _user(org=None, superuser=True)), "execute_httpx", "-u https://b.example")
    assert r.status_code == 403


def test_help_tools_need_no_target(env):
    r = _client(env, _user()).post("/mcp/call", json={"tool_name": "nuclei_help", "arguments": {}})
    assert r.status_code == 200


def test_extract_targets_shapes():
    assert extract_targets("execute_curl", {"args": "-sk https://x.b.example:8443/a?q=1"}) == ["x.b.example"]
    assert extract_targets("execute_nmap", {"args": "-sV -p 1-100 10.20.1.1 b.example"}) == [
        "10.20.1.1", "b.example"]
    assert extract_targets("execute_ffuf", {"args": "-u https://b.example/FUZZ -w words.txt"}) == ["b.example"]
    assert extract_targets("execute_interceptor",
                           {"args": '{"url": "https://b.example", "extra": ["http://c.example"]}'}) == [
        "b.example", "c.example"]
    assert extract_targets("scan_js_urls_for_secrets", {"urls": ["https://cdn.b.example/a.js"]}) == [
        "cdn.b.example"]
    assert extract_targets("execute_hydra", {"args": "-l admin -P pw.txt ssh://10.20.1.1"}) == ["10.20.1.1"]
    with pytest.raises(DirectCallRefused):
        extract_targets("execute_nmap", {"args": "-iL hosts.txt"})
    with pytest.raises(DirectCallRefused):
        extract_targets("execute_curl", {"args": "--resolve b.example:443:1.2.3.4 https://b.example"})


def test_analyst_active_scans_but_never_auto_and_confirm_rules_stay_admin(env, monkeypatch):
    from app.core.config import settings

    analyst = _client(env, _user())
    # A never-auto tool always needs an admin.
    assert _call(analyst, "execute_masscan", "-p 443 10.20.3.4").status_code == 403
    # An explicit org confirm rule needs an admin.
    _set(env, MODULE_AGENT, {"tool_confirmation_enabled": True,
                             "tool_confirmation_policy": {"execute_nmap": "confirm"},
                             "interception_rules": [{"id": "r1", "action": "confirm", "match_type": "tool",
                                                     "tool": "execute_nmap", "priority": 10}]})
    assert _call(analyst, "execute_nmap", "-sV 10.20.3.4").status_code == 403
    assert _call(_client(env, _user(UserRole.ADMIN, uid=22)), "execute_nmap",
                 "-sV 10.20.3.4").status_code == 200
    # Without the rule the analyst may run it; the setting switches that path off.
    _set(env, MODULE_AGENT, {"tool_confirmation_enabled": True,
                             "tool_confirmation_policy": {"execute_nmap": "confirm"},
                             "interception_rules": []})
    r = _call(analyst, "execute_nmap", "-sV 10.20.3.4")
    assert r.status_code == 200, r.text
    monkeypatch.setattr(settings, "MCP_DIRECT_ANALYST_ACTIVE_SCANS", False)
    assert _call(analyst, "execute_nmap", "-sV 10.20.3.4").status_code == 403
