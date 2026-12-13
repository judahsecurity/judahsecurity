"""Registered MCP servers: validation, encrypted headers, tool cache, specialist access."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.api.deps import get_db, require_admin, require_analyst
from app.api.routes import mcp_registry as routes
from app.db.database import Base
from app.models.mcp_server_registry import McpServerRegistration
from app.models.organization import Organization
from app.models.user import UserRole
from app.services import mcp_registry, net_guard
from app.services.agent import mcp_client


class FakeSession:
    def __init__(self, tools):
        self.tools = tools
        self.closed = False

    def close(self):
        self.closed = True


@pytest.fixture
def env(monkeypatch):
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda *a, **k: None)
    monkeypatch.setattr(net_guard, "_default_resolver", lambda h, p: ["10.1.2.3"])
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[Organization.__table__, McpServerRegistration.__table__])
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add_all([Organization(id=7, name="Acme"), Organization(id=8, name="Other")])
        db.commit()
    monkeypatch.setattr(mcp_registry, "_session", factory)
    handshakes, calls = [], []

    def handshake(url, name, transport, headers=None):
        handshakes.append((url, transport, dict(headers or {})))
        return FakeSession([{"name": "repeater_send", "description": "Send", "inputSchema": {"type": "object"}},
                            {"name": "proxy_history"}])

    monkeypatch.setattr(mcp_client, "registered_handshake", handshake)
    monkeypatch.setattr(mcp_client, "call_registered",
                        lambda org, key, name, url, transport, headers, tool, args:
                        calls.append((org, name, tool, args, headers)) or {"ok": True})
    user = SimpleNamespace(id=1, email="admin@example.test", organization_id=7, is_superuser=False,
                           role=UserRole.ADMIN)
    app = FastAPI()
    app.include_router(routes.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_admin] = lambda: user
    app.dependency_overrides[require_analyst] = lambda: user
    return SimpleNamespace(client=TestClient(app), factory=factory, handshakes=handshakes, calls=calls)


def test_validation():
    name, url, transport, headers, specs = mcp_registry.validate(
        "Burp", "http://127.0.0.1:9876/sse", "SSE", {"X-Api-Key": "k"}, ["Injection", "injection", "*"])
    assert (name, transport, specs) == ("burp", "sse", ["injection", "*"])
    with pytest.raises(mcp_registry.RegistryError):
        mcp_registry.validate("x", "http://169.254.169.254/", "http", {}, [])
    with pytest.raises(mcp_registry.RegistryError):
        mcp_registry.validate("x", "http://127.0.0.1/", "stdio", {}, [])
    with pytest.raises(mcp_registry.RegistryError):
        mcp_registry.validate("bad name!", "http://127.0.0.1/", "http", {}, [])
    with pytest.raises(mcp_registry.RegistryError):
        mcp_registry.validate("x", "http://127.0.0.1/", "http", {"Bad\nHeader": "v"}, [])


def test_crud_refresh_and_masked_headers(env):
    created = env.client.post("/mcp/servers", json={
        "name": "caido", "url": "http://caido.internal:8080/mcp", "headers": {"Authorization": "Bearer supersecret-token"},
        "allowed_specialists": ["injection"]})
    assert created.status_code == 201, created.text
    out = created.json()
    assert "supersecret" not in str(out) and out["headers"]["Authorization"].startswith("****")
    assert env.client.post("/mcp/servers", json={"name": "caido", "url": "http://x.internal/"}).status_code == 409
    refreshed = env.client.post(f"/mcp/servers/{out['id']}/refresh").json()
    assert [t["name"] for t in refreshed["tools"]] == ["repeater_send", "proxy_history"]
    assert env.handshakes[-1][2] == {"Authorization": "Bearer supersecret-token"}
    # Masked header sent back keeps the stored secret.
    updated = env.client.put(f"/mcp/servers/{out['id']}", json={
        "name": "caido", "url": out["url"], "headers": out["headers"], "enabled": True,
        "allowed_specialists": ["injection", "api_authz"]}).json()
    assert updated["allowed_specialists"] == ["injection", "api_authz"] and updated["tools"]
    with env.factory() as db:
        assert mcp_registry.headers_of(db.get(McpServerRegistration, out["id"])) == {
            "Authorization": "Bearer supersecret-token"}
    assert env.client.delete(f"/mcp/servers/{out['id']}").status_code == 204
    assert env.client.get("/mcp/servers").json() == []


def add(env, org=7, name="burp", specialists=(), enabled=True, tools=("repeater_send",)):
    with env.factory() as db:
        row = McpServerRegistration(organization_id=org, name=name, url="http://127.0.0.1:9876/mcp",
                                    transport="http", enabled=enabled, allowed_specialists=list(specialists),
                                    tools_cache=[{"name": t} for t in tools])
        db.add(row)
        db.commit()


def test_agent_access_rules(env):
    add(env, specialists=["injection"])
    add(env, name="private", specialists=[])
    add(env, name="off", enabled=False)
    add(env, org=8, name="theirs", specialists=["*"])
    assert mcp_registry.call(7, "burp", "repeater_send", {"raw": "GET /"}) == {"ok": True}
    assert mcp_registry.call(7, "burp", "repeater_send", {}, specialist="injection") == {"ok": True}
    with pytest.raises(mcp_registry.RegistryError, match="may not use"):
        mcp_registry.call(7, "private", "repeater_send", {}, specialist="injection")
    with pytest.raises(mcp_registry.RegistryError, match="no enabled"):
        mcp_registry.call(7, "off", "repeater_send", {})
    with pytest.raises(mcp_registry.RegistryError, match="no enabled"):
        mcp_registry.call(7, "theirs", "repeater_send", {})
    with pytest.raises(mcp_registry.RegistryError, match="not a tool"):
        mcp_registry.call(7, "burp", "shell_exec", {})
    assert mcp_registry.specialist_has_servers(7, "injection")
    assert not mcp_registry.specialist_has_servers(7, "xss")
    text = mcp_registry.describe_for_agent(7, "injection")
    assert "burp" in text and "private" not in text and "theirs" not in text


@pytest.mark.asyncio
async def test_agent_tool_uses_registry(env, monkeypatch):
    from app.services.agent import tools as agent_tools

    add(env)
    monkeypatch.setattr(agent_tools, "get_tenant_context", lambda: (1, 7))
    manager = agent_tools.ASMToolsManager.__new__(agent_tools.ASMToolsManager)
    out = await manager.mcp_registry_call("burp", "repeater_send", {"raw": "x"})
    assert out == '{"ok": true}'
    listed = await manager.mcp_registry_list()
    assert "burp" in listed
