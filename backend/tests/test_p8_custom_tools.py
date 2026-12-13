"""Custom tools (P23): validation, gate enforcement, scope, isolation, routes; catalog (P24)."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, require_admin, require_analyst
from app.api.routes import agent_custom_tools
from app.models.agent_custom_tool import AgentCustomTool
from app.models.asset import Asset
from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.project_settings import ProjectSettings, default_agent_config
from app.services.agent import confirmation_service as confirmation
from app.services.agent import custom_tools, interception_store

HTTP_TOOL = {
    "name": "acme_lookup",
    "description": "Look up an order in the ACME API",
    "kind": "http",
    "parameters_schema": {"type": "object", "properties": {
        "order_id": {"type": "string", "maxLength": 20, "pattern": "[0-9]+"},
        "verbose": {"type": "boolean"}}, "required": ["order_id"]},
    "config": {"method": "GET", "url": "{{target}}/api/orders/{{order_id}}?v={{verbose}}",
               "headers": {"Authorization": "Bearer {{secret.TOKEN}}"}},
    "secrets": {"TOKEN": "super-secret-token-123"},
    "allowed_specialists": ["api_authz"],
}


# -- definition / params ------------------------------------------------------------


def _validate(**changes):
    body = {**HTTP_TOOL, **changes}
    return custom_tools.validate_definition(body["name"], body["description"], body["kind"],
                                            body["parameters_schema"], body["config"],
                                            body["secrets"], body["allowed_specialists"])


def test_definition_validation():
    clean = _validate()
    assert clean["config"]["method"] == "GET" and clean["secrets"] == {"TOKEN": "super-secret-token-123"}
    with pytest.raises(custom_tools.CustomToolError, match="host"):
        _validate(config={"url": "https://{{order_id}}.evil.test/"},
                  parameters_schema={"properties": {"order_id": {"type": "string"}}})
    with pytest.raises(custom_tools.CustomToolError, match="secrets are not allowed"):
        _validate(config={"url": "{{target}}/?k={{secret.TOKEN}}"})
    with pytest.raises(custom_tools.CustomToolError, match="unknown secret"):
        _validate(config={"url": "{{target}}/", "headers": {"X": "{{secret.NOPE}}"}})
    with pytest.raises(custom_tools.CustomToolError, match="unknown parameter"):
        _validate(config={"url": "{{target}}/{{missing}}"})
    with pytest.raises(custom_tools.CustomToolError, match="header name"):
        _validate(config={"url": "{{target}}/", "headers": {"Host": "x"}})
    with pytest.raises(custom_tools.CustomToolError, match="name"):
        _validate(name="Bad Name")


def test_params_validation_and_rendering():
    schema = _validate()["parameters_schema"]
    with pytest.raises(custom_tools.CustomToolError, match="missing required"):
        custom_tools.validate_params(schema, {})
    with pytest.raises(custom_tools.CustomToolError, match="unknown parameter"):
        custom_tools.validate_params(schema, {"order_id": "1", "x": 1})
    with pytest.raises(custom_tools.CustomToolError, match="pattern"):
        custom_tools.validate_params(schema, {"order_id": "1;DROP"})
    values = custom_tools.validate_params(schema, {"order_id": "42", "verbose": True})
    request = custom_tools.render_http(_validate()["config"], values,
                                       {"TOKEN": "tkn"}, "https://app.acme.test/login")
    assert request["url"] == "https://app.acme.test/api/orders/42?v=true"
    assert request["headers"]["Authorization"] == "Bearer tkn"


def test_json_body_keeps_types():
    clean = _validate(config={"method": "POST", "url": "{{target}}/x", "body_type": "json",
                              "body": '{"id": "{{order_id}}", "flag": "{{verbose}}", "note": "n-{{order_id}}"}'})
    request = custom_tools.render_http(clean["config"], {"order_id": "7", "verbose": False}, {},
                                       "https://a.test")
    assert request["json"] == {"id": "7", "flag": False, "note": "n-7"}


# -- confirmation gate ----------------------------------------------------------------


@pytest.fixture
def gate_env(monkeypatch):
    policy = default_agent_config()
    store = confirmation.ConfirmationStore()
    monkeypatch.setattr(confirmation, "_load_policy", lambda _org: policy)
    monkeypatch.setattr(confirmation, "_roe_requires_confirmation", lambda _org: False)
    monkeypatch.setattr(confirmation, "get_store", lambda: store)

    async def fake_controls(_session_id):
        return {"turbo": False, "rules": []}

    monkeypatch.setattr(interception_store, "session_controls", fake_controls)
    return policy


@pytest.mark.asyncio
async def test_custom_tool_calls_default_to_confirm_even_with_gate_off(gate_env):
    args = {"tool": "acme_lookup", "params": {"order_id": "1"}}
    assert (await confirmation.gate("custom_tool_call", dict(args), 7, "s1"))["decision"] == "confirm"
    gate_env["tool_confirmation_enabled"] = False
    assert (await confirmation.gate("custom_tool_call", dict(args), 7, "s1"))["decision"] == "confirm"
    # A broad "*" auto policy for built-ins does not cover custom tools by accident...
    gate_env["tool_confirmation_policy"] = {"execute_*": "auto"}
    assert (await confirmation.gate("custom_tool_call", dict(args), 7, "s1"))["decision"] == "confirm"
    # ...but an explicit custom:<name> entry does.
    gate_env["tool_confirmation_policy"] = {"custom:acme_lookup": "auto"}
    assert (await confirmation.gate("custom_tool_call", dict(args), 7, "s1"))["decision"] == "auto"
    gate_env["tool_confirmation_policy"] = {"custom:*": "deny"}
    assert (await confirmation.gate("custom_tool_call", dict(args), 7, "s1"))["decision"] == "deny"
    assert "custom_tool_call" not in confirmation.READONLY_TOOLS
    assert "custom_tool_list" in confirmation.READONLY_TOOLS


# -- execution --------------------------------------------------------------------------


def _row(**changes):
    clean = _validate(**changes)
    from app.services.secret_box import encrypt_json

    return SimpleNamespace(name=clean["name"], kind=clean["kind"], parameters_schema=clean["parameters_schema"],
                           config=clean["config"], secrets_encrypted=encrypt_json(clean["secrets"]),
                           allowed_specialists=clean["allowed_specialists"], description="d")


class Scope:
    def __init__(self, hosts):
        self._assessment_scope = set(hosts)
        self._fallback_target = ""
        self._scoped_policy_applied = False


@pytest.mark.asyncio
async def test_http_tool_never_leaves_scope(monkeypatch):
    sent = []

    class FakeClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, **kwargs):
            sent.append(kwargs)
            return SimpleNamespace(status_code=200, text="ok super-secret-token-123",
                                   headers={"content-type": "text/plain"})

    import httpx
    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_httpx_options", lambda **_: {})
    row = _row()
    denied = await custom_tools.execute(row, {"order_id": "1"}, Scope({"other.test"}),
                                        target="https://app.acme.test")
    assert denied["error"] == "scope_denied" and sent == []
    ok = await custom_tools.execute(row, {"order_id": "1"}, Scope({"app.acme.test"}),
                                    target="https://app.acme.test")
    assert ok["status"] == 200 and len(sent) == 1
    assert "super-secret-token-123" not in ok["output"]  # redacted
    # A write method outside policy is refused before sending.
    post = _row(config={"method": "DELETE", "url": "{{target}}/api/orders/{{order_id}}"})
    scoped = Scope({"app.acme.test"})
    refused = await custom_tools.execute(post, {"order_id": "1"}, scoped, target="https://app.acme.test")
    assert refused["error"] == "scope_denied" and len(sent) == 1


@pytest.mark.asyncio
async def test_sandbox_script_refused_without_isolation(monkeypatch):
    row = _row(kind="sandbox_script", config={"script": "print(PARAMS)"})
    monkeypatch.setattr("app.services.agent.custom_probe.custom_probe_mode", lambda: "inprocess")
    result = await custom_tools.execute(row, {"order_id": "1"}, Scope({"a.test"}))
    assert result["error"] == "isolation_unavailable"
    called = []

    async def fake_isolated(source, **kwargs):
        called.append((source, kwargs))
        return {"ok": True, "stdout": "done", "exit_code": 0}

    monkeypatch.setattr("app.services.agent.custom_probe.custom_probe_mode", lambda: "isolated")
    monkeypatch.setattr("app.services.agent.custom_probe.run_custom_probe_isolated", fake_isolated)
    result = await custom_tools.execute(row, {"order_id": "1"}, Scope({"a.test"}))
    assert result["success"] and called[0][1]["allowed_hosts"] == ["a.test"]
    assert 'PARAMS = json.loads(\'{"order_id": "1"}\')' in called[0][0]


def test_script_definition_is_checked_by_probe_sandbox():
    with pytest.raises(custom_tools.CustomToolError, match="probe sandbox"):
        _validate(kind="sandbox_script", config={"script": "import os\nos.system('id')"})


# -- routes -------------------------------------------------------------------------------


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (Organization, ProjectSettings, AgentCustomTool):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    import app.services.platform_audit as platform_audit
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append(action))
    monkeypatch.setattr(agent_custom_tools, "_in_scope_target",
                        lambda db, org, target: "app.acme.test" if org == 7 else (_ for _ in ()).throw(
                            agent_custom_tools.HTTPException(status_code=403, detail="no")))
    user = SimpleNamespace(id=1, email="admin@example.test", organization_id=7, is_superuser=False)
    app = FastAPI()
    app.include_router(agent_custom_tools.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_analyst] = lambda: user
    app.dependency_overrides[require_admin] = lambda: user
    return SimpleNamespace(client=TestClient(app), user=user, audits=audits, factory=factory)


def test_routes_mask_secrets_and_isolate_tenants(env):
    created = env.client.post("/agent/custom-tools", json=HTTP_TOOL)
    assert created.status_code == 201, created.text
    body = created.json()
    assert "super-secret-token-123" not in created.text
    assert body["policy"] == "confirm" and body["policy_key"] == "custom:acme_lookup"
    tool_id = body["id"]
    # Saving the masked value back keeps the stored secret.
    update = {**HTTP_TOOL, "secrets": body["secrets"], "description": "Updated"}
    assert env.client.put(f"/agent/custom-tools/{tool_id}", json=update).status_code == 200
    with env.factory() as db:
        row = db.get(AgentCustomTool, tool_id)
        assert custom_tools.secrets_of(row) == {"TOKEN": "super-secret-token-123"}

    env.user.organization_id = 8
    assert env.client.get("/agent/custom-tools").json() == []
    assert env.client.put(f"/agent/custom-tools/{tool_id}", json=update).status_code == 404
    assert env.client.post(f"/agent/custom-tools/{tool_id}/test",
                           json={"target": "app.acme.test"}).status_code == 404
    assert env.client.delete(f"/agent/custom-tools/{tool_id}").status_code == 404
    env.user.organization_id = 7
    assert "agent.custom_tool.create" in env.audits


def test_tool_catalog_and_policy_editing(env):
    env.client.post("/agent/custom-tools", json=HTTP_TOOL)
    catalog = env.client.get("/agent/tool-catalog").json()
    by_name = {t["name"]: t for t in catalog["tools"]}
    assert by_name["query_assets"]["classification"] == "read_only"
    assert by_name["execute_httpx"]["classification"] == "safe_recon"
    assert by_name["execute_sqlmap"]["classification"] == "confirm"
    assert by_name["custom:acme_lookup"]["classification"] == "confirm"
    assert by_name["custom_tool_call"]["description"]

    resp = env.client.put("/agent/tool-catalog/policy", json={"tool": "custom:acme_lookup", "decision": "auto"})
    assert resp.status_code == 200
    resp = env.client.put("/agent/tool-catalog/policy", json={"tool": "execute_sqlmap", "decision": "deny"})
    assert resp.status_code == 200
    by_name = {t["name"]: t for t in env.client.get("/agent/tool-catalog").json()["tools"]}
    assert by_name["custom:acme_lookup"]["effective"] == "auto"
    assert by_name["execute_sqlmap"]["effective"] == "deny"
    assert env.client.put("/agent/tool-catalog/policy",
                          json={"tool": "execute_sqlmap", "decision": None}).status_code == 200
    assert env.client.put("/agent/tool-catalog/policy",
                          json={"tool": "nonexistent_tool", "decision": "auto"}).status_code == 404
    assert env.client.put("/agent/tool-catalog/policy",
                          json={"tool": "custom:missing", "decision": "auto"}).status_code == 404
    assert env.client.put("/agent/tool-catalog/policy",
                          json={"tool": "query_assets", "decision": "maybe"}).status_code == 422
    assert env.audits.count("agent.tool_policy.update") == 3


def test_test_endpoint_requires_in_scope_asset(env, monkeypatch):
    tool_id = env.client.post("/agent/custom-tools", json=HTTP_TOOL).json()["id"]
    seen = {}

    async def fake_execute(row, params, scope, *, target="", test=False):
        seen["scope"] = scope._assessment_scope
        return {"success": True, "status": 200}

    monkeypatch.setattr(custom_tools, "execute", fake_execute)
    resp = env.client.post(f"/agent/custom-tools/{tool_id}/test",
                           json={"target": "https://app.acme.test", "params": {"order_id": "1"}})
    assert resp.status_code == 200 and seen["scope"] == {"app.acme.test"}
    assert "agent.custom_tool.test" in env.audits


def test_in_scope_target_matches_org_assets():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Organization.__table__.create(engine)
    Asset.__table__.create(engine)
    db = sessionmaker(bind=engine)()
    from app.models.asset import AssetType

    db.add(Asset(name="acme", value="acme.test", asset_type=AssetType.DOMAIN, organization_id=7, in_scope=True))
    db.add(Asset(name="x", value="other.test", asset_type=AssetType.DOMAIN, organization_id=8, in_scope=True))
    db.commit()
    real = agent_custom_tools.__dict__["_in_scope_target"]
    assert real(db, 7, "https://app.acme.test/x") == "app.acme.test"
    with pytest.raises(agent_custom_tools.HTTPException):
        real(db, 7, "other.test")
    with pytest.raises(agent_custom_tools.HTTPException):
        real(db, 7, "evilacme.test")
