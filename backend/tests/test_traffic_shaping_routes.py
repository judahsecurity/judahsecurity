"""P11 routes: rules, hooks (versions, preview), settings, proxies, scope
requests (RoE can never be bypassed), noise status, CA download."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, require_admin, require_analyst, require_viewer
from app.api.routes import agent_traffic_shaping as routes
from app.models.agent_traffic_shaping import (
    AgentRewriteRule, AgentScopeRequest, AgentSigningHook, AgentSigningHookVersion,
    AgentTrafficSettings, AgentUpstreamProxy,
)
from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.project_settings import MODULE_RULES_OF_ENGAGEMENT, ProjectSettings
from app.models.user import UserRole
from app.services.agent import scope_requests
from app.services.agent import traffic_shaping_store as store

ORG = 7


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (Organization, ProjectSettings, AgentRewriteRule, AgentScopeRequest,
                  AgentSigningHook, AgentSigningHookVersion, AgentTrafficSettings,
                  AgentUpstreamProxy):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(store, "_session", factory)
    monkeypatch.setattr(scope_requests, "_db", factory)
    store.invalidate()
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    import app.api.routes.agent as agent_routes

    monkeypatch.setattr(agent_routes, "_require_session_org", lambda db, user, sid: ORG)
    resolved = {"addresses": ["93.184.216.34"]}
    monkeypatch.setattr(scope_requests, "resolver", lambda host: list(resolved["addresses"]))

    user = SimpleNamespace(id=1, email="lead@example.test", username="lead",
                           organization_id=ORG, is_superuser=False, role=UserRole.ADMIN)
    app = FastAPI()
    app.include_router(routes.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    for dep in (require_viewer, require_analyst, require_admin):
        app.dependency_overrides[dep] = lambda: user
    yield SimpleNamespace(client=TestClient(app), factory=factory, audits=audits,
                          resolved=resolved)
    store.invalidate()


def set_roe(env, **config):
    db = env.factory()
    try:
        ProjectSettings.set_config(db, ORG, MODULE_RULES_OF_ENGAGEMENT, config)
        db.commit()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Scope requests
# ---------------------------------------------------------------------------


def file(host, session="s1"):
    return scope_requests.file_request(ORG, session, host, "the app calls its API there")


def decide(env, request_id, approve=True):
    return env.client.post(f"/agent/scope-requests/{request_id}/decide",
                           json={"approve": approve, "note": "ok"})


def test_roe_excluded_host_can_never_be_filed_or_approved(env):
    # RoE enforcement off: explicit exclusions still win.
    set_roe(env, enabled=False, scope_out=["*.excluded.test", "198.51.100.0/24"])
    with pytest.raises(scope_requests.ScopeRequestRefused, match="excluded"):
        file("api.excluded.test")
    # Filed before the exclusion existed: approval is still refused.
    request = file("api.partner.test")
    set_roe(env, enabled=False, scope_out=["*.excluded.test", "198.51.100.0/24",
                                           "api.partner.test"])
    response = decide(env, request["id"])
    assert response.status_code == 403 and "excluded" in response.json()["detail"]
    assert scope_requests.get_request(request["id"])["status"] == "pending"
    assert env.audits[-1][0] == "agent.scope.approve_refused"


def test_exclusion_by_resolved_address_blocks_approval(env):
    set_roe(env, enabled=False, scope_out=["198.51.100.0/24"])
    request = file("cdn.partner.test")
    env.resolved["addresses"] = ["198.51.100.20"]
    response = decide(env, request["id"])
    assert response.status_code == 403 and "198.51.100.20" in response.json()["detail"]


def test_private_addresses_are_refused(env):
    request = file("internal.partner.test")
    env.resolved["addresses"] = ["10.0.0.5"]
    assert decide(env, request["id"]).status_code == 403


def test_roe_scope_in_must_cover_host_when_enforced(env):
    set_roe(env, enabled=True, document_hash="abc", scope_in=["example.test"])
    with pytest.raises(scope_requests.ScopeRequestRefused):
        file("api.other.test")
    request = file("api.example.test")
    assert decide(env, request["id"]).status_code == 200


def test_approval_pins_addresses_and_feeds_policy(env):
    request = file("api.partner.test")
    assert file("api.partner.test")["id"] == request["id"]  # one request per host
    listed = env.client.get("/agent/scope-requests", params={"status": "pending"}).json()
    assert [r["host"] for r in listed["requests"]] == ["api.partner.test"]
    out = decide(env, request["id"]).json()
    assert out["status"] == "approved" and out["pinned_addresses"] == ["93.184.216.34"]
    assert store.load_policy(ORG, "s1").pins == {"api.partner.test": ["93.184.216.34"]}
    assert decide(env, request["id"]).status_code == 403  # already decided
    denied = file("api.second.test")
    assert decide(env, denied["id"], approve=False).json()["status"] == "denied"
    assert scope_requests.get_request(denied["id"])["status"] == "denied"
    assert [a[0] for a in env.audits].count("agent.scope.approved") == 1


def test_scope_request_input_is_one_host():
    for bad in ("https://a.test/", "*.a.test", "a.test:8443", "user@a.test", "-bad-.test"):
        with pytest.raises(scope_requests.ScopeRequestRefused):
            scope_requests.normalize_host(bad)
    assert scope_requests.normalize_host("API.Partner.test.") == "api.partner.test"


# ---------------------------------------------------------------------------
# Rewrite rules
# ---------------------------------------------------------------------------


def test_rule_crud_and_policy(env):
    body = {"name": "strip csp", "phase": "response", "enabled": True,
            "actions": [{"type": "remove_header", "name": "Content-Security-Policy"}]}
    created = env.client.post("/agent/traffic-rules", json=body)
    assert created.status_code == 201
    rule_id = created.json()["id"]
    assert env.client.post("/agent/traffic-rules", json={**body, "actions": [
        {"type": "set_header", "name": "Host", "value": "x"}]}).status_code == 422
    session_rule = env.client.post("/agent/traffic-rules", json={
        "name": "s", "session_id": "s9", "enabled": True,
        "actions": [{"type": "set_header", "name": "X-S", "value": "1"}]}).json()
    assert [r.id for r in store.load_policy(ORG, "s1").rules] == [rule_id]
    store.invalidate()
    assert sorted(r.id for r in store.load_policy(ORG, "s9").rules) == [rule_id, session_rule["id"]]
    updated = env.client.put(f"/agent/traffic-rules/{rule_id}", json={**body, "enabled": False})
    assert updated.json()["enabled"] is False
    assert store.load_policy(ORG, "s1").rules == []
    tested = env.client.post("/agent/traffic-rules/test", json={
        "rule": body, "sample": {"url": "https://a.test/", "status": 200,
                                 "response_headers": {"Content-Security-Policy": "x"}}}).json()
    assert tested["applied"] and tested["after"]["headers"] == []
    assert env.client.delete(f"/agent/traffic-rules/{rule_id}").status_code == 204
    assert env.client.put(f"/agent/traffic-rules/{rule_id}", json=body).status_code == 404


# ---------------------------------------------------------------------------
# Signing hooks
# ---------------------------------------------------------------------------


HOOK = {"name": "partner hmac", "fail_mode": "closed", "enabled": True,
        "secrets": {"key": "Jefe-super-secret"},
        "spec": {"steps": [{"type": "hmac", "var": "sig", "secret": "key",
                            "template": "{method} {path}", "header": "X-Sig"}]}}


def test_hook_versions_rollback_and_secrets_masked(env):
    created = env.client.post("/agent/signing-hooks", json=HOOK)
    assert created.status_code == 201
    hook = created.json()
    assert hook["current_version"] == 1
    assert "Jefe-super-secret" not in created.text
    hook_id = hook["id"]
    # Update with the masked secret: the stored value is kept.
    v2 = {**HOOK, "secrets": hook["secrets"],
          "spec": {"steps": [{"type": "hmac", "var": "sig", "secret": "key",
                              "template": "{method} {path_query}", "header": "X-Sig"}]}}
    updated = env.client.put(f"/agent/signing-hooks/{hook_id}", json=v2).json()
    assert updated["current_version"] == 2
    policy = store.load_policy(ORG, "s1")
    assert policy.hooks[0].secrets == {"key": "Jefe-super-secret"}
    assert policy.hooks[0].spec["steps"][0]["template"] == "{method} {path_query}"
    rolled = env.client.post(f"/agent/signing-hooks/{hook_id}/rollback", json={"version": 1}).json()
    assert rolled["current_version"] == 3
    assert rolled["spec"]["steps"][0]["template"] == "{method} {path}"
    assert [v["version"] for v in rolled["versions"]] == [3, 2, 1]
    store.invalidate()
    assert store.load_policy(ORG, "s1").hooks[0].version == 3


def test_hook_preview_uses_stored_secret_without_echoing_it(env):
    hook_id = env.client.post("/agent/signing-hooks", json=HOOK).json()["id"]
    preview = env.client.post("/agent/signing-hooks/preview", json={
        "hook_id": hook_id, "sample": {"method": "GET", "url": "https://a.test/x?y=1"}})
    data = preview.json()
    assert data["ok"] and "Jefe-super-secret" not in preview.text
    import hashlib
    import hmac

    expected = hmac.new(b"Jefe-super-secret", b"GET /x", hashlib.sha256).hexdigest()
    assert ["X-Sig", expected] in data["request"]["headers"]
    bad = env.client.post("/agent/signing-hooks/preview", json={
        "spec": {"steps": [{"type": "set_header", "header": "X", "value": "{nope}"}]},
        "sample": {"url": "https://a.test/"}}).json()
    assert bad["ok"] is False and "unknown variable" in bad["error"]


# ---------------------------------------------------------------------------
# Settings, proxies
# ---------------------------------------------------------------------------


def test_settings_bounds_and_masking(env):
    assert env.client.put("/agent/traffic-settings", json={"retention_seconds": 60}).status_code == 422
    assert env.client.put("/agent/traffic-settings",
                          json={"keep_bound_evidence": False}).status_code == 422
    assert env.client.put("/agent/traffic-settings",
                          json={"identification_header_name": "Cookie"}).status_code == 422
    saved = env.client.put("/agent/traffic-settings", json={
        "retention_seconds": 7200, "identification_user_agent": "Acme-Pentest/1.0",
        "identification_header_name": "X-Pentest-ID", "identification_header_value": "eng-42",
        "search_backend": "brave", "search_keys": {"brave": "BSA-key-1234567890"}})
    assert saved.status_code == 200
    data = saved.json()
    assert data["effective_retention_seconds"] == 7200 and data["keep_bound_evidence"] is True
    assert "BSA-key-1234567890" not in saved.text and data["search_keys"]["brave"]
    assert store.search_config(ORG)["keys"] == {"brave": "BSA-key-1234567890"}
    policy = store.load_policy(ORG, "s1")
    assert (policy.user_agent, policy.header_name, policy.header_value) == (
        "Acme-Pentest/1.0", "X-Pentest-ID", "eng-42")
    # Masked key sent back unchanged keeps the stored one.
    env.client.put("/agent/traffic-settings", json={"search_keys": data["search_keys"]})
    store.invalidate()
    assert store.search_config(ORG)["keys"] == {"brave": "BSA-key-1234567890"}


def test_proxy_pool_credentials_and_selection(env):
    created = env.client.post("/agent/proxies", json={
        "name": "egress-eu", "scheme": "http", "host": "proxy.example.test", "port": 3128,
        "username": "u", "password": "p@ss/word"})
    assert created.status_code == 201
    proxy = created.json()
    assert "p@ss" not in created.text and proxy["has_password"]
    assert env.client.post("/agent/proxies", json={"name": "x", "scheme": "socks5",
                                                   "host": "h", "port": 1}).status_code == 422
    env.client.put("/agent/traffic-settings", json={"assessment_proxy_id": proxy["id"]})
    policy = store.load_policy(ORG, "s1")
    assert policy.upstream_proxy == "http://u:p%40ss%2Fword@proxy.example.test:3128"
    assert env.client.delete(f"/agent/proxies/{proxy['id']}").status_code == 204
    assert env.client.get("/agent/traffic-settings").json()["assessment_proxy_id"] is None


def test_noise_endpoint(env):
    data = env.client.get("/agent/sessions/s1/noise").json()
    assert "profile" in data and data["session_id"] == "s1" and "shaping" in data


def test_ca_download_never_returns_a_private_key(env, monkeypatch, tmp_path):
    bundle = tmp_path / "ca.pem"
    bundle.write_text("-----BEGIN PRIVATE KEY-----\nMIIBsecret\n-----END PRIVATE KEY-----\n"
                      "-----BEGIN CERTIFICATE-----\nMIIBcert=\n-----END CERTIFICATE-----\n")
    monkeypatch.setenv("AEGIS_ASSESSMENT_CA_BUNDLE", str(bundle))
    response = env.client.get("/agent/network/ca.pem", params={"source": "assessment"})
    assert response.status_code == 200
    assert "CERTIFICATE" in response.text and "PRIVATE" not in response.text
    assert "MIIBsecret" not in response.text
    monkeypatch.delenv("AEGIS_ASSESSMENT_CA_BUNDLE")
    assert env.client.get("/agent/network/ca.pem").status_code == 404


# ---------------------------------------------------------------------------
# Agent tool request_network_access
# ---------------------------------------------------------------------------


@pytest.fixture
def tool_manager(monkeypatch):
    from app.core.config import settings
    from app.services.agent.tools import ASMToolsManager, current_organization_id, current_session_id

    monkeypatch.setattr(settings, "AGENT_SCOPE_REQUEST_WAIT_SECONDS", 0)
    org = current_organization_id.set(ORG)
    session = current_session_id.set("tool-session")
    instance = ASMToolsManager()
    instance._assessment_scope.update({"app.test"})
    yield instance
    current_session_id.reset(session)
    current_organization_id.reset(org)


def test_tool_flow_pending_approved_denied_and_excluded(env, tool_manager):
    import asyncio

    from app.services.agent.assessment_scope import allowed_hosts

    run = lambda host: asyncio.run(tool_manager.request_network_access(host, "SSO"))  # noqa: E731
    assert run("app.test")["status"] == "in_scope"
    pending = run("api.partner.test")
    assert pending["status"] == "pending" and "api.partner.test" not in allowed_hosts(tool_manager)
    assert decide(env, pending["request_id"]).status_code == 200
    approved = run("api.partner.test")
    assert approved["status"] == "approved"
    assert "api.partner.test" in allowed_hosts(tool_manager)
    denied = run("other.partner.test")
    decide(env, denied["request_id"], approve=False)
    result = run("other.partner.test")
    assert result["status"] == "denied" and "do not ask again" in result["output"].lower()
    set_roe(env, enabled=False, scope_out=["*.blocked.test"])
    refused = run("x.blocked.test")
    assert refused["status"] == "refused" and refused["success"] is False


# -- sec1 ---------------------------------------------------------------------


def _deny_role():
    from fastapi import HTTPException

    raise HTTPException(status_code=403, detail="Operation not permitted for your role")


def test_rule_test_endpoint_needs_analyst_and_bounds_regex_time(env):
    import time

    body = {"name": "evil", "phase": "request",
            "match": {"path_regex": "^/(a|aa)+$"},
            "actions": [{"type": "replace_body", "pattern": "(a|aa)+$", "value": "x"}]}
    sample = {"url": "https://a.test/" + "a" * 3000 + "!", "method": "POST", "body": "a" * 5000 + "!"}
    env.client.app.dependency_overrides[require_analyst] = _deny_role
    assert env.client.post("/agent/traffic-rules/test",
                           json={"rule": body, "sample": sample}).status_code == 403
    env.client.app.dependency_overrides.pop(require_analyst)
    for dep in (require_analyst,):
        env.client.app.dependency_overrides[dep] = env.client.app.dependency_overrides[require_viewer]
    started = time.monotonic()
    response = env.client.post("/agent/traffic-rules/test", json={"rule": body, "sample": sample})
    assert response.status_code == 200
    assert response.json()["applied"] is False
    assert time.monotonic() - started < 3


def test_proxy_check_refuses_internal_hosts_and_hides_error_text(env, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_PROXY_CHECK_ALLOW_PRIVATE", False, raising=False)
    created = env.client.post("/agent/proxies", json={
        "name": "internal", "scheme": "http", "host": "169.254.169.254", "port": 80}).json()
    called = []

    async def fake_check(url, pinner=None):
        called.append(url)
        return {"ok": True}

    monkeypatch.setattr(routes, "check_proxy", fake_check)
    out = env.client.post(f"/agent/proxies/{created['id']}/check").json()
    assert out["last_health"]["ok"] is False and "refused" in out["last_health"]["error"]
    local = env.client.post("/agent/proxies", json={
        "name": "local", "scheme": "http", "host": "127.0.0.1", "port": 3128}).json()
    out = env.client.post(f"/agent/proxies/{local['id']}/check").json()
    assert "refused" in out["last_health"]["error"] and called == []
    monkeypatch.setattr(settings, "AGENT_PROXY_CHECK_ALLOW_PRIVATE", True, raising=False)
    env.client.post(f"/agent/proxies/{local['id']}/check")
    assert called  # private allowed by the operator switch
    # Metadata stays refused even then.
    out = env.client.post(f"/agent/proxies/{created['id']}/check").json()
    assert "refused" in out["last_health"]["error"] and len(called) == 1


def test_check_proxy_reports_only_the_exception_class():
    import asyncio

    result = asyncio.run(routes.check_proxy("http://127.0.0.1:9"))
    assert result["ok"] is False and ":" not in result["error"] and " " not in result["error"]
