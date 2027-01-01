"""Platform-wide access control: accounts, tenants, anonymous routes, rate limits."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.core.security import create_access_token, create_refresh_token, get_password_hash
from app.db.database import Base, get_db
from app.models.acquisition import Acquisition
from app.models.asset import Asset, AssetType
from app.models.label import Label
from app.models.organization import Organization
from app.models.user import User, UserRole
from app.models.vulnerability import Severity, Vulnerability

OWN, OTHER = 1, 2
API = settings.API_PREFIX
PASSWORD_HASH = get_password_hash("correct horse battery")


@pytest.fixture(scope="module")
def app():
    # Importing app.main creates tables on the configured database. These tests
    # bring their own, and CI has none.
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Base.metadata, "create_all", lambda *args, **kwargs: None)
        from app.main import app as platform

    return platform


@pytest.fixture()
def factory(app, monkeypatch):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    maker = sessionmaker(bind=engine)
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", maker)
    with maker() as db:
        for org_id in (OWN, OTHER):
            db.add(Organization(id=org_id, name=f"Org {org_id}"))
            db.flush()
            db.add(Asset(id=org_id, name=f"host{org_id}", value=f"host{org_id}.example",
                         asset_type=AssetType.DOMAIN, organization_id=org_id))
            db.add(Label(id=org_id, name=f"label{org_id}", color="#112233", organization_id=org_id))
            db.add(Acquisition(id=org_id, target_name=f"Target {org_id}", organization_id=org_id))
            db.flush()
            db.add(Vulnerability(id=org_id, title=f"Finding {org_id}", severity=Severity.HIGH,
                                 asset_id=org_id))
        for uid, name, role, org, extra in (
            (1, "admin", UserRole.ADMIN, OWN, {}),
            (2, "viewer", UserRole.VIEWER, OWN, {}),
            (3, "root", UserRole.ADMIN, OWN, {"is_superuser": True}),
            (4, "stranger", UserRole.VIEWER, OTHER, {}),
            (5, "disabled", UserRole.ADMIN, OWN, {"is_active": False}),
            (6, "pending", UserRole.ADMIN, OWN, {"must_change_password": True}),
            (7, "analyst", UserRole.ANALYST, OWN, {}),
        ):
            db.add(User(id=uid, username=name, email=f"{name}@acme-corp.com", role=role,
                        organization_id=org, hashed_password=PASSWORD_HASH, **extra))
        db.commit()

    def db_override():
        with maker() as db:
            yield db

    app.dependency_overrides[get_db] = db_override
    yield maker
    app.dependency_overrides.pop(get_db, None)
    engine.dispose()


@pytest.fixture()
def call(app, factory):
    client = TestClient(app)  # no "with": startup jobs must not run

    def request(method, path, user=None, **kwargs):
        headers = kwargs.pop("headers", {})
        if user:
            headers["Authorization"] = f"Bearer {create_access_token({'sub': user})}"
        return client.request(method, API + path, headers=headers, **kwargs)

    return request


# ── Anonymous routes ─────────────────────────────────────────────────────────

# Adding a route here is a decision to publish it on the internet. Routes that
# authenticate with something other than a user's JWT are noted.
ANONYMOUS_ROUTES = {
    "GET /", "GET /api/v1", "GET /health",
    "GET /auth/config", "POST /auth/login", "POST /auth/refresh", "POST /auth/register",
    # Static reference lists
    "GET /asset-inventory/template", "GET /labels/colors", "GET /scan-config/default-ports",
    "GET /scan-schedules/critical-ports", "GET /scan-schedules/ics-ot-ports",
    "GET /scan-schedules/scan-types", "GET /scans/scan-types", "GET /tools/categories",
    "GET /waybackurls/interesting-patterns",
    # JWT in the first WebSocket message, or in the query string for <img>
    "WS /agent/ws/{session_id}", "WS /pentest/ws/{session_id}",
    "GET /screenshots/image/{screenshot_id}",
    # Machine callers: API keys, per-run tokens or the worker token
    "POST /agent/capture", "POST /agent/david/callback/{session_id}",
    "POST /ingest/findings", "POST /ingest/heartbeat", "POST /runtime/reports",
    "GET /prowl/assets/{asset_id}/memory", "POST /prowl/findings",
    "GET /recon/jobs/next", "POST /recon/jobs/{job_id}/complete", "POST /recon/workers/heartbeat",
}


def _has_user_dependency(dependant) -> bool:
    from app.api import deps

    if dependant.call in (deps._user_from_token, deps.get_current_user):
        return True
    return any(_has_user_dependency(d) for d in dependant.dependencies)


def _routes(routes):
    """Every route, including those FastAPI keeps nested under included routers."""
    for route in routes:
        if hasattr(route, "dependant"):
            yield route
        elif hasattr(route, "original_router"):
            yield from _routes(route.original_router.routes)
        elif hasattr(route, "routes"):
            yield from _routes(route.routes)


def test_every_route_requires_login_unless_listed(app):
    routes = list(_routes(app.routes))
    assert len(routes) > 500  # the walk really saw the included routers
    anonymous = {
        f"{method} {route.path}"
        for route in routes
        for method in getattr(route, "methods", None) or ["WS"]
        if not _has_user_dependency(route.dependant)
    }
    assert anonymous == ANONYMOUS_ROUTES


def test_api_docs_are_off_by_default(app):
    client = TestClient(app)
    for path in ("/api/docs", "/api/redoc", "/api/openapi.json", "/docs", "/openapi.json"):
        assert client.get(path).status_code == 404


@pytest.mark.parametrize("method,path", [
    ("GET", "/screenshots/image/1"),
    ("POST", "/agent/capture"),
    ("POST", "/ingest/findings"),
    ("POST", "/ingest/heartbeat"),
    ("POST", "/runtime/reports"),
    ("GET", "/prowl/assets/1/memory"),
    ("POST", "/prowl/findings"),
    ("GET", "/recon/jobs/next?worker=mac&worker_id=w"),
    ("POST", "/recon/jobs/j/complete"),
    ("POST", "/recon/workers/heartbeat"),
])
def test_routes_with_their_own_credentials_refuse_callers_without_them(call, method, path):
    kwargs = {"json": {}} if method == "POST" else {}
    # 422/503: refused before or instead of any work (missing key header, not configured)
    assert call(method, path, **kwargs).status_code in (401, 403, 422, 503)


def test_david_callback_hides_runs_from_callers_without_the_run_token(call):
    assert call("POST", "/agent/david/callback/s", json={"events": []}).status_code == 404


# ── Accounts ─────────────────────────────────────────────────────────────────

# /labels/ and /agent/... build on get_current_user, /assets/ on get_current_active_user
@pytest.mark.parametrize("path", ["/labels/", "/assets/", "/mcp/tools"])
def test_disabled_and_pending_accounts_are_refused_everywhere(call, path):
    assert call("GET", path, "viewer").status_code == 200
    assert call("GET", path, "disabled").status_code == 403
    pending = call("GET", path, "pending")
    assert (pending.status_code, pending.json()["detail"]) == (403, "password_change_required")


def test_pending_account_can_still_change_its_password(call):
    assert call("GET", "/auth/me", "pending").status_code == 200
    done = call("POST", "/auth/change-password", "pending", json={
        "current_password": "correct horse battery", "new_password": "An0ther-long-passphrase!"})
    assert done.status_code == 200, done.text
    assert call("GET", "/labels/", "pending").status_code == 200


def test_screenshot_link_needs_an_access_token_of_an_active_account(call):
    for token in (create_refresh_token({"sub": "admin"}), create_access_token({"sub": "disabled"})):
        assert call("GET", "/screenshots/image/1", params={"token": token}).status_code == 401
    token = create_access_token({"sub": "admin"})
    assert call("GET", "/screenshots/image/1", params={"token": token}).status_code == 404


# ── User management ──────────────────────────────────────────────────────────

NEW_USER = {"email": "new@acme-corp.com", "username": "newbie", "password": "Str0ng-passphrase!"}


def test_org_admin_manages_only_their_own_organization(call, factory):
    assert call("POST", "/users/", "admin", json={**NEW_USER, "organization_id": OTHER}).status_code == 403
    created = call("POST", "/users/", "admin", json=NEW_USER)
    assert created.status_code == 201, created.text
    assert created.json()["organization_id"] == OWN

    assert call("POST", "/users/4/force-password-reset", "admin").status_code == 403
    assert call("DELETE", "/users/4", "admin").status_code == 403
    assert call("POST", "/users/2/force-password-reset", "admin").status_code == 200
    assert call("DELETE", "/users/2", "admin").status_code == 204


def test_org_admin_cannot_take_over_a_superuser(call):
    assert call("PUT", "/users/3", "admin", json={"password": "Str0ng-passphrase!"}).status_code == 403
    assert call("PUT", "/users/3", "admin", json={"email": "mine@acme-corp.com"}).status_code == 403
    assert call("DELETE", "/users/3", "admin").status_code == 403


def test_profile_edit_neither_escalates_nor_wipes_the_account(call, factory):
    edited = call("PUT", "/users/2", "viewer", json={
        "full_name": "V", "role": "admin", "organization_id": OTHER, "is_active": False})
    assert edited.status_code == 200, edited.text
    with factory() as db:
        user = db.get(User, 2)
        assert (user.full_name, user.role, user.organization_id, user.is_active) == (
            "V", UserRole.VIEWER, OWN, True)


def test_username_cannot_shadow_another_accounts_email(call):
    clash = {**NEW_USER, "username": "Root@acme-corp.com"}
    assert call("POST", "/users/", "admin", json=clash).status_code == 400
    assert call("PUT", "/users/2", "viewer", json={"email": "root@acme-corp.com"}).status_code == 400


# ── Tenant isolation ─────────────────────────────────────────────────────────

CROSS_TENANT = [
    ("GET", "/labels/2", {}),
    ("GET", "/labels/?organization_id=2", {}),
    ("GET", "/labels/by-asset/2", {}),
    ("PUT", "/labels/2", {"json": {"name": "x"}}),
    ("DELETE", "/labels/2", {}),
    ("POST", "/labels/2/assets", {"json": [1]}),
    ("POST", "/labels/", {"json": {"name": "x", "color": "#112233", "organization_id": 2}}),
    ("POST", "/labels/quick-create?name=x&organization_id=2", {}),
    ("GET", "/acquisitions/2", {}),
    ("GET", "/acquisitions/?organization_id=2", {}),
    ("GET", "/acquisitions/summary?organization_id=2", {}),
    ("DELETE", "/acquisitions/2", {}),
    ("GET", "/vulnerabilities/2/related", {}),
    ("GET", "/remediation/for-finding/2", {}),
    ("GET", "/remediation/workload?organization_id=2", {}),
    ("GET", "/remediation/prioritized-list?organization_id=2", {}),
    ("GET", "/discovery/login-portals/2", {}),
    ("GET", "/external-discovery/dns/2", {}),
    ("GET", "/external-discovery/whois/2", {}),
    ("GET", "/screenshots/summary/2", {}),
    ("GET", "/netblocks/targets/by-org/2", {}),
    ("POST", "/scoring/submit/2", {}),
    ("POST", "/scoring/rescore-all/2", {}),
    ("POST", "/delphi/enrich/2", {}),
    ("POST", "/mitre/enrich/2", {}),
    ("POST", "/oracle/analyze", {"json": {"cve_id": "CVE-2024-0001", "asset_id": "asm-2"}}),
]


@pytest.mark.parametrize("method,path,kwargs", CROSS_TENANT, ids=lambda v: v if isinstance(v, str) else "")
def test_org_admin_cannot_reach_another_organization(call, method, path, kwargs):
    response = call(method, path, "admin", **kwargs)
    assert response.status_code == 403, response.text


def test_own_organization_still_works(call):
    assert [x["id"] for x in call("GET", "/labels/", "admin").json()] == [OWN]
    assert call("GET", "/labels/1", "admin").status_code == 200
    assert call("GET", "/acquisitions/1", "admin").status_code == 200
    assert call("GET", "/vulnerabilities/1/related", "admin").status_code == 200
    assert call("GET", "/remediation/for-finding/1", "admin").status_code == 200
    assert call("GET", "/labels/2", "root").status_code == 200


def test_bulk_labels_ignore_other_organizations(call, factory):
    response = call("POST", "/labels/bulk-assign", "analyst", json={
        "asset_ids": [1, 2], "add_labels": [1, 2], "remove_labels": []})
    assert response.json()["assets_updated"] == 1
    with factory() as db:
        assert [x.id for x in db.get(Asset, 1).labels] == [1]
        assert db.get(Asset, 2).labels == []


def test_oracle_answers_are_limited_to_own_assets(call, monkeypatch):
    import httpx
    from app.api.routes import oracle

    sent = []

    def handler(request):
        sent.append(request)
        if request.url.path == "/findings":
            return httpx.Response(200, json={"findings": [{"asset_id": "asm-1"}, {"asset_id": "asm-2"}]})
        return httpx.Response(200, json={"answer": "ok"})

    monkeypatch.setattr(oracle, "_oracle_client", lambda: httpx.AsyncClient(
        base_url="http://oracle", transport=httpx.MockTransport(handler)))
    import json

    assert call("GET", "/oracle/findings", "admin").json() == {
        "findings": [{"asset_id": "asm-1"}], "count": 1}
    assert len(call("GET", "/oracle/findings", "root").json()["findings"]) == 2
    call("POST", "/oracle/chat", "admin", json={"question": "q"})
    assert json.loads(sent[-1].content)["allowed_asset_ids"] == ["asm-1"]
    call("POST", "/oracle/chat", "root", json={"question": "q"})
    assert "allowed_asset_ids" not in json.loads(sent[-1].content)


# ── Roles and input validation on tools ──────────────────────────────────────

@pytest.mark.parametrize("path,kwargs", [
    ("/mcp/call", {"json": {"tool_name": "execute_curl", "arguments": {}}}),
    ("/mcp/execute/execute_curl", {}),
    ("/tools/nmap/test", {}),
    ("/labels/", {"json": {"name": "x", "color": "#112233", "organization_id": 1}}),
    ("/sni-discovery/sync", {"json": {}}),
])
def test_viewers_cannot_run_tools_or_change_data(call, path, kwargs):
    assert call("POST", path, "viewer", **kwargs).status_code == 403


@pytest.mark.parametrize("target", ["-iL/etc/passwd", "--script=x", "a b", "10.0.0.0/8", "x;id", "", "a.test\n"])
def test_tool_target_cannot_become_an_option(call, monkeypatch, target):
    from app.api.routes import tools

    ran = []
    monkeypatch.setattr(tools.subprocess, "run", lambda cmd, **kw: ran.append(cmd))
    response = call("POST", "/tools/nmap/test", "analyst", params={"target": target})
    # A trailing newline is stripped, which leaves a valid name.
    assert response.status_code == (200 if target.strip() == "a.test" else 422)
    assert all(not arg.startswith("-iL") for cmd in ran for arg in cmd)


def test_template_directory_stays_inside_the_templates_folder(tmp_path):
    from app.services.nuclei_template_parser_service import get_template_parser

    parser = get_template_parser()
    root = tmp_path / "templates"
    for folder in (root / "http", tmp_path / "secret"):
        folder.mkdir(parents=True)
        (folder / "t.yaml").write_text("id: t\ninfo:\n  name: n\n  severity: high\n")
    parser.templates_path, original = str(root), parser.templates_path
    try:
        assert len(parser.parse_templates_directory(subdirectory="http")) == 1
        for escape in ("../secret", str(tmp_path / "secret")):
            assert parser.parse_templates_directory(subdirectory=escape) == []
    finally:
        parser.templates_path = original


# ── Rate limiting ────────────────────────────────────────────────────────────

@pytest.fixture()
def limits():
    from app.core.rate_limit import limiter

    limiter.reset()
    yield limiter
    limiter.reset()


def _login(app, peer, forwarded):
    client = TestClient(app, client=(peer, 5000))
    return client.post(f"{API}/auth/login", data={"username": "admin", "password": "wrong"},
                       headers={"X-Forwarded-For": forwarded}).status_code


def test_login_limit_cannot_be_dodged_with_a_forged_address(app, factory, limits):
    # nginx (172.18.0.5) appends the real peer to whatever the client sent
    statuses = [_login(app, "172.18.0.5", f"1.2.3.{i}, 203.0.113.9") for i in range(7)]
    assert statuses == [401] * 5 + [429] * 2
    # Another visitor through the same proxy has their own budget
    assert _login(app, "172.18.0.5", "198.51.100.7") == 401
    # A direct caller's header is not believed at all
    statuses = [_login(app, "203.0.113.50", f"9.9.9.{i}") for i in range(7)]
    assert statuses == [401] * 5 + [429] * 2


def test_every_route_shares_a_global_budget(app, call, limits, monkeypatch):
    from limits import parse_many

    from app.core import rate_limit

    monkeypatch.setattr(rate_limit, "_global_limits", parse_many("3/minute"))
    assert [call("GET", "/labels/", "viewer").status_code for _ in range(4)] == [200, 200, 200, 429]
    assert TestClient(app).get("/health").status_code != 429


# ── Bootstrap ────────────────────────────────────────────────────────────────

def test_init_db_has_no_default_password(factory, monkeypatch, capsys):
    from app.core.security import verify_password
    from app.scripts import init_db as script

    monkeypatch.setattr(script, "engine", factory.kw["bind"])
    monkeypatch.setattr(script, "SessionLocal", factory)
    monkeypatch.setenv("DEFAULT_ADMIN_PASSWORD", "admin123")
    with factory() as db:
        db.query(User).delete()
        db.commit()

    script.init_db()
    printed = capsys.readouterr().out.split("Admin password: ")[1].split()[0]
    with factory() as db:
        users = db.query(User).all()
        assert [u.username for u in users] == ["admin"]
        assert users[0].must_change_password and users[0].is_superuser
        assert verify_password(printed, users[0].hashed_password)
        assert not verify_password("admin123", users[0].hashed_password)

    script.init_db()
    assert "already exists" in capsys.readouterr().out
