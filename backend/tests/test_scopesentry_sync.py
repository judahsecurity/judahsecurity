"""ScopeSentry connector: client envelope handling, defensive mapping, scoped sync, routes."""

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
from app.db.database import Base
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.port_service import PortService
from app.models.scopesentry_integration import ScopeSentryIntegration
from app.models.technology import Technology
from app.services import scopesentry_service as svc

FIX = Path(__file__).parent / "fixtures" / "p13b"


def _fx(name):
    return (FIX / name).read_bytes()


class FakeServer:
    """Records requests; answers by path, page 1 only (page 2 is empty)."""

    def __init__(self, status=200, routes=None):
        self.calls = []
        self.status = status
        self.routes = routes or {
            "/api/project/data": _fx("scopesentry_projects.json"),
            "/api/task/data": _fx("scopesentry_tasks.json"),
            "/api/subdomain/data": _fx("scopesentry_subdomains.json"),
            "/api/asset/data": _fx("scopesentry_assets.json"),
        }

    def __call__(self, url, headers, body):
        payload = json.loads(body)
        self.calls.append((url, headers, payload))
        path = url.split("://", 1)[1].split("/", 1)[1]
        path = "/" + path
        if self.status != 200:
            return self.status, b"{}"
        if payload.get("pageIndex", 1) > 1:
            return 200, b'{"code": 200, "data": {"list": []}}'
        return 200, self.routes.get(path, b'{"code": 404, "message": "not found"}')


def _client(fake, key="tok-123", header="Authorization"):
    return svc.ScopeSentryClient("https://ss.example.com", key, auth_header=header,
                                 transport=fake, check_url=False)


def test_projects_tasks_and_auth_header():
    fake = FakeServer()
    client = _client(fake, header="X-Api-Key")
    projects = client.list_projects()
    assert [p["id"] for p in projects] == ["65f0a1", "65f0a2"]
    assert projects[0]["asset_count"] == 12
    tasks = client.list_tasks()
    assert [t["name"] for t in tasks] == ["acme-weekly", "acme-adhoc"]
    url, headers, payload = fake.calls[0]
    assert url == "https://ss.example.com/api/project/data"
    assert headers["X-Api-Key"] == "tok-123" and "Authorization" not in headers
    assert payload == {"search": "", "pageIndex": 1, "pageSize": 50}


def test_error_envelopes():
    with pytest.raises(svc.ScopeSentryError, match="API key"):
        _client(FakeServer(status=401)).list_projects()
    with pytest.raises(svc.ScopeSentryError, match="redirect"):
        _client(FakeServer(status=302)).list_projects()
    fake = FakeServer(routes={"/api/project/data": b'{"code": 500, "message": "boom"}'})
    with pytest.raises(svc.ScopeSentryError, match="error 500: boom"):
        _client(fake).list_projects()
    fake = FakeServer(routes={"/api/project/data": b"<html>"})
    with pytest.raises(svc.ScopeSentryError, match="non-JSON"):
        _client(fake).list_projects()


def test_defensive_mappers():
    assets = json.loads(_fx("scopesentry_assets.json"))["data"]["list"]
    a1, a2, a3, a4 = (svc.map_service(a) for a in assets)
    assert a1["host"] == "www.acme.test" and a1["port"] == 443 and a1["status"] == 200
    assert a1["technologies"] == ["nginx", "React"]
    assert a2["host"] == "db.acme.test" and a2["port"] == 5432 and a2["service"] == "postgresql"
    assert a3["host"] == "198.51.100.9"
    assert a4["url"] == "" and a4["port"] is None and a4["technologies"] == ["PHP", "Apache"]
    subs = json.loads(_fx("scopesentry_subdomains.json"))["data"]["list"]
    assert svc.map_subdomain(subs[1])["ips"] == ["203.0.113.12"]
    assert svc.map_subdomain(subs[3]) is None
    assert svc.extract_list({"data": {"items": [1]}}) == [1]
    assert svc.extract_list(None) == []


@pytest.fixture
def maker():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False)
    with factory() as db:
        db.add(Organization(name="Acme"))
        db.add(Organization(name="Other"))
        db.flush()
        db.add(Asset(name="acme.test", value="acme.test", asset_type=AssetType.DOMAIN,
                     organization_id=1, in_scope=True))
        db.add(Asset(name="www.acme.test", value="www.acme.test", asset_type=AssetType.SUBDOMAIN,
                     organization_id=1, in_scope=True, discovery_source="manual"))
        db.commit()
    yield factory
    engine.dispose()


def _integration(db, **kw):
    row = ScopeSentryIntegration(organization_id=1, name="SS", base_url="https://ss.example.com",
                                 dimension=kw.get("dimension", "project"),
                                 targets=kw.get("targets", ["65f0a1"]),
                                 asset_types=["subdomain", "asset"], page_size=50,
                                 max_items_per_type=1000)
    row.set_api_key("tok-123")
    db.add(row)
    db.commit()
    return row


def test_sync_merges_in_scope_only_and_dedupes(maker):
    fake = FakeServer()
    with maker() as db:
        row = _integration(db)
        report = svc.sync_integration(db, row, client=_client(fake))
        assert report["ok"], report
        assert report["fetched"] == {"subdomain": 4, "asset": 4}
        out = {r["host"] for r in report["out_of_scope"]}
        assert out == {"partner.vendor.test", "198.51.100.9"}
        assert report["skipped"] == 1  # subdomain without a host
        values = {a.value: a for a in db.query(Asset).filter(Asset.organization_id == 1)}
        # Existing www asset was merged, not duplicated; discovery source kept.
        assert db.query(Asset).filter(Asset.value == "www.acme.test").count() == 1
        assert values["www.acme.test"].discovery_source == "manual"
        assert {"mail.acme.test", "db.acme.test", "x.acme.test", "https://www.acme.test"} <= set(values)
        assert values["https://www.acme.test"].http_title == "<b>Acme</b> Portal"
        ports = {(p.asset_id, p.port) for p in db.query(PortService)}
        assert (values["db.acme.test"].id, 5432) in ports
        assert {t.name for t in db.query(Technology)} == {"nginx", "React", "PHP", "Apache"}
        assert row.last_sync_ok is True and row.last_sync_stats["imported"] == report["imported"]
        # Filters sent per dimension; page 2 asked only when page 1 was full.
        bodies = [c[2] for c in fake.calls]
        assert all(b["filter"] == {"project": ["65f0a1"]} for b in bodies)
        second = svc.sync_integration(db, row, client=_client(FakeServer()))
        assert second["assets_created"] == 0 and second["ports_created"] == 0


def test_sync_task_dimension_and_errors(maker):
    with maker() as db:
        row = _integration(db, dimension="task", targets=["acme-weekly"])
        fake = FakeServer()
        svc.sync_integration(db, row, client=_client(fake))
        assert fake.calls[0][2]["filter"] == {"task": ["acme-weekly"]}
        report = svc.sync_integration(db, row, client=_client(FakeServer(status=500)))
        assert report["ok"] is False and "HTTP 500" in report["error"]
        assert row.last_sync_ok is False and row.last_error == report["error"]
        row.targets = []
        report = svc.sync_integration(db, row, client=_client(FakeServer()))
        assert "at least one" in report["error"]


def test_client_rejects_private_base_url(monkeypatch):
    from app.services.agent import llm_profiles

    monkeypatch.setattr(llm_profiles, "_resolve", lambda host: [__import__("ipaddress").ip_address("10.0.0.5")])
    with pytest.raises(svc.ScopeSentryError, match="private"):
        svc.ScopeSentryClient("https://ss.internal.test", "k")
    result = svc.test_connection("http://169.254.169.254/latest", "k")
    assert result["ok"] is False


def test_routes_crud_masking_and_tenant_isolation(maker, monkeypatch):
    from app.api.deps import require_analyst, require_viewer
    from app.api.routes import scopesentry
    from app.db.database import get_db
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", maker)
    monkeypatch.setattr(scopesentry, "_check_url", lambda url: url.rstrip("/"))
    monkeypatch.setattr(scopesentry, "audit", lambda *a, **k: None)
    monkeypatch.setattr(svc, "test_connection", lambda *a, **k: {"ok": True, "message": "ok"})
    fake = FakeServer()
    real = svc.ScopeSentryClient.__init__

    def init(self, base_url, api_key, *, auth_header="Authorization", transport=None, check_url=True):
        real(self, base_url, api_key, auth_header=auth_header, transport=fake, check_url=False)

    monkeypatch.setattr(svc.ScopeSentryClient, "__init__", init)
    current = {"user": SimpleNamespace(id=1, organization_id=1, is_superuser=False, email="a@x")}
    app = FastAPI()
    app.include_router(scopesentry.router)

    def db():
        session = maker()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = db
    app.dependency_overrides[require_analyst] = lambda: current["user"]
    app.dependency_overrides[require_viewer] = lambda: current["user"]
    client = TestClient(app)
    resp = client.post("/integrations/scopesentry", json={
        "name": "Main", "base_url": "https://ss.example.com/", "api_key": "secret-token-9876",
        "targets": ["65f0a1"]})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["api_key_masked"] == "••••9876" and "secret-token" not in resp.text
    iid = body["id"]
    assert client.post("/integrations/scopesentry", json={
        "name": "Bad", "base_url": "https://x", "auth_header": "Host"}).status_code == 422
    assert client.get(f"/integrations/scopesentry/{iid}/projects").json()["projects"][0]["id"] == "65f0a1"
    report = client.post(f"/integrations/scopesentry/{iid}/sync").json()
    assert report["ok"] and report["imported"] > 0
    # Keep key when omitted; update targets.
    resp = client.put(f"/integrations/scopesentry/{iid}", json={"targets": ["65f0a2"]})
    assert resp.json()["targets"] == ["65f0a2"] and resp.json()["api_key_masked"] == "••••9876"
    # Another tenant cannot see or touch it.
    current["user"] = SimpleNamespace(id=2, organization_id=2, is_superuser=False, email="b@x")
    assert client.get("/integrations/scopesentry").json() == []
    assert client.post(f"/integrations/scopesentry/{iid}/sync").status_code == 404
    assert client.delete(f"/integrations/scopesentry/{iid}").status_code == 404
    current["user"] = SimpleNamespace(id=1, organization_id=1, is_superuser=False, email="a@x")
    assert client.delete(f"/integrations/scopesentry/{iid}").status_code == 204


def test_changing_destination_needs_admin_and_the_key_again(maker, monkeypatch):
    from app.api.deps import require_analyst, require_viewer
    from app.api.routes import scopesentry
    from app.db.database import get_db
    from app.models.user import UserRole

    monkeypatch.setattr(scopesentry, "_check_url", lambda url: url.rstrip("/"))
    monkeypatch.setattr(scopesentry, "audit", lambda *a, **k: None)
    with maker() as db:
        iid = _integration(db).id
    analyst = SimpleNamespace(id=1, organization_id=1, is_superuser=False, role=UserRole.ANALYST)
    admin = SimpleNamespace(id=2, organization_id=1, is_superuser=False, role=UserRole.ADMIN)
    current = {"user": analyst}
    app = FastAPI()
    app.include_router(scopesentry.router)

    def db():
        session = maker()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = db
    app.dependency_overrides[require_analyst] = lambda: current["user"]
    app.dependency_overrides[require_viewer] = lambda: current["user"]
    client = TestClient(app)
    url = f"/integrations/scopesentry/{iid}"
    # Same origin (the UI always sends base_url back): fine for an analyst.
    assert client.put(url, json={"base_url": "https://ss.example.com/", "name": "SS2"}).status_code == 200
    assert client.put(url, json={"base_url": "https://evil.example.net"}).status_code == 403
    assert client.put(url, json={"auth_header": "X-Leak"}).status_code == 403
    current["user"] = admin
    assert client.put(url, json={"base_url": "https://evil.example.net"}).status_code == 400
    assert client.put(url, json={"base_url": "http://ss.example.com"}).status_code == 400  # downgrade
    assert client.put(url, json={"auth_header": "X-Leak"}).status_code == 400
    with maker() as session:
        row = session.get(ScopeSentryIntegration, iid)
        assert row.base_url == "https://ss.example.com" and row.get_api_key() == "tok-123"
    moved = client.put(url, json={"base_url": "https://new.example.net", "api_key": "fresh-key-5555"})
    assert moved.status_code == 200 and moved.json()["api_key_masked"].endswith("5555")
