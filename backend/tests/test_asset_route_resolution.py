"""Literal /assets routes reach their own handler and stay inside the caller's organization."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.routing import Match

import app.models  # noqa: F401  (registers every table on Base)
from app.api.deps import get_current_active_user
from app.api.routes import assets
from app.db.database import Base, get_db
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.port_service import PortService
from app.models.technology import Technology
from app.models.user import UserRole

LITERAL_ROUTES = [
    ("GET", "/assets/technology-stats", assets.get_technology_statistics),
    ("GET", "/assets/domain-stats", assets.get_domain_statistics),
    ("GET", "/assets/by-country", assets.get_assets_by_country),
    ("GET", "/assets/by-region", assets.get_assets_by_region),
    ("GET", "/assets/regions", assets.get_available_regions),
    ("GET", "/assets/ip-assets", assets.get_ip_assets_for_investigation),
    ("DELETE", "/assets/out-of-scope", assets.delete_out_of_scope_assets),
]


def resolve(method, path):
    """Return the endpoint of the first route that fully matches, as the router does."""
    scope = {"type": "http", "method": method, "path": path, "root_path": "", "headers": []}
    for route in assets.router.routes:
        if route.matches(scope)[0] == Match.FULL:
            return route.endpoint
    return None


@pytest.mark.parametrize("method, path, endpoint", LITERAL_ROUTES)
def test_named_literal_route_resolves_to_its_handler(method, path, endpoint):
    assert resolve(method, path) is endpoint


def test_no_literal_route_is_shadowed():
    literal = [(m, r) for r in assets.router.routes if "{" not in r.path for m in r.methods]
    assert len(literal) >= len(LITERAL_ROUTES)
    shadowed = [f"{m} {r.path}" for m, r in literal if resolve(m, r.path) is not r.endpoint]
    assert shadowed == []


@pytest.mark.parametrize("method, endpoint", [
    ("GET", assets.get_asset), ("PUT", assets.update_asset), ("DELETE", assets.delete_asset),
])
def test_numeric_id_still_resolves(method, endpoint):
    assert resolve(method, "/assets/12") is endpoint


@pytest.fixture
def api():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine)
    with sessions() as db:
        db.add_all([Organization(id=1, name="Other"), Organization(id=42, name="Mine")])
        for org, name in ((1, "other"), (42, "mine")):
            geo = dict(organization_id=org, country="Germany", country_code="DE", region="Europe")
            db.add_all([
                Asset(asset_type=AssetType.DOMAIN, name=f"{name}.test", value=f"{name}.test",
                      root_domain=f"{name}.test", ip_address=f"192.0.2.{org}",
                      technologies=[Technology(name=f"{name}-tech", slug=f"{name}-tech")], **geo),
                Asset(asset_type=AssetType.IP_ADDRESS, name=f"{name}-ip", value=f"192.0.2.{org}",
                      port_services=[PortService(port=443)], **geo),
                Asset(asset_type=AssetType.DOMAIN, name=f"{name}-out", value=f"{name}-out.test",
                      organization_id=org, in_scope=False),
            ])
        db.commit()
    app = FastAPI()
    app.include_router(assets.router)
    user = SimpleNamespace(role=UserRole.ANALYST, organization_id=42, is_superuser=False)

    def test_db():
        with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_active_user] = lambda: user
    with TestClient(app) as client:
        yield client, user, sessions
    engine.dispose()


def region_count(client):
    response = client.get("/assets/regions")
    assert response.status_code == 200, response.text
    return response.json()["total_with_region"]


def test_literal_gets_return_only_the_callers_organization(api):
    client, _, _ = api
    tech = client.get("/assets/technology-stats").json()
    assert [t["name"] for t in tech["technologies"]] == ["mine-tech"]
    domains = client.get("/assets/domain-stats").json()
    assert [d["root_domain"] for d in domains["domains"]] == ["mine.test"]
    # An explicit foreign organization_id is ignored by these two, not honoured.
    by_country = client.get("/assets/by-country", params={"country": "DE", "organization_id": 1}).json()
    assert {a["value"] for a in by_country["items"]} == {"mine.test", "192.0.2.42"}
    by_region = client.get("/assets/by-region", params={"region": "Europe", "organization_id": 1}).json()
    assert set(by_region["targets"]) == {"mine.test", "192.0.2.42"}
    assert region_count(client) == 2
    ips = client.get("/assets/ip-assets", params={"organization_id": 42}).json()["ips"]
    assert [(i["ip"], i["open_ports_count"]) for i in ips] == [("192.0.2.42", 1)]
    assert [d["value"] for d in ips[0]["associated_domains"]] == ["mine.test"]


@pytest.mark.parametrize("path", ["technology-stats", "domain-stats", "ip-assets"])
def test_foreign_organization_is_refused(api, path):
    client, _, _ = api
    assert client.get(f"/assets/{path}", params={"organization_id": 1}).status_code == 403


def test_user_without_organization_sees_nothing(api):
    client, user, _ = api
    user.organization_id = None
    assert region_count(client) == 0
    assert client.get("/assets/technology-stats").json()["technologies"] == []
    assert client.get("/assets/domain-stats").json()["domains"] == []
    assert client.get("/assets/by-country", params={"country": "DE"}).json()["total"] == 0
    assert client.get("/assets/by-region", params={"region": "Europe"}).json()["count"] == 0


def test_superuser_sees_all_regions(api):
    client, user, _ = api
    user.is_superuser, user.organization_id = True, None
    assert region_count(client) == 4


def test_delete_out_of_scope_is_scoped_and_confirmed(api):
    client, user, sessions = api
    url = "/assets/out-of-scope"

    def values():
        with sessions() as db:
            return {value for (value,) in db.query(Asset.value)}

    before = values()
    assert client.delete(url, params={"organization_id": 1, "confirm": True}).status_code == 403
    assert client.delete(url, params={"organization_id": 42}).json()["would_delete"] == 1
    # No implicit target: a superuser must name the organization being purged.
    user.is_superuser = True
    assert client.delete(url, params={"confirm": True}).status_code == 422
    user.is_superuser = False
    user.role = UserRole.VIEWER
    assert client.delete(url, params={"organization_id": 42, "confirm": True}).status_code == 403
    assert values() == before
    user.role = UserRole.ANALYST
    assert client.delete(url, params={"organization_id": 42, "confirm": True}).json()["deleted"] == 1
    assert values() == before - {"mine-out.test"}
