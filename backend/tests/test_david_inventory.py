"""What a David run is told from Judah's inventory: only its own hosts, only
the session's organization, and no secrets."""

import json

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401 - registers every table
from app.db.database import Base
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.organization import Organization
from app.models.port_service import PortService, PortState, Protocol
from app.models.sitemap_entry import SitemapEntry
from app.models.technology import Technology, asset_technologies
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.services import david_bridge, david_inventory


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    names = ("organizations", "assets", "vulnerabilities", "technologies", "asset_technologies",
             "port_services", "sitemap_entries")
    Base.metadata.create_all(engine, tables=[Base.metadata.tables[t] for t in names])
    session = sessionmaker(bind=engine)()
    session.add_all([Organization(id=1, name="Acme"), Organization(id=2, name="Other")])
    session.commit()
    yield session
    session.close()


def asset(db, value, kind=AssetType.SUBDOMAIN, org=1, **extra):
    a = Asset(name=value[:200], value=value, asset_type=kind, organization_id=org, **extra)
    db.add(a)
    db.commit()
    return a


def hosts(db, *scope, org=1):
    return [h["host"] for h in david_inventory.build(db, org, list(scope))["hosts"]]


def test_only_hosts_the_scope_covers_and_of_this_organization(db):
    asset(db, "app.example.com")
    asset(db, "api.example.com")
    asset(db, "example.com", AssetType.DOMAIN)
    asset(db, "app.example.com.evil.net")
    asset(db, "notexample.com", AssetType.DOMAIN)
    asset(db, "10.0.0.0/24", AssetType.IP_RANGE)
    asset(db, "secret.example.com", org=2)
    assert hosts(db, "app.example.com") == ["app.example.com"]
    assert sorted(hosts(db, "*.example.com")) == ["api.example.com", "app.example.com"]
    assert hosts(db, "10.0.0.0") == []
    assert hosts(db, "secret.example.com") == []
    assert hosts(db, "secret.example.com", org=2) == ["secret.example.com"]


def test_hosts_marked_out_of_scope_or_gone_are_left_out(db):
    asset(db, "a.example.com", in_scope=False)
    asset(db, "https://a.example.com/x", AssetType.URL)
    asset(db, "b.example.com", status=AssetStatus.ARCHIVED)
    asset(db, "c.example.com")
    assert hosts(db, "*.example.com") == ["c.example.com"]


def test_a_like_wildcard_in_a_host_matches_nothing_else(db):
    asset(db, "axb.example.com")
    assert hosts(db, "a_b.example.com") == []


def test_what_is_known_about_a_host(db):
    a = asset(
        db, "app.example.com", live_url="http://app.example.com:8080/", http_title="Shop",
        rest_endpoints=[{"method": "post", "path": "/api/orders", "parameters": ["item", {"name": "qty"}]}],
        endpoints=["/old?token=s3cret&page=1", "https://elsewhere.net/x"],
        login_portals=[{"url": "http://user:pw@app.example.com:8080/login?next=/a"}],
    )
    asset(db, "https://app.example.com/report?id=7", AssetType.URL)
    t = Technology(name="nginx", slug="nginx")
    db.add(t)
    db.flush()
    db.execute(asset_technologies.insert().values(asset_id=a.id, technology_id=t.id, version="1.18.0"))
    db.add_all([
        PortService(asset_id=a.id, port=8080, protocol=Protocol.TCP, state=PortState.OPEN,
                    service_name="http", service_product="nginx"),
        PortService(asset_id=a.id, port=22, protocol=Protocol.TCP, state=PortState.CLOSED),
        SitemapEntry(organization_id=1, asset_id=a.id, kind="sitemap", path_key="1", method="GET",
                     path="/cart", url="http://app.example.com:8080/cart", parameters=["c"]),
        SitemapEntry(organization_id=1, asset_id=a.id, kind="external", path_key="2",
                     path="/", url="http://app.example.com:8080/external"),
        Vulnerability(asset_id=a.id, title="Old banner", severity=Severity.LOW,
                      status=VulnerabilityStatus.ACCEPTED),
        Vulnerability(asset_id=a.id, title="SQL injection", severity=Severity.HIGH, cve_id="CVE-2024-1",
                      evidence="http://app.example.com:8080/item?id=1&key=s3cret",
                      verification_level="exploit_verified"),
    ])
    db.commit()
    inventory = david_inventory.build(db, 1, ["app.example.com"])
    [h] = inventory["hosts"]
    assert h["title"] == "Shop"
    assert h["technologies"] == [{"name": "nginx", "version": "1.18.0"}]
    assert [p["port"] for p in h["ports"]] == [8080]
    base = "http://app.example.com:8080"
    assert h["endpoints"] == [
        {"method": "POST", "url": f"{base}/api/orders", "params": ["item", "qty"]},
        {"method": "GET", "url": f"{base}/cart", "params": ["c"]},
        {"method": None, "url": "https://app.example.com/report", "params": ["id"]},
        {"method": None, "url": f"{base}/old", "params": ["token", "page"]},
    ]
    assert h["login_pages"] == [f"{base}/login"]
    assert [(f["title"], f["status"], f["confirmed"]) for f in h["findings"]] == [
        ("SQL injection", "open", True), ("Old banner", "accepted", False)]
    assert h["findings"][0]["url"] == f"{base}/item"
    sent = json.dumps(inventory)
    assert "s3cret" not in sent and "user:pw" not in sent
    assert "1 host(s), 4 endpoint(s) and 2 earlier" in david_inventory.summary(inventory)


def test_a_failing_lookup_does_not_stop_the_run(monkeypatch):
    import app.db.database as database

    def broken():
        raise RuntimeError("database is away")

    monkeypatch.setattr(database, "SessionLocal", broken)
    assert david_inventory.load(1, "app.example.com") == {"hosts": [], "failed": True}


@pytest.mark.asyncio
async def test_the_inventory_is_sent_only_if_there_is_one(monkeypatch):
    monkeypatch.setattr(david_bridge.settings, "DAVID_SERVICE_URL", "http://david:8790")
    monkeypatch.setattr(david_bridge.settings, "DAVID_SERVICE_TOKEN", "svc-token-0123456789-abcdef")
    david_bridge._runs.clear()
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(202, json={})

    known = {"hosts": [{"host": "a.example.com"}]}
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        for n, inventory in enumerate((known, {"hosts": []}, None)):
            await david_bridge.start(session_id=f"i{n}", organization_id=1, user_id=1, authorized_by="u",
                                     target="a.example.com", goal="g", inventory=inventory, client=client)
    david_bridge._runs.clear()
    assert bodies[0]["inventory"] == known
    assert "inventory" not in bodies[1] and "inventory" not in bodies[2]
