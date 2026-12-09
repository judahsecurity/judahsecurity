"""Setup wizard: POST /organizations/onboard creates an org and its seed scope."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  (register every table on Base.metadata)
from app.api import deps
from app.api.routes import organizations
from app.db.database import Base, get_db
from app.models.asset import Asset, AssetType
from app.models.netblock import Netblock
from app.models.organization import Organization
from app.models.scan import Scan, ScanType
from app.models.scan_schedule import ScanSchedule
from app.schemas.organization import normalize_domain, normalize_ip_entry

SUPERUSER = SimpleNamespace(
    id=1, username="root", is_superuser=True, organization_id=None, role=None,
)


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    app = FastAPI()
    app.include_router(organizations.router)

    def db():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = db
    app.dependency_overrides[deps.require_admin] = lambda: SUPERUSER
    queued = []
    monkeypatch.setattr(organizations, "send_scan_to_sqs", lambda scan: queued.append(scan.id) or True)
    monkeypatch.setattr("app.services.platform_audit.record", lambda *a, **k: None)
    return SimpleNamespace(client=TestClient(app), session=factory, queued=queued)


PAYLOAD = {
    "name": "Acme Corp",
    "description": "Widgets",
    "domains": ["https://Acme.com/login", "acme.io", "acme.com"],
    "ip_ranges": ["203.0.113.10", "198.51.100.0/24", "192.0.2.7/32"],
    "search_terms": ["acme", "Acme", "acme-widgets"],
    "port_schedule": {"scan_type": "critical_ports", "frequency": "weekly",
                      "run_at_hour": 3, "run_on_day": 5, "timezone": "UTC"},
}


def test_onboard_creates_org_scope_schedule_and_discovery(env):
    res = env.client.post("/organizations/onboard", json=PAYLOAD)
    assert res.status_code == 201, res.text
    body = res.json()
    org_id = body["organization"]["id"]

    assert body["domains_added"] == ["acme.com", "acme.io"]
    assert body["ips_added"] == ["203.0.113.10", "192.0.2.7"]
    assert body["netblocks_added"] == ["198.51.100.0/24"]
    assert body["search_terms"] == ["acme", "acme-widgets"]

    s = env.session()
    org = s.get(Organization, org_id)
    assert org.domain == "acme.com"
    assert org.commoncrawl_org_name == "Acme Corp"
    assert org.commoncrawl_keywords == ["acme", "acme-widgets"]
    assert org.sni_keywords == ["acme", "acme-widgets"]

    assets = {(a.asset_type, a.value) for a in s.query(Asset).filter_by(organization_id=org_id)}
    assert assets == {
        (AssetType.DOMAIN, "acme.com"), (AssetType.DOMAIN, "acme.io"),
        (AssetType.IP_ADDRESS, "203.0.113.10"), (AssetType.IP_ADDRESS, "192.0.2.7"),
    }

    nb = s.query(Netblock).filter_by(organization_id=org_id).one()
    assert (nb.start_ip, nb.end_ip, nb.ip_count, nb.is_owned, nb.in_scope) == (
        "198.51.100.0", "198.51.100.255", 256, True, True)

    sched = s.get(ScanSchedule, body["schedule_id"])
    assert sched.scan_type == "critical_ports"
    assert sched.targets == []  # auto-targets every in-scope asset and netblock
    assert sched.run_on_day == 5 and sched.run_at_hour == 3
    assert sched.next_run_at is not None
    assert sched.config.get("ports")

    # TLD + CommonCrawl + subdomain enumeration for each root domain.
    scans = s.query(Scan).filter_by(organization_id=org_id).all()
    assert len(scans) == 6
    assert {sc.scan_type for sc in scans} == {
        ScanType.TLDFINDER, ScanType.COMMONCRAWL_ENUM, ScanType.SUBDOMAIN_ENUM}
    assert sorted(body["scans_queued"]) == sorted(env.queued) == sorted(sc.id for sc in scans)


def test_ipv6_range_ip_count_fits_bigint(env):
    res = env.client.post("/organizations/onboard",
                          json={"name": "Six", "ip_ranges": ["2001:db8::/48"]})
    assert res.status_code == 201, res.text
    nb = env.session().query(Netblock).one()
    assert nb.ip_version == "ipv6"
    assert nb.ip_count == 2**63 - 1


def test_onboard_minimal_without_schedule_or_discovery(env):
    res = env.client.post("/organizations/onboard",
                          json={"name": "Solo", "domains": ["solo.dev"], "run_initial_discovery": False})
    assert res.status_code == 201, res.text
    assert res.json()["schedule_id"] is None
    assert res.json()["scans_queued"] == []
    assert env.session().query(Scan).count() == 0


def test_invalid_entries_are_rejected_and_nothing_is_created(env):
    for bad in ({"domains": ["not a domain"]}, {"ip_ranges": ["10.0.0.300"]},
                {"port_schedule": {"frequency": "custom"}},
                {"port_schedule": {"scan_type": "nuclei"}}):
        res = env.client.post("/organizations/onboard", json={"name": "Bad", **bad})
        assert res.status_code == 422, (bad, res.text)
    assert env.session().query(Organization).count() == 0


def test_duplicate_name_is_refused(env):
    assert env.client.post("/organizations/onboard", json={"name": "Dup"}).status_code == 201
    res = env.client.post("/organizations/onboard", json={"name": "dup"})
    assert res.status_code == 400
    assert "already exists" in res.json()["detail"]


def test_non_superuser_is_refused(env):
    env.client.app.dependency_overrides[deps.require_admin] = lambda: SimpleNamespace(
        id=2, username="admin", is_superuser=False, organization_id=7)
    assert env.client.post("/organizations/onboard", json={"name": "Nope"}).status_code == 403


@pytest.mark.parametrize("raw,expected", [
    ("Example.COM", "example.com"),
    ("https://www.example.com:8443/a?b", "www.example.com"),
    ("*.example.co.uk", "example.co.uk"),
])
def test_normalize_domain(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "localhost", "-bad.com", "exa mple.com", "1.2.3.4"])
def test_normalize_domain_rejects(raw):
    with pytest.raises(ValueError):
        normalize_domain(raw)


@pytest.mark.parametrize("raw,expected", [
    ("10.0.0.5", "10.0.0.5"),
    ("10.0.0.5/24", "10.0.0.0/24"),
    ("10.0.0.5/32", "10.0.0.5"),
    ("2001:db8::/48", "2001:db8::/48"),
])
def test_normalize_ip_entry(raw, expected):
    assert normalize_ip_entry(raw) == expected
