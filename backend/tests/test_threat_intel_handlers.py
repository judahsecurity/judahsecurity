"""EMAIL_BREACH / DNS_THREAT / URLHAUS_LOOKUP / BGP_LOOKUP handlers use the
worker's own session factory (they once called an undefined ``SessionLocal``
and raised NameError before doing any work)."""

import asyncio
from types import SimpleNamespace

import pytest

pytest.importorskip("sqlalchemy")

import app.models  # noqa: F401
from app.db.database import Base
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.scan import Scan, ScanStatus, ScanType
from app.workers.scanner_worker import ScannerWorker
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


@pytest.fixture()
def Session():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    s = factory()
    s.add(Organization(id=1, name="Acme"))
    s.add(Asset(id=10, organization_id=1, name="alice@example.com", value="alice@example.com",
                asset_type=AssetType.OTHER))
    s.add(Asset(id=11, organization_id=1, name="app.example.com", value="app.example.com",
                asset_type=AssetType.SUBDOMAIN))
    s.add(Asset(id=12, organization_id=1, name="8.8.8.8", value="8.8.8.8",
                asset_type=AssetType.IP_ADDRESS, metadata_={"keep": True}))
    s.add(Scan(id=5, name="email breach", scan_type=ScanType.EMAIL_BREACH, organization_id=1,
               status=ScanStatus.PENDING))
    s.add(Scan(id=6, name="dns threat", scan_type=ScanType.DNS_THREAT, organization_id=1,
               status=ScanStatus.PENDING))
    s.add(Scan(id=8, name="bgp", scan_type=ScanType.BGP_LOOKUP, organization_id=1,
               status=ScanStatus.PENDING))
    s.commit()
    s.close()
    return factory


def _worker(factory, failures=None):
    return SimpleNamespace(
        get_db_session=factory,
        _mark_scan_failed=lambda scan_id, msg: (failures if failures is not None else []).append((scan_id, msg)),
    )


def _result(**fields):
    return SimpleNamespace(to_dict=lambda: dict(fields), **fields)


def test_email_breach_reads_assets_and_completes_scan(Session, monkeypatch):
    from app.services import email_breach_service

    checked = []

    class FakeService:
        async def check_domain_breach_exposure(self, domain):
            return _result(domain=domain, total_breached_accounts=3)

        async def batch_check_emails(self, emails):
            checked.extend(emails)
            return {e: _result(email=e, breached=True) for e in emails}

    monkeypatch.setattr(email_breach_service, "get_email_breach_service", lambda: FakeService())

    failures = []
    body = {"scan_id": 5, "organization_id": 1, "config": {"domain": "example.com"}}
    asyncio.run(ScannerWorker.handle_email_breach(_worker(Session, failures), body))

    assert failures == []
    assert checked == ["alice@example.com"]  # pulled from the org's assets in the DB
    scan = Session().get(Scan, 5)
    assert scan.status == ScanStatus.COMPLETED and scan.progress == 100
    assert scan.results["domain"] == "example.com"
    assert scan.results["breached_emails"] == 1 and scan.results["emails_checked"] == 1
    assert scan.results["data"]["domain"]["total_breached_accounts"] == 3


def test_dns_threat_checks_org_assets_and_completes_scan(Session, monkeypatch):
    from app.services import dns_threat_service

    seen = []

    class FakeService:
        async def check_bulk(self, targets, max_concurrent=15):
            seen.extend(targets)
            return {t: _result(target=t, is_listed=True, severity="high") for t in targets}

    monkeypatch.setattr(dns_threat_service, "get_dns_threat_service", lambda: FakeService())

    failures = []
    asyncio.run(ScannerWorker.handle_dns_threat(_worker(Session, failures),
                                                {"scan_id": 6, "organization_id": 1}))

    assert failures == []
    assert sorted(seen) == ["8.8.8.8", "app.example.com"]  # the OTHER (email) asset is not a DNS target
    scan = Session().get(Scan, 6)
    assert scan.status == ScanStatus.COMPLETED
    assert sorted(scan.results["listed_targets"]) == ["8.8.8.8", "app.example.com"]
    assert scan.results["high_severity_count"] == 2


def test_bgp_lookup_enriches_ip_asset_metadata(Session, monkeypatch):
    from app.services import ripestat_service
    from app.workers import scanner_worker

    class FakeService:
        async def lookup_ip(self, ip):
            return _result(success=True, asn="AS15169", asn_name="GOOGLE",
                           covering_prefix="8.8.8.0/24", block_name="GOGL")

    monkeypatch.setattr(ripestat_service, "get_ripestat_service", lambda: FakeService())
    synced = []
    monkeypatch.setattr(scanner_worker, "trigger_graph_sync", synced.append)

    failures = []
    asyncio.run(ScannerWorker.handle_bgp_lookup(_worker(Session, failures),
                                                {"scan_id": 8, "organization_id": 1}))

    assert failures == []
    assert synced == [1]
    db = Session()
    assert db.get(Asset, 12).metadata_ == {
        "keep": True,
        "bgp": {"asn": "AS15169", "asn_name": "GOOGLE", "prefix": "8.8.8.0/24", "block_name": "GOGL"},
    }
    scan = db.get(Scan, 8)
    assert scan.status == ScanStatus.COMPLETED
    assert scan.results["asn_distribution"] == {"AS15169": 1}


@pytest.mark.parametrize("handler", ["handle_email_breach", "handle_dns_threat",
                                     "handle_urlhaus_lookup", "handle_bgp_lookup"])
def test_no_database_marks_scan_failed_instead_of_raising(handler):
    failures = []
    worker = _worker(lambda: None, failures)
    asyncio.run(getattr(ScannerWorker, handler)(worker, {"scan_id": 7, "organization_id": 1}))
    assert failures == [(7, "No database connection")]
