"""Threat-intel scan handlers must record their outcome on the scan row."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.models.asset import Asset, AssetType
from app.models.scan import Scan, ScanStatus, ScanType
from app.services import (
    dns_threat_service,
    email_breach_service,
    ripestat_service,
    urlhaus_lookup_service,
)
from app.services.dns_threat_service import DnsThreatResult
from app.services.email_breach_service import DomainBreachResult, EmailBreachResult
from app.services.ripestat_service import RIPEstatResult
from app.workers import scanner_worker
from app.workers.scanner_worker import ScannerWorker

DOMAIN = "target.example"
IP = "192.0.2.10"


def _email_service():
    return SimpleNamespace(
        check_domain_breach_exposure=AsyncMock(
            return_value=DomainBreachResult(domain=DOMAIN, success=True)
        ),
        batch_check_emails=AsyncMock(
            return_value={
                "a@target.example": EmailBreachResult(
                    "a@target.example", success=True, breached=True
                )
            }
        ),
    )


def _dns_service():
    async def check_bulk(targets, max_concurrent):
        return {
            t: DnsThreatResult(t, "ip", success=True, is_listed=True, severity="high")
            for t in targets
        }

    return SimpleNamespace(check_bulk=AsyncMock(side_effect=check_bulk))


def _urlhaus_service():
    return SimpleNamespace(lookup=AsyncMock(return_value={"is_malicious": True}))


def _bgp_service():
    async def lookup_ip(ip):
        return RIPEstatResult(ip, success=True, asn="AS64500", asn_name="EXAMPLE")

    return SimpleNamespace(lookup_ip=AsyncMock(side_effect=lookup_ip))


# handler, scan type, service module, getter, service factory, first service
# method called, request config, expected subset of scan.results
CASES = [
    pytest.param(
        "handle_email_breach", ScanType.EMAIL_BREACH, email_breach_service,
        "get_email_breach_service", _email_service, "check_domain_breach_exposure",
        {"domain": DOMAIN, "emails": ["a@target.example"]},
        {"emails_checked": 1, "breached_emails": 1, "emails_failed": 0,
         "domain_lookup_failed": False}, id="email_breach",
    ),
    pytest.param(
        "handle_dns_threat", ScanType.DNS_THREAT, dns_threat_service,
        "get_dns_threat_service", _dns_service, "check_bulk",
        {}, {"targets_checked": 2, "listed_count": 2, "high_severity_count": 2}, id="dns_threat",
    ),
    pytest.param(
        "handle_urlhaus_lookup", ScanType.URLHAUS_LOOKUP, urlhaus_lookup_service,
        "get_urlhaus_lookup_service", _urlhaus_service, "lookup",
        {}, {"targets_checked": 1, "malicious_targets": [DOMAIN]}, id="urlhaus_lookup",
    ),
    pytest.param(
        "handle_bgp_lookup", ScanType.BGP_LOOKUP, ripestat_service,
        "get_ripestat_service", _bgp_service, "lookup_ip",
        {}, {"targets_enriched": 1, "asn_distribution": {"AS64500": 1}}, id="bgp_lookup",
    ),
]
PARAMS = "handler,scan_type,module,getter,factory,method,config,expected"


@pytest.fixture
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'scans.sqlite'}")
    Scan.__table__.create(engine)
    Asset.__table__.create(engine)
    # Same session options as ScannerWorker.__init__.
    make_session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    opened = []

    def get_db_session():
        db = make_session()
        db.rollback = Mock(wraps=db.rollback)
        db.close = Mock(wraps=db.close)
        opened.append(db)
        return db

    worker = object.__new__(ScannerWorker)
    worker.get_db_session = get_db_session
    monkeypatch.setattr(scanner_worker, "trigger_graph_sync", Mock())
    yield SimpleNamespace(worker=worker, session=make_session, opened=opened)
    engine.dispose()


def _run(env, handler, scan_type, config):
    """Run a handler with no explicit targets, so it reads them from assets."""
    with env.session() as db:
        db.add(Scan(id=1, name="scan", scan_type=scan_type, organization_id=1,
                    status=ScanStatus.PENDING))
        db.add(Asset(id=1, name=DOMAIN, value=DOMAIN, asset_type=AssetType.DOMAIN,
                     organization_id=1))
        db.add(Asset(id=2, name=IP, value=IP, asset_type=AssetType.IP_ADDRESS,
                     organization_id=1, metadata_={"keep": True}))
        db.commit()
    body = {"scan_id": 1, "organization_id": 1, "config": config}
    asyncio.run(getattr(env.worker, handler)(body))


@pytest.mark.parametrize(PARAMS, CASES)
def test_success_marks_scan_running_then_completed(
    env, monkeypatch, handler, scan_type, module, getter, factory, method, config, expected
):
    service = factory()
    mocked = getattr(service, method)
    inner = mocked.side_effect
    seen = []

    async def record_status(*args, **kwargs):
        with env.session() as db:
            seen.append(db.get(Scan, 1).status)
        return await inner(*args, **kwargs) if inner else mocked.return_value

    mocked.side_effect = record_status
    monkeypatch.setattr(module, getter, lambda: service)

    _run(env, handler, scan_type, config)

    assert seen == [ScanStatus.RUNNING]
    with env.session() as db:
        scan = db.get(Scan, 1)
        assert scan.status == ScanStatus.COMPLETED, scan.error_message
        assert scan.error_message is None
        assert scan.progress == 100
        assert scan.completed_at is not None
        assert expected.items() <= scan.results.items()
    assert len(env.opened) == 1
    env.opened[0].close.assert_called_once()


@pytest.mark.parametrize(PARAMS, CASES)
def test_service_error_marks_scan_failed(
    env, monkeypatch, handler, scan_type, module, getter, factory, method, config, expected
):
    service = factory()
    getattr(service, method).side_effect = RuntimeError("upstream down")
    monkeypatch.setattr(module, getter, lambda: service)

    _run(env, handler, scan_type, config)

    with env.session() as db:
        scan = db.get(Scan, 1)
        assert scan.status == ScanStatus.FAILED
        assert scan.error_message == "upstream down"
        assert scan.completed_at is not None
    env.opened[0].rollback.assert_called_once()
    for db in env.opened:
        db.close.assert_called_once()


@pytest.mark.parametrize(PARAMS, CASES)
def test_missing_database_does_not_call_service(
    env, monkeypatch, handler, scan_type, module, getter, factory, method, config, expected
):
    service = factory()
    monkeypatch.setattr(module, getter, lambda: service)
    env.worker.get_db_session = lambda: None
    env.worker._mark_scan_failed = Mock()

    _run(env, handler, scan_type, config)

    env.worker._mark_scan_failed.assert_called_once_with(1, "No database connection")
    getattr(service, method).assert_not_called()


def test_bgp_lookup_merges_context_into_asset_metadata(env, monkeypatch):
    monkeypatch.setattr(ripestat_service, "get_ripestat_service", _bgp_service)

    _run(env, "handle_bgp_lookup", ScanType.BGP_LOOKUP, {})

    with env.session() as db:
        metadata = db.get(Asset, 2).metadata_
        assert metadata["keep"] is True
        assert metadata["bgp"]["asn"] == "AS64500"


def test_email_breach_reports_failed_lookups(env, monkeypatch):
    service = _email_service()
    service.check_domain_breach_exposure.return_value = DomainBreachResult(
        domain=DOMAIN, error="HTTP 401"
    )
    service.batch_check_emails.return_value = {
        "leaked@target.example": EmailBreachResult("leaked", success=True, breached=True),
        "clean@target.example": EmailBreachResult("clean", success=True),
        "limited@target.example": EmailBreachResult("limited", error="HTTP 429"),
    }
    monkeypatch.setattr(email_breach_service, "get_email_breach_service", lambda: service)
    emails = list(service.batch_check_emails.return_value)

    _run(env, "handle_email_breach", ScanType.EMAIL_BREACH, {"domain": DOMAIN, "emails": emails})

    with env.session() as db:
        scan = db.get(Scan, 1)
        assert scan.status == ScanStatus.COMPLETED
        assert scan.results["breached_emails"] == 1
        assert scan.results["emails_checked"] == 2
        assert scan.results["emails_failed"] == 1
        assert scan.results["domain_lookup_failed"] is True
        assert scan.error_message == (
            "Domain breach lookup failed: HTTP 401; "
            "1 of 3 email lookups failed (first error: HTTP 429)"
        )
