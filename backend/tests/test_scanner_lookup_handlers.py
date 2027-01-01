"""The four external-lookup handlers, run on sqlite with mocked lookups."""

import asyncio

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401  (registers every table)
from app.db.database import Base
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.organization import Organization
from app.models.scan import Scan, ScanStatus, ScanType
from app.services import (
    dns_threat_service,
    email_breach_service,
    ripestat_service,
    urlhaus_lookup_service,
)
from app.services.dns_threat_service import DnsThreatResult
from app.services.email_breach_service import (
    DomainBreachResult,
    EmailBreachResult,
    EmailBreachService,
)
from app.services.ripestat_service import RIPEstatResult
from app.workers import scanner_worker
from app.workers.scanner_worker import ScannerWorker

HANDLERS = {
    "handle_email_breach": (ScanType.EMAIL_BREACH, email_breach_service, "get_email_breach_service"),
    "handle_dns_threat": (ScanType.DNS_THREAT, dns_threat_service, "get_dns_threat_service"),
    "handle_urlhaus_lookup": (ScanType.URLHAUS_LOOKUP, urlhaus_lookup_service, "get_urlhaus_lookup_service"),
    "handle_bgp_lookup": (ScanType.BGP_LOOKUP, ripestat_service, "get_ripestat_service"),
}


class FakeEmail(EmailBreachService):
    """Keeps the real batching; only the network calls are replaced."""

    async def check_email(self, email):
        if email.startswith("limited"):
            return EmailBreachResult(email=email, error="XposedOrNot returned HTTP 429")
        breached = email.startswith("leaked")
        return EmailBreachResult(email=email, success=True, breached=breached, breach_count=int(breached))

    async def check_domain_breach_exposure(self, domain):
        return DomainBreachResult(domain=domain, success=True, total_breached_accounts=3)


class FakeDns:
    async def check_bulk(self, targets, max_concurrent=10):
        return {
            t: DnsThreatResult(target=t, target_type="domain", error="timed out")
            if t.startswith("limited")
            else DnsThreatResult(
                target=t, target_type="ip", success=True,
                is_listed=t == "192.0.2.1", severity="high" if t == "192.0.2.1" else "clean",
            )
            for t in targets
        }


class FakeUrlhaus:
    async def lookup(self, target):
        if target.startswith("limited"):
            return {"type": "host", "success": False, "error": "HTTP 401", "is_malicious": False}
        return {"type": "host", "success": True, "is_malicious": target == "bad.example.com"}


class FakeRipestat:
    async def lookup_ip(self, ip):
        if ip == "192.0.2.2" or ip.startswith("limited"):
            return RIPEstatResult(resource=ip, error="no data")
        return RIPEstatResult(
            resource=ip, success=True, asn="AS64500", asn_name="EXAMPLE",
            covering_prefix="192.0.2.0/24", block_name="TEST-NET",
        )

    async def lookup_asn(self, asn):
        return RIPEstatResult(resource=asn, resource_type="asn", success=True, asn=asn.upper())


FAKES = {
    "handle_email_breach": FakeEmail,
    "handle_dns_threat": FakeDns,
    "handle_urlhaus_lookup": FakeUrlhaus,
    "handle_bgp_lookup": FakeRipestat,
}


@pytest.fixture
def session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'lookups.sqlite'}")
    Base.metadata.create_all(
        engine, tables=[Organization.__table__, Scan.__table__, Asset.__table__]
    )
    yield sessionmaker(bind=engine)
    engine.dispose()


@pytest.fixture
def run(session, monkeypatch):
    """Run a handler against a pending scan and return the reloaded scan."""
    monkeypatch.setattr(scanner_worker, "trigger_graph_sync", lambda *a, **k: None)
    real_sleep = asyncio.sleep
    monkeypatch.setattr(asyncio, "sleep", lambda *_: real_sleep(0))
    worker = object.__new__(ScannerWorker)
    worker.SessionLocal = session

    def _run(handler, *, service=None, **body):
        scan_type, module, getter = HANDLERS[handler]
        monkeypatch.setattr(module, getter, lambda: service or FAKES[handler]())
        with session() as db:
            db.add(Scan(id=1, name="lookup", scan_type=scan_type, organization_id=1))
            db.commit()
        asyncio.run(getattr(worker, handler)({"scan_id": 1, "organization_id": 1, **body}))
        with session() as db:
            return db.get(Scan, 1)

    return _run


def _add_assets(session, *rows):
    with session() as db:
        for value, asset_type, extra in rows:
            db.add(Asset(**{
                "name": value, "value": value, "asset_type": asset_type,
                "organization_id": 1, **extra,
            }))
        db.commit()


def _assert_completed(scan):
    assert scan.status == ScanStatus.COMPLETED, scan.error_message
    assert scan.progress == 100
    assert scan.completed_at is not None


def _targets(handler, *targets):
    if handler == "handle_email_breach":
        return {"config": {"emails": [f"{t}@example.com" for t in targets]}}
    return {"targets": list(targets)}


@pytest.mark.parametrize("handler", HANDLERS)
def test_some_failed_lookups_are_reported(run, handler):
    scan = run(handler, **_targets(handler, "limited", "192.0.2.1"))
    _assert_completed(scan)
    assert scan.current_step == "Completed (1 lookups failed)"
    assert scan.results["lookups_failed"] == 1
    (target, error), = scan.results["lookup_errors"].items()
    assert target.startswith("limited") and error
    counts = [scan.results.get(k) for k in ("emails_checked", "targets_checked", "targets_enriched")]
    assert [c for c in counts if c is not None] == [1]


@pytest.mark.parametrize("handler", HANDLERS)
def test_all_failed_lookups_fail_the_scan(run, handler):
    scan = run(handler, **_targets(handler, "limited1", "limited2"))
    assert scan.status == ScanStatus.FAILED
    assert scan.error_message.startswith("All 2 lookups failed: ")
    assert scan.results["lookups_failed"] == 2
    assert scan.completed_at is not None


@pytest.mark.parametrize("handler", HANDLERS)
def test_nothing_to_look_up_completes(run, handler):
    scan = run(handler)
    _assert_completed(scan)
    assert scan.results["lookups_failed"] == 0


def test_email_breach_checks_domain_and_email_assets(session, run):
    _add_assets(
        session,
        ("leaked@example.com", AssetType.EMAIL, {}),
        ("clean@example.com", AssetType.OTHER, {}),
        ("leaked@other.example", AssetType.EMAIL, {"organization_id": 2}),
        ("not-an-email", AssetType.OTHER, {}),
    )
    scan = run("handle_email_breach", targets=["example.com"])

    _assert_completed(scan)
    assert scan.results["domain"] == "example.com"
    assert scan.results["emails_checked"] == 2
    assert scan.results["breached_emails"] == 1
    assert set(scan.results["data"]["emails"]) == {"leaked@example.com", "clean@example.com"}
    assert scan.results["data"]["domain"]["total_breached_accounts"] == 3


def test_email_breach_uses_explicit_emails(run):
    scan = run("handle_email_breach", config={"emails": ["leaked@example.com"]})
    _assert_completed(scan)
    assert scan.results["breached_emails"] == 1


def test_dns_threat_defaults_to_active_ip_and_domain_assets(session, run):
    _add_assets(
        session,
        ("192.0.2.1", AssetType.IP_ADDRESS, {}),
        ("example.com", AssetType.DOMAIN, {}),
        ("www.example.com", AssetType.SUBDOMAIN, {}),
        ("192.0.2.9", AssetType.IP_ADDRESS, {"status": AssetStatus.INACTIVE}),
        ("192.0.2.8", AssetType.IP_ADDRESS, {"organization_id": 2}),
        ("https://example.com/", AssetType.URL, {}),
    )
    scan = run("handle_dns_threat")

    _assert_completed(scan)
    assert scan.results["targets_checked"] == 3
    assert scan.results["listed_targets"] == ["192.0.2.1"]
    assert scan.results["high_severity_count"] == 1
    assert list(scan.results["details"]) == ["192.0.2.1"]


def test_urlhaus_defaults_to_url_and_domain_assets(session, run):
    _add_assets(
        session,
        ("bad.example.com", AssetType.SUBDOMAIN, {}),
        ("https://example.com/", AssetType.URL, {}),
        ("192.0.2.1", AssetType.IP_ADDRESS, {}),
    )
    scan = run("handle_urlhaus_lookup")

    _assert_completed(scan)
    assert scan.results["targets_checked"] == 2
    assert scan.results["malicious_targets"] == ["bad.example.com"]


def test_bgp_enriches_ip_assets_and_keeps_existing_metadata(session, run):
    _add_assets(
        session,
        ("192.0.2.1", AssetType.IP_ADDRESS, {"metadata_": {"keep": "me"}}),
        ("192.0.2.2", AssetType.IP_ADDRESS, {}),
        ("example.com", AssetType.DOMAIN, {}),
    )
    scan = run("handle_bgp_lookup")

    _assert_completed(scan)
    assert scan.results["targets_enriched"] == 1
    assert scan.results["asn_distribution"] == {"AS64500": 1}
    with session() as db:
        meta = {a.value: a.metadata_ for a in db.query(Asset)}
    assert meta["192.0.2.1"] == {
        "keep": "me",
        "bgp": {
            "asn": "AS64500", "asn_name": "EXAMPLE",
            "prefix": "192.0.2.0/24", "block_name": "TEST-NET",
        },
    }
    assert "bgp" not in meta["192.0.2.2"]


def test_bgp_enrich_db_false_leaves_assets_alone(session, run):
    _add_assets(session, ("192.0.2.1", AssetType.IP_ADDRESS, {}))
    _assert_completed(run("handle_bgp_lookup", config={"enrich_db": False}))
    with session() as db:
        assert "bgp" not in db.query(Asset).one().metadata_


def test_bgp_looks_up_asn_targets_as_asns(run):
    scan = run("handle_bgp_lookup", targets=["as64501", "192.0.2.1"])
    _assert_completed(scan)
    assert scan.results["asn_distribution"] == {"AS64501": 1, "AS64500": 1}
    assert scan.results["details"]["as64501"]["resource_type"] == "asn"


@pytest.mark.parametrize("handler", HANDLERS)
def test_lookup_error_marks_scan_failed(run, handler):
    class Broken:
        def __getattr__(self, name):
            raise RuntimeError("lookup exploded")

    scan = run(handler, service=Broken(), targets=["192.0.2.1"])
    assert scan.status == ScanStatus.FAILED
    assert "lookup exploded" in scan.error_message


@pytest.mark.parametrize("handler", HANDLERS)
def test_missing_database_is_reported_without_raising(handler, monkeypatch):
    worker = object.__new__(ScannerWorker)
    worker.SessionLocal = None
    failed = []
    monkeypatch.setattr(worker, "_mark_scan_failed", lambda *args: failed.append(args))
    asyncio.run(getattr(worker, handler)({"scan_id": 1, "organization_id": 1}))
    assert failed == [(1, "No database connection")]
