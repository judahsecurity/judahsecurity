"""Email breach, DNS threat, URLhaus and BGP handlers against sqlite with mocked lookups."""

import asyncio

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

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

HANDLERS = [
    ("handle_email_breach", ScanType.EMAIL_BREACH, email_breach_service, "get_email_breach_service"),
    ("handle_dns_threat", ScanType.DNS_THREAT, dns_threat_service, "get_dns_threat_service"),
    ("handle_urlhaus_lookup", ScanType.URLHAUS_LOOKUP, urlhaus_lookup_service, "get_urlhaus_lookup_service"),
    ("handle_bgp_lookup", ScanType.BGP_LOOKUP, ripestat_service, "get_ripestat_service"),
]


@pytest.fixture
def Session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'scans.sqlite'}")
    Base.metadata.create_all(
        engine, tables=[Organization.__table__, Scan.__table__, Asset.__table__]
    )
    # Same options as ScannerWorker.__init__
    factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    with factory() as db:
        db.add_all([
            Organization(id=1, name="Acme"),
            Organization(id=2, name="Other"),
        ])
        db.commit()
    yield factory
    engine.dispose()


@pytest.fixture
def worker(Session, monkeypatch):
    instance = object.__new__(ScannerWorker)
    instance.SessionLocal = Session
    monkeypatch.setattr(scanner_worker, "trigger_graph_sync", lambda *a, **k: None)
    return instance


def _add_scan(Session, scan_type):
    with Session() as db:
        db.add(Scan(id=1, name="Lookup", scan_type=scan_type, organization_id=1,
                    status=ScanStatus.PENDING))
        db.commit()


def _add_asset(Session, value, asset_type, *, org=1, status=AssetStatus.DISCOVERED, metadata=None):
    with Session() as db:
        db.add(Asset(name=value, value=value, asset_type=asset_type, organization_id=org,
                     status=status, metadata_=metadata or {}))
        db.commit()


def _run(worker, handler, **body):
    asyncio.run(getattr(worker, handler)({"scan_id": 1, "organization_id": 1, **body}))


def _completed_results(Session):
    with Session() as db:
        scan = db.get(Scan, 1)
        assert scan.status == ScanStatus.COMPLETED, scan.error_message
        assert scan.progress == 100
        assert scan.completed_at is not None
        return scan.results


class FakeEmailService(EmailBreachService):
    """Real batching; only the network lookups are replaced."""

    async def check_email(self, email):
        return EmailBreachResult(email=email, success=True, breached=email.startswith("leaked"))

    async def check_domain_breach_exposure(self, domain):
        return DomainBreachResult(domain=domain, success=True, total_breached_accounts=3)


class FakeDnsService:
    async def check_bulk(self, targets, max_concurrent=10):
        return {
            t: DnsThreatResult(target=t, target_type="ip", success=True,
                               is_listed=t == "192.0.2.1",
                               severity="high" if t == "192.0.2.1" else "clean")
            for t in targets
        }


class FakeUrlhausService:
    async def lookup(self, target):
        return {"type": "host", "success": True, "error": None,
                "is_malicious": target.startswith("bad")}


class FakeRipestatService:
    async def lookup_ip(self, ip):
        if ip == "192.0.2.9":
            return RIPEstatResult(resource=ip, resource_type="ip", error="no data")
        return RIPEstatResult(resource=ip, resource_type="ip", success=True, asn="AS64500",
                              asn_name="ACME-NET", covering_prefix="192.0.2.0/24",
                              block_name="TEST-NET")

    async def lookup_asn(self, asn):
        return RIPEstatResult(resource=asn, resource_type="asn", success=True, asn=asn)


def test_email_breach_checks_domain_and_discovered_emails(Session, worker, monkeypatch):
    monkeypatch.setattr(email_breach_service, "get_email_breach_service", FakeEmailService)
    _add_scan(Session, ScanType.EMAIL_BREACH)
    _add_asset(Session, "leaked@acme.test", AssetType.EMAIL)
    _add_asset(Session, "safe@acme.test", AssetType.OTHER)
    _add_asset(Session, "leaked@other.test", AssetType.EMAIL, org=2)

    _run(worker, "handle_email_breach", targets=["acme.test"])

    results = _completed_results(Session)
    assert results["domain"] == "acme.test"
    assert results["emails_checked"] == 2
    assert results["breached_emails"] == 1
    assert results["data"]["domain"]["total_breached_accounts"] == 3
    assert set(results["data"]["emails"]) == {"leaked@acme.test", "safe@acme.test"}


def test_email_breach_uses_explicit_emails(Session, worker, monkeypatch):
    monkeypatch.setattr(email_breach_service, "get_email_breach_service", FakeEmailService)
    _add_scan(Session, ScanType.EMAIL_BREACH)
    _add_asset(Session, "leaked@acme.test", AssetType.EMAIL)

    _run(worker, "handle_email_breach", config={"emails": ["safe@acme.test"]})

    results = _completed_results(Session)
    assert list(results["data"]["emails"]) == ["safe@acme.test"]
    assert results["breached_emails"] == 0


@pytest.mark.parametrize("breaches", [[["Tesco", "Yahoo"]], ["Tesco", "Yahoo"],
                                      [{"name": "Tesco"}, {"name": "Yahoo"}]])
def test_check_email_parses_breach_names(monkeypatch, breaches):
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"breaches": breaches}))
    client = httpx.AsyncClient
    monkeypatch.setattr(email_breach_service.httpx, "AsyncClient",
                        lambda **kwargs: client(transport=transport))

    result = asyncio.run(EmailBreachService().check_email("user@acme.test"))

    assert result.success and result.breached
    assert [b.name for b in result.breaches] == ["Tesco", "Yahoo"]


def test_dns_threat_checks_active_ip_and_domain_assets(Session, worker, monkeypatch):
    monkeypatch.setattr(dns_threat_service, "get_dns_threat_service", FakeDnsService)
    _add_scan(Session, ScanType.DNS_THREAT)
    _add_asset(Session, "192.0.2.1", AssetType.IP_ADDRESS)
    _add_asset(Session, "acme.test", AssetType.DOMAIN)
    _add_asset(Session, "www.acme.test", AssetType.SUBDOMAIN)
    _add_asset(Session, "192.0.2.2", AssetType.IP_ADDRESS, status=AssetStatus.INACTIVE)
    _add_asset(Session, "192.0.2.3", AssetType.IP_ADDRESS, org=2)

    _run(worker, "handle_dns_threat")

    results = _completed_results(Session)
    assert results["targets_checked"] == 3
    assert results["listed_count"] == results["high_severity_count"] == 1
    assert results["listed_targets"] == ["192.0.2.1"]
    assert set(results["details"]) == {"192.0.2.1"}


def test_urlhaus_checks_active_web_assets(Session, worker, monkeypatch):
    monkeypatch.setattr(urlhaus_lookup_service, "get_urlhaus_lookup_service", FakeUrlhausService)
    _add_scan(Session, ScanType.URLHAUS_LOOKUP)
    _add_asset(Session, "bad.acme.test", AssetType.SUBDOMAIN)
    _add_asset(Session, "https://acme.test/", AssetType.URL)
    _add_asset(Session, "bad-old.acme.test", AssetType.SUBDOMAIN, status=AssetStatus.INACTIVE)

    _run(worker, "handle_urlhaus_lookup")

    results = _completed_results(Session)
    assert results["targets_checked"] == 2
    assert results["malicious_count"] == 1
    assert results["malicious_targets"] == ["bad.acme.test"]


@pytest.mark.parametrize("target, listed", [
    ("http://bad.test/a.exe", {"query_status": "ok", "threat": "malware_download"}),
    ("bad.test", {"query_status": "ok", "url_count": "120", "urls": []}),
    ("12c8aec5766ac3e6f26f2505e2f4a8f2", {"query_status": "ok", "file_type": "exe"}),
])
def test_urlhaus_service_reads_documented_statuses(monkeypatch, target, listed):
    responses = iter([listed, {"query_status": "no_results"}])
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=next(responses)))
    client = httpx.AsyncClient
    monkeypatch.setattr(urlhaus_lookup_service.httpx, "AsyncClient",
                        lambda **kwargs: client(transport=transport))

    def lookup():
        return asyncio.run(urlhaus_lookup_service.URLhausLookupService().lookup(target))

    assert lookup()["is_malicious"] is True
    assert lookup()["is_malicious"] is False


def test_bgp_lookup_enriches_ip_assets_and_keeps_metadata(Session, worker, monkeypatch):
    monkeypatch.setattr(ripestat_service, "get_ripestat_service", FakeRipestatService)
    _add_scan(Session, ScanType.BGP_LOOKUP)
    _add_asset(Session, "192.0.2.1", AssetType.IP_ADDRESS, metadata={"note": "keep"})
    _add_asset(Session, "192.0.2.9", AssetType.IP_ADDRESS)

    _run(worker, "handle_bgp_lookup")

    results = _completed_results(Session)
    assert results["targets_enriched"] == 1
    assert results["asn_distribution"] == {"AS64500": 1}
    with Session() as db:
        metadata = {a.value: a.metadata_ for a in db.query(Asset).all()}
    assert metadata["192.0.2.1"] == {
        "note": "keep",
        "bgp": {"asn": "AS64500", "asn_name": "ACME-NET", "prefix": "192.0.2.0/24",
                "block_name": "TEST-NET"},
    }
    assert metadata["192.0.2.9"] == {}


def test_bgp_lookup_accepts_asns_and_can_skip_enrichment(Session, worker, monkeypatch):
    monkeypatch.setattr(ripestat_service, "get_ripestat_service", FakeRipestatService)
    _add_scan(Session, ScanType.BGP_LOOKUP)
    _add_asset(Session, "192.0.2.1", AssetType.IP_ADDRESS)

    _run(worker, "handle_bgp_lookup", targets=["AS64501", "192.0.2.1"],
         config={"enrich_db": False})

    details = _completed_results(Session)["details"]
    assert details["AS64501"]["resource_type"] == "asn"
    assert details["192.0.2.1"]["resource_type"] == "ip"
    with Session() as db:
        assert db.query(Asset).one().metadata_ == {}


@pytest.mark.parametrize("handler, scan_type, service, getter", HANDLERS)
def test_lookup_failure_marks_scan_failed(Session, worker, monkeypatch, handler, scan_type,
                                          service, getter):
    def unavailable():
        raise RuntimeError("lookup unavailable")

    monkeypatch.setattr(service, getter, unavailable)
    _add_scan(Session, scan_type)

    _run(worker, handler, targets=["192.0.2.1"])

    with Session() as db:
        scan = db.get(Scan, 1)
        assert scan.status == ScanStatus.FAILED
        assert scan.error_message == "lookup unavailable"


def _serve(monkeypatch, service, respond):
    client = httpx.AsyncClient
    transport = httpx.MockTransport(respond)
    monkeypatch.setattr(service.httpx, "AsyncClient", lambda **kwargs: client(transport=transport))


@pytest.mark.parametrize("handler, scan_type, service, service_class, body, error", [
    ("handle_email_breach", ScanType.EMAIL_BREACH, email_breach_service, EmailBreachService,
     {"targets": ["acme.test"], "config": {"emails": ["a@acme.test"]}},
     "All 2 lookups failed: XposedOrNot returned HTTP 401"),
    ("handle_urlhaus_lookup", ScanType.URLHAUS_LOOKUP, urlhaus_lookup_service,
     urlhaus_lookup_service.URLhausLookupService, {"targets": ["acme.test", "192.0.2.1"]},
     "All 2 lookups failed: URLhaus returned HTTP 401"),
    ("handle_bgp_lookup", ScanType.BGP_LOOKUP, ripestat_service, ripestat_service.RIPEstatService,
     {"targets": ["AS64501", "192.0.2.1"]},
     "All 2 lookups failed: RIPEstat returned no data for ASN"),
])
def test_scan_fails_when_every_http_lookup_fails(Session, worker, monkeypatch, handler, scan_type,
                                                 service, service_class, body, error):
    _serve(monkeypatch, service, lambda request: httpx.Response(401))
    monkeypatch.setattr(service, f"get_{service.__name__.rsplit('.', 1)[-1]}", service_class)
    _add_scan(Session, scan_type)

    _run(worker, handler, **body)

    with Session() as db:
        scan = db.get(Scan, 1)
        assert (scan.status, scan.error_message) == (ScanStatus.FAILED, error)


def test_dns_scan_fails_when_every_lookup_fails(Session, worker, monkeypatch):
    class Failing:
        async def check_bulk(self, targets, max_concurrent=10):
            return {t: DnsThreatResult(target=t, target_type="ip", error="dns down") for t in targets}

    monkeypatch.setattr(dns_threat_service, "get_dns_threat_service", Failing)
    _add_scan(Session, ScanType.DNS_THREAT)

    _run(worker, "handle_dns_threat", targets=["192.0.2.1"])

    with Session() as db:
        scan = db.get(Scan, 1)
        assert scan.status == ScanStatus.FAILED
        assert scan.error_message == "All 1 lookups failed: dns down"


def test_scan_completes_when_only_some_lookups_fail(Session, worker, monkeypatch):
    class DomainDown(FakeEmailService):
        async def check_domain_breach_exposure(self, domain):
            return DomainBreachResult(domain=domain, error="HTTP 405")

    monkeypatch.setattr(email_breach_service, "get_email_breach_service", DomainDown)
    _add_scan(Session, ScanType.EMAIL_BREACH)

    _run(worker, "handle_email_breach", targets=["acme.test"],
         config={"emails": ["leaked@acme.test"]})

    results = _completed_results(Session)
    assert results["breached_emails"] == 1
    assert results["data"]["domain"]["error"] == "HTTP 405"


@pytest.mark.parametrize("handler, scan_type, service, getter", HANDLERS)
def test_scan_with_nothing_to_look_up_completes(Session, worker, handler, scan_type,
                                                service, getter):
    _add_scan(Session, scan_type)
    _run(worker, handler)
    _completed_results(Session)


def test_urlhaus_does_not_cache_failed_lookups(monkeypatch):
    responses = iter([httpx.ConnectError("down"),
                      httpx.Response(200, json={"query_status": "no_results"})])

    def respond(request):
        response = next(responses)
        if isinstance(response, Exception):
            raise response
        return response

    _serve(monkeypatch, urlhaus_lookup_service, respond)
    service = urlhaus_lookup_service.URLhausLookupService()

    assert asyncio.run(service.lookup("acme.test"))["success"] is False
    assert asyncio.run(service.lookup("acme.test"))["success"] is True


@pytest.mark.parametrize("handler, scan_type, service, getter", HANDLERS)
def test_missing_database_returns_without_lookup(worker, monkeypatch, handler, scan_type,
                                                 service, getter):
    monkeypatch.setattr(service, getter, lambda: pytest.fail("looked up without a database"))
    failed = []
    monkeypatch.setattr(worker, "_mark_scan_failed", lambda *args: failed.append(args))
    worker.SessionLocal = None

    _run(worker, handler, targets=["192.0.2.1"])

    assert failed == [(1, "No database connection")]
