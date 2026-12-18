"""m3: connect-time pinning of platform scan clients, scheduled scans re-checked
against the organization's scope, and discovery that probes only in-scope
hosts."""

import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace

import httpcore
import httpx
import pytest

from _tenancy_harness import make_session
from app.core.config import settings
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.scan import Scan, ScanStatus
from app.models.scan_schedule import ScanSchedule, ScheduleFrequency
from app.services import platform_audit, schedule_scope, target_scope
from app.services.pinned_transport import AsyncPinnedBackend, EgressRefused, pinned_transport

ORG_A, ORG_B = 1, 2


@pytest.fixture()
def world(monkeypatch):
    _engine, factory = make_session()
    db = factory()
    db.add_all([Organization(id=ORG_A, name="A", is_active=True),
                Organization(id=ORG_B, name="B", is_active=True)])
    db.flush()
    db.add_all([
        Asset(name="org-a.test", value="org-a.test", asset_type=AssetType.DOMAIN,
              organization_id=ORG_A, in_scope=True),
        Asset(name="203.0.113.0/28", value="203.0.113.0/28", asset_type=AssetType.IP_RANGE,
              organization_id=ORG_A, in_scope=True),
        Asset(name="old.org-a.test", value="old.org-a.test", asset_type=AssetType.SUBDOMAIN,
              organization_id=ORG_A, in_scope=False),
        Asset(name="org-b.test", value="org-b.test", asset_type=AssetType.DOMAIN,
              organization_id=ORG_B, in_scope=True),
    ])
    db.commit()
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    scope = target_scope.OrgTargetScope.load(db, ORG_A)
    db.commit()  # end the read transaction: the sqlite connection is shared
    yield SimpleNamespace(db=db, factory=factory, audits=audits, scope=scope)
    db.close()


# ---------------------------------------------------------------------------
# connect-time pinning
# ---------------------------------------------------------------------------

class RecordingBackend(httpcore.AsyncNetworkBackend):
    """Records the address a connection is opened to, then fails it."""

    def __init__(self):
        self.addresses = []

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        self.addresses.append(host)
        raise httpcore.ConnectError("test backend: no network")

    async def connect_unix_socket(self, *a, **k):  # pragma: no cover
        raise httpcore.ConnectError("no")

    async def sleep(self, seconds):  # pragma: no cover
        return None


def _pinner(scope, answers):
    pinner = target_scope.scope_pinner(scope)
    calls = []

    def resolver(host, port):
        calls.append(host)
        answer = answers[host]
        if answer and isinstance(answer[0], tuple):  # a sequence of answers
            return list(answer.pop(0))
        return list(answer)

    pinner.resolver = resolver
    pinner.calls = calls
    return pinner


@pytest.mark.parametrize("address,ok", [
    ("93.184.216.34", True),        # public
    ("203.0.113.5", True),          # non-public, inside the org's in-scope IP range
    ("203.0.113.99", False),        # non-public, not covered
    ("10.0.0.5", False),            # private, not covered
    ("127.0.0.1", False),           # loopback: never
    ("169.254.169.254", False),     # metadata: never
    ("::ffff:127.0.0.1", False),    # loopback through IPv4-mapped IPv6
])
def test_scope_validator(world, address, ok):
    import ipaddress

    why = target_scope.scope_validator(world.scope)("app.org-a.test", ipaddress.ip_address(address))
    assert (why is None) is ok, (address, why)


def test_connection_goes_to_the_checked_address(world):
    backend = RecordingBackend()
    pinner = _pinner(world.scope, {"app.org-a.test": ["203.0.113.5"]})
    transport = pinned_transport(pinner, asynchronous=True, backend=backend, verify=False)

    async def go():
        async with httpx.AsyncClient(transport=transport) as client:
            with pytest.raises(httpx.ConnectError):
                await client.get("https://app.org-a.test/chat")

    asyncio.run(go())
    assert backend.addresses == ["203.0.113.5"]


def test_dns_rebinding_cannot_reach_another_address(world):
    """First answer is checked and pinned; a later, different answer (the
    rebinding attempt) is never used while the pin is fresh, and an answer that
    fails the check refuses before any connection."""
    backend = RecordingBackend()
    answers = {"app.org-a.test": [("93.184.216.34",), ("127.0.0.1",)],
               "evil.org-a.test": ["10.0.0.5"]}
    pinner = _pinner(world.scope, answers)
    transport = pinned_transport(pinner, asynchronous=True, backend=backend, verify=False)

    async def go():
        async with httpx.AsyncClient(transport=transport) as client:
            for _ in range(2):
                with pytest.raises(httpx.ConnectError):
                    await client.get("http://app.org-a.test/")
            with pytest.raises(EgressRefused):
                await client.get("http://evil.org-a.test/")

    asyncio.run(go())
    assert backend.addresses == ["93.184.216.34", "93.184.216.34"]
    assert pinner.calls == ["app.org-a.test", "evil.org-a.test"]


def test_factory_installs_the_pinned_backend(world):
    factory = target_scope.pinned_transport_factory(world.scope)
    t1, t2 = factory(), factory()
    assert t1 is not t2
    assert isinstance(t1._pool._network_backend, AsyncPinnedBackend)
    assert t1._pool._network_backend.pinner is factory.pinner
    kwargs = target_scope.scoped_client_kwargs(world.scope)
    assert isinstance(kwargs["transport"]._pool._network_backend, AsyncPinnedBackend)
    assert kwargs["event_hooks"]["request"]
    assert target_scope.scoped_client_kwargs(None) == {}


def test_red_team_scanner_uses_the_pinned_transport(world):
    from app.services.llm_red_team import scanner

    made = []

    def factory():
        backend = RecordingBackend()
        made.append(backend)
        pinner = _pinner(world.scope, {"app.org-a.test": ["127.0.0.1"]})
        return pinned_transport(pinner, asynchronous=True, backend=backend, verify=False)

    found = asyncio.run(scanner.discover_chat_endpoints(
        "https://app.org-a.test/", timeout=2, request_hook=target_scope.redirect_guard(world.scope),
        transport_factory=factory))
    assert found == [] and made and all(b.addresses == [] for b in made)
    endpoint = scanner.ChatEndpoint(url="https://app.org-a.test/api/chat")
    payload = scanner.get_payloads_by_category(None)[0]
    text = asyncio.run(scanner.send_payload(
        endpoint, payload, timeout=2, request_hook=target_scope.redirect_guard(world.scope),
        transport_factory=factory))
    assert "CONNECTION_ERROR" in text and "loopback" in text


def test_red_team_routes_pass_a_pinned_transport():
    import inspect

    from app.api.routes import llm_red_team

    assert inspect.getsource(llm_red_team).count("transport_factory=pinned_transport_factory(scope)") == 2


def test_wappalyzer_and_chatbot_checks_are_pinned_and_scoped(world, monkeypatch):
    from app.services import chatbot_detection_service as cds
    from app.services.wappalyzer_service import WappalyzerService

    seen = []
    real = target_scope.resolve_fetch_policy

    def spy(scope=None, extra_hosts=(), **kw):
        seen.append(scope)
        return real(scope, extra_hosts, **kw)

    monkeypatch.setattr(target_scope, "resolve_fetch_policy", spy)
    pinner = _pinner(world.scope, {"app.org-a.test": ["127.0.0.1"]})
    monkeypatch.setattr(target_scope, "scope_pinner", lambda scope, label="x": pinner)
    assert asyncio.run(WappalyzerService().analyze_url("https://app.org-a.test/", scope=world.scope)) == []
    # an out-of-scope URL is refused by the per-hop hook before any connection
    assert asyncio.run(WappalyzerService().analyze_url("https://unrelated.test/", scope=world.scope)) == []
    result = asyncio.run(cds.ChatbotDetectionService().detect_url(
        "https://app.org-a.test/", render=True, scope=world.scope))
    assert result.error and "loopback" in result.error and result.rendered_checked is False
    assert seen == [world.scope] * 3
    assert pinner.calls == ["app.org-a.test", "app.org-a.test"]


def test_technology_scan_probes_only_in_scope_hosts(world, monkeypatch):
    from app.services import technology_scan_service as tss

    probed = []

    class FakeWap:
        async def analyze_url(self, url, scope=None, **kw):
            assert scope is not None
            probed.append(url)
            return []

    monkeypatch.setattr("app.services.wappalyzer_service.get_wappalyzer_service", lambda: FakeWap())

    class FakeChat:
        async def detect_url(self, url, render=False, scope=None):
            assert scope is not None
            return SimpleNamespace(detections=[])

    monkeypatch.setattr(tss, "ChatbotDetectionService", FakeChat)
    world.db.add_all([
        Asset(name="www.org-a.test", value="www.org-a.test", asset_type=AssetType.SUBDOMAIN,
              organization_id=ORG_A, in_scope=True, live_url="https://elsewhere.test/"),
        Asset(name="evil.test", value="evil.test", asset_type=AssetType.DOMAIN,
              organization_id=ORG_A, in_scope=False),
    ])
    world.db.commit()
    monkeypatch.setattr(tss, "BATCH_DELAY", 0)
    result = asyncio.run(tss._scan_hosts_async(
        world.db, organization_id=ORG_A, hosts=["www.org-a.test", "evil.test", "old.org-a.test"]))
    # the stored live_url points outside the scope: only the host's own URLs are tried
    assert probed == ["https://www.org-a.test", "http://www.org-a.test"]
    assert result["skipped_out_of_scope"] == 2
    assert {item["host"] for item in result["out_of_scope"]} == {"evil.test", "old.org-a.test"}


def test_technology_scan_fails_closed_without_scope(world, monkeypatch):
    from app.services import technology_scan_service as tss

    def boom(*a, **k):
        raise RuntimeError("db down")

    monkeypatch.setattr(target_scope.OrgTargetScope, "load", classmethod(lambda cls, *a, **k: boom()))
    result = asyncio.run(tss._scan_hosts_async(world.db, organization_id=ORG_A, hosts=["org-a.test"]))
    assert result["hosts_scanned"] == 0 and "could not be checked" in result["error"]


# ---------------------------------------------------------------------------
# item 5: other senders
# ---------------------------------------------------------------------------

def test_single_asset_tech_scan_checks_the_assets_own_url(world, monkeypatch):
    from fastapi import HTTPException

    from app.api.routes import assets

    asset = world.db.query(Asset).filter(Asset.value == "old.org-a.test").one()
    user = SimpleNamespace(organization_id=ORG_A, is_superuser=False, username="a")
    with pytest.raises(HTTPException) as exc:
        asyncio.run(assets.scan_single_asset_technologies(
            asset.id, source="wappalyzer", url=None, db=world.db, current_user=user))
    assert exc.value.status_code == 403 and "old.org-a.test" in exc.value.detail


def test_agent_llm_red_team_tool_is_scoped_and_pinned(world, monkeypatch):
    from app.services.agent.tools import ASMToolsManager, current_organization_id
    from app.services.llm_red_team import scanner

    monkeypatch.setattr(settings, "AGENT_RUN_ORG_SCOPE", True)
    monkeypatch.setattr(target_scope, "_session_factory", world.factory)
    target_scope.invalidate()
    seen = []

    policies = []

    async def fake_run(config):
        seen.append(config)
        policies.append(target_scope.current_platform_scope())
        return scanner.ScanResult(target_url=config.target_url)

    monkeypatch.setattr(scanner, "run_scan", fake_run)
    monkeypatch.setattr(scanner, "format_scan_report", lambda r: "report")
    m = ASMToolsManager.__new__(ASMToolsManager)
    token = current_organization_id.set(ORG_A)
    try:
        asyncio.run(m.execute_llm_red_team(target_url="https://app.org-a.test/", create_findings=False))
    finally:
        current_organization_id.reset(token)
        target_scope.invalidate()
    # s4: the scan runs under the run's fetch policy (run scope + org scope)
    assert seen and seen[0].request_hook is None and seen[0].transport_factory is None
    assert policies and policies[0] is not None and policies[0].label == "agent run scope"


def test_mcp_wappalyzer_tool_is_scoped(world, monkeypatch):
    from app.services.agent.tools import current_organization_id
    from app.services.mcp import server

    monkeypatch.setattr(settings, "AGENT_RUN_ORG_SCOPE", True)
    monkeypatch.setattr(target_scope, "_session_factory", world.factory)
    target_scope.invalidate()
    seen = []

    class FakeWap:
        async def analyze_url(self, url, **kw):
            seen.append(kw)
            return []

    monkeypatch.setattr("app.services.wappalyzer_service.WappalyzerService", FakeWap)
    token = current_organization_id.set(ORG_A)
    try:
        svc = server.MCPServer.__new__(server.MCPServer)
        asyncio.run(svc._execute_wappalyzer("https://app.org-a.test/"))
    finally:
        current_organization_id.reset(token)
        target_scope.invalidate()
    assert seen and isinstance(seen[0]["scope"], target_scope.FetchPolicy)
    assert seen[0]["scope"].organization_id == ORG_A


# ---------------------------------------------------------------------------
# schedules
# ---------------------------------------------------------------------------

def _schedule(db, targets, scan_type="login_portal", **kw):
    row = ScanSchedule(name="nightly", organization_id=ORG_A, scan_type=scan_type, targets=targets,
                       config={}, frequency=ScheduleFrequency.DAILY, timezone="UTC", run_at_hour=2,
                       run_count=0, consecutive_failures=0, created_by="a", **kw)
    db.add(row)
    db.commit()
    return row


def _worker(monkeypatch):
    from app.workers import schedule_worker

    monkeypatch.setattr(schedule_worker, "validate_rules_of_engagement", lambda *_a: None)
    monkeypatch.setattr(schedule_worker, "send_scan_to_sqs", lambda _scan: False)
    return object.__new__(schedule_worker.ScheduleWorker)


def test_fire_skips_out_of_scope_targets_with_audit_and_reason(world, monkeypatch):
    worker = _worker(monkeypatch)
    schedule = _schedule(world.db, ["app.org-a.test", "unrelated.test", "169.254.169.254",
                                    "portal.org-b.test", "203.0.113.4"])
    asyncio.run(worker.run_schedule(world.db, schedule))
    scans = world.db.query(Scan).all()
    queued = sorted(t for s in scans for t in s.targets)
    assert queued == ["203.0.113.4", "app.org-a.test"]
    refused = {r["target"] for r in schedule.scope_refusals}
    assert refused == {"unrelated.test", "169.254.169.254", "portal.org-b.test"}
    assert schedule.scope_status == "partial" and "3 of 5" in schedule.last_error
    assert all(s.config["scope_status"] == "partial" for s in scans)
    assert {r["target"] for r in scans[0].config["scope_refused_targets"]} == refused
    rows = [a for a in world.audits if a[0] == "scan_schedule.target_refused"]
    assert {a[1]["target"] for a in rows} == refused
    assert all(a[1]["actor"] == "scheduler" and a[1]["outcome"] == "refused" for a in rows)


def test_fire_with_every_target_refused_records_failed_scope(world, monkeypatch):
    worker = _worker(monkeypatch)
    schedule = _schedule(world.db, ["unrelated.test", "portal.org-b.test"])
    asyncio.run(worker.run_schedule(world.db, schedule))
    scans = world.db.query(Scan).all()
    assert len(scans) == 1 and scans[0].status == ScanStatus.FAILED and scans[0].targets == []
    assert scans[0].config["scope_status"] == "failed_scope"
    assert "outside the organization's approved scope" in scans[0].error_message
    assert schedule.scope_status == "failed_scope" and schedule.consecutive_failures == 1
    assert schedule.last_scan_id == scans[0].id and "All 2 target(s)" in schedule.last_error
    assert schedule.next_run_at is not None


def test_auto_targeted_schedule_is_rechecked_too(world, monkeypatch):
    """Label / auto targets come from in-scope assets, but RoE scope_out and
    asset block rules still refuse some of them at fire time."""
    from app.models.asset_scope_rule import AssetScopeRule

    world.db.add_all([
        Asset(name="api.org-a.test", value="api.org-a.test", asset_type=AssetType.SUBDOMAIN,
              organization_id=ORG_A, in_scope=True),
        AssetScopeRule(organization_id=ORG_A, action="block", kind="exact_host",
                       pattern="api.org-a.test", enabled=True),
    ])
    world.db.commit()
    worker = _worker(monkeypatch)
    schedule = _schedule(world.db, [], scan_type="subdomain_enum")
    asyncio.run(worker.run_schedule(world.db, schedule))
    queued = {t for s in world.db.query(Scan).all() for t in s.targets}
    assert "api.org-a.test" not in queued and "org-a.test" in queued
    assert [r["target"] for r in schedule.scope_refusals] == ["api.org-a.test"]


def test_agent_run_schedules_get_only_in_scope_targets(world, monkeypatch):
    worker = _worker(monkeypatch)
    got = []

    async def fake(db, schedule, targets):
        got.append(list(targets))

    monkeypatch.setattr(worker, "_run_agent_template_schedule", fake, raising=False)
    schedule = _schedule(world.db, ["https://app.org-a.test/", "https://unrelated.test/"],
                         scan_type="agent_run")
    asyncio.run(worker.run_schedule(world.db, schedule))
    assert got == [["https://app.org-a.test/"]]


def test_startup_check_flags_without_deleting(world):
    ok = _schedule(world.db, ["app.org-a.test"])
    bad = _schedule(world.db, ["app.org-a.test", "portal.org-b.test"])
    labels = _schedule(world.db, [])
    stats = schedule_scope.flag_existing_schedules(world.db)
    assert stats == {"checked": 2, "flagged": 1, "cleared": 0}
    world.db.expire_all()
    assert world.db.query(ScanSchedule).count() == 3
    bad = world.db.get(ScanSchedule, bad.id)
    assert bad.scope_status == "flagged" and bad.is_enabled is True
    assert bad.scope_refusals[0]["target"] == "portal.org-b.test"
    assert world.db.get(ScanSchedule, ok.id).scope_status is None
    assert world.db.get(ScanSchedule, labels.id).scope_status is None
    flagged = [a for a in world.audits if a[0] == "scan_schedule.scope_flagged"]
    assert len(flagged) == 1 and flagged[0][1]["target"] == "portal.org-b.test"
    # a second pass does not audit the same flag again
    schedule_scope.flag_existing_schedules(world.db)
    assert len([a for a in world.audits if a[0] == "scan_schedule.scope_flagged"]) == 1
    # once the target is in scope the flag clears
    world.db.add(Asset(name="org-b.test", value="portal.org-b.test", asset_type=AssetType.SUBDOMAIN,
                       organization_id=ORG_A, in_scope=True))
    world.db.commit()
    assert schedule_scope.flag_existing_schedules(world.db)["cleared"] == 1


def test_schedule_api_shows_the_scope_fields(world):
    from app.schemas.scan_schedule import ScanScheduleResponse

    row = _schedule(world.db, ["portal.org-b.test"])
    schedule_scope.flag_existing_schedules(world.db)
    world.db.refresh(row)
    body = ScanScheduleResponse.model_validate(row).model_dump()
    assert body["scope_status"] == "flagged" and body["scope_refusals"][0]["reason"]
    row.scope_refusals = None
    assert ScanScheduleResponse.model_validate(row).scope_refusals == []


def test_route_update_clears_the_flag_and_main_runs_the_startup_check():
    import inspect
    from pathlib import Path

    from app.api.routes import scan_schedules

    assert "clear_after_update" in inspect.getsource(scan_schedules.update_scan_schedule)
    assert "clear_after_update" in inspect.getsource(scan_schedules.create_scan_schedule)
    main_src = (Path(scan_schedules.__file__).parents[2] / "main.py").read_text()
    assert "asyncio.to_thread(run_startup_check)" in main_src
    assert "scan_schedules ADD COLUMN IF NOT EXISTS scope_status" in main_src


# ---------------------------------------------------------------------------
# discovery /full with tldfinder
# ---------------------------------------------------------------------------

def _discovery(world, monkeypatch, tld_domains, subs=()):
    from app.services import discovery_service as ds
    from app.services import tldfinder_service

    probed, fingerprinted = [], []

    class DNS:
        def enumerate_domain(self, domain):
            return SimpleNamespace(a_records=[], aaaa_records=[], to_dict=lambda: {})

    class Subs:
        async def enumerate_recursive(self, **kw):
            items = [SimpleNamespace(subdomain=s, source="crtsh", is_alive=True, ip_addresses=[])
                     for s in subs]
            return SimpleNamespace(all_subdomains=items, total_subdomains=len(items),
                                   subdomains_by_depth={}, duration_seconds=0.0)

    class HTTP:
        async def probe_hosts(self, hosts, scope=None):
            assert scope is not None
            probed.extend(hosts)
            return [SimpleNamespace(url=f"https://{h}", status_code=200, title="", headers={},
                                    server=None, response_time_ms=1) for h in hosts]

    class Wap:
        async def analyze_url(self, url, scope=None):
            assert scope is not None
            fingerprinted.append(url)
            return []

    class TLD:
        def __init__(self, timeout=600):
            pass

        async def run(self, **kw):
            return SimpleNamespace(domains=list(tld_domains))

    monkeypatch.setattr(tldfinder_service, "TLDFinderService", TLD)
    monkeypatch.setattr(tldfinder_service, "TLDFINDER_AVAILABLE", True)
    service = ds.DiscoveryService(world.db, dns_service=DNS(), subdomain_service=Subs(),
                                  http_service=HTTP(), wappalyzer_service=Wap(),
                                  ip_classifier=SimpleNamespace(classify=None))
    result = asyncio.run(service.discover_domain("org-a.test", ORG_A, use_tldfinder=True))
    return result, probed, fingerprinted


def test_tldfinder_hosts_outside_scope_are_reported_not_probed(world, monkeypatch):
    world.db.add(Asset(name="org-a.example", value="org-a.example", asset_type=AssetType.DOMAIN,
                       organization_id=ORG_A, in_scope=True))
    world.db.commit()
    result, probed, fingerprinted = _discovery(
        world, monkeypatch, ["org-a.example", "org-a.co.evil", "169.254.169.254"],
        subs=["www.org-a.test"])
    assert result.success, result.errors
    assert set(probed) == {"org-a.test", "www.org-a.test", "org-a.example"}
    assert "org-a.co.evil" not in fingerprinted and len(fingerprinted) == 3
    skipped = {item["host"]: item for item in result.discovered_not_probed}
    assert set(skipped) == {"org-a.co.evil", "169.254.169.254"}
    assert skipped["org-a.co.evil"]["source"] == "tldfinder" and skipped["org-a.co.evil"]["reason"]
    # recorded as out-of-scope assets for review, never as in-scope ones
    row = world.db.query(Asset).filter(Asset.value == "org-a.co.evil").one()
    assert row.in_scope is False and row.metadata_["discovered_not_probed"] is True


def test_discovery_does_not_probe_excluded_subdomains(world, monkeypatch):
    from app.models.asset_scope_rule import AssetScopeRule

    world.db.add(AssetScopeRule(organization_id=ORG_A, action="block", kind="exact_host",
                                pattern="legacy.org-a.test", enabled=True))
    world.db.commit()
    result, probed, _ = _discovery(world, monkeypatch, [],
                                   subs=["www.org-a.test", "legacy.org-a.test"])
    assert "legacy.org-a.test" not in probed and "www.org-a.test" in probed
    assert [i["host"] for i in result.discovered_not_probed] == ["legacy.org-a.test"]


def test_discovery_route_reports_discovered_not_probed():
    import inspect

    from app.api.routes import discovery

    assert '"discovered_not_probed": result.discovered_not_probed' in inspect.getsource(
        discovery.start_full_discovery)


def test_inventory_exclusion_refuses_the_host(world):
    """An asset marked out of scope is refused even under an in-scope domain."""
    ok, why = world.scope.check("https://old.org-a.test/")
    assert not ok and "marks this host out of scope" in why
    assert world.scope.check("new.org-a.test")[0]


def test_now_is_timezone_aware():
    assert schedule_scope._now().tzinfo is timezone.utc and isinstance(schedule_scope._now(), datetime)


def test_screenshots_visit_only_in_scope_hosts(world, monkeypatch):
    from app.services import playwright_screenshot, screenshot_service

    visited = []

    async def fake_capture(urls, organization_id, **kw):
        visited.extend(urls)
        return []

    monkeypatch.setattr(playwright_screenshot, "_check_playwright_available", lambda: True)
    monkeypatch.setattr(playwright_screenshot, "capture_screenshots_playwright", fake_capture)
    monkeypatch.setattr(screenshot_service, "_process_capture_results", lambda *a, **k: (0, 0, 0))
    result = asyncio.run(screenshot_service._capture_screenshots_async(
        world.db, organization_id=ORG_A,
        hosts=["app.org-a.test", "unrelated.test", "old.org-a.test", "169.254.169.254"]))
    assert len(visited) == 1 and "app.org-a.test" in visited[0]
    assert result["skipped_out_of_scope"] == 3


def test_login_portal_scan_skips_hosts_outside_scope(world, monkeypatch):
    from app.services.login_portal_service import LoginPortalService

    svc = LoginPortalService()
    probed, verified = [], []

    async def subs(domain, timeout=60):
        return ["www.org-a.test", "old.org-a.test"]

    async def probe(hosts, timeout=60):
        probed.extend(hosts)
        return [f"https://{h}" for h in hosts] + ["https://redirected.unrelated.test"]

    async def verify(urls, timeout=120):
        verified.extend(urls)
        return []

    monkeypatch.setattr(svc, "_enumerate_subdomains", subs)
    monkeypatch.setattr(svc, "_probe_hosts", probe)
    monkeypatch.setattr(svc, "_verify_urls", verify)
    asyncio.run(svc.detect_login_portals("org-a.test", use_wayback=False, scope=world.scope))
    assert probed == ["org-a.test", "www.org-a.test"]
    assert verified and all("unrelated" not in u and "old.org-a" not in u for u in verified)


def test_single_screenshot_refuses_an_out_of_scope_asset(world):
    from fastapi import HTTPException

    from app.api.routes import screenshots

    asset = world.db.query(Asset).filter(Asset.value == "old.org-a.test").one()
    user = SimpleNamespace(organization_id=ORG_A, is_superuser=False, username="a")
    with pytest.raises(HTTPException) as exc:
        asyncio.run(screenshots.capture_asset_screenshot(
            asset.id, timeout=30, url=None, db=world.db, current_user=user))
    assert exc.value.status_code == 403 and "old.org-a.test" in exc.value.detail
