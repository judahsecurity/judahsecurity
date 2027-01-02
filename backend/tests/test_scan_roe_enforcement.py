"""Every way of launching a scan honours the Rules of Engagement."""

import ast
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api import roe_guard
from app.api.routes import discovery, llm_red_team, pentest, ports
from app.models.project_settings import MODULE_RULES_OF_ENGAGEMENT, ProjectSettings
from app.models.scan import Scan, ScanStatus, ScanType
from app.services import roe_service, scan_guardrails
from app.workers import scanner_worker
from app.workers.scanner_worker import ScannerWorker

ROUTES = Path(ports.__file__).parent


def roe(**overrides):
    return {
        "enabled": True, "document_hash": "accepted", "scope_in": ["example.com", "192.0.2.0/24"],
        "scope_out": ["pay.example.com", "192.0.2.128/25"], "allowed_scan_types": [],
        "restricted_scan_types": [], **overrides,
    }


@pytest.fixture
def use_roe(monkeypatch):
    def install(**overrides):
        monkeypatch.setattr(roe_service, "load_roe", lambda _db, _org: roe(**overrides))
    install()
    return install


@pytest.mark.parametrize("target,allowed", [
    ("example.com", True),
    ("https://www.example.com:8443/a,b?q=x y", True),
    ("192.0.2.7", True),
    ("192.0.2.0/26", True),
    ("192.0.2.0/24", False),            # contains the excluded half
    ("192.0.0.0/16", False),            # wider than the scope
    ("192.0.2.1-200", False),           # nmap range
    ("evil.test,www.example.com", False),
    ("http://example.com:80@evil.test/", False),
    ("http://evil.test\\@example.com/", False),
    ("https://user@pay.example.com/", False),
    ("pay.example.com.", False),
    ("2001:db8::1", False),
    ("", False),
])
def test_target_matching(use_roe, target, allowed):
    assert roe_service.check_target(None, 1, target)[0] is allowed


def test_exclusions_hold_without_an_in_scope_list(use_roe):
    use_roe(scope_in=[])
    assert not roe_service.check_target(None, 1, "192.0.2.0/24")[0]
    assert not roe_service.check_target(None, 1, "192.0.2.1-200")[0]
    assert roe_service.check_target(None, 1, "other.test")[0]


def test_filter_and_host_identities(use_roe):
    assert scan_guardrails.filter_in_scope(
        None, 1, ["example.com", "pay.example.com", "other.test"]) == ["example.com"]
    in_scope = scan_guardrails.scope_checker(None, 1)
    assert in_scope("www.example.com", "203.0.113.9")       # hostname covers its address
    assert not in_scope("www.example.com", "192.0.2.200")   # unless that is excluded


def test_disabled_roe_changes_nothing(use_roe):
    use_roe(enabled=False)
    odd = ["a, b", "", "10.0.0.1-9"]
    assert scan_guardrails.filter_in_scope(None, 1, odd) == odd
    scan_guardrails.validate_rules_of_engagement(None, 1, odd, "llm_red_team")


def test_enabled_without_document_fails_closed(use_roe):
    use_roe(document_hash="")
    with pytest.raises(scan_guardrails.RulesOfEngagementViolation):
        scan_guardrails.filter_in_scope(None, 1, ["example.com"])


def saved(scan_type=ScanType.PORT_SCAN, targets=("example.com",), **config):
    return SimpleNamespace(organization_id=1, scan_type=scan_type, targets=list(targets), config=config)


def test_saved_scan_type_names(use_roe):
    use_roe(allowed_scan_types=["port_scan"])
    scan_guardrails.validate_saved_scan(None, saved(adhoc_scan_type="masscan"))
    use_roe(allowed_scan_types=["masscan"])
    scan_guardrails.validate_saved_scan(None, saved(adhoc_scan_type="masscan"))
    for blocked in ("masscan", "port_scan"):
        use_roe(restricted_scan_types=[blocked])
        with pytest.raises(scan_guardrails.RulesOfEngagementViolation):
            scan_guardrails.validate_saved_scan(None, saved(adhoc_scan_type="masscan"))


def test_saved_scan_checks_targets_held_in_config(use_roe):
    for config in ({"target_url": "https://evil.test"}, {"endpoints": [{"url": "https://evil.test/chat"}]},
                   {"targets": ["evil.test"]}):
        with pytest.raises(scan_guardrails.RulesOfEngagementViolation):
            scan_guardrails.validate_saved_scan(None, saved(**config))


# --- routes ---------------------------------------------------------------

USER = SimpleNamespace(is_superuser=False, is_active=True, organization_id=1, username="a", email="a@example.com")


def refused(call):
    with pytest.raises(HTTPException) as err:
        result = call()
        if asyncio.iscoroutine(result):
            asyncio.run(result)
    assert err.value.status_code == 403
    return err.value.detail


def test_port_scan_routes_refuse(use_roe):
    request = SimpleNamespace(organization_id=1, targets=["evil.test"])
    for route in (ports.run_port_scan, ports.scan_and_generate_findings):
        assert refused(lambda: route(request, db=None, current_user=USER))["rejected_targets"] == ["evil.test"]
    refused(lambda: ports.verify_port(SimpleNamespace(ip="203.0.113.9", port=80, protocol="tcp"), None, USER))
    refused(lambda: ports.test_network_connectivity("evil.test", None, USER))


def test_org_less_discovery_routes_use_the_callers_roe(use_roe):
    refused(lambda: discovery.enumerate_dns("evil.test", None, USER))
    refused(lambda: discovery.scan_technologies(SimpleNamespace(urls=["https://evil.test"]), None, USER))


def test_llm_red_team_respects_restriction_and_tenant(use_roe):
    request = llm_red_team.LLMRedTeamRequest(target_url="https://example.com", organization_id=1)
    use_roe(restricted_scan_types=["llm_red_team"])
    assert "restricted" in refused(
        lambda: llm_red_team.run_llm_red_team_scan(request, None, None, USER))["reason"]
    other = llm_red_team.LLMRedTeamRequest(target_url="https://example.com", organization_id=2)
    assert "Access denied" in refused(lambda: llm_red_team.run_llm_red_team_scan(other, None, None, USER))


def test_pentest_checks_tenant_and_scope(use_roe):
    def request(org, url):
        return SimpleNamespace(organization_id=org, target_url=url)
    refused(lambda: pentest.create_session(request(2, "https://example.com"), None, USER))
    refused(lambda: pentest.create_session(request(1, "https://pay.example.com"), None, USER))
    session = SimpleNamespace(organization_id=1, target_url="https://evil.test")
    db = SimpleNamespace(query=lambda _m: SimpleNamespace(get=lambda _id: session))
    for action in ("start", "resume"):
        refused(lambda: pentest.session_action(1, SimpleNamespace(action=action), None, db, USER))


def test_pentest_websocket_refuses_before_starting(use_roe, monkeypatch):
    from app.services.pentest import orchestrator

    session = SimpleNamespace(organization_id=1, target_url="https://evil.test")
    db = SimpleNamespace(
        query=lambda _m: SimpleNamespace(get=lambda _id: session), close=lambda: None)
    monkeypatch.setattr(pentest, "SessionLocal", lambda: db)
    monkeypatch.setattr(pentest, "decode_token", lambda _t: {"sub": "a"})
    monkeypatch.setattr(pentest, "get_current_user", lambda _db, _token: USER)
    monkeypatch.setattr(orchestrator, "run_pentest", lambda *_a, **_k: pytest.fail("pentest started"))
    sent = []

    class Socket:
        query_params = {"token": "t"}

        async def accept(self): pass
        async def close(self, **_kw): pass
        async def send_json(self, msg): sent.append(msg)

    asyncio.run(pentest.pentest_websocket(Socket(), 1))
    assert [m["type"] for m in sent] == ["error"] and "evil.test" in sent[0]["message"]


def test_guard_errors_refuse_the_scan(monkeypatch):
    def broken(*_args):
        raise RuntimeError("database down")
    monkeypatch.setattr(roe_service, "load_roe", broken)
    with pytest.raises(HTTPException) as err:
        roe_guard.enforce_rules_of_engagement(None, 1, ["example.com"], "port_scan")
    assert err.value.status_code == 503


GUARDS = {"enforce_rules_of_engagement", "enforce_saved_scan", "in_scope_assets", "_may_scan",
          "filter_in_scope", "_authorize_target"}
LAUNCHES = {
    "Scan", "send_scan_to_sqs", "scan_with_naabu", "scan_with_masscan", "scan_with_nmap",
    "analyze_url", "discover_domain", "discover_chat_endpoints", "extract_certificates_async",
    "scan_domain_for_login_portals", "assess_asset", "run_technology_scan_for_hosts",
    "_run_pentest_wrapper", "run_pentest", "provision_run",
    "detect_technologies", "fetch_urls", "fetch_urls_batch", "enumerate_subdomains",
}
# Creates a brand-new organization's first scans, before it can have an RoE.
# The worker checks these again before they run.
EXEMPT = {
    ("organizations.py", "queue_domain_discovery"),
    ("pentest.py", "_run_pentest_wrapper"),  # background half of guarded routes
}


def _called(node):
    names = set()
    for call in (n for n in ast.walk(node) if isinstance(n, ast.Call)):
        names.add(getattr(call.func, "id", None) or getattr(call.func, "attr", None))
    return names


def test_no_route_launches_a_scan_without_the_guard():
    unguarded, seen = [], 0
    for path in sorted(ROUTES.glob("*.py")):
        for node in ast.parse(path.read_text()).body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or (path.name, node.name) in EXEMPT:
                continue
            calls = _called(node)
            if calls & LAUNCHES:
                seen += 1
                if not calls & GUARDS:
                    unguarded.append(f"{path.name}:{node.name}")
    assert seen > 20
    assert unguarded == []


# --- worker ---------------------------------------------------------------

@pytest.fixture
def worker(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'w.sqlite'}")
    Scan.__table__.create(engine)
    ProjectSettings.__table__.create(engine)
    session = sessionmaker(bind=engine)
    w = object.__new__(ScannerWorker)
    w.get_db_session = session
    w.claimed_scan_ids, w.active_scan_tasks = set(), {}
    w._delete_sqs_message_safe = lambda *_args, **_kw: None
    monkeypatch.setattr(scanner_worker, "active_scans", set())
    w.ran = []

    async def handler(body):
        w.ran.append(body["targets"])
    w.handle_port_scan = handler
    with session() as db:
        db.add(ProjectSettings(organization_id=1, module=MODULE_RULES_OF_ENGAGEMENT, config=roe()))
        db.commit()
    return w


def run_job(worker, saved_targets, message_targets=None):
    with worker.get_db_session() as db:
        scan = Scan(name="s", scan_type=ScanType.PORT_SCAN, organization_id=1,
                    status=ScanStatus.PENDING, targets=saved_targets, config={})
        db.add(scan)
        db.commit()
        scan_id = scan.id
    body = {"job_type": "PORT_SCAN", "scan_id": scan_id, "organization_id": 1,
            "targets": saved_targets if message_targets is None else message_targets, "config": {}}
    asyncio.run(worker.process_message({"MessageId": "db-1", "Body": json.dumps(body)}))
    with worker.get_db_session() as db:
        scan = db.get(Scan, scan_id)
        return scan.status, scan.error_message


def test_worker_refuses_out_of_scope_jobs(worker):
    status, error = run_job(worker, ["evil.test"])
    assert status == ScanStatus.FAILED and "evil.test" in error
    status, _ = run_job(worker, ["example.com"], ["pay.example.com"])
    assert status == ScanStatus.FAILED
    assert worker.ran == []


def test_worker_runs_in_scope_jobs(worker):
    run_job(worker, ["example.com"])
    assert worker.ran == [["example.com"]]


def test_worker_skips_ports_on_excluded_hosts(worker, use_roe):
    def port(value, ip):
        return SimpleNamespace(scanned_ip=ip, asset=SimpleNamespace(value=value, ip_addresses=[]))
    grouped = worker._group_ports_by_ip(None, 1, [
        port("www.example.com", "203.0.113.9"), port("pay.example.com", "203.0.113.10"),
        port("192.0.2.200", None), port("other.test", "203.0.113.11"),
    ])
    assert list(grouped) == ["203.0.113.9"]
