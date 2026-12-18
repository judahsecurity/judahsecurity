"""Oracle → Vanguard verification loop: planning tiers, read-only checks,
write-back into Oracle's asset payload, the worker run, and approvals."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

pytest.importorskip("sqlalchemy")

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

import app.models  # noqa: E402,F401
from app.db.database import Base  # noqa: E402
from app.models.asset import Asset, AssetType  # noqa: E402
from app.models.finding_validation import FindingValidation, ValidationStatus  # noqa: E402
from app.models.organization import Organization  # noqa: E402
from app.models.vulnerability import Severity, Vulnerability  # noqa: E402
from app.services import precondition_verification as pv  # noqa: E402
from app.services.precondition_verification import HttpSnapshot  # noqa: E402


def _task(signal, kind="nuclei_run" if False else "config_check", pid=None, tid=None):
    pid = pid or signal.replace(".", "_")
    return {"id": tid or f"ver-abc-{pid}", "precondition_id": pid, "summary": f"Verify {signal}",
            "task_kind": kind, "command": "check it", "expected_signal_path": signal, "status": "open"}


@pytest.mark.parametrize("signal, kind, in_scope, tier", [
    ("network.waf", "manual", True, pv.READ_ONLY),
    ("auth.required", "manual", True, pv.READ_ONLY),
    ("tech_stack.nginx", "manual", True, pv.READ_ONLY),
    ("components.fileupload.installed", "manual", True, pv.READ_ONLY),
    ("components.fileupload.enabled", "manual", True, pv.NEEDS_APPROVAL),
    ("network.waf", "nuclei_run", True, pv.NEEDS_APPROVAL),
    ("runtime_flags.node", "manual", True, pv.NEEDS_HOST),
    ("container.image", "container_inspect", True, pv.NEEDS_HOST),
    ("fs.writable_paths", "manual", False, pv.NEEDS_HOST),  # no traffic, so scope doesn't matter
    ("extra.feature_flag", "manual", True, pv.MANUAL),
    ("network.waf", "manual", False, pv.OUT_OF_SCOPE),
    ("components.fileupload.enabled", "manual", False, pv.OUT_OF_SCOPE),
])
def test_tiers_follow_decision_2(signal, kind, in_scope, tier):
    assert pv.classify({"expected_signal_path": signal, "task_kind": kind}, in_scope) == tier


def _vuln(tasks, verification=None, **kw):
    meta = {"oracle": {"verification_tasks": tasks}}
    if verification is not None:
        meta["verification"] = verification
    return SimpleNamespace(id=kw.get("id", 1), metadata_=meta)


def test_plan_keeps_results_when_oracle_renames_its_tasks():
    asset = SimpleNamespace(in_scope=True)
    first = pv.plan(_vuln([_task("network.waf", "manual", tid="ver-AAAA-waf", pid="waf")]), asset)
    done = [{**first[0], "status": "verified", "checked_at": "2026-12-18T00:00:00+00:00",
             "result": {"value": "cloudflare"}}]
    # Re-analysis: same precondition and signal, new task id.
    again = pv.plan(_vuln([_task("network.waf", "manual", tid="ver-BBBB-waf", pid="waf")],
                          {"tasks": done}), asset)
    assert again[0]["id"] == "ver-BBBB-waf"
    assert again[0]["status"] == "verified" and again[0]["result"] == {"value": "cloudflare"}


def test_closed_tasks_are_skipped_and_retry_window_applies():
    now = datetime(2026, 12, 18, tzinfo=timezone.utc)
    tasks = [
        {"tier": pv.READ_ONLY, "id": "a"},
        {"tier": pv.READ_ONLY, "id": "b", "checked_at": (now - timedelta(hours=2)).isoformat()},
        {"tier": pv.READ_ONLY, "id": "c", "checked_at": (now - timedelta(hours=25)).isoformat()},
        {"tier": pv.NEEDS_APPROVAL, "id": "d"},
    ]
    assert [t["id"] for t in pv.due_read_only(tasks, now)] == ["a", "c"]
    assert pv.plan(_vuln([{**_task("network.waf", "manual"), "status": "resolved"}]),
                   SimpleNamespace(in_scope=True)) == []


# ── Read-only checks ────────────────────────────────────────────────────────

def _http(status=200, **headers):
    def fetch(url):
        return HttpSnapshot(url, status, {k.replace("_", "-"): v for k, v in headers.items()})
    return fetch


def _check(signal, http=None, ips=("8.8.8.8",), ports=(443,), tcp=lambda ip, port: True):
    task = {"id": "t", "signal": signal, "tier": pv.READ_ONLY}
    return pv.check_task(task, "app.example.com", list(ips), list(ports), http=http or _http(), tcp=tcp)


def test_internet_facing_is_only_claimed_for_public_ips_that_answer():
    assert _check("network.internet_facing")["value"] == "true"
    private = _check("network.internet_facing", ips=("10.0.0.5",))
    assert not private["conclusive"] and "private" in private["evidence"]
    closed = _check("network.internet_facing", tcp=lambda ip, port: False)
    assert not closed["conclusive"]  # a closed port proves nothing about other sources


def test_header_checks_are_conclusive_only_when_something_is_seen():
    assert _check("network.waf", _http(cf_ray="8f-SJC"))["value"] == "cloudflare"
    assert _check("network.waf", _http(server="AkamaiGHost"))["value"] == "akamai"
    assert not _check("network.waf", _http(server="nginx"))["conclusive"]
    assert _check("auth.required", _http(401, www_authenticate='Basic realm="x"'))["value"] == "true"
    assert not _check("auth.required", _http(200))["conclusive"]  # one open path isn't "no auth"
    assert _check("auth.method", _http(401, www_authenticate="NTLM"))["value"] == "ntlm"
    assert _check("tech_stack.nginx", _http(server="nginx/1.25.3"))["value"] == "1.25.3"
    assert not _check("tech_stack.nginx", _http(server="nginx"))["conclusive"]  # no version
    assert _check("components.php.installed", _http(x_powered_by="PHP/8.1.2"))["value"] == "true"
    assert not _check("components.php.installed", _http(server="nginx"))["conclusive"]
    assert not _check("network.waf", lambda url: HttpSnapshot(url, None, {}, "timeout"))["conclusive"]


def test_run_read_only_fetches_once_and_skips_other_tiers():
    calls = []

    def http(url):
        calls.append(url)
        return HttpSnapshot(url, 200, {"cf-ray": "x"})

    asset = SimpleNamespace(value="https://app.example.com/login", ip_address="8.8.8.8", ip_addresses=[],
                            port_services=[SimpleNamespace(port=8443, state=SimpleNamespace(value="open"))])
    tasks = [{"id": "a", "signal": "network.waf", "tier": pv.READ_ONLY},
             {"id": "b", "signal": "auth.required", "tier": pv.READ_ONLY},
             {"id": "c", "signal": "components.x.enabled", "tier": pv.NEEDS_APPROVAL},
             {"id": "d", "signal": "network.internet_facing", "tier": pv.READ_ONLY}]
    probed = []
    results = pv.run_read_only(tasks, asset, http=http, tcp=lambda ip, port: probed.append((ip, port)) or True)
    assert calls == ["https://app.example.com/"]
    assert [r["task_id"] for r in results] == ["a", "b", "d"]
    assert probed == [("8.8.8.8", 8443)]


# ── Write-back and Oracle payload ───────────────────────────────────────────

def test_conclusive_results_become_fresh_oracle_signals():
    from app.services.oracle_enrichment_service import _build_oracle_asset, _context_hash

    asset = SimpleNamespace(
        id=7, value="app.example.com", ip_address="8.8.8.8", is_public=False, port_services=[],
        technologies=[], http_headers=None, http_title=None, ssl_info=None, operating_system=None,
        has_login_portal=False, login_portals=None, device_class=None, device_subclass=None,
        system_type=None, hosting_type=None, hosting_provider=None, country_code=None, tags=[],
        asset_type=AssetType.SUBDOMAIN, criticality="medium", updated_at=None, metadata_={},
    )
    vuln = _vuln([], {"tasks": [{"id": "a", "key": "a|network.waf"}, {"id": "b", "key": "b|auth.required"},
                                {"id": "c", "key": "c|network.internet_facing"}]})
    vuln.cve_id, vuln.title = "CVE-2026-1", "t"
    before = _context_hash(vuln, _build_oracle_asset(asset))
    results = [
        {"task_id": "a", "signal": "network.waf", "conclusive": True, "value": "cloudflare",
         "evidence": "cf-ray", "observed_at": datetime.now(timezone.utc).isoformat(), "source": pv.VERIFY_SOURCE},
        {"task_id": "b", "signal": "auth.required", "conclusive": False, "value": None,
         "evidence": "200", "observed_at": datetime.now(timezone.utc).isoformat(), "source": pv.VERIFY_SOURCE},
        {"task_id": "c", "signal": "network.internet_facing", "conclusive": True, "value": "true",
         "evidence": "tcp 443", "observed_at": datetime.now(timezone.utc).isoformat(), "source": pv.VERIFY_SOURCE},
    ]
    assert pv.apply_results(vuln, asset, results) == 2
    assert set(asset.metadata_["verified_signals"]) == {"network.waf", "network.internet_facing"}
    assert [t["status"] for t in vuln.metadata_["verification"]["tasks"]] == ["verified", "inconclusive", "verified"]

    payload = _build_oracle_asset(asset)
    assert payload["signals"]["network"] == {"internet_facing": True, "waf": "cloudflare"}  # overrides is_public
    waf_evidence = payload["signals"]["signal_evidence"]["network.waf"]
    assert waf_evidence[-1]["source"] == pv.VERIFY_SOURCE and waf_evidence[-1]["freshness"] == "fresh"
    assert _context_hash(vuln, payload) != before  # Oracle re-analyzes

    # Past the evidence window the observation stops counting.
    stale = (datetime.now(timezone.utc) - timedelta(hours=pv.RETRY_HOURS + 1)).isoformat()
    for item in asset.metadata_["verified_signals"].values():
        item["observed_at"] = stale
    assert "waf" not in (_build_oracle_asset(asset)["signals"].get("network") or {})


# ── Database: queueing, worker run, approval API ────────────────────────────

@pytest.fixture()
def Session(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    import app.db.database as database
    monkeypatch.setattr(database, "SessionLocal", factory)
    s = factory()
    s.add(Organization(id=1, name="Acme"))
    s.add(Asset(id=10, organization_id=1, name="app.example.com", value="app.example.com",
                asset_type=AssetType.SUBDOMAIN, ip_address="8.8.8.8", in_scope=True))
    s.add(Asset(id=11, organization_id=1, name="vendor.example.net", value="vendor.example.net",
                asset_type=AssetType.SUBDOMAIN, in_scope=False))
    tasks = [_task("network.waf", "manual", pid="waf"), _task("components.fileupload.enabled", "manual", pid="fu"),
             _task("runtime_flags.node", "manual", pid="perm")]
    s.add(Vulnerability(id=100, title="CVE thing", severity=Severity.HIGH, asset_id=10, cve_id="CVE-2026-1",
                        metadata_={"oracle": {"verification_tasks": tasks}}))
    s.add(Vulnerability(id=101, title="CVE thing", severity=Severity.HIGH, asset_id=11, cve_id="CVE-2026-1",
                        metadata_={"oracle": {"verification_tasks": tasks}}))
    s.commit()
    s.close()
    return factory


def test_queue_read_only_once_and_never_out_of_scope(Session):
    db = Session()
    vuln, other = db.get(Vulnerability, 100), db.get(Vulnerability, 101)
    run_id = pv.queue_read_only(db, vuln, vuln.asset)
    assert run_id is not None
    assert pv.queue_read_only(db, vuln, vuln.asset) == run_id  # in flight: no duplicate
    assert pv.queue_read_only(db, other, other.asset) is None  # out of scope: nothing to run
    db.commit()
    assert [t["tier"] for t in other.metadata_["verification"]["tasks"]] == [
        pv.OUT_OF_SCOPE, pv.OUT_OF_SCOPE, pv.NEEDS_HOST]
    run = db.get(FindingValidation, run_id)
    assert (run.kind, run.status) == ("preconditions", ValidationStatus.QUEUED)


def test_worker_runs_checks_writes_back_and_rescores(Session, monkeypatch):
    from app.services import oracle_enrichment_service
    from app.workers.scanner_worker import ScannerWorker

    db = Session()
    vuln = db.get(Vulnerability, 100)
    run = db.get(FindingValidation, pv.queue_read_only(db, vuln, vuln.asset))
    db.commit()

    monkeypatch.setattr(pv, "default_http", lambda url, timeout=6.0: HttpSnapshot(url, 200, {"cf-ray": "1"}))
    rescored = []
    monkeypatch.setattr(oracle_enrichment_service, "enrich_vulnerability",
                        lambda db, v, force=False: rescored.append(v.id))
    ScannerWorker._run_precondition_checks(SimpleNamespace(), db, run, vuln)

    db.expire_all()
    run, vuln, asset = db.get(FindingValidation, run.id), db.get(Vulnerability, 100), db.get(Asset, 10)
    assert run.status == ValidationStatus.COMPLETED and run.kind == "preconditions"
    assert asset.metadata_["verified_signals"]["network.waf"]["value"] == "cloudflare"
    statuses = {t["signal"]: t["status"] for t in vuln.metadata_["verification"]["tasks"]}
    assert statuses == {"network.waf": "verified", "components.fileupload.enabled": "pending",
                        "runtime_flags.node": "pending"}
    assert vuln.validation_status is None  # the finding's own verdict is untouched
    assert rescored == [100]
    assert pv.queue_read_only(db, vuln, asset) is None  # checked: not due again for a day


@pytest.fixture()
def client(Session, monkeypatch):
    from app.api import deps
    from app.api.routes import vulnerabilities
    from app.db.database import get_db
    from app.models.user import User, UserRole

    audit = []
    monkeypatch.setattr("app.services.audit_chain.append", lambda *a, **k: audit.append((a, k)))
    monkeypatch.setattr(vulnerabilities, "send_validation_to_sqs", lambda v: True)
    api = FastAPI()
    api.include_router(vulnerabilities.router)

    def db_override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    user = {"u": User(id=1, email="a@acme.com", username="a", hashed_password="x", organization_id=1,
                      is_superuser=False, role=UserRole.ANALYST)}
    api.dependency_overrides[get_db] = db_override
    api.dependency_overrides[deps.get_current_active_user] = lambda: user["u"]
    api.dependency_overrides[deps.require_analyst] = lambda: user["u"]
    c = TestClient(api)
    c.audit, c.user, c.Session = audit, user, Session
    return c


def test_verification_view_and_approval(client):
    view = client.get("/vulnerabilities/100/verification").json()
    assert view["asset_in_scope"] is True
    tiers = {t["signal"]: t["tier"] for t in view["tasks"]}
    assert tiers == {"network.waf": pv.READ_ONLY, "components.fileupload.enabled": pv.NEEDS_APPROVAL,
                     "runtime_flags.node": pv.NEEDS_HOST}
    active = next(t for t in view["tasks"] if t["tier"] == pv.NEEDS_APPROVAL)
    readonly = next(t for t in view["tasks"] if t["tier"] == pv.READ_ONLY)

    url = f"/vulnerabilities/100/verification/{active['id']}/approve"
    assert client.post(url, json={"reason": ""}).status_code == 400
    assert client.post(f"/vulnerabilities/100/verification/{readonly['id']}/approve",
                       json={"reason": "go"}).status_code == 409
    res = client.post(url, json={"reason": "Owner agreed to a test window"})
    assert res.status_code == 200
    body = res.json()
    assert body["task"]["status"] == "approved" and body["task"]["approval"]["approver"] == "a@acme.com"
    assert client.audit[0][0][0] == "vanguard.verification_approve"

    db = client.Session()
    run = db.query(FindingValidation).filter_by(vulnerability_id=100, kind="finding").one()
    assert run.raw_output["approved_task"]["signal"] == "components.fileupload.enabled"
    assert db.get(Vulnerability, 100).validation_status == "queued"


def test_out_of_scope_and_viewers_cannot_approve(client):
    from app.models.user import User, UserRole

    view = client.get("/vulnerabilities/101/verification").json()
    task = next(t for t in view["tasks"] if t["signal"] == "components.fileupload.enabled")
    assert task["tier"] == pv.OUT_OF_SCOPE
    assert client.post(f"/vulnerabilities/101/verification/{task['id']}/approve",
                       json={"reason": "please"}).status_code == 409

    client.user["u"] = User(id=2, email="v@acme.com", username="v", hashed_password="x", organization_id=1,
                            is_superuser=False, role=UserRole.VIEWER)
    active = next(t for t in client.get("/vulnerabilities/100/verification").json()["tasks"]
                  if t["tier"] == pv.NEEDS_APPROVAL)
    assert client.post(f"/vulnerabilities/100/verification/{active['id']}/approve",
                       json={"reason": "x"}).status_code == 403


def test_worker_never_probes_an_asset_taken_out_of_scope_after_queueing(Session, monkeypatch):
    from app.workers.scanner_worker import ScannerWorker

    db = Session()
    vuln = db.get(Vulnerability, 100)
    run = db.get(FindingValidation, pv.queue_read_only(db, vuln, vuln.asset))
    vuln.asset.in_scope = False  # scope revoked while the run waited
    db.commit()
    monkeypatch.setattr(pv, "default_http", lambda *a, **k: pytest.fail("probed an out-of-scope asset"))
    monkeypatch.setattr(pv, "default_tcp", lambda *a, **k: pytest.fail("probed an out-of-scope asset"))
    ScannerWorker._run_precondition_checks(SimpleNamespace(), db, run, vuln)
    db.expire_all()
    run = db.get(FindingValidation, run.id)
    assert run.status == ValidationStatus.COMPLETED and run.error == "asset_out_of_scope"
