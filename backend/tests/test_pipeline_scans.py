"""CI pipeline scans: key and asset authorization, the API, the worker, results."""

from datetime import datetime, timedelta
from types import SimpleNamespace
import json
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import deps
from app.api.routes import pipeline as pipeline_routes
from app.db.database import Base, get_db
from app.models.agent_api_key import AgentAPIKey
from app.models.agent_autonomy_work import AgentAutonomyWork, AgentRunSnapshot
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.user import User, UserRole
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.services import scan_guardrails
from app.services.agent import durable_hunt, pipeline_scans
from app.services.agent.pipeline_sarif import results_to_sarif
from app.services.ingestion_service import create_agent_api_key

PREVIEW = "https://pr-42.preview.example.com"


@pytest.fixture
def env(monkeypatch):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(durable_hunt, "SessionLocal", factory)
    import app.db.database as db_module
    monkeypatch.setattr(db_module, "SessionLocal", factory)
    with factory() as db:
        org = Organization(name="Pipeline org")
        other = Organization(name="Other org")
        db.add_all([org, other])
        db.flush()
        analyst = User(email="a@example.com", username="analyst", hashed_password="x",
                       role=UserRole.ANALYST, is_active=True, organization_id=org.id)
        db.add(analyst)
        db.flush()
        preview = Asset(name="preview", asset_type=AssetType.DOMAIN,
                        value="preview.example.com", organization_id=org.id)
        prod = Asset(name="prod", asset_type=AssetType.DOMAIN,
                     value="www.example.com", organization_id=org.id)
        foreign = Asset(name="foreign", asset_type=AssetType.DOMAIN,
                        value="preview.example.com", organization_id=other.id)
        db.add_all([preview, prod, foreign])
        db.commit()
        key, plaintext = create_agent_api_key(
            db, organization_id=org.id, name="ci", agent_type="ci_cd",
            scopes=["pipeline:scan"], created_by_user_id=analyst.id,
        )
        key.allowed_asset_ids = [preview.id]
        db.commit()
        ids = SimpleNamespace(org=org.id, other=other.id, analyst=analyst.id, preview=preview.id,
                              prod=prod.id, foreign=foreign.id, key=key.id, key_id=key.key_id)
    yield SimpleNamespace(factory=factory, ids=ids, plaintext=plaintext)
    engine.dispose()


@pytest.fixture
def client(env):
    app = FastAPI()
    app.include_router(pipeline_routes.router, prefix="/api")

    def _db():
        with env.factory() as db:
            yield db

    app.dependency_overrides[get_db] = _db
    return TestClient(app)


def _headers(env):
    return {"X-API-Key": env.plaintext}


def _key(db, env) -> AgentAPIKey:
    return db.get(AgentAPIKey, env.ids.key)


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------

def test_scope_must_be_explicit():
    assert not pipeline_scans.key_has_pipeline_scope(SimpleNamespace(scopes=[]))
    assert not pipeline_scans.key_has_pipeline_scope(SimpleNamespace(scopes=None))
    assert not pipeline_scans.key_has_pipeline_scope(SimpleNamespace(scopes=["ingest:findings"]))
    assert pipeline_scans.key_has_pipeline_scope(SimpleNamespace(scopes=["pipeline:scan"]))


@pytest.mark.parametrize("host,expected", [
    ("preview.example.com", True),
    ("pr-42.preview.example.com", True),
    ("evilpreview.example.com", False),
    ("preview.example.com.attacker.test", False),
    ("example.com", False),
])
def test_domain_asset_covers_itself_and_subdomains(host, expected):
    asset = SimpleNamespace(asset_type=AssetType.DOMAIN, value="preview.example.com")
    assert pipeline_scans.asset_covers_host(asset, host) is expected


def test_url_asset_covers_only_its_host():
    asset = SimpleNamespace(asset_type=AssetType.URL, value="https://app.example.com/login")
    assert pipeline_scans.asset_covers_host(asset, "app.example.com")
    assert not pipeline_scans.asset_covers_host(asset, "api.app.example.com")


@pytest.mark.parametrize("target", [
    "ftp://preview.example.com", "preview.example.com", "https://user:pw@pr-1.preview.example.com",
])
def test_bad_targets_are_rejected(env, target):
    with env.factory() as db:
        with pytest.raises(pipeline_scans.PipelineError) as err:
            pipeline_scans.enqueue_pipeline_scan(db, _key(db, env), target=target)
    assert err.value.status == 422


def test_target_outside_allowed_assets_is_refused(env):
    with env.factory() as db:
        with pytest.raises(pipeline_scans.PipelineError) as err:
            pipeline_scans.enqueue_pipeline_scan(db, _key(db, env), target="https://www.example.com")
    assert err.value.status == 403 and "not covered" in err.value.detail


def test_asset_from_another_org_never_counts(env):
    with env.factory() as db:
        key = _key(db, env)
        key.allowed_asset_ids = [env.ids.foreign]
        db.commit()
        with pytest.raises(pipeline_scans.PipelineError) as err:
            pipeline_scans.enqueue_pipeline_scan(db, key, target=PREVIEW)
    assert err.value.status == 403 and "no allowed assets" in err.value.detail


def test_extra_scope_hosts_must_be_covered_too(env):
    with env.factory() as db:
        with pytest.raises(pipeline_scans.PipelineError) as err:
            pipeline_scans.enqueue_pipeline_scan(
                db, _key(db, env), target=PREVIEW, scope=["https://www.example.com"],
            )
    assert err.value.status == 403


def test_roe_rejection_blocks_enqueue(env, monkeypatch):
    def refuse(db, org, targets, scan_type):
        raise ValueError("outside accepted scope")

    monkeypatch.setattr(scan_guardrails, "validate_rules_of_engagement", refuse)
    with env.factory() as db:
        with pytest.raises(pipeline_scans.PipelineError) as err:
            pipeline_scans.enqueue_pipeline_scan(db, _key(db, env), target=PREVIEW)
    assert err.value.status == 403 and "Rules of engagement" in err.value.detail


def test_creator_without_analyst_access_cannot_scan(env):
    with env.factory() as db:
        db.get(User, env.ids.analyst).role = UserRole.VIEWER
        db.commit()
        with pytest.raises(pipeline_scans.PipelineError) as err:
            pipeline_scans.enqueue_pipeline_scan(db, _key(db, env), target=PREVIEW)
    assert err.value.status == 403


# ---------------------------------------------------------------------------
# Enqueue
# ---------------------------------------------------------------------------

def test_enqueue_builds_bounded_read_only_pipeline_work(env):
    with env.factory() as db:
        row, created = pipeline_scans.enqueue_pipeline_scan(
            db, _key(db, env), target=PREVIEW, profile="pr", max_spend_usd=2.5,
            context={"repository": "acme/app", "pr_number": 42, "commit_sha": "abc123",
                     "secret": "ignored"},
        )
        db.commit()
        assert created
        assert row.origin == "pipeline" and row.schedule_id is None
        assert row.api_key_id == env.ids.key and row.user_id == env.ids.analyst
        assert row.price_limit_usd == 2.5 and row.max_turns == 2 and row.max_total_seconds == 900
        assert list(row.limits["allowed_hosts"]) == ["pr-42.preview.example.com"]
        assert list(row.limits["allowed_actions"]) == ["read", "probe"]
        assert row.job_config["context"] == {"repository": "acme/app", "pr_number": 42,
                                             "commit_sha": "abc123"}
        assert "No operator is present" in row.prompt
        assert row.session_id.startswith(f"pipe-{env.ids.org}-")


def test_caps_can_only_be_lowered(env):
    with env.factory() as db:
        row, _ = pipeline_scans.enqueue_pipeline_scan(
            db, _key(db, env), target=PREVIEW, max_spend_usd=500, max_seconds=99999,
        )
    assert row.price_limit_usd == 5.0 and row.max_total_seconds == 900


def test_idempotency_key_returns_same_job_and_rejects_reuse(env):
    with env.factory() as db:
        key = _key(db, env)
        first, created = pipeline_scans.enqueue_pipeline_scan(db, key, target=PREVIEW, idempotency_key="run-1")
        db.commit()
        again, created_again = pipeline_scans.enqueue_pipeline_scan(db, key, target=PREVIEW, idempotency_key="run-1")
        assert created and not created_again and again.id == first.id
        with pytest.raises(pipeline_scans.PipelineError) as err:
            pipeline_scans.enqueue_pipeline_scan(
                db, key, target="https://pr-43.preview.example.com", idempotency_key="run-1",
            )
    assert err.value.status == 409


def test_active_jobs_per_key_are_limited(env):
    with env.factory() as db:
        key = _key(db, env)
        for n in range(pipeline_scans.MAX_ACTIVE_JOBS_PER_KEY):
            pipeline_scans.enqueue_pipeline_scan(db, key, target=PREVIEW, idempotency_key=f"j{n}")
            db.commit()
        with pytest.raises(pipeline_scans.PipelineError) as err:
            pipeline_scans.enqueue_pipeline_scan(db, key, target=PREVIEW, idempotency_key="extra")
    assert err.value.status == 429


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------

def _queued(env, **kw):
    with env.factory() as db:
        row, _ = pipeline_scans.enqueue_pipeline_scan(db, _key(db, env), target=PREVIEW, **kw)
        db.commit()
        return row.id


def test_worker_reauthorizes_pipeline_work(env):
    work_id = _queued(env)
    with env.factory() as db:
        row = db.get(AgentAutonomyWork, work_id)
        assert durable_hunt._authorized(db, row) == (True, "")
        _key(db, env).revoked_at = datetime.utcnow()
        db.commit()
        ok, reason = durable_hunt._authorized(db, db.get(AgentAutonomyWork, work_id))
    assert not ok and "revoked" in reason


def test_worker_blocks_when_asset_is_removed_from_key(env):
    work_id = _queued(env)
    with env.factory() as db:
        _key(db, env).allowed_asset_ids = [env.ids.prod]
        db.commit()
        ok, reason = durable_hunt._authorized(db, db.get(AgentAutonomyWork, work_id))
    assert not ok and "no longer covered" in reason


@pytest.mark.asyncio
async def test_pipeline_turn_uses_profile_mode_and_skips_schedule_email(env, monkeypatch):
    from app.services.agent import action_ledger, orchestrator

    work_id = _queued(env, profile="nightly")
    with env.factory() as db:
        assert durable_hunt.claim_next(db, owner="w1") == work_id
    calls = []

    class FakeOrchestrator:
        async def invoke(self, **kwargs):
            calls.append(kwargs)
            with env.factory() as db:
                db.merge(AgentRunSnapshot(
                    session_id=kwargs["session_id"], organization_id=env.ids.org,
                    payload={"saved_at": time.time(), "engagement_brain": {"hypotheses": []}},
                ))
                db.commit()
            return SimpleNamespace(error=None, awaiting_question=False, awaiting_approval=False,
                                   task_complete=True, cost_usd=0.4, answer="done")

    async def get_orchestrator():
        return FakeOrchestrator()

    sent = []
    monkeypatch.setattr(orchestrator, "get_agent_orchestrator", get_orchestrator)
    monkeypatch.setattr(action_ledger, "latest_run", lambda db, **kw: {"status": "completed"})
    monkeypatch.setattr(durable_hunt, "notify_emails", lambda *a, **kw: sent.append(a))
    result = await durable_hunt.process_claimed(work_id, "w1")
    assert result["status"] == "completed"
    assert calls[0]["assessment_mode"] == "deep" and calls[0]["max_iterations"] == 40
    durable_hunt.send_terminal_notification(work_id)
    assert sent == []
    with env.factory() as db:
        assert db.get(AgentAutonomyWork, work_id).notification_sent


@pytest.mark.asyncio
async def test_pipeline_continuation_keeps_no_operator_note(env, monkeypatch):
    from app.services.agent import action_ledger, orchestrator, run_snapshot

    work_id = _queued(env)
    with env.factory() as db:
        assert durable_hunt.claim_next(db, owner="w1") == work_id

    class FakeOrchestrator:
        async def invoke(self, **kwargs):
            with env.factory() as db:
                db.merge(AgentRunSnapshot(
                    session_id=kwargs["session_id"], organization_id=env.ids.org,
                    payload={"saved_at": time.time()},
                ))
                db.commit()
            return SimpleNamespace(error=None, awaiting_question=False, awaiting_approval=False,
                                   task_complete=False, cost_usd=0.2, answer="more to do")

    async def get_orchestrator():
        return FakeOrchestrator()

    monkeypatch.setattr(orchestrator, "get_agent_orchestrator", get_orchestrator)
    monkeypatch.setattr(action_ledger, "latest_run", lambda db, **kw: {"status": "partial"})
    monkeypatch.setattr(run_snapshot, "load_run_snapshot", lambda org, sid: {
        "capability_map": {"target": PREVIEW},
        "engagement_brain": {"hypotheses": [{
            "id": "h1", "title": "Check API", "assumption": "Observed boundary",
            "test": "Compare", "pass_criteria": "Diff", "kill_criteria": "Same",
            "specialist": "api_authz", "target": PREVIEW,
        }]},
    })
    result = await durable_hunt.process_claimed(work_id, "w1")
    assert result["status"] == "queued"
    with env.factory() as db:
        prompt = db.get(AgentAutonomyWork, work_id).prompt
    assert prompt.count("No operator is present") == 1


@pytest.mark.asyncio
async def test_cancel_during_turn_finishes_cancelled(env, monkeypatch):
    from app.services.agent import orchestrator

    work_id = _queued(env)
    with env.factory() as db:
        assert durable_hunt.claim_next(db, owner="w1") == work_id

    class FakeOrchestrator:
        async def invoke(self, **kwargs):
            with env.factory() as db:
                pipeline_scans.request_cancel(db, db.get(AgentAutonomyWork, work_id))
                db.commit()
            return SimpleNamespace(error=None, awaiting_question=False, awaiting_approval=False,
                                   task_complete=False, cost_usd=0.1, answer="stopped")

    async def get_orchestrator():
        return FakeOrchestrator()

    monkeypatch.setattr(orchestrator, "get_agent_orchestrator", get_orchestrator)
    result = await durable_hunt.process_claimed(work_id, "w1")
    assert result["status"] == "cancelled" and result["spent_usd"] == 0.1


def test_cancel_before_claim_is_immediate(env):
    work_id = _queued(env)
    with env.factory() as db:
        assert pipeline_scans.request_cancel(db, db.get(AgentAutonomyWork, work_id)) == "cancelled"
        db.commit()
        assert durable_hunt.claim_next(db, owner="w1") is None


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------

def _vuln(db, env, session_id, *, title, level, severity=Severity.HIGH, created=None,
          status=VulnerabilityStatus.OPEN, url=PREVIEW + "/api/orders/1"):
    vuln = Vulnerability(
        title=title, severity=severity, asset_id=env.ids.preview, detected_by="agent",
        verification_level=level, status=status, evidence="SECRET-TOKEN-abc",
        proof_of_concept="curl -H 'Cookie: session=SECRET'",
        created_at=created or datetime.utcnow(),
        metadata_={"agent_detection": {"session_id": session_id, "assets": [url]},
                   "trace": {"parameter": "id"}},
    )
    db.add(vuln)
    db.commit()
    return vuln


def test_results_split_verified_and_baseline_and_hide_evidence(env):
    work_id = _queued(env)
    with env.factory() as db:
        row = db.get(AgentAutonomyWork, work_id)
        # Known before this job and still open: baseline.
        _vuln(db, env, "older-session", title="IDOR on orders", level="exploit_verified",
              created=row.created_at - timedelta(days=3))
        # Known before but resolved: reappearing is a regression, not baseline.
        _vuln(db, env, "older-session", title="SQL injection in search", level="exploit_verified",
              created=row.created_at - timedelta(days=3), status=VulnerabilityStatus.RESOLVED,
              url=PREVIEW + "/search")
        _vuln(db, env, row.session_id, title="IDOR on orders", level="exploit_verified")
        _vuln(db, env, row.session_id, title="SQL injection in search", level="exploit_verified",
              severity=Severity.CRITICAL, url=PREVIEW + "/search")
        _vuln(db, env, row.session_id, title="Possible open redirect", level="source_verified",
              severity=Severity.MEDIUM)
        _vuln(db, env, "someone-else", title="Not ours", level="exploit_verified")
        results = pipeline_scans.job_results(db, row)

    titles = [f["title"] for f in results["findings"]]
    assert "Not ours" not in titles and len(titles) == 3
    by_title = {f["title"]: f for f in results["findings"]}
    assert by_title["IDOR on orders"]["baseline"] is True
    assert by_title["SQL injection in search"]["baseline"] is False
    assert by_title["Possible open redirect"]["verified"] is False
    assert results["counts"] == {"total": 3, "verified": 2, "new_verified": 1, "baseline": 1}
    assert results["findings"][0]["title"] == "SQL injection in search"
    blob = repr(results)
    assert "SECRET" not in blob and "curl" not in blob


def test_baseline_matches_across_preview_hosts_but_not_same_pr_rerun(env):
    context = {"repository": "acme/app", "pr_number": 42}
    with env.factory() as db:
        key = _key(db, env)
        main_job, _ = pipeline_scans.enqueue_pipeline_scan(
            db, key, target="https://main.preview.example.com", idempotency_key="main",
            context={"repository": "acme/app", "ref": "main"},
        )
        first, _ = pipeline_scans.enqueue_pipeline_scan(
            db, key, target=PREVIEW, idempotency_key="pr42-a", context=context)
        db.commit()
        # An old bug, found on main's preview host before this PR existed.
        _vuln(db, env, main_job.session_id, title="Stored XSS in comments", level="exploit_verified",
              created=datetime.utcnow() - timedelta(days=2),
              url="https://main.preview.example.com/comments/7")
        # This PR's first scan finds a new bug.
        _vuln(db, env, first.session_id, title="IDOR on invoices", level="exploit_verified",
              created=datetime.utcnow() - timedelta(minutes=5), url=PREVIEW + "/invoices/9")
        db.get(AgentAutonomyWork, first.id).status = "completed"
        db.commit()
        rerun, _ = pipeline_scans.enqueue_pipeline_scan(
            db, key, target=PREVIEW, idempotency_key="pr42-b", context=context)
        db.commit()
        _vuln(db, env, rerun.session_id, title="Stored XSS in comments", level="exploit_verified",
              url=PREVIEW + "/comments/12")
        _vuln(db, env, rerun.session_id, title="IDOR on invoices", level="exploit_verified",
              url=PREVIEW + "/invoices/9")
        results = pipeline_scans.job_results(db, db.get(AgentAutonomyWork, rerun.id))
    by_title = {f["title"]: f for f in results["findings"]}
    assert by_title["Stored XSS in comments"]["baseline"] is True
    assert by_title["IDOR on invoices"]["baseline"] is False


def test_baseline_does_not_cross_allowed_assets(env):
    with env.factory() as db:
        key = _key(db, env)
        key.allowed_asset_ids = [env.ids.preview, env.ids.prod]
        db.commit()
        job, _ = pipeline_scans.enqueue_pipeline_scan(db, key, target=PREVIEW)
        db.commit()
        prod_vuln = _vuln(db, env, "prod-session", title="IDOR on orders", level="exploit_verified",
                          created=datetime.utcnow() - timedelta(days=1),
                          url="https://www.example.com/api/orders/1")
        prod_vuln.asset_id = env.ids.prod
        db.commit()
        _vuln(db, env, job.session_id, title="IDOR on orders", level="exploit_verified")
        results = pipeline_scans.job_results(db, db.get(AgentAutonomyWork, job.id))
    assert results["findings"][0]["baseline"] is False


def test_sarif_levels_fingerprints_and_rules():
    records = [
        {"id": 1, "title": "SQL injection in search", "severity": "critical", "verified": True,
         "baseline": False, "fingerprint": "f1", "url": PREVIEW + "/search",
         "platform_path": "/vulnerabilities/1", "cwe_id": "CWE-89"},
        {"id": 2, "title": "Possible open redirect", "severity": "high", "verified": False,
         "baseline": False, "fingerprint": "f2", "url": ""},
    ]
    sarif = results_to_sarif(records, platform_url="https://asm.example.com/")
    run = sarif["runs"][0]
    first, second = run["results"]
    assert sarif["version"] == "2.1.0"
    assert first["level"] == "error" and second["level"] == "note"
    assert first["partialFingerprints"] == {"aegisFinding/v1": "f1"}
    assert "https://asm.example.com/vulnerabilities/1" in first["message"]["text"]
    assert second["message"]["text"].startswith("[unverified]") and "locations" not in second
    rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == first["ruleId"])
    assert rule["properties"]["security-severity"] == "9.5" and "CWE-89" in rule["properties"]["tags"]


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

def test_api_requires_pipeline_scope(env, client):
    with env.factory() as db:
        _, plaintext = create_agent_api_key(
            db, organization_id=env.ids.org, name="ingest-only",
            scopes=["ingest:findings"], created_by_user_id=env.ids.analyst,
        )
    response = client.post("/api/pipeline/scans", json={"target": PREVIEW},
                           headers={"X-API-Key": plaintext})
    assert response.status_code == 403
    assert client.post("/api/pipeline/scans", json={"target": PREVIEW}).status_code == 401


def test_api_create_poll_results_cancel(env, client):
    created = client.post("/api/pipeline/scans", headers=_headers(env), json={
        "target": PREVIEW, "profile": "pr", "idempotency_key": "gh-123-1",
        "context": {"repository": "acme/app", "pr_number": 42},
    })
    assert created.status_code == 202, created.text
    job = created.json()
    assert job["status"] == "queued" and job["created"] is True
    retry = client.post("/api/pipeline/scans", headers=_headers(env),
                        json={"target": PREVIEW, "idempotency_key": "gh-123-1"})
    assert retry.json()["job_id"] == job["job_id"] and retry.json()["created"] is False

    status = client.get(f"/api/pipeline/scans/{job['job_id']}", headers=_headers(env))
    assert status.status_code == 200 and status.json()["context"]["pr_number"] == 42
    sarif = client.get(f"/api/pipeline/scans/{job['job_id']}/results?format=sarif", headers=_headers(env))
    assert sarif.status_code == 200 and sarif.json()["runs"][0]["results"] == []
    cancelled = client.post(f"/api/pipeline/scans/{job['job_id']}/cancel", headers=_headers(env))
    assert cancelled.json()["status"] == "cancelled"


def test_api_hides_other_keys_jobs(env, client):
    job = client.post("/api/pipeline/scans", headers=_headers(env), json={"target": PREVIEW}).json()
    with env.factory() as db:
        other, plaintext = create_agent_api_key(
            db, organization_id=env.ids.org, name="ci-2", scopes=["pipeline:scan"],
            created_by_user_id=env.ids.analyst,
        )
    response = client.get(f"/api/pipeline/scans/{job['job_id']}", headers={"X-API-Key": plaintext})
    assert response.status_code == 404


def test_api_refusal_maps_status(env, client):
    response = client.post("/api/pipeline/scans", headers=_headers(env),
                           json={"target": "https://www.example.com"})
    assert response.status_code == 403 and "not covered" in response.json()["detail"]


def test_admin_sets_key_assets_within_org_only(env, client):
    def admin():
        with env.factory() as db:
            user = db.get(User, env.ids.analyst)
            return SimpleNamespace(id=user.id, organization_id=user.organization_id, is_superuser=False)

    client.app.dependency_overrides[deps.require_admin] = admin
    ok = client.put(f"/api/pipeline/keys/{env.ids.key_id}/assets", json={"asset_ids": [env.ids.prod]})
    assert ok.status_code == 200 and ok.json()["allowed_asset_ids"] == [env.ids.prod]
    bad = client.put(f"/api/pipeline/keys/{env.ids.key_id}/assets", json={"asset_ids": [env.ids.foreign]})
    assert bad.status_code == 422


# ---------------------------------------------------------------------------
# Source-aware pipeline scans
# ---------------------------------------------------------------------------

def _source_tar() -> bytes:
    import io
    import tarfile

    body = (b"from fastapi import FastAPI\napp = FastAPI()\n\n"
            b"@app.get('/api/orders/{order_id}')\ndef order(order_id: int):\n    return 1\n")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("svc/api.py")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


@pytest.fixture
def source_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_SOURCE_DIR", str(tmp_path / "sources"))
    from app.services.agent import source_tools

    source_tools._ROUTE_CACHE.clear()
    return tmp_path / "sources"


def test_changed_files_and_leads_need_source(env):
    with env.factory() as db:
        with pytest.raises(pipeline_scans.PipelineError) as err:
            pipeline_scans.enqueue_pipeline_scan(db, _key(db, env), target=PREVIEW, changed_files=["a.py"])
    assert err.value.status == 422


@pytest.mark.asyncio
async def test_source_flow_upload_run_and_code_locations(env, client, source_dir, monkeypatch):
    from app.services.agent import action_ledger, orchestrator
    from app.services.agent.source_context import current_source

    created = client.post("/api/pipeline/scans", headers=_headers(env), json={
        "target": PREVIEW, "with_source": True,
        "changed_files": ["./svc/api.py", "../../etc/passwd"],
        "leads": [{"file": "svc/api.py", "line": 5, "rule": "sql-injection", "tool": "semgrep"},
                  {"file": "../x", "line": 1}],
    }).json()
    job_id = created["job_id"]
    assert created["status"] == "awaiting_source"
    assert created["source"] == {"ready": False, "files": None, "changed_files": 1, "leads": 1, "routes": None}
    with env.factory() as db:
        assert durable_hunt.claim_next(db, owner="w1") is None  # waits for the upload
        assert "source code is attached" in db.get(AgentAutonomyWork, job_id).prompt

    bad = client.post(f"/api/pipeline/scans/{job_id}/source", headers=_headers(env), content=b"garbage")
    assert bad.status_code == 422
    up = client.post(f"/api/pipeline/scans/{job_id}/source", headers=_headers(env), content=_source_tar())
    assert up.status_code == 200, up.text
    assert up.json()["status"] == "queued" and up.json()["upload"]["files"] == 1
    again = client.post(f"/api/pipeline/scans/{job_id}/source", headers=_headers(env), content=_source_tar())
    assert again.status_code == 409

    with env.factory() as db:
        assert durable_hunt.claim_next(db, owner="w1") == job_id
    seen = {}

    class FakeOrchestrator:
        async def invoke(self, **kwargs):
            ctx = current_source.get()
            seen["ctx"] = ctx
            from app.services.agent.source_tools import SourceCodeTools

            class M(SourceCodeTools):
                _capability_map = None
                _engagement_brain = {}

            seen["routes"] = json.loads(await M().source_routes())["total"]
            with env.factory() as db:
                row = db.get(AgentAutonomyWork, job_id)
                db.merge(AgentRunSnapshot(session_id=row.session_id, organization_id=env.ids.org,
                                          payload={"saved_at": time.time()}))
                _vuln(db, env, row.session_id, title="SQL injection in order lookup",
                      level="exploit_verified", url=PREVIEW + "/api/orders/42")
                db.commit()
            return SimpleNamespace(error=None, awaiting_question=False, awaiting_approval=False,
                                   task_complete=True, cost_usd=0.3, answer="done")

    async def get_orchestrator():
        return FakeOrchestrator()

    monkeypatch.setattr(orchestrator, "get_agent_orchestrator", get_orchestrator)
    monkeypatch.setattr(action_ledger, "latest_run", lambda db, **kw: {"status": "completed"})
    result = await durable_hunt.process_claimed(job_id, "w1")
    assert result["status"] == "completed"
    ctx = seen["ctx"]
    assert ctx.base_url == PREVIEW and ctx.changed_files == ("svc/api.py",)
    assert [lead["file"] for lead in ctx.leads] == ["svc/api.py"]
    assert seen["routes"] == 1
    assert current_source.get() is None  # not leaked past the turn

    results = client.get(f"/api/pipeline/scans/{job_id}/results", headers=_headers(env)).json()
    (finding,) = results["findings"]
    assert finding["code_location"] == {"file": "svc/api.py", "line": 4,
                                        "route": "GET /api/orders/{order_id}"}
    assert results["source"]["routes"] == 1
    sarif = client.get(f"/api/pipeline/scans/{job_id}/results?format=sarif", headers=_headers(env)).json()
    location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location == {"artifactLocation": {"uri": "svc/api.py", "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": 4}}

    from app.services.agent.source_store import source_dir as stored

    assert stored(env.ids.org, job_id).exists()
    durable_hunt.send_terminal_notification(job_id)
    assert not stored(env.ids.org, job_id).exists()  # deleted once the scan ended


def test_unuploaded_source_expires(env, source_dir):
    with env.factory() as db:
        row, _ = pipeline_scans.enqueue_pipeline_scan(db, _key(db, env), target=PREVIEW, with_source=True)
        row.created_at = datetime.utcnow() - timedelta(hours=1)
        db.commit()
        assert pipeline_scans.expire_unuploaded(db) == 1
        db.commit()
        assert db.get(AgentAutonomyWork, row.id).status == "cancelled"


def test_awaiting_source_counts_toward_key_limit(env, source_dir):
    with env.factory() as db:
        key = _key(db, env)
        for n in range(pipeline_scans.MAX_ACTIVE_JOBS_PER_KEY):
            pipeline_scans.enqueue_pipeline_scan(db, key, target=PREVIEW, with_source=True, idempotency_key=f"s{n}")
            db.commit()
        with pytest.raises(pipeline_scans.PipelineError) as err:
            pipeline_scans.enqueue_pipeline_scan(db, key, target=PREVIEW, idempotency_key="more")
    assert err.value.status == 429


def test_upload_size_limit(env, client, source_dir, monkeypatch):
    from app.services.agent import source_store

    monkeypatch.setattr(source_store, "MAX_UPLOAD_BYTES", 10)
    job = client.post("/api/pipeline/scans", headers=_headers(env),
                      json={"target": PREVIEW, "with_source": True}).json()
    response = client.post(f"/api/pipeline/scans/{job['job_id']}/source", headers=_headers(env),
                           content=_source_tar())
    assert response.status_code == 413
