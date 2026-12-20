"""Runs as objects (P9): archives, triggers, retarget, outcome, templates, relations, groups."""

import asyncio
import gzip
import io
import json
import subprocess
import sys
import tarfile
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import settings
from app.db.database import Base
from app.models.agent_autonomy_work import AgentRunSnapshot
from app.models.agent_conversation import AgentConversation
from app.models.agent_interception import AgentSessionControl
from app.models.agent_operator_control import AgentOperatorConstraint, AgentSessionCredential
from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage, AgentRunLedger
from app.models.agent_run_objects import (
    AgentRunArchive, AgentRunCategory, AgentRunGoal, AgentRunRelation, AgentRunTemplate,
    AgentRunTrigger, AgentRunTriggerFire,
)
from app.models.asset import Asset, AssetType
from app.models.llm_profile import LLMProfile, LLMUsage
from app.models.organization import Organization
from app.models.project_settings import ProjectSettings
from app.models.asset_scope_rule import AssetScopeRule
from app.models.netblock import Netblock
from app.models.agent_target_gate import AgentTargetExemption
from app.models.user import User, UserRole
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.services.agent import run_triggers
from app.services.agent.run_archive_package import ArchiveError, build_package, verify_package

BACKEND = Path(__file__).resolve().parents[1]


@pytest.fixture
def env(monkeypatch, tmp_path):
    # File-backed, one connection per session: a shared in-memory StaticPool
    # connection lets a background thread's rollback undo another thread's
    # uncommitted write (seen as a lost lease release in the archive scheduler).
    engine = create_engine(f"sqlite:///{tmp_path / 'run_objects.db'}",
                           connect_args={"check_same_thread": False, "timeout": 30})
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, User.__table__, Asset.__table__, Vulnerability.__table__,
        AgentConversation.__table__, AgentRunLedger.__table__, AgentActionReceipt.__table__,
        AgentHypothesisCoverage.__table__, AgentRunSnapshot.__table__, AgentOperatorConstraint.__table__,
        AgentSessionControl.__table__, ProjectSettings.__table__, LLMProfile.__table__, LLMUsage.__table__,
        AgentRunGoal.__table__, AgentRunCategory.__table__, AgentRunTemplate.__table__,
        AgentRunRelation.__table__, AgentRunTrigger.__table__, AgentRunTriggerFire.__table__,
        AgentRunArchive.__table__, AgentSessionCredential.__table__,
        # s3: retarget uses the shared organization scope check
        AssetScopeRule.__table__, Netblock.__table__, AgentTargetExemption.__table__])
    factory = sessionmaker(bind=engine)
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", factory)
    from app.services.agent import run_snapshot

    monkeypatch.setattr(run_snapshot, "_DIR", tmp_path / "snapshots")
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_DIR", str(tmp_path / "archives"))
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_STORAGE", "local")
    monkeypatch.delenv("AEGIS_EVIDENCE_DIR", raising=False)
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    with factory() as db:
        db.add_all([Organization(id=7, name="Acme"), Organization(id=8, name="Other")])
        db.add(User(id=1, email="a@x.test", username="a", hashed_password="x", role=UserRole.ADMIN,
                    organization_id=7, is_active=True))
        db.add(User(id=2, email="v@x.test", username="v", hashed_password="x", role=UserRole.VIEWER,
                    organization_id=7, is_active=True))
        db.add(Asset(id=1, organization_id=7, name="app", value="app.example.com",
                     asset_type=AssetType.SUBDOMAIN, in_scope=True, root_domain="example.com"))
        db.add(Asset(id=3, organization_id=7, name="staging", value="staging.example.com",
                     asset_type=AssetType.SUBDOMAIN, in_scope=True, root_domain="example.com"))
        db.add(Asset(id=4, organization_id=7, name="oos", value="legacy.example.com",
                     asset_type=AssetType.SUBDOMAIN, in_scope=False, root_domain="example.com"))
        db.add(Asset(id=2, organization_id=8, name="o", value="o.example.net",
                     asset_type=AssetType.SUBDOMAIN, in_scope=True, root_domain="example.net"))
        db.add(AgentConversation(session_id="sess-a", user_id=1, organization_id=7, title="Assess app",
                                 mode="agent", is_active=False,
                                 messages=[{"role": "user", "content": "Assess https://app.example.com"}]
                                 + [{"role": "agent", "content": f"step {i}"} for i in range(6)],
                                 engagement_replay=[{"step": i} for i in range(5)],
                                 token_usage={"input_tokens": 1000, "output_tokens": 200}, cost_usd=1.5,
                                 updated_at=datetime.utcnow() - timedelta(days=40)))
        db.add(AgentConversation(session_id="sess-o", user_id=1, organization_id=8, messages=[]))
        db.add(AgentRunLedger(id="run-a", session_id="sess-a", organization_id=7, user_id=1,
                              objective="https://app.example.com", mode="agent", status="completed",
                              started_at=datetime.utcnow() - timedelta(minutes=30),
                              ended_at=datetime.utcnow() - timedelta(minutes=10)))
        for i, tool in enumerate(["execute_curl", "execute_curl", "fireteam_dispatch"]):
            db.add(AgentActionReceipt(run_id="run-a", action_id=str(i), event="completed", tool_name=tool,
                                      evidence_ids=["a" * 32]))
        db.add(AgentHypothesisCoverage(run_id="run-a", hypothesis_id="h1", title="IDOR", specialist="idor",
                                       status="proven"))
        db.add(AgentOperatorConstraint(organization_id=7, session_id="sess-a", kind="deny",
                                       text="Do not touch https://app.example.com/billing", origin="human"))
        db.add(Vulnerability(id=10, asset_id=1, title="IDOR on orders", severity=Severity.HIGH,
                             detected_by="agent", verification_level="exploit_verified",
                             metadata_={"session_id": "sess-a", "poe": {"level": 4}}))
        db.add(Vulnerability(id=11, asset_id=1, title="Verbose error", severity=Severity.LOW,
                             detected_by="agent", status=VulnerabilityStatus.FALSE_POSITIVE,
                             metadata_={"session_id": "sess-a", "poe": {"level": 1},
                                        "retests": [{"session_id": "sess-a", "verdict": "not_reproduced"}]}))
        db.add(Vulnerability(id=12, asset_id=3, title="Scanner hit", severity=Severity.MEDIUM,
                             detected_by="nuclei", metadata_={}))
        db.add(LLMUsage(call_id="c1", organization_id=7, session_id="sess-a", model="m1", input_tokens=500,
                        output_tokens=100, cost_usd=0.75))
        db.add(LLMUsage(call_id="c2", organization_id=7, session_id="sess-a", model="m2", input_tokens=500,
                        output_tokens=100, cost_usd=0.25))
        db.add(AgentRunGoal(organization_id=7, session_id="sess-a", goal_key="G1",
                            title="Show IDOR on app.example.com", status="proven",
                            evidence_ids=["a" * 32], finding_ids=[10]))
        db.commit()
    run_snapshot.save_run_snapshot(7, "sess-a", {
        "engagement_brain": {"target": "https://app.example.com",
                             "hypotheses": [{"id": "h1", "title": "IDOR at app.example.com/api/orders",
                                             "status": "proven", "evidence": "ev", "target": "app.example.com"}],
                             "proof_receipts": [{"id": "r1"}], "credentials": [],
                             "notes": ["see app.example.com.evil.net (not ours)"]},
        "capability_map": {"target": "https://app.example.com", "urls": ["https://app.example.com/a"]},
        "original_objective": "Assess https://app.example.com",
    })
    return SimpleNamespace(factory=factory, audits=audits, tmp=tmp_path)


def _client(env, monkeypatch, user_id=1, role=UserRole.ADMIN):
    from app.api.deps import get_current_user, get_db, require_admin, require_analyst, require_viewer
    from app.api.routes import agent as agent_routes
    from app.api.routes import agent_runs

    user = SimpleNamespace(id=user_id, organization_id=7, is_superuser=False, role=role,
                           email="a@x.test", username="a")
    monkeypatch.setattr(agent_routes, "_resolve_agent_organization_id", lambda u, db: 7)
    app = FastAPI()
    app.include_router(agent_runs.router)
    app.include_router(agent_routes.router)

    def db_dep():
        db = env.factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    for dep in (require_admin, require_analyst, require_viewer, get_current_user):
        app.dependency_overrides[dep] = lambda: user
    return TestClient(app)


# -- archives ---------------------------------------------------------------

def test_archive_round_trip_trim_and_restore(env, monkeypatch):
    client = _client(env, monkeypatch)
    resp = client.post("/agent/sessions/sess-a/archive", json={"trim": True})
    assert resp.status_code == 201, resp.text
    archive = resp.json()
    assert archive["status"] == "verified" and archive["trimmed"] is True
    assert archive["counts"]["runs"] == 1 and archive["counts"]["findings"] == 2
    path = Path(archive["location"])
    assert path.is_file() and (path.stat().st_mode & 0o777) == 0o600
    # The package verifies standalone and holds the expected files.
    summary = verify_package(str(path), expect_sha256=archive["sha256"],
                             expect_manifest_sha256=archive["manifest_sha256"])
    assert summary["session_id"] == "sess-a" and summary["files"] >= 7
    with env.factory() as db:
        conv = db.query(AgentConversation).filter_by(session_id="sess-a").one()
        assert len(conv.messages) == 3 and conv.engagement_replay == [] and conv.archived_at
    # Lose the live data, then restore it from the package.
    with env.factory() as db:
        db.query(AgentActionReceipt).delete()
        db.query(AgentRunLedger).delete()
        db.query(AgentRunSnapshot).delete()
        db.query(AgentRunGoal).delete()
        db.commit()
    restored = client.post(f"/agent/archives/{archive['id']}/restore")
    assert restored.status_code == 200, restored.text
    assert restored.json()["restored"]["runs"] == 1 and restored.json()["restored"]["receipts"] == 3
    with env.factory() as db:
        conv = db.query(AgentConversation).filter_by(session_id="sess-a").one()
        assert len(conv.messages) == 7 and len(conv.engagement_replay) == 5 and conv.archived_at is None
        assert db.query(AgentActionReceipt).count() == 3
        assert db.get(AgentRunSnapshot, "sess-a") is not None
        assert db.query(AgentRunGoal).filter_by(session_id="sess-a").one().status == "proven"
    assert any(a[0] == "agent.run.archive" for a in env.audits)
    assert any(a[0] == "agent.run.archive_restore" for a in env.audits)


def _rewrite_member(path: Path, name: str, data: bytes) -> None:
    with tarfile.open(path, "r:gz") as tar:
        members = [(m, tar.extractfile(m).read()) for m in tar.getmembers()]
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for info, content in members:
            content = data if info.name == name else content
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    path.write_bytes(raw.getvalue())


def test_tampered_archive_is_detected(env, monkeypatch):
    # Digest checks only; signed manifests are covered in test_run_archive_signing.py.
    monkeypatch.setattr(settings, "AGENT_RUN_ARCHIVE_SIGNING", False)
    client = _client(env, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={}).json()
    path = Path(archive["location"])
    original = path.read_bytes()
    # Change one file: its manifest digest no longer matches.
    _rewrite_member(path, "data/conversation.json", b'{"messages": []}')
    with pytest.raises(ArchiveError, match="does not match"):
        verify_package(str(path))
    result = client.post(f"/agent/archives/{archive['id']}/verify").json()
    assert result["ok"] is False
    assert client.post(f"/agent/archives/{archive['id']}/restore").status_code == 422
    # Rewrite the file AND its manifest entry consistently: the recorded
    # manifest and package digests still catch it.
    path.write_bytes(original)
    with tarfile.open(path, "r:gz") as tar:
        manifest = json.loads(tar.extractfile("manifest.json").read())
    forged = b'{"messages": []}'
    import hashlib

    for entry in manifest["files"]:
        if entry["path"] == "data/conversation.json":
            entry.update(sha256=hashlib.sha256(forged).hexdigest(), size=len(forged))
    _rewrite_member(path, "data/conversation.json", forged)
    _rewrite_member(path, "manifest.json", json.dumps(manifest, sort_keys=True, indent=1).encode())
    verify_package(str(path))  # self-consistent on its own...
    with pytest.raises(ArchiveError, match="manifest SHA-256"):
        verify_package(str(path), expect_manifest_sha256=archive["manifest_sha256"])
    assert client.post(f"/agent/archives/{archive['id']}/verify").json()["ok"] is False


def test_package_refuses_unsafe_members(tmp_path):
    package, _manifest = build_package([("a.json", b"{}")], {"session_id": "s", "organization_id": 1})
    good = tmp_path / "good.tar.gz"
    good.write_bytes(package)
    assert verify_package(str(good))["files"] == 1
    bad = tmp_path / "bad.tar.gz"
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode="wb") as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        with tarfile.open(good, "r:gz") as src:
            for m in src.getmembers():
                tar.addfile(m, src.extractfile(m))
        link = tarfile.TarInfo("data/evil")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tar.addfile(link)
    bad.write_bytes(raw.getvalue())
    with pytest.raises(ArchiveError, match="not a regular file"):
        verify_package(str(bad))
    with pytest.raises(ArchiveError):
        build_package([("../x", b"")], {})


def test_verify_cli_needs_no_database(env, monkeypatch, tmp_path):
    client = _client(env, monkeypatch)
    archive = client.post("/agent/sessions/sess-a/archive", json={}).json()
    script = BACKEND / "scripts" / "verify_run_archive.py"
    ok = subprocess.run([sys.executable, "-I", str(script), archive["location"], "--sha256", archive["sha256"],
                         "--json"], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["session_id"] == "sess-a"
    _rewrite_member(Path(archive["location"]), "data/ledger.json", b"{}")
    bad = subprocess.run([sys.executable, "-I", str(script), archive["location"]],
                         capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    assert bad.returncode == 1 and "INVALID" in bad.stdout


def test_archive_refuses_running_run_and_batch_skips_recent(env, monkeypatch):
    from app.services.agent import run_control

    monkeypatch.setattr(run_control, "has_running_task", lambda sid: sid == "sess-a")
    client = _client(env, monkeypatch)
    assert client.post("/agent/sessions/sess-a/archive", json={}).status_code == 409
    monkeypatch.setattr(run_control, "has_running_task", lambda sid: False)
    batch = client.post("/agent/archives/batch", json={"older_than_days": 30, "trim": True}).json()
    assert [a["session_id"] for a in batch["archived"]] == ["sess-a"]
    again = client.post("/agent/archives/batch", json={"older_than_days": 30}).json()
    assert again["archived"] == []
    assert len(client.get("/agent/archives", params={"session_id": "sess-a"}).json()) == 1


# -- triggers ---------------------------------------------------------------

def _template(env, **kw):
    with env.factory() as db:
        row = AgentRunTemplate(organization_id=7, name=kw.pop("name", "Deep web"),
                               objective_template="Assess {target} for access-control flaws",
                               targets=[], mode="agent", llm_profile_ids=[], interception_rules=[],
                               flags={}, **kw)
        db.add(row)
        db.commit()
        return row.id


def _trigger(env, template_id, **kw):
    with env.factory() as db:
        fields = {"name": "On high finding", "event_kind": "finding.created", "min_severity": "high",
                  "enabled": True, "cooldown_seconds": 3600, "max_concurrent": 1, "max_per_day": 10,
                  "run_as_user_id": 1, **kw}
        row = AgentRunTrigger(organization_id=7, template_id=template_id, **fields)
        db.add(row)
        db.commit()
        return row.id


def _finding_event(fid, severity="high"):
    return {"title": "x", "severity": severity, "data": {"finding_id": fid}}


def test_trigger_severity_scope_and_cooldown(env):
    tid = _trigger(env, _template(env))
    now = datetime.utcnow()
    assert run_triggers.match_event(7, "finding.created", _finding_event(10, "low"), now=now) == []
    fired = run_triggers.match_event(7, "finding.created", _finding_event(10), now=now)
    assert len(fired) == 1 and fired[0]["target"] == "app.example.com"
    # Within the cooldown: recorded as skipped, nothing launched.
    assert run_triggers.match_event(7, "finding.created", _finding_event(10),
                                    now=now + timedelta(minutes=5)) == []
    # After the cooldown it fires again.
    assert len(run_triggers.match_event(7, "finding.created", _finding_event(10),
                                        now=now + timedelta(hours=2))) == 1
    with env.factory() as db:
        statuses = [(f.status, f.reason) for f in db.query(AgentRunTriggerFire).order_by(AgentRunTriggerFire.id)]
    assert [s for s, _ in statuses] == ["skipped", "pending", "skipped", "pending"]
    assert "below high" in statuses[0][1] and "cooldown" in statuses[2][1]
    # Disabled triggers and other orgs see nothing.
    assert run_triggers.match_event(8, "finding.created", _finding_event(10), now=now) == []
    assert tid


def test_trigger_refuses_out_of_scope_targets(env):
    _trigger(env, _template(env), event_kind="asset.added", min_severity="")
    event = {"title": "a", "data": {"asset": "legacy.example.com", "asset_id": 4}}
    assert run_triggers.match_event(7, "asset.added", event) == []
    event = {"title": "a", "data": {"asset": "evil.example.org"}}
    assert run_triggers.match_event(7, "asset.added", event) == []
    with env.factory() as db:
        rows = db.query(AgentRunTriggerFire).all()
    assert {r.status for r in rows} == {"refused"} and all("in-scope" in r.reason for r in rows)


def test_trigger_launch_uses_normal_run_api_with_relation(env):
    tid = _trigger(env, _template(env))
    run_triggers.match_event(7, "finding.created", _finding_event(10))
    seen = []

    async def start(request, user, db):
        seen.append((request, SimpleNamespace(id=user.id)))
        return SimpleNamespace(session_id="sess-new", running=True)

    results = asyncio.run(run_triggers.process_pending(start_run=start))
    assert results[0]["status"] == "started" and results[0]["session_id"] == "sess-new"
    request, user = seen[0]
    assert user.id == 1 and request.target == "app.example.com" and request.mode == "agent"
    assert request.question.startswith("Assess app.example.com for access-control flaws")
    assert request.parent_session_id == "sess-a" and request.relation_kind == "spawned_from_finding"
    assert request.relation_finding_id == 10 and request.template_id == tid

    # A refusal from the run API (a gate) is recorded, not retried.
    run_triggers.match_event(7, "finding.created", _finding_event(10), now=datetime.utcnow() + timedelta(hours=3))

    async def refuse(request, user, db):
        raise HTTPException(status_code=422, detail={"code": "objective_ambiguous", "message": "no target"})

    results = asyncio.run(run_triggers.process_pending(start_run=refuse))
    assert results[0]["status"] == "refused" and results[0]["reason"] == "no target"


def test_trigger_respects_max_concurrent(env, monkeypatch):
    from app.services.agent import run_control

    _trigger(env, _template(env), cooldown_seconds=60)
    with env.factory() as db:
        db.add(AgentRunTriggerFire(organization_id=7, trigger_id=1, event_kind="finding.created",
                                   status="started", session_id="sess-busy", event_data={}))
        db.commit()
    monkeypatch.setattr(run_control, "has_running_task", lambda sid: sid == "sess-busy")
    run_triggers.match_event(7, "finding.created", _finding_event(10))

    async def start(request, user, db):
        raise AssertionError("must not start while the slot is busy")

    assert asyncio.run(run_triggers.process_pending(start_run=start)) == []


def test_trigger_routes_admin_and_disabled_by_default(env, monkeypatch):
    template_id = _template(env)
    client = _client(env, monkeypatch)
    resp = client.post("/agent/run-triggers", json={"name": "t", "event_kind": "run.finished",
                                                    "template_id": template_id, "enabled": True})
    assert resp.status_code == 201 and resp.json()["enabled"] is False
    bad = client.post("/agent/run-triggers", json={"name": "t", "event_kind": "nope", "template_id": template_id})
    assert bad.status_code == 422
    tid = resp.json()["id"]
    assert client.patch(f"/agent/run-triggers/{tid}", json={"enabled": True}).json()["enabled"] is True
    assert client.delete(f"/agent/run-templates/{template_id}").status_code == 409
    assert any(a[0] == "agent.run_trigger.update" for a in env.audits)


# -- retarget ---------------------------------------------------------------

def test_retarget_scope_check_and_clone(env, monkeypatch):
    client = _client(env, monkeypatch)
    out_of_scope = client.post("/agent/sessions/sess-a/retarget",
                               json={"host_map": {"app.example.com": "legacy.example.com"}})
    assert out_of_scope.status_code == 422 and "in-scope" in out_of_scope.json()["detail"]
    foreign = client.post("/agent/sessions/sess-a/retarget",
                          json={"host_map": {"app.example.com": "o.example.net"}})
    assert foreign.status_code == 422
    unknown_old = client.post("/agent/sessions/sess-a/retarget",
                              json={"host_map": {"nothere.example.com": "staging.example.com"}})
    assert unknown_old.status_code == 422
    # RoE out-of-scope rule wins even for an in-scope asset.
    with env.factory() as db:
        ProjectSettings.set_config(db, 7, "rules_of_engagement", {
            "enabled": True, "document_hash": "h", "scope_in": ["*.example.com"],
            "scope_out": ["staging.example.com"]})
        db.commit()
    roe = client.post("/agent/sessions/sess-a/retarget",
                      json={"host_map": {"app.example.com": "staging.example.com"}})
    assert roe.status_code == 422 and "excluded" in roe.json()["detail"]
    with env.factory() as db:
        # s3: an explicit scope_out exclusion is honoured even with RoE
        # enforcement off (as for imports and scope requests), so clear it.
        ProjectSettings.set_config(db, 7, "rules_of_engagement", {"enabled": False,
                                                                  "scope_out": []})
        db.commit()
    resp = client.post("/agent/sessions/sess-a/retarget",
                       json={"host_map": {"https://app.example.com": "staging.example.com"}})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    new = body["session_id"]
    assert body["objective"] == "Assess https://staging.example.com"
    from app.services.agent.run_snapshot import load_run_snapshot

    snap = load_run_snapshot(7, new)
    brain = snap["engagement_brain"]
    assert brain["hypotheses"][0]["status"] == "open" and brain["hypotheses"][0]["evidence"] == ""
    assert "staging.example.com/api/orders" in brain["hypotheses"][0]["title"]
    assert brain["proof_receipts"] == []
    assert any("app.example.com.evil.net" in n for n in brain["notes"])  # not a host token match
    assert snap["capability_map"]["urls"] == ["https://staging.example.com/a"]
    with env.factory() as db:
        constraint = db.query(AgentOperatorConstraint).filter_by(session_id=new).one()
        assert "staging.example.com/billing" in constraint.text
        assert db.query(AgentRunGoal).filter_by(session_id=new).one().status == "open"
        rel = db.query(AgentRunRelation).filter_by(child_session_id=new).one()
        assert rel.kind == "retargeted_from" and rel.parent_session_id == "sess-a"
    relations = client.get(f"/agent/sessions/{new}/relations").json()
    assert relations["parents"][0]["other_session_id"] == "sess-a"
    assert client.get("/agent/sessions/sess-a/relations").json()["children"][0]["other_session_id"] == new


# -- outcome card -----------------------------------------------------------

def test_outcome_card(env, monkeypatch):
    client = _client(env, monkeypatch)
    out = client.get("/agent/sessions/sess-a/outcome").json()
    assert out["findings"]["total"] == 2 and out["findings"]["confirmed"] == 1
    assert out["findings"]["by_severity"]["high"] == 1 and out["findings"]["by_status"]["false_positive"] == 1
    assert out["findings"]["by_poe"] == {"4": 1, "1": 1}
    assert out["retests"]["by_verdict"] == {"not_reproduced": 1}
    assert out["usage"]["source"] == "llm_usage" and out["usage"]["cost_usd"] == 1.0
    assert out["cost_per_confirmed_finding_usd"] == 1.0
    assert out["tool_calls"]["total"] == 3 and out["specialists"] == ["idor"]
    assert 1100 <= out["wall_seconds"] <= 1300
    assert out["goals"][0]["status"] == "proven"
    assert client.get("/agent/sessions/sess-o/outcome").status_code == 404


# -- conversations, categories, templates -----------------------------------

def test_conversation_management(env, monkeypatch):
    client = _client(env, monkeypatch)
    cat = client.post("/agent/run-categories", json={"name": "Retests", "color": "#f00"}).json()
    assert client.post("/agent/run-categories", json={"name": "Retests"}).status_code == 409
    resp = client.patch("/agent/conversations/sess-a", json={"title": "Orders IDOR", "pinned": True,
                                                              "category_id": cat["id"]})
    assert resp.status_code == 200 and resp.json()["pinned"] is True
    listed = client.get("/agent/conversations", params={"category_id": cat["id"]}).json()
    assert [c["session_id"] for c in listed] == ["sess-a"] and listed[0]["pinned"] is True
    assert client.get("/agent/conversations", params={"category_id": 0}).json() == []
    assert client.delete(f"/agent/run-categories/{cat['id']}").status_code == 200
    with env.factory() as db:
        assert db.query(AgentConversation).filter_by(session_id="sess-a").one().category_id is None
    with env.factory() as db:
        db.add(AgentConversation(session_id="sess-c", user_id=1, organization_id=7, messages=[]))
        db.commit()
    from app.services.agent import run_control

    monkeypatch.setattr(run_control, "has_running_task", lambda sid: sid == "sess-c")
    out = client.post("/agent/conversations/batch-delete",
                      json={"session_ids": ["sess-a", "sess-c", "sess-o"]}).json()
    assert out["deleted"] == ["sess-a"]
    assert {r["session_id"] for r in out["refused"]} == {"sess-c", "sess-o"}
    action, kw = [a for a in env.audits if a[0] == "agent.conversation.batch_delete"][-1]
    assert kw["detail"]["deleted"] == ["sess-a"]


def test_batch_stop(env, monkeypatch):
    from app.api.routes import agent as agent_routes
    from app.services.agent import run_control

    stopped = []
    monkeypatch.setattr(run_control, "has_running_task", lambda sid: sid == "sess-a")
    monkeypatch.setattr(agent_routes, "_stop_agent_session", lambda sid: stopped.append(sid) or True)
    client = _client(env, monkeypatch)
    out = client.post("/agent/sessions/batch-stop", json={"session_ids": ["sess-a", "sess-o", "nope"]}).json()
    assert out["stopped"] == ["sess-a"] and stopped == ["sess-a"]
    assert {r["session_id"] for r in out["refused"]} == {"sess-o", "nope"}


def test_templates_crud_and_launch_merge(env, monkeypatch):
    client = _client(env, monkeypatch)
    body = {"name": "IDOR sweep", "objective_template": "Find IDOR on {target}",
            "targets": ["app.example.com"], "mode": "agent", "assessment_mode": "deep",
            "assessment_policy": {"oob_callbacks_allowed": True},
            "interception_rules": [{"tool": "execute_nuclei", "action": "deny"}],
            "flags": {"price_limit_usd": 5}}
    resp = client.post("/agent/run-templates", json=body)
    assert resp.status_code == 201, resp.text
    tpl = resp.json()
    assert tpl["assessment_policy"]["oob_callbacks_allowed"] is True
    assert client.post("/agent/run-templates", json={**body}).status_code == 409
    assert client.post("/agent/run-templates", json={"name": "x", "mode": "pilot"}).status_code == 422
    assert client.post("/agent/run-templates", json={"name": "y", "flags": {"evil": 1}}).status_code == 422
    assert client.patch(f"/agent/run-templates/{tpl['id']}", json={"description": "d"}).json()["description"] == "d"
    from app.api.routes.agent import AgentQueryRequest, _launch_gate_and_template

    with env.factory() as db:
        request = AgentQueryRequest(question="Find IDOR", template_id=tpl["id"], mode="agent")
        merged, template = _launch_gate_and_template(db, 7, "sess-new", request)
    assert merged.target == "app.example.com" and merged.assessment_mode == "deep"
    assert merged.price_limit_usd == 5 and merged.assessment_policy.oob_callbacks_allowed is True
    from app.services.agent.run_templates import apply_after_launch
    from app.services.agent.interception_store import list_session_rules

    apply_after_launch(7, "sess-a", template, by="user:1")
    with env.factory() as db:
        assert list_session_rules(db, "sess-a")[0]["tool"] == "execute_nuclei"
    assert client.delete(f"/agent/run-templates/{tpl['id']}").status_code == 200


def test_launch_records_retest_and_follow_up_relations(env):
    from app.services.agent.run_relations import record_launch

    rels = record_launch(7, "sess-r", question="Retest finding #10", load_session_id="sess-o",
                         created_by="user:1")
    kinds = {(r["kind"], r["parent_session_id"]) for r in rels}
    assert ("retest_of", "sess-a") in kinds and ("follow_up_of", "sess-o") in kinds
    assert record_launch(7, "sess-r", question="Retest finding #10", created_by="user:1")[0]["id"] in {
        r["id"] for r in rels}


# -- findings groups --------------------------------------------------------

def test_findings_groups(env):
    from app.services import findings_groups

    with env.factory() as db:
        db.add(AgentConversation(session_id="sess-z", user_id=1, organization_id=8, title="other", messages=[]))
        db.add(Vulnerability(id=20, asset_id=2, title="Other org", severity=Severity.HIGH, detected_by="agent",
                             metadata_={"session_id": "sess-z"}))
        db.commit()
        runs = findings_groups.by_run(db, 7)
        assert [g["session_id"] for g in runs["groups"]] == ["sess-a"]
        assert runs["groups"][0]["title"] == "Assess app" and runs["groups"][0]["total"] == 2
        tree = findings_groups.by_asset(db, 7)
        assert [g["root"] for g in tree["groups"]] == ["example.com"]
        assets = tree["groups"][0]["assets"]
        assert [a["value"] for a in assets] == ["app.example.com", "staging.example.com"]
        assert tree["groups"][0]["by_severity"]["high"] == 1
        open_only = findings_groups.by_run(db, 7, status="open")
        assert open_only["groups"][0]["total"] == 1


def test_notification_emit_feeds_trigger_matcher(monkeypatch):
    """Every platform event reaches the trigger matcher, even with no channels."""
    from app.services import notification_service
    from app.services.agent import run_triggers

    seen = []
    monkeypatch.setattr(run_triggers, "on_event", lambda org, kind, event: seen.append((org, kind, event)))
    notification_service.emit_asset_added(7, asset_id=3, value="api.example.com", asset_type="domain")
    assert seen and seen[0][0] == 7 and seen[0][1] == "asset.added"
    assert seen[0][2]["data"]["asset"] == "api.example.com"
