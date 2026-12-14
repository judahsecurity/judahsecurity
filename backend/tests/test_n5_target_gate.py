"""Target-gate exemptions + posture (n5, T61)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.user import User, UserRole  # noqa: F401 - FK metadata
from app.models.agent_interception import AgentSessionControl
from app.models.agent_run_ledger import AgentRunLedger
from app.models.agent_target_gate import AgentTargetExemption, AgentTargetExemptionEvent
from app.models.project_settings import MODULE_AGENT, MODULE_RULES_OF_ENGAGEMENT, ProjectSettings
from app.services.agent import scope_requests, target_gate
from app.services.agent.target_gate import ExemptionRefused, validate_host

ORG = 21


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    table = {
        "app.example.com": ["93.184.216.34"],
        "example.co.uk": ["93.184.216.35"],
        "internal.example.com": ["10.1.2.3"],
        "meta.example.com": ["169.254.169.254"],
        "loop.example.com": ["127.0.0.1"],
        "lab.example.com": ["192.168.7.9"],
    }

    def resolve(host):
        if host in table:
            return table[host]
        raise OSError("no such host")

    monkeypatch.setattr(scope_requests, "resolver", resolve)
    target_gate._cache.clear()


# --- validation -------------------------------------------------------------------

@pytest.mark.parametrize("raw,why", [
    ("127.0.0.1", "loopback"), ("::1", "loopback"), ("169.254.169.254", "metadata"),
    ("169.254.10.1", "link-local"), ("fe80::1", "link-local"), ("fd00:ec2::254", "metadata"),
    ("100.100.100.200", "metadata"), ("0.0.0.0", "unspecified"), ("0.1.2.3", "this network"),
    ("224.0.0.1", "multicast"), ("::ffff:127.0.0.1", "loopback"),
    ("metadata.google.internal", "metadata"), ("localhost", "local"), ("svc.localhost", "local"),
    ("meta.example.com", "metadata"), ("loop.example.com", "loopback"),
    ("10.0.0.5", "private"), ("192.168.1.1", "private"), ("172.16.0.1", "private"),
    ("100.64.1.1", "private"), ("fd12:3456::1", "private"), ("internal.example.com", "private"),
    ("*.com", "broader"), ("*.co.uk", "broader"), ("*.github.io", "broader"),
    ("*.com.au", "broader"), ("*.*.example.com", "wildcard"), ("app.*.example.com", "wildcard"),
    ("10.0.0.0/8", "CIDR"), ("https://app.example.com/path", "path"), ("*.10.0.0.1", "address"),
])
def test_never_exempt(raw, why):
    with pytest.raises(ExemptionRefused) as err:
        validate_host(raw)
    assert why.lower() in str(err.value).lower()


def test_private_needs_the_flag_but_metadata_never():
    assert validate_host("10.0.0.5", allow_private=True)["host"] == "10.0.0.5"
    assert validate_host("lab.example.com", allow_private=True)["resolved"] == ["192.168.7.9"]
    for raw in ("169.254.169.254", "127.0.0.1", "meta.example.com", "fd00:ec2::254"):
        with pytest.raises(ExemptionRefused):
            validate_host(raw, allow_private=True)


def test_accepted_entries():
    assert validate_host("https://App.Example.com")["host"] == "app.example.com"
    assert validate_host("*.example.co.uk")["host"] == "*.example.co.uk"
    assert validate_host("*.example.com")["wildcard"] is True
    assert validate_host("93.184.216.34")["host"] == "93.184.216.34"
    unresolved = validate_host("new.example.org")
    assert unresolved["resolved"] == [] and unresolved["notes"]


def test_matches_and_registrable():
    assert target_gate.matches("a.example.com", {"*.example.com"})
    assert not target_gate.matches("example.com", {"*.example.com"})
    assert not target_gate.matches("evilexample.com", {"*.example.com"})
    assert target_gate.registrable_suffix("co.uk") and not target_gate.registrable_suffix("example.co.uk")


# --- API ----------------------------------------------------------------------

@pytest.fixture
def world(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    for model in (AgentTargetExemption, AgentTargetExemptionEvent, ProjectSettings,
                  AgentRunLedger, AgentSessionControl):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(target_gate, "_session", factory)
    audits = []
    from app.services import platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    return SimpleNamespace(factory=factory, audits=audits)


def _client(world, role=UserRole.ADMIN, org=ORG):
    from app.api.deps import get_current_active_user, get_current_user
    from app.api.routes import agent_target_gate
    from app.db.database import get_db

    app = FastAPI()
    app.include_router(agent_target_gate.router)

    def test_db():
        with world.factory() as db:
            yield db

    user = SimpleNamespace(id=3, organization_id=org, role=role, is_superuser=False,
                           email="admin@example.com", username="admin")
    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_current_active_user] = lambda: user
    return TestClient(app)


def test_add_list_remove_with_history_and_audit(world):
    client = _client(world)
    assert client.post("/agent/target-gate/exemptions",
                       json={"host": "app.example.com"}).status_code == 422  # no reason
    added = client.post("/agent/target-gate/exemptions",
                        json={"host": "app.example.com", "reason": "status page the run needs"})
    assert added.status_code == 201, added.text
    row = added.json()
    assert row["host"] == "app.example.com" and row["created_by"] == "admin@example.com"
    assert client.post("/agent/target-gate/exemptions",
                       json={"host": "app.example.com", "reason": "again"}).status_code == 422
    refused = client.post("/agent/target-gate/exemptions",
                          json={"host": "169.254.169.254", "reason": "nope nope"})
    assert refused.status_code == 422 and "metadata" in refused.json()["detail"]
    assert client.post("/agent/target-gate/exemptions",
                       json={"host": "10.0.0.5", "reason": "lab box", "allow_private": True}
                       ).status_code == 201
    listed = client.get("/agent/target-gate/exemptions").json()
    assert {e["host"] for e in listed["exemptions"]} == {"app.example.com", "10.0.0.5"}
    assert client.delete(f"/agent/target-gate/exemptions/{row['id']}").status_code == 422
    removed = client.delete(f"/agent/target-gate/exemptions/{row['id']}?reason=no%20longer%20needed")
    assert removed.status_code == 200 and removed.json()["active"] is False
    assert client.delete(f"/agent/target-gate/exemptions/{row['id']}?reason=again").status_code == 409
    history = client.get("/agent/target-gate/exemptions/history").json()["changes"]
    assert [(c["action"], c["host"]) for c in history] == [
        ("remove", "app.example.com"), ("add", "10.0.0.5"), ("add", "app.example.com")]
    assert history[0]["reason"] == "no longer needed" and history[0]["actor"] == "admin@example.com"
    all_rows = client.get("/agent/target-gate/exemptions?include_removed=true").json()["exemptions"]
    assert len(all_rows) == 2 and sum(1 for r in all_rows if not r["active"]) == 1
    actions = [a for a, _ in world.audits]
    assert actions.count("agent.target_gate.exemption_add") == 2
    assert "agent.target_gate.exemption_remove" in actions
    assert "agent.target_gate.exemption_refused" in actions
    # Another org sees nothing and cannot remove it.
    other = _client(world, org=99)
    assert other.get("/agent/target-gate/exemptions").json()["exemptions"] == []
    assert other.delete(f"/agent/target-gate/exemptions/{row['id']}?reason=xyz").status_code == 404


def test_roles(world):
    viewer = _client(world, role=UserRole.VIEWER)
    assert viewer.get("/agent/target-gate/exemptions").status_code == 200
    assert viewer.get("/agent/target-gate/posture").status_code == 200
    assert viewer.post("/agent/target-gate/exemptions",
                       json={"host": "app.example.com", "reason": "x y z"}).status_code == 403
    analyst = _client(world, role=UserRole.ANALYST)
    assert analyst.get("/agent/target-gate/exemptions/history").status_code == 403


def test_roe_exclusion_refuses_an_exemption(world):
    with world.factory() as db:
        db.add(ProjectSettings(organization_id=ORG, module=MODULE_RULES_OF_ENGAGEMENT,
                               config={"enabled": False, "scope_out": ["*.example.com"]}))
        db.commit()
    refused = _client(world).post("/agent/target-gate/exemptions",
                                  json={"host": "app.example.com", "reason": "status page"})
    assert refused.status_code == 422 and "Rules of Engagement" in refused.json()["detail"]


def test_exemptions_join_the_scope_gate(world):
    from app.services.agent.assessment_scope import assert_url_in_scope, register_scope
    from app.services.agent.tools import ASMToolsManager, current_organization_id

    with world.factory() as db:
        target_gate.add_exemption(db, ORG, "*.example.co.uk", reason="cdn", actor="a",
                                  resolve=False)
    manager = ASMToolsManager.__new__(ASMToolsManager)
    manager._engagement_brain = None
    token = current_organization_id.set(ORG)
    try:
        register_scope(manager, "https://target.example.net")
        assert assert_url_in_scope(manager, "https://static.example.co.uk/a.js") == "static.example.co.uk"
        current_organization_id.set(99)
        with pytest.raises(ValueError):
            assert_url_in_scope(manager, "https://static.example.co.uk/a.js")
    finally:
        current_organization_id.reset(token)


def test_hot_path_never_blocks_the_event_loop(world):
    with world.factory() as db:
        target_gate.add_exemption(db, ORG, "app.example.com", reason="status", actor="a")
    target_gate._cache.clear()

    async def on_loop():
        first = target_gate.exempt_hosts(ORG)  # stale: background refresh, old value
        for _ in range(50):
            await asyncio.sleep(0.02)
            if target_gate.exempt_hosts(ORG):
                break
        return first, target_gate.exempt_hosts(ORG)

    first, later = asyncio.run(on_loop())
    assert first == frozenset() and later == {"app.example.com"}
    assert target_gate.exempt_hosts(ORG) == {"app.example.com"}  # off-loop: direct read


def test_posture_counts(world):
    now = datetime.utcnow()
    with world.factory() as db:
        for i, (mode, status, deadline) in enumerate([
                ("agent", "running", None), ("assist", "running", now + timedelta(hours=1)),
                ("agent", "running", now - timedelta(hours=1)),  # stale
                ("agent", "completed", None)]):
            db.add(AgentRunLedger(id=f"run{i}", session_id=f"s{i}", organization_id=ORG, user_id=1,
                                  mode=mode, status=status, deadline_at=deadline,
                                  ended_at=None if status == "running" else now))
        db.add(AgentRunLedger(id="other", session_id="x", organization_id=7, user_id=1,
                              mode="agent", status="running"))
        db.add(AgentSessionControl(session_id="s1", organization_id=ORG, turbo=True, rules=[],
                                   history=[]))
        db.add(ProjectSettings(organization_id=ORG, module=MODULE_AGENT,
                               config={"agent_autonomous_auto_approve": True}))
        db.commit()
    body = _client(world).get("/agent/target-gate/posture").json()
    assert body["unfinished_runs"] == 2 and body["stale_running_rows"] == 1
    assert body["turbo_unfinished_runs"] == 1
    # RoE off: every unfinished run is outside it; autonomous auto-approve ungates "agent" runs.
    assert body["roe_opt_out_unfinished_runs"] == 2
    assert body["ungated_unfinished_runs"] == 1
    assert body["ungated_reasons"]["autonomous_auto_approve"] == 1
    with world.factory() as db:
        db.add(ProjectSettings(organization_id=ORG, module=MODULE_RULES_OF_ENGAGEMENT,
                               config={"enabled": True, "requires_agent_confirmation": True}))
        row = db.query(ProjectSettings).filter(ProjectSettings.module == MODULE_AGENT).first()
        row.config = {"tool_confirmation_enabled": False}
        db.commit()
    body = _client(world).get("/agent/target-gate/posture").json()
    assert body["roe_opt_out_unfinished_runs"] == 0
    assert body["ungated_unfinished_runs"] == 2
    assert body["ungated_reasons"]["approvals_off"] == 2
