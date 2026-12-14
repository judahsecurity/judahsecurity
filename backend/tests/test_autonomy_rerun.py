"""E65: an operator reruns blocked scheduled-assessment work."""

from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.agent_autonomy_work import AgentAutonomyWork
from app.services.agent import durable_hunt
from app.services.agent.durable_hunt import RerunRefused, rerun_blocked

TARGET = "https://app.example.test"


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    AgentAutonomyWork.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    schedules = {9: SimpleNamespace(id=9, organization_id=7, config={
        "price_limit_usd": 6.0, "max_total_seconds": 1800, "autonomous_followup": True})}
    state = {"authorized": (True, "")}
    monkeypatch.setattr(durable_hunt, "_authorized", lambda db, row: state["authorized"])

    class DB:
        """Session proxy: ScanSchedule lookups come from the fake table."""

        def __init__(self):
            self._s = factory()

        def get(self, model, key):
            if model is durable_hunt.ScanSchedule:
                return schedules.get(key)
            return self._s.get(model, key)

        def __getattr__(self, name):
            return getattr(self._s, name)

    return SimpleNamespace(factory=factory, db=DB, schedules=schedules, state=state)


def _work(db, **overrides):
    values = {
        "id": "work-1", "schedule_id": 9, "organization_id": 7, "user_id": 11,
        "target": TARGET, "session_id": "sched-7-work-1", "status": "blocked",
        "prompt": "Continue", "revisions": ["r1"], "turns": 3, "max_turns": 3,
        "price_limit_usd": 5.0, "spent_usd": 4.5, "max_total_seconds": 3600,
        "limits": {}, "lease_owner": "", "stop_reason": "Assessment budget exhausted",
        "answer": "partial", "notification_sent": True,
        "created_at": datetime.utcnow() - timedelta(hours=2),
        "finished_at": datetime.utcnow(),
    }
    values.update(overrides)
    row = AgentAutonomyWork(**values)
    db.add(row)
    db.commit()
    return row


def test_rerun_requeues_with_a_fresh_allowance(env):
    db = env.db()
    row = _work(db)
    out = rerun_blocked(db, row, extra_turns=2)
    assert out["status"] == "queued" and out["previous"]["stop_reason"] == "Assessment budget exhausted"
    assert row.status == "queued" and row.max_turns == 5
    assert row.price_limit_usd == pytest.approx(10.5)  # spent 4.5 + schedule allowance 6.0
    assert row.max_total_seconds >= 2 * 3600 + 1800 - 5
    assert row.stop_reason == "" and row.finished_at is None and row.notification_sent is False
    assert row.prompt == "Continue" and row.revisions == ["r1"] and row.turns == 3
    # the worker can claim it now, and the turn has budget left
    assert durable_hunt.claim_next(db, owner="w") == "work-1"


def test_extra_turns_are_capped(env):
    db = env.db()
    row = _work(db)
    rerun_blocked(db, row, extra_turns=99)
    assert row.max_turns == 3 + durable_hunt.RERUN_MAX_EXTRA_TURNS


def test_only_blocked_work_can_be_rerun(env):
    db = env.db()
    row = _work(db, status="completed")
    with pytest.raises(RerunRefused, match="only blocked"):
        rerun_blocked(db, row)


def test_reconciliation_blocks_need_acknowledgement(env):
    db = env.db()
    row = _work(db, stop_reason="Execution lease expired with an in-flight action; manual reconciliation required")
    with pytest.raises(RerunRefused, match="acknowledge_reconciliation"):
        rerun_blocked(db, row)
    assert row.status == "blocked"
    assert rerun_blocked(db, row, acknowledge_reconciliation=True)["status"] == "queued"


def test_refused_while_same_target_is_active_or_unauthorized(env):
    db = env.db()
    _work(db, id="work-2", session_id="s2", status="queued")
    row = _work(db)
    with pytest.raises(RerunRefused, match="already queued or running"):
        rerun_blocked(db, row)
    db.query(AgentAutonomyWork).filter_by(id="work-2").update({"status": "completed"})
    db.commit()
    env.state["authorized"] = (False, "Schedule was disabled or removed")
    with pytest.raises(RerunRefused, match="disabled"):
        rerun_blocked(db, row)


# ------------------------------------------------------------------ routes


@pytest.fixture
def client(env, monkeypatch):
    from app.api.deps import get_db, require_analyst
    from app.api.routes import scan_schedules
    import app.services.platform_audit as platform_audit

    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    app = FastAPI()
    app.include_router(scan_schedules.router)
    user = SimpleNamespace(id=1, organization_id=7, is_superuser=False)
    session = env.db()
    app.dependency_overrides[get_db] = lambda: session
    app.dependency_overrides[require_analyst] = lambda: user
    return SimpleNamespace(http=TestClient(app), db=session, user=user, audits=audits)


def test_route_rerun_and_audit(client):
    _work(client.db)
    resp = client.http.post("/scan-schedules/9/autonomy-work/work-1/rerun", json={"extra_turns": 1})
    assert resp.status_code == 200 and resp.json()["status"] == "queued"
    assert client.audits[-1][0] == "agent.autonomy.rerun"
    again = client.http.post("/scan-schedules/9/autonomy-work/work-1/rerun")
    assert again.status_code == 409
    assert client.audits[-1][0] == "agent.autonomy.rerun_refused"


def test_route_is_tenant_scoped(client):
    _work(client.db)
    client.user.organization_id = 8
    assert client.http.post("/scan-schedules/9/autonomy-work/work-1/rerun").status_code == 403
    client.user.organization_id = 7
    assert client.http.post("/scan-schedules/9/autonomy-work/nope/rerun").status_code == 404
    assert client.http.post("/scan-schedules/10/autonomy-work/work-1/rerun").status_code == 404


def test_route_rerun_all_blocked(client):
    _work(client.db)
    _work(client.db, id="work-2", session_id="s2", target="https://b.example.test",
          stop_reason="This turn has no durable database snapshot; reconcile before resuming")
    _work(client.db, id="work-3", session_id="s3", target="https://c.example.test", status="completed")
    body = client.http.post("/scan-schedules/9/autonomy-work/rerun-blocked").json()
    assert [r["id"] for r in body["rerun"]] == ["work-1"]
    assert [s["id"] for s in body["skipped"]] == ["work-2"]
    body = client.http.post("/scan-schedules/9/autonomy-work/rerun-blocked",
                            json={"acknowledge_reconciliation": True}).json()
    assert [r["id"] for r in body["rerun"]] == ["work-2"]
    assert client.audits[-1][0] == "agent.autonomy.rerun_blocked"
