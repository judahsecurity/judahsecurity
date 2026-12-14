"""G3: ScopeSentry scheduled sync (per-connection interval, lease, audit, off by default)."""

import asyncio
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from app.core.config import settings

from app.models.scopesentry_integration import ScopeSentryIntegration
from app.services import scopesentry_scheduler as sched
from tests.test_scopesentry_sync import FakeServer, _client, _integration, maker  # noqa: F401


@pytest.fixture
def env(maker, monkeypatch):  # noqa: F811
    import app.db.database as database
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(database, "SessionLocal", maker)
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    return SimpleNamespace(maker=maker, audits=audits)


def test_flag_and_interval_off_by_default(env):
    assert settings.SCOPESENTRY_SCHEDULED_SYNC is False and sched.worker_enabled() is False
    with env.maker() as db:
        row = _integration(db)
        assert row.sync_interval_minutes is None and row.next_sync_at is None
    assert sched.due_ids() == []
    for bad in (5, 20000, "x"):
        with pytest.raises(ValueError):
            sched.normalize_interval(bad)
    assert sched.normalize_interval(0) is None and sched.normalize_interval(60) == 60


def test_due_connection_syncs_once_under_lease(env):
    now = datetime.utcnow()
    with env.maker() as db:
        row = _integration(db)
        sched.apply_interval(row, 60, now=now - timedelta(hours=2))
        db.commit()
        iid = row.id
        assert row.next_sync_at < now
    assert sched.due_ids(now) == [iid]
    # Another worker holds the lease: nothing happens here.
    assert sched.acquire(iid, now, worker_id="other") is True
    assert sched.run_one(iid, now=now, worker_id="me", client_factory=lambda r: _client(FakeServer())) is None
    assert sched.release(iid, now=now, worker_id="me") is False  # not ours
    assert sched.release(iid, now=now, worker_id="other") is True
    # Released, but next_sync_at moved an interval out: not due now.
    assert sched.due_ids(now) == []
    later = now + timedelta(minutes=61)
    fake = FakeServer()
    report = sched.run_one(iid, now=later, worker_id="me", client_factory=lambda r: _client(fake))
    assert report["ok"] and report["imported"] > 0
    with env.maker() as db:
        row = db.get(ScopeSentryIntegration, iid)
        assert row.sync_lease_owner is None and row.last_sync_ok is True
        assert abs((row.next_sync_at - (later + timedelta(minutes=60))).total_seconds()) < 1
    action, kw = env.audits[-1]
    assert action == "integration.scopesentry.scheduled_sync" and kw["outcome"] == "success"
    assert kw["actor"] == "system:scopesentry-scheduler" and kw["organization_id"] == 1


def test_inactive_or_unscheduled_connections_never_run(env):
    now = datetime.utcnow()
    with env.maker() as db:
        row = _integration(db)
        sched.apply_interval(row, 60, now=now - timedelta(hours=2))
        row.is_active = False
        db.commit()
        iid = row.id
    assert sched.due_ids(now) == [] and sched.acquire(iid, now) is False
    with env.maker() as db:
        row = db.get(ScopeSentryIntegration, iid)
        row.is_active = True
        sched.apply_interval(row, 0)
        db.commit()
        assert row.next_sync_at is None
    assert sched.due_ids(now) == []


def test_failed_sync_is_audited_and_rescheduled(env):
    now = datetime.utcnow()
    with env.maker() as db:
        row = _integration(db)
        sched.apply_interval(row, 30, now=now - timedelta(hours=1))
        db.commit()
        iid = row.id
    report = sched.run_one(iid, now=now, client_factory=lambda r: _client(FakeServer(status=401)))
    assert report["ok"] is False
    assert env.audits[-1][1]["outcome"] == "failure"
    with env.maker() as db:
        row = db.get(ScopeSentryIntegration, iid)
        assert row.sync_lease_until is None and row.next_sync_at > now


def test_process_due_runs_off_the_event_loop(env, monkeypatch):
    seen = []
    monkeypatch.setattr(sched, "due_ids", lambda now=None: [1, 2])
    monkeypatch.setattr(sched, "run_one", lambda iid, **kw: seen.append(iid) or ({"ok": True} if iid == 1 else None))
    assert asyncio.run(sched.process_due()) == [{"integration_id": 1, "ok": True}]
    assert seen == [1, 2]


def test_route_sets_interval(env, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.deps import require_analyst, require_viewer
    from app.api.routes import scopesentry
    from app.db.database import get_db
    from app.services import scopesentry_service as svc

    monkeypatch.setattr(scopesentry, "_check_url", lambda url: url.rstrip("/"))
    monkeypatch.setattr(scopesentry, "audit", lambda *a, **k: None)
    monkeypatch.setattr(svc, "test_connection", lambda *a, **k: {"ok": True, "message": "ok"})
    user = SimpleNamespace(id=1, organization_id=1, is_superuser=False, email="a@x")
    app = FastAPI()
    app.include_router(scopesentry.router)

    def db():
        session = env.maker()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = db
    app.dependency_overrides[require_analyst] = lambda: user
    app.dependency_overrides[require_viewer] = lambda: user
    client = TestClient(app)
    created = client.post("/integrations/scopesentry", json={
        "name": "Main", "base_url": "https://ss.example.com", "targets": ["65f0a1"]}).json()
    assert created["sync_interval_minutes"] is None and created["scheduled_sync_available"] is False
    iid = created["id"]
    assert client.put(f"/integrations/scopesentry/{iid}", json={"sync_interval_minutes": 5}).status_code == 422
    updated = client.put(f"/integrations/scopesentry/{iid}", json={"sync_interval_minutes": 120}).json()
    assert updated["sync_interval_minutes"] == 120 and updated["next_sync_at"]
    off = client.put(f"/integrations/scopesentry/{iid}", json={"sync_interval_minutes": 0}).json()
    assert off["sync_interval_minutes"] is None and off["next_sync_at"] is None
