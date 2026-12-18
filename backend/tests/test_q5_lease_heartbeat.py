"""q5: fixed-length leases are renewed while work runs, and work stops when
the lease is lost (ScopeSentry scheduled sync, run archive schedule, dreamer)."""

import asyncio
import json
import threading
import time
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from app.models.scopesentry_integration import ScopeSentryIntegration
from app.services import lease_keeper
from app.services import scopesentry_scheduler as ss_sched
from app.services.lease_keeper import LeaseKeeper, LeaseLost
from tests.test_scopesentry_sync import FakeServer, _client, _integration, maker  # noqa: F401


# -- LeaseKeeper ---------------------------------------------------------------

def test_keeper_renews_and_extends_the_deadline():
    calls = []
    keeper = LeaseKeeper(lambda: calls.append(1) or True, lease_seconds=0.4, interval=0.05)
    first = keeper.deadline
    with keeper:
        time.sleep(0.6)  # longer than the lease: only renewals keep it
        keeper.check()
    assert len(calls) >= 3 and keeper.deadline > first and keeper.lost is None


def test_keeper_loses_the_lease_when_not_owned_and_calls_back():
    seen = []
    keeper = LeaseKeeper(lambda: False, lease_seconds=5, interval=0.05, on_lost=seen.append)
    with keeper:
        time.sleep(0.3)
    assert seen == ["lease is no longer owned by this worker"]
    with pytest.raises(LeaseLost):
        keeper.check()


def test_keeper_treats_a_stalled_renewal_as_lost():
    release = threading.Event()
    keeper = LeaseKeeper(lambda: release.wait(5) or True, lease_seconds=5, interval=0.05,
                         timeout=0.1)
    keeper.start()
    time.sleep(0.4)
    try:
        assert keeper.lost == "lease renewal timed out"
    finally:
        release.set()
        keeper.stop()


def test_keeper_fails_on_renewal_error_and_on_deadline():
    def boom():
        raise RuntimeError("db down")

    keeper = LeaseKeeper(boom, lease_seconds=5, interval=0.05)
    with keeper:
        time.sleep(0.3)
    assert keeper.lost.startswith("lease renewal failed")
    # Never started: the local deadline alone ends the lease.
    idle = LeaseKeeper(lambda: True, lease_seconds=0.1, interval=0.05)
    time.sleep(0.15)
    with pytest.raises(LeaseLost):
        idle.check()


# -- ScopeSentry scheduled sync ----------------------------------------------------

@pytest.fixture
def ss_env(maker, monkeypatch):  # noqa: F811
    import app.db.database as database
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(database, "SessionLocal", maker)
    audits = []
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    return SimpleNamespace(maker=maker, audits=audits)


def _due(env):
    now = datetime.utcnow()
    with env.maker() as db:
        row = _integration(db)
        ss_sched.apply_interval(row, 60, now=now - timedelta(hours=2))
        db.commit()
        return row.id


# The sqlite test database is one shared connection (StaticPool), so the
# heartbeat thread must not use it while the sync does: these tests give the
# keeper a renew stand-in, and check the real renew() on its own.

def test_scopesentry_renew_only_extends_this_workers_lease(ss_env):
    iid = _due(ss_env)
    assert ss_sched.acquire(iid, worker_id="me") is True
    assert ss_sched.renew(iid, "me") is True and ss_sched.renew(iid, "other") is False
    with ss_env.maker() as db:
        until = db.get(ScopeSentryIntegration, iid).sync_lease_until
        assert until > datetime.utcnow() + timedelta(seconds=ss_sched.LEASE_SECONDS - 60)
    assert ss_sched.abandon(iid, worker_id="other") is False
    assert ss_sched.abandon(iid, worker_id="me") is True


def test_scopesentry_sync_renews_its_lease(ss_env, monkeypatch):
    iid = _due(ss_env)
    monkeypatch.setattr(ss_sched, "HEARTBEAT_SECONDS", 0.05)
    fake = FakeServer()
    renewals = []
    monkeypatch.setattr(ss_sched, "renew", lambda *a, **k: renewals.append(a) or True)

    def slow(url, headers, body):
        time.sleep(0.05)
        return fake(url, headers, body)

    report = ss_sched.run_one(iid, worker_id="me", client_factory=lambda r: _client(slow))
    assert report["ok"] is True and renewals


def test_scopesentry_sync_stops_and_writes_nothing_when_the_lease_is_taken(ss_env, monkeypatch):
    iid = _due(ss_env)
    monkeypatch.setattr(ss_sched, "HEARTBEAT_SECONDS", 0.05)
    fake = FakeServer()
    stolen = threading.Event()
    monkeypatch.setattr(ss_sched, "renew", lambda *a, **k: not stolen.is_set())

    def steal_then_answer(url, headers, body):
        # Another worker takes the lease while this one is mid-sync.
        with ss_env.maker() as db:
            row = db.get(ScopeSentryIntegration, iid)
            row.sync_lease_owner = "other"
            db.commit()
        stolen.set()
        time.sleep(0.25)
        return fake(url, headers, body)

    from app.models.asset import Asset

    with ss_env.maker() as db:
        assets_before = db.query(Asset).count()
    report = ss_sched.run_one(iid, worker_id="me", client_factory=lambda r: _client(steal_then_answer))
    assert report["ok"] is False and "lease" in report["error"]

    with ss_env.maker() as db:
        row = db.get(ScopeSentryIntegration, iid)
        assert row.sync_lease_owner == "other"  # untouched: not released by "me"
        assert row.last_sync_at is None and row.last_sync_stats is None
        assert db.query(Asset).count() == assets_before  # nothing merged
    # Fewer pages were fetched than a full sync makes.
    assert len(fake.calls) <= 1


# -- run archive schedule ------------------------------------------------------------

from tests.test_run_archive_signing import sched as archive_sched  # noqa: E402,F401
from tests.test_run_objects import _client as archive_client  # noqa: E402
from tests import test_run_objects as _run_objects  # noqa: E402

env = _run_objects.env


def test_archive_pass_stops_when_the_lease_is_lost(archive_sched, monkeypatch):  # noqa: F811
    from app.models.agent_conversation import AgentConversation
    from app.models.agent_run_objects import AgentRunArchive, AgentRunArchiveSchedule
    from app.services.agent import run_archive, run_archive_schedule as rs

    client = archive_client(archive_sched, monkeypatch)
    client.put("/agent/archives/schedule", json={"enabled": True, "older_than_days": 30, "trim": True})
    monkeypatch.setattr(rs, "HEARTBEAT_SECONDS", 0.05)
    stolen = threading.Event()
    monkeypatch.setattr(rs, "renew", lambda *a, **k: not stolen.is_set())
    real_batch = run_archive.batch_archive

    def batch_after_steal(*args, **kwargs):
        with archive_sched.factory() as db:
            row = db.get(AgentRunArchiveSchedule, 7)
            row.lease_owner = "other"
            db.commit()
        stolen.set()
        time.sleep(0.25)  # the heartbeat finds the lease taken
        return real_batch(*args, **kwargs)

    monkeypatch.setattr(run_archive, "batch_archive", batch_after_steal)
    summary = rs.run_org(7, worker_id="me")
    assert summary["lease_lost"] is True and summary["archived"] == 0
    with archive_sched.factory() as db:
        row = db.get(AgentRunArchiveSchedule, 7)
        assert row.lease_owner == "other" and row.last_result is None
        assert db.query(AgentRunArchive).count() == 0
        conv = db.query(AgentConversation).filter_by(session_id="sess-a").one()
        assert conv.archived_at is None


def test_archive_renew_only_extends_this_workers_lease(archive_sched, monkeypatch):  # noqa: F811
    from app.services.agent import run_archive_schedule as rs

    client = archive_client(archive_sched, monkeypatch)
    client.put("/agent/archives/schedule", json={"enabled": True, "older_than_days": 30})
    assert rs.acquire(7, worker_id="me") is not None
    assert rs.renew(7, "me") is True and rs.renew(7, "ghost") is False
    assert rs.abandon(7, worker_id="ghost") is False and rs.abandon(7, worker_id="me") is True


def test_archive_pass_renews_and_completes(archive_sched, monkeypatch):  # noqa: F811
    from app.services.agent import run_archive, run_archive_schedule as rs

    client = archive_client(archive_sched, monkeypatch)
    client.put("/agent/archives/schedule", json={"enabled": True, "older_than_days": 30})
    monkeypatch.setattr(rs, "HEARTBEAT_SECONDS", 0.05)
    renewals = []
    monkeypatch.setattr(rs, "renew", lambda *a, **k: renewals.append(a) or True)
    real_batch = run_archive.batch_archive

    def slow_batch(*args, **kwargs):
        time.sleep(0.2)
        return real_batch(*args, **kwargs)

    monkeypatch.setattr(run_archive, "batch_archive", slow_batch)
    summary = rs.run_org(7, worker_id="me")
    assert summary["archived"] == 1 and "lease_lost" not in summary and renewals


# -- dreamer ------------------------------------------------------------------------

from tests.test_engine_memory_tools import factory  # noqa: E402,F401


def test_dreamer_cancels_the_model_call_and_publishes_nothing_when_the_lease_is_lost(factory, monkeypatch):  # noqa: F811
    from app.models import agent_engine_memory as m
    from app.services.agent import dreamer, fact_store, specialist_traces

    specialist_traces.persist_tool_results(7, "s9", "r1", "xss", [SimpleNamespace(
        tool="t", args={}, success=True, summary="reflection of q in the search page",
        error=None, evidence_ids=[])])
    dreamer.set_enabled(7, "s9", True)
    monkeypatch.setattr(dreamer, "HEARTBEAT_SECONDS", 0.05)
    finished = []

    class LLM:
        async def ainvoke(self, messages):
            db = factory()
            row = db.query(m.AgentDreamerState).filter_by(session_id="s9").first()
            row.lease_owner = "other-worker"
            db.commit()
            db.close()
            await asyncio.sleep(2)
            finished.append(1)
            return SimpleNamespace(content=json.dumps({"facts": [{
                "summary": "x", "sources": [{"id": "trace:1", "excerpt": "reflection of q in the"}]}],
                "hints": []}))

    started = time.monotonic()
    result = asyncio.run(dreamer.run_pass(7, "s9", llm=LLM()))
    assert result["status"] == "lost_lease" and not finished
    assert time.monotonic() - started < 1.5
    assert fact_store.list_facts(7, "s9", origin="dreamer") == []
    db = factory()
    row = db.query(m.AgentDreamerState).filter_by(session_id="s9").first()
    assert row.lease_owner == "other-worker" and int(row.total_runs or 0) == 0
    db.close()


def test_dreamer_commit_refuses_an_expired_lease(factory, monkeypatch):  # noqa: F811
    from app.models import agent_engine_memory as m
    from app.services.agent import dreamer, fact_store, specialist_traces

    specialist_traces.persist_tool_results(7, "s8", "r1", "xss", [SimpleNamespace(
        tool="t", args={}, success=True, summary="reflection of q in the search page",
        error=None, evidence_ids=[])])
    dreamer.set_enabled(7, "s8", True)

    class LLM:
        async def ainvoke(self, messages):
            # The lease row says expired (the heartbeat never got to run).
            db = factory()
            row = db.query(m.AgentDreamerState).filter_by(session_id="s8").first()
            row.lease_until = datetime.utcnow() - timedelta(seconds=1)
            db.commit()
            db.close()
            return SimpleNamespace(content=json.dumps({"facts": [{
                "summary": "x", "sources": [{"id": "trace:1", "excerpt": "reflection of q in the"}]}],
                "hints": []}))

    assert asyncio.run(dreamer.run_pass(7, "s8", llm=LLM()))["status"] == "discarded"
    assert fact_store.list_facts(7, "s8", origin="dreamer") == []


def test_cancel_task_threadsafe_cancels_from_another_thread():
    async def main():
        task = asyncio.ensure_future(asyncio.sleep(5))
        cancel = lease_keeper.cancel_task_threadsafe(asyncio.get_running_loop(), task)
        threading.Thread(target=cancel, args=("lost",)).start()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
