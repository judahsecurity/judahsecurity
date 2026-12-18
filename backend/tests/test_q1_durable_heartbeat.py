"""q1: a durable turn stops when its lease cannot be renewed.

Before q1 ``_heartbeat`` returned on a failed renewal or a lost lease and the
orchestrator turn kept running, so recover_expired on another worker could
requeue the item while the first turn still acted on the target. The renewal
was also a blocking DB call on the event loop with no timeout.
"""

import asyncio
import threading
from datetime import datetime
from types import SimpleNamespace

import pytest

from app.models.agent_autonomy_work import AgentAutonomyWork
from app.services.agent import durable_hunt

from tests.test_durable_hunt import _work, sessions  # noqa: F401 - fixture


@pytest.fixture
def short_lease(monkeypatch):
    monkeypatch.setattr(durable_hunt, "_LEASE_SECONDS", 0.8)
    monkeypatch.setattr(durable_hunt, "_HEARTBEAT_SECONDS", 0.1, raising=False)


def _patch_turn(monkeypatch, record):
    from app.services.agent import orchestrator

    class SlowOrchestrator:
        async def invoke(self, **kwargs):
            record["started"] = datetime.utcnow()
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                record["cancelled_at"] = datetime.utcnow()
                raise
            return SimpleNamespace(error=None, awaiting_question=False, awaiting_approval=False,
                                   task_complete=True, cost_usd=0.1, answer="done")

    async def get_orchestrator():
        return SlowOrchestrator()

    monkeypatch.setattr(orchestrator, "get_agent_orchestrator", get_orchestrator)
    monkeypatch.setattr(durable_hunt, "_authorized", lambda db, row: (True, ""))


def _claim(sessions):  # noqa: F811
    with sessions() as db:
        db.add(_work())
        db.commit()
        assert durable_hunt.claim_next(db, owner="worker-1") == "work-1"
        return db.get(AgentAutonomyWork, "work-1").lease_until


@pytest.mark.asyncio
async def test_hanging_renewal_cancels_turn_before_lease_lapses(sessions, short_lease,  # noqa: F811
                                                                monkeypatch):
    record = {}
    _patch_turn(monkeypatch, record)
    lease_until = _claim(sessions)
    release = threading.Event()

    def hang(*args, **kwargs):
        release.wait(10)
        return True

    monkeypatch.setattr(durable_hunt, "_update_owned", hang)
    try:
        result = await asyncio.wait_for(durable_hunt.process_claimed("work-1", "worker-1"), 5)
    finally:
        release.set()
    assert result["status"] == "lost_lease"
    assert "timed out" in result["stop_reason"]
    assert record["cancelled_at"] < lease_until
    # At the moment the turn stopped, another worker could not yet reclaim it.
    with sessions() as db:
        row = db.get(AgentAutonomyWork, "work-1")
        assert row.status == "running"


@pytest.mark.asyncio
async def test_lost_ownership_cancels_turn(sessions, short_lease, monkeypatch):  # noqa: F811
    record = {}
    _patch_turn(monkeypatch, record)
    _claim(sessions)

    async def steal():
        while "started" not in record:
            await asyncio.sleep(0.01)
        with sessions() as db:
            row = db.get(AgentAutonomyWork, "work-1")
            row.lease_owner = "worker-2"
            db.commit()

    stealer = asyncio.create_task(steal())
    result = await asyncio.wait_for(durable_hunt.process_claimed("work-1", "worker-1"), 5)
    await stealer
    assert result["status"] == "lost_lease"
    assert "no longer owned" in result["stop_reason"]
    assert "cancelled_at" in record
    with sessions() as db:
        assert db.get(AgentAutonomyWork, "work-1").lease_owner == "worker-2"


@pytest.mark.asyncio
async def test_failed_renewal_cancels_turn(sessions, short_lease, monkeypatch):  # noqa: F811
    record = {}
    _patch_turn(monkeypatch, record)
    _claim(sessions)

    def boom(*args, **kwargs):
        raise RuntimeError("database gone")

    monkeypatch.setattr(durable_hunt, "_update_owned", boom)
    result = await asyncio.wait_for(durable_hunt.process_claimed("work-1", "worker-1"), 5)
    assert result["status"] == "lost_lease"
    assert "cancelled_at" in record


@pytest.mark.asyncio
async def test_renewed_turn_is_never_recovered_while_running(sessions, short_lease,  # noqa: F811
                                                             monkeypatch):
    from app.services.agent import orchestrator

    recovered = []

    class Orchestrator:
        async def invoke(self, **kwargs):
            # Run well past the original lease while another worker sweeps.
            for _ in range(15):
                await asyncio.sleep(0.1)
                with sessions() as db:
                    recovered.append(durable_hunt.recover_expired(db))
            return SimpleNamespace(error=None, awaiting_question=False, awaiting_approval=False,
                                   task_complete=False, cost_usd=0.1, answer="done")

    async def get_orchestrator():
        return Orchestrator()

    monkeypatch.setattr(orchestrator, "get_agent_orchestrator", get_orchestrator)
    monkeypatch.setattr(durable_hunt, "_authorized", lambda db, row: (True, ""))
    from app.services.agent import action_ledger

    monkeypatch.setattr(action_ledger, "latest_run", lambda db, **kwargs: None)
    _claim(sessions)
    result = await asyncio.wait_for(durable_hunt.process_claimed("work-1", "worker-1"), 10)
    assert recovered and not any(recovered)
    assert result["status"] == "blocked"  # finished by its owner (no snapshot in this test)


@pytest.mark.asyncio
async def test_heartbeat_deadline_is_measured_from_renewal_send_time(monkeypatch):
    monkeypatch.setattr(durable_hunt, "_LEASE_SECONDS", 1.0)
    monkeypatch.setattr(durable_hunt, "_HEARTBEAT_SECONDS", 0.2, raising=False)
    sent = []

    def slow_ok(*args, **kwargs):
        import time

        sent.append(time.monotonic())
        time.sleep(0.15)  # acknowledged late; the lease still counts from the send
        return True

    monkeypatch.setattr(durable_hunt, "_update_owned", slow_ok)
    reasons = []
    stop = asyncio.Event()
    import time

    task = asyncio.create_task(durable_hunt._heartbeat(
        "w", "o", stop, reasons.append, deadline=durable_hunt._lease_deadline(time.monotonic())))
    await asyncio.sleep(1.2)
    stop.set()
    await task
    assert len(sent) >= 2 and reasons == []
