"""Pending confirmations shared between backend workers (confirmation_shared.py)."""

import asyncio
import fnmatch

import pytest

from app.services.agent import confirmation_service as cs
from app.services.agent.confirmation_shared import SharedConfirmations, set_shared


class FakeRedis:
    """The few Redis calls the mirror makes, with the decide script emulated."""

    def __init__(self):
        self.hashes, self.zsets = {}, {}
        self.fail = False

    def _check(self):
        if self.fail:
            raise ConnectionError("redis down")

    def pipeline(self):
        outer = self

        class Pipe:
            def __init__(self):
                self.ops = []

            def __getattr__(self, name):
                return lambda *a, **k: self.ops.append((name, a, k))

            def execute(self):
                return [getattr(outer, n)(*a, **k) for n, a, k in self.ops]

        return Pipe()

    def hset(self, key, *args, mapping=None):
        self._check()
        h = self.hashes.setdefault(key, {})
        if mapping:
            h.update({k: str(v) for k, v in mapping.items()})
        for i in range(0, len(args), 2):
            h[args[i]] = str(args[i + 1])

    def hgetall(self, key):
        self._check()
        return dict(self.hashes.get(key, {}))

    def expire(self, key, ttl):
        return True

    def zadd(self, key, mapping):
        self.zsets.setdefault(key, {}).update(mapping)

    def zremrangebyscore(self, key, lo, hi):
        z = self.zsets.get(key, {})
        for member in [m for m, s in z.items() if s <= hi]:
            z.pop(member)

    def zrangebyscore(self, key, lo, hi):
        return [m for m, s in self.zsets.get(key, {}).items() if s >= lo]

    def scan_iter(self, match="*", count=0):
        return [k for k in list(self.hashes) + list(self.zsets) if fnmatch.fnmatch(k, match)]

    def register_script(self, _lua):
        def run(keys, args):
            self._check()
            h = self.hashes.get(keys[0], {})
            if h.get("status") != "pending":
                return 0
            h.update(status=args[0], decided_by=args[1], decided_at=args[2], reason=args[3])
            return 1

        return run


@pytest.fixture
def two_workers():
    client = FakeRedis()
    set_shared(SharedConfirmations("redis://fake", client=client))
    yield cs.ConfirmationStore(), cs.ConfirmationStore(), client
    set_shared(None)


def test_decision_on_another_worker_reaches_the_waiting_run(two_workers):
    runner, api, _ = two_workers
    pc = runner.create("execute_sqlmap", {"url": "https://a.test"}, 7, "s1", timeout_seconds=30)

    # The API worker lists and reads it although it never created it.
    assert [p.token for p in api.list_pending(organization_id=7)] == [pc.token]
    assert [p.token for p in api.list_pending()] == [pc.token]
    assert api.get(pc.token).tool_name == "execute_sqlmap"
    assert api.list_pending(organization_id=8) == []

    async def scenario():
        waiter = asyncio.create_task(runner.wait_for(pc.token, timeout=10))
        await asyncio.sleep(0.05)
        decided = await asyncio.to_thread(api.decide, pc.token, True, "alice", "looks fine")
        assert decided is not None and decided.status == "approved"
        return await waiter

    assert asyncio.run(scenario()) is True
    assert runner.get(pc.token).decided_by == "alice"
    assert api.list_pending(organization_id=7) == []


def test_only_one_decision_wins(two_workers):
    runner, api, _ = two_workers
    pc = runner.create("execute_sqlmap", {}, 7, "s1", timeout_seconds=30)
    assert api.decide(pc.token, False, "bob", "no") is not None
    # The holder's own route now loses: the shared record is already decided.
    assert runner.decide(pc.token, True, "alice", "yes") is None
    assert runner.get(pc.token).status == "denied"
    assert api.decide(pc.token, True, "carol", "late") is None


def test_redis_outage_keeps_single_worker_behaviour(two_workers):
    runner, api, client = two_workers
    client.fail = True
    pc = runner.create("execute_sqlmap", {}, 7, "s1", timeout_seconds=30)
    assert api.get(pc.token) is None
    decided = runner.decide(pc.token, True, "alice", "ok")
    assert decided is not None and decided.status == "approved"


def test_memory_only_without_redis(monkeypatch):
    from app.core.config import settings
    from app.services.agent import confirmation_shared

    set_shared(None)
    monkeypatch.setattr(settings, "AGENT_CONFIRMATION_REDIS_URL", None, raising=False)
    monkeypatch.setattr(settings, "AGENT_LLM_STATE_REDIS_URL", None, raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    shared = confirmation_shared.get_shared()
    assert shared._redis() is None
    store = cs.ConfirmationStore()
    pc = store.create("t", {}, 1, "s", timeout_seconds=5)
    assert store.decide(pc.token, True, "a", "").status == "approved"
    set_shared(None)
