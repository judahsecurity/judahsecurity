"""G1: cross-process coordination of control-plane state.

Two "processes" are two Coordinator instances (``proc-A`` owns the run, the
browser and the approval waiter; ``proc-B`` is another API replica) over one
fake Redis, each with its own listener and heartbeat threads. Module state
(run_control, specialist_control, sandbox_jobs, shared_browser) stands for
process A's memory; ``coordination.as_process(B)`` makes the calls in a block
route the way they would in process B, so every operator action below crosses
the fake Redis pub/sub to reach A.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections import defaultdict
from types import SimpleNamespace

import pytest
import pytest_asyncio

from app.core.config import settings
from app.models.user import UserRole
from app.services import coordination
from app.services.agent import (
    confirmation_service,
    kill_switch,
    run_control,
    sandbox_jobs,
    specialist_control,
)
from app.services.agent import shared_browser as sb
from app.services.coordination import Coordinator, MemoryBackend, RedisBackend


# ---------------------------------------------------------------- fake Redis


class FakePubSub:
    def __init__(self, server: "FakeRedis"):
        self.server = server
        self.queue: list = []
        self.cond = threading.Condition()
        self.channels: list = []

    def subscribe(self, *channels):
        with self.server.lock:
            for channel in channels:
                self.server.subs[channel].append(self)
                self.channels.append(channel)

    def _push(self, channel, data):
        with self.cond:
            self.queue.append({"type": "message", "channel": channel, "data": data})
            self.cond.notify()

    def get_message(self, timeout=0.0):
        with self.cond:
            if not self.queue:
                self.cond.wait(timeout)
            return self.queue.pop(0) if self.queue else None

    def close(self):
        with self.server.lock:
            for channel in self.channels:
                if self in self.server.subs[channel]:
                    self.server.subs[channel].remove(self)


class FakeRedis:
    """Only the commands RedisBackend uses (SET PX/NX, GET, DEL, HSET, HGETALL,
    HDEL, PEXPIRE, PUBLISH, SUBSCRIBE), with expiry."""

    def __init__(self):
        self.lock = threading.RLock()
        self.kv: dict = {}
        self.hashes: dict = {}
        self.expiry: dict = {}
        self.subs = defaultdict(list)
        self.published: list = []
        self.drop_channels: set = set()

    def _check(self, key):
        deadline = self.expiry.get(key)
        if deadline is not None and deadline <= time.monotonic():
            self.kv.pop(key, None)
            self.hashes.pop(key, None)
            self.expiry.pop(key, None)

    def set(self, key, value, px=None, nx=False):
        with self.lock:
            self._check(key)
            if nx and key in self.kv:
                return None
            self.kv[key] = value
            if px:
                self.expiry[key] = time.monotonic() + px / 1000.0
            else:
                self.expiry.pop(key, None)
            return True

    def get(self, key):
        with self.lock:
            self._check(key)
            return self.kv.get(key)

    def delete(self, *keys):
        with self.lock:
            for key in keys:
                self.kv.pop(key, None)
                self.hashes.pop(key, None)
                self.expiry.pop(key, None)

    def hset(self, name, key, value):
        with self.lock:
            self._check(name)
            self.hashes.setdefault(name, {})[key] = value

    def hgetall(self, name):
        with self.lock:
            self._check(name)
            return dict(self.hashes.get(name, {}))

    def hdel(self, name, *keys):
        with self.lock:
            for key in keys:
                self.hashes.get(name, {}).pop(key, None)

    def pexpire(self, name, ms):
        with self.lock:
            if name in self.kv or name in self.hashes:
                self.expiry[name] = time.monotonic() + ms / 1000.0

    def publish(self, channel, data):
        with self.lock:
            self.published.append(channel)
            if channel in self.drop_channels:
                return 1  # "delivered", then lost
            subs = list(self.subs[channel])
        for sub in subs:
            sub._push(channel, data)
        return len(subs)

    def pubsub(self, ignore_subscribe_messages=True):
        return FakePubSub(self)


# ---------------------------------------------------------------- fixtures


@pytest_asyncio.fixture
async def procs():
    fake = FakeRedis()
    loop = asyncio.get_running_loop()
    a = Coordinator(RedisBackend(client=fake), process_id="proc-A", owner_ttl=1.0, request_timeout=3.0)
    b = Coordinator(RedisBackend(client=fake), process_id="proc-B", owner_ttl=1.0, request_timeout=3.0)
    a.start(loop)
    b.start(loop)
    previous = coordination.set_coordinator(a)
    yield SimpleNamespace(a=a, b=b, redis=fake)
    coordination.set_coordinator(previous)
    a.stop()
    b.stop()


async def _until(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return predicate()


async def _forever():
    await asyncio.sleep(3600)


# ---------------------------------------------------------------- defaults


def test_default_is_memory_and_never_remote(monkeypatch):
    monkeypatch.setattr(settings, "COORDINATION_BACKEND", "", raising=False)
    monkeypatch.setattr(settings, "REDIS_URL", "", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("COORDINATION_BACKEND", raising=False)
    assert coordination.configured_backend() == "memory"
    c = coordination.build_default()
    assert c.distributed is False
    c.claim("run", "s1")
    assert c.owner("run", "s1") is None and c.remote_owner("run", "s1") is None
    assert c.broadcast_request("session.stop", {}) == []
    # REDIS_URL alone selects redis; an explicit value wins; postgres falls back.
    monkeypatch.setattr(settings, "REDIS_URL", "redis://redis:6379/0", raising=False)
    assert coordination.configured_backend() == "redis"
    monkeypatch.setattr(settings, "COORDINATION_BACKEND", "memory", raising=False)
    assert coordination.configured_backend() == "memory"
    monkeypatch.setattr(settings, "COORDINATION_BACKEND", "postgres", raising=False)
    assert coordination.configured_backend() == "memory"


def test_memory_mode_store_and_run_control_unchanged():
    # The process store has no coordinator in memory mode: exactly the P1 path.
    assert coordination.get().distributed is False
    store = confirmation_service.ConfirmationStore(coordinator=coordination.get())
    assert store._coord is None


@pytest.mark.asyncio
async def test_on_the_spot_approvals_stay_local(procs):
    store_a = confirmation_service.ConfirmationStore(coordinator=procs.a)
    pc = store_a.create("execute_nuclei", {"args": "x"}, 7, "sess-turbo", shared=False)
    assert store_a.decide(pc.token, approved=True, decided_by="turbo", kind="turbo") is not None
    store_a.flush_shared()
    assert not any(k.startswith(coordination.PREFIX + "conf:") for k in procs.redis.kv)
    assert coordination.ALL_CHANNEL not in procs.redis.published
    assert await store_a.wait_for(pc.token) is True


# ---------------------------------------------------------------- ownership


@pytest.mark.asyncio
async def test_ownership_heartbeat_and_expiry(procs):
    procs.a.claim("run", "sess-own", organization_id=7)
    assert procs.b.owner("run", "sess-own") == "proc-A"
    assert procs.b.remote_owner("run", "sess-own") == "proc-A"
    assert procs.a.remote_owner("run", "sess-own") is None
    assert procs.b.owner_meta("run", "sess-own")["organization_id"] == 7
    assert sorted(procs.b.live_processes()) == ["proc-A", "proc-B"]
    # The heartbeat renews it past the TTL.
    await asyncio.sleep(1.6)
    assert procs.b.owner("run", "sess-own") == "proc-A"
    # A crash (no release, no heartbeat) lets it expire.
    procs.a.stop(release=False)
    await asyncio.sleep(1.3)
    assert procs.b.owner("run", "sess-own") is None
    assert procs.b.live_processes() == ["proc-B"]


@pytest.mark.asyncio
async def test_release_and_takeover_by_another_process(procs):
    procs.a.claim("browser", "sess-x")
    procs.a.release("browser", "sess-x")
    assert procs.b.owner("browser", "sess-x") is None
    procs.a.claim("run", "sess-y")
    procs.b.claim("run", "sess-y")  # the run resumed in B
    await asyncio.sleep(0.6)  # A's heartbeat must not steal it back
    assert procs.a.owner("run", "sess-y") == "proc-B"
    procs.a.release("run", "sess-y")  # releasing what A no longer owns is a no-op
    assert procs.a.owner("run", "sess-y") == "proc-B"


@pytest.mark.asyncio
async def test_request_to_unreachable_process_fails_fast(procs):
    with pytest.raises(coordination.CoordinationError):
        await procs.b.arequest("proc-gone", "spec.list", {"session_id": "x"}, timeout=1)


# ---------------------------------------------------------------- approvals


@pytest.mark.asyncio
async def test_approval_decided_in_b_wakes_waiter_in_a(procs):
    store_a = confirmation_service.ConfirmationStore(coordinator=procs.a)
    store_b = confirmation_service.ConfirmationStore(coordinator=procs.b)
    pc = store_a.create("execute_nuclei", {"args": "-u https://x.example"}, 7, "sess-ap",
                        timeout_seconds=60)
    store_a.flush_shared()
    waiter = asyncio.create_task(store_a.wait_for(pc.token, timeout=10))
    await asyncio.sleep(0.05)

    pending = await asyncio.to_thread(store_b.list_pending, 7)
    assert [p.token for p in pending] == [pc.token]
    assert pending[0].tool_name == "execute_nuclei" and pending[0].session_id == "sess-ap"
    assert await asyncio.to_thread(store_b.list_pending, 8) == []

    started = time.monotonic()
    decided = await asyncio.to_thread(store_b.decide, pc.token, True, "alice@example.test", "ok")
    assert decided is not None and decided.status == "approved"
    assert await asyncio.wait_for(waiter, timeout=5) is True
    assert time.monotonic() - started < confirmation_service.SHARED_POLL_SECONDS  # pub/sub, not poll
    local = store_a.get(pc.token)
    assert local.status == "approved" and local.decided_by == "alice@example.test"
    # The decision is final everywhere: a late decision in A is refused.
    assert store_a.decide(pc.token, approved=False, decided_by="bob") is None
    assert await asyncio.to_thread(store_b.list_pending, 7) == []


@pytest.mark.asyncio
async def test_lost_decision_message_is_picked_up_by_polling(procs, monkeypatch):
    monkeypatch.setattr(confirmation_service, "SHARED_POLL_SECONDS", 0.2)
    store_a = confirmation_service.ConfirmationStore(coordinator=procs.a)
    store_b = confirmation_service.ConfirmationStore(coordinator=procs.b)
    pc = store_a.create("execute_nuclei", {"args": "x"}, 7, "sess-poll", timeout_seconds=60)
    store_a.flush_shared()
    waiter = asyncio.create_task(store_a.wait_for(pc.token, timeout=10))
    await asyncio.sleep(0.05)
    procs.redis.drop_channels.add(coordination.ALL_CHANNEL)
    assert await asyncio.to_thread(store_b.decide, pc.token, False, "carol", "no") is not None
    assert await asyncio.wait_for(waiter, timeout=3) is False
    assert store_a.get(pc.token).status == "denied"


@pytest.mark.asyncio
async def test_first_decision_wins_across_processes(procs):
    store_a = confirmation_service.ConfirmationStore(coordinator=procs.a)
    store_b = confirmation_service.ConfirmationStore(coordinator=procs.b)
    pc = store_a.create("execute_nuclei", {"args": "x"}, 7, "sess-race", timeout_seconds=60)
    store_a.flush_shared()
    await asyncio.to_thread(store_b.list_pending, 7)  # B now holds a local copy too
    procs.redis.drop_channels.add(coordination.ALL_CHANNEL)  # B never hears of A's decision
    assert store_a.decide(pc.token, approved=False, decided_by="dave") is not None
    assert await asyncio.to_thread(store_b.decide, pc.token, True, "erin") is None
    assert store_b.get(pc.token).status == "denied"


@pytest.mark.asyncio
async def test_waiter_timeout_expires_shared_request(procs):
    store_a = confirmation_service.ConfirmationStore(coordinator=procs.a)
    store_b = confirmation_service.ConfirmationStore(coordinator=procs.b)
    pc = store_a.create("execute_nuclei", {"args": "x"}, 7, "sess-exp", timeout_seconds=60)
    store_a.flush_shared()
    assert await store_a.wait_for(pc.token, timeout=0.3) is False
    assert store_a.get(pc.token).status == "expired"
    # B cannot approve what the waiter gave up on.
    assert await asyncio.to_thread(store_b.decide, pc.token, True, "frank") is None


# ---------------------------------------------------------------- run control


@pytest.mark.asyncio
async def test_steer_compact_and_stop_from_b_reach_run_in_a(procs, monkeypatch):
    async def no_relay(path, payload):
        return {"ok": True}

    monkeypatch.setattr(sandbox_jobs, "_relay_post", no_relay)
    sid = "sess-g1-run"
    task = asyncio.create_task(_forever())
    run_control.register_run(sid, task, 7)
    try:
        assert procs.b.owner("run", sid) == "proc-A"
        with coordination.as_process(procs.b):
            assert await asyncio.to_thread(run_control.has_running_task, sid) is True
            assert await asyncio.to_thread(run_control.queue_steer, sid, "focus on /admin") is True
            await asyncio.to_thread(run_control.request_compact, sid)
        assert coordination._process_channel("proc-A") in procs.redis.published
        assert await _until(lambda: run_control._steers.get(sid) == ["focus on /admin"])
        assert await _until(lambda: sid in run_control._compact_requested)
        assert run_control.drain_steers(sid) == ["focus on /admin"]

        with coordination.as_process(procs.b):
            assert await asyncio.to_thread(run_control.request_stop, sid) is True
        assert await _until(task.cancelled)
        assert run_control.is_stop_requested(sid)
    finally:
        task.cancel()
        run_control.unregister_run(sid, task)
        run_control.clear_stop(sid)
        run_control.clear_session_controls(sid)
    assert procs.b.owner("run", sid) is None


@pytest.mark.asyncio
async def test_specialist_list_steer_answer_kill_from_b(procs):
    sid = "sess-g1-spec"
    run_task = asyncio.create_task(_forever())
    run_control.register_run(sid, run_task, 7)
    spec_task = asyncio.create_task(_forever())
    handle = specialist_control.register(session_id=sid, organization_id=7, specialist="xss",
                                         role="hunter", task=spec_task)
    try:
        with coordination.as_process(procs.b):
            listed = await asyncio.to_thread(specialist_control.list_specialists, sid)
            assert [s["id"] for s in listed] == [handle.id]
            out = await asyncio.to_thread(specialist_control.steer, sid, handle.id, "try the search box",
                                          by="alice")
            assert out["delivered"] == "queued"
            assert handle.steers and handle.steers[0]["message"] == "try the search box"
            with pytest.raises(LookupError):
                await asyncio.to_thread(specialist_control.steer, sid, "nope", "x")
            with pytest.raises(ValueError):
                await asyncio.to_thread(specialist_control.steer, sid, handle.id, "x" * 5000)

        # A waiting specialist is answered from B.
        ask = asyncio.create_task(specialist_control.ask(handle, "Which tenant?", timeout=5))
        assert await _until(lambda: handle.question is not None)
        with coordination.as_process(procs.b):
            questions = await asyncio.to_thread(specialist_control.pending_questions, sid)
            assert questions and questions[0]["question"] == "Which tenant?"
            delivered = await asyncio.to_thread(specialist_control.answer, sid, handle.id,
                                                questions[0]["question_id"], "tenant 2", by="bob")
            assert delivered is True
        assert (await asyncio.wait_for(ask, timeout=3))["answer"] == "tenant 2"

        with coordination.as_process(procs.b):
            killed = await asyncio.to_thread(specialist_control.kill, sid, handle.id, reason="noisy")
        assert killed["killed"] is True and killed["cancelled"] is True
        assert await _until(spec_task.cancelled)
        assert handle.killed and handle.kill_reason == "noisy"
    finally:
        specialist_control.unregister(handle)
        spec_task.cancel()
        run_task.cancel()
        run_control.unregister_run(sid, run_task)


# ---------------------------------------------------------------- kill switch


@pytest.fixture
def estop_db(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.models.sandbox_control import AgentEmergencyStop

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    AgentEmergencyStop.__table__.create(engine)
    monkeypatch.setattr(kill_switch, "_session", sessionmaker(bind=engine))
    kill_switch.reset_cache()
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: None)
    relay: list = []

    async def fake_relay(path, payload):
        relay.append((path, payload))
        return {"ok": True}

    monkeypatch.setattr(sandbox_jobs, "_relay_post", fake_relay)
    yield relay
    kill_switch._executor().submit(lambda: None).result(timeout=5)
    kill_switch.reset_cache()
    sandbox_jobs._inflight.clear()


@pytest.mark.asyncio
async def test_emergency_stop_from_b_cancels_sandbox_job_in_a(procs, estop_db):
    job_task = asyncio.create_task(_forever())
    sandbox_jobs.register("job-g1-aaaaaaaa", session_id="sess-g1-job", organization_id=7, task=job_task)
    with coordination.as_process(procs.b):
        replies = await procs.b.abroadcast_request("estop.engage", {"organization_id": 7})
    assert [r["process_id"] for r in replies] == ["proc-A"]
    assert replies[0]["ok"] and replies[0]["result"]["sandbox_jobs"] == 1
    assert job_task.cancelled()
    assert estop_db and estop_db[0][1]["job_ids"] == ["job-g1-aaaaaaaa"]
    # A's cache is halted at once: its runs stop at the next checkpoint.
    assert kill_switch.org_halted_cached(7) is True


@pytest.mark.asyncio
async def test_engage_reports_effect_of_other_processes(procs, estop_db):
    job_task = asyncio.create_task(_forever())
    sandbox_jobs.register("job-g1-bbbbbbbb", session_id="sess-g1-job2", organization_id=7, task=job_task)
    with coordination.as_process(procs.b):
        state = await kill_switch.engage(7, actor="admin@example.test", reason="drill")
    assert state["engaged"] is True
    assert state["effect"]["remote_processes"] == 1
    assert state["effect"]["sandbox_jobs"] >= 1
    assert job_task.cancelled()
    with coordination.as_process(procs.b):
        await kill_switch.clear(7, actor="admin@example.test")


@pytest.mark.asyncio
async def test_session_stop_broadcast_cancels_job_in_a(procs, estop_db):
    job_task = asyncio.create_task(_forever())
    sandbox_jobs.register("job-g1-cccccccc", session_id="sess-g1-job3", organization_id=7, task=job_task)
    with coordination.as_process(procs.b):
        replies = await procs.b.abroadcast_request("session.stop", {"session_id": "sess-g1-job3"})
    assert replies[0]["process_id"] == "proc-A" and replies[0]["result"]["sandbox_jobs"] == 1
    assert job_task.cancelled()
    run_control.clear_stop("sess-g1-job3")


# ---------------------------------------------------------------- read models


@pytest.mark.asyncio
async def test_egress_and_llm_health_read_models(procs):
    from app.services.agent import egress_ledger, model_router

    sid = "sess-g1-egress"
    egress_ledger.record_denial(sid, "evil.example", reason="host not in scope", source="scope_guard",
                                organization_id=7)
    egress_ledger.note_allowlist(sid, ["app.example"])
    model_router._PROVIDER_BREAKERS.record_failure("anthropic|abc", label="anthropic", org=7,
                                                   error_class="quota", hard=True)
    try:
        procs.a.flush_read_models()
        with coordination.as_process(procs.b):
            shared = egress_ledger.shared_view(sid)
            assert shared["source_process"] == "proc-A" and shared["organization_id"] == 7
            assert shared["denials"][0]["host"] == "evil.example"
            assert shared["allowlist"] == ["app.example"]
            rows = procs.b.read_model("llm_health", "all")
            assert rows and rows[0]["process_id"] == "proc-A"
            assert any(r["label"] == "anthropic" and r["open"] for r in rows[0]["data"])
            # B's merged view shows A's open breaker once; a reset from B closes it in A.
            model_router._PROVIDER_BREAKERS.clear()  # stand-in for B's own (empty) breakers
            model_router._PROVIDER_BREAKERS.record_success("anthropic|abc", label="anthropic", org=7)
            merged = model_router.merged_breaker_snapshot(7)
            assert len(merged) == 1 and merged[0]["open"] and merged[0]["processes"] == 2
    finally:
        egress_ledger.forget(sid)
        model_router.reset_provider_breakers()


def test_read_model_ignores_stale_snapshots():
    backend = MemoryBackend()
    a = Coordinator(backend, process_id="m-A")
    b = Coordinator(backend, process_id="m-B")
    a._write_model("egress", "s1", {"x": 1}, 3600)
    assert b.read_model("egress", "s1")[0]["data"] == {"x": 1}
    import json

    backend.hset(coordination._rm_key("egress", "s1"), "m-A",
                 json.dumps({"ts": time.time() - 7200, "data": {"x": 1}}))
    assert b.read_model("egress", "s1") == []


# ---------------------------------------------------------------- shared browser


class _Page:
    def __init__(self):
        self.url = "https://app.example.test/home"

    def is_closed(self):
        return False

    async def goto(self, url, **_):
        self.url = url


class _CDP:
    def __init__(self):
        self.sent: list = []
        self.handlers: dict = {}

    def on(self, event, handler):
        self.handlers[event] = handler

    async def send(self, method, params=None):
        self.sent.append((method, params or {}))
        return {}

    async def detach(self):
        pass


class _Context:
    def __init__(self):
        self.page = _Page()
        self.pages = [self.page]
        self.cdp = _CDP()

    async def route(self, pattern, handler):
        pass

    async def unroute_all(self, behavior=None):
        pass

    async def route_web_socket(self, pattern, handler):
        pass

    async def new_cdp_session(self, page):
        return self.cdp

    async def close(self):
        pass


@pytest.fixture
def browser_env(monkeypatch, tmp_path):
    async def launcher(profile_dir):
        ctx = _Context()

        async def stop():
            await ctx.close()
        return ctx, stop

    sb.set_launcher(launcher)
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER_DATA_DIR", str(tmp_path), raising=False)
    monkeypatch.setattr(sb, "_record_timeline_sync", lambda *a, **k: None)
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: None)
    sb._sessions.clear()
    yield
    sb._sessions.clear()
    sb.set_launcher(None)


def _user(uid=1):
    return SimpleNamespace(id=uid, email=f"u{uid}@example.test", username=f"u{uid}", organization_id=7,
                           is_superuser=False, role=UserRole.ANALYST)


@pytest.mark.asyncio
async def test_shared_browser_control_and_stream_relayed_to_owner(procs, browser_env):
    s = await sb.get_or_create("sess-g1-br", 7)
    s.known_origins.add(("https", "app.example.test", 443))
    assert procs.b.owner("browser", "sess-g1-br") == "proc-A"
    analyst = _user()

    # Process B has no browser of its own, so it proxies to the owner A.
    with coordination.as_process(procs.b):
        owner = coordination.remote_owner("browser", "sess-g1-br")
        assert owner == "proc-A"
        view = await sb.remote_state(owner, "sess-g1-br", 7)
        assert view["active"] is True and view["lock"] is None
        with pytest.raises(sb.SharedBrowserError) as other_org:
            await sb.remote_state(owner, "sess-g1-br", 8)
        assert other_org.value.status == 404

        held = await sb.remote_action(owner, "takeover", "sess-g1-br", 7, analyst)
        assert held["lock"]["holder"] == "u1@example.test"
        with pytest.raises(sb.SharedBrowserError) as locked:
            await sb.remote_action(owner, "takeover", "sess-g1-br", 7, _user(2))
        assert locked.value.status == 423
        sent = await sb.remote_action(owner, "input", "sess-g1-br", 7, analyst,
                                      event={"kind": "text", "text": "hello"})
        assert sent == {"ok": True, "sent": 1}
        assert ("Input.insertText", {"text": "hello"}) in s.context.cdp.sent

        viewer = sb.RemoteViewer(owner, "sess-g1-br")
        state = await viewer.open(7, analyst)
        assert state["active"] is True
    # In A itself the browser is local: nothing is proxied.
    assert sb.remote_owner("sess-g1-br") is None

    # A frame produced in A reaches the viewer in B through the relay.
    assert await _until(lambda: len(s.viewers) == 1)
    sb._on_frame(s, {"data": "QUJD", "metadata": {"deviceWidth": 10, "deviceHeight": 20}})
    item = None
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        item = await asyncio.wait_for(viewer.queue.get(), timeout=3)
        if item.get("type") == "frame":
            break
    assert item["type"] == "frame" and item["data"] == "QUJD" and item["height"] == 20

    with coordination.as_process(procs.b):
        await viewer.close()
        back = await sb.remote_action("proc-A", "handback", "sess-g1-br", 7, analyst, note="done")
    assert back["lock"] is None
    assert await _until(lambda: not s.viewers)
    await sb.close("sess-g1-br")
    assert procs.b.owner("browser", "sess-g1-br") is None
