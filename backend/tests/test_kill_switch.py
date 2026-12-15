"""Kill switch: per-session stop and the organization emergency stop (P12, T40)."""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.models.sandbox_control import AgentEmergencyStop
from app.models.user import UserRole
from app.services.agent import kill_switch, recon_workers, run_control, sandbox_jobs, tool_executions


@pytest.fixture
def db_factory(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    AgentEmergencyStop.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(kill_switch, "_session", factory)
    kill_switch.reset_cache()
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    relay_calls = []

    async def fake_relay(path, payload):
        relay_calls.append((path, payload))
        return {"ok": True, "revoked": len(payload.get("job_ids") or [])}

    monkeypatch.setattr(sandbox_jobs, "_relay_post", fake_relay)
    yield SimpleNamespace(factory=factory, audits=audits, relay=relay_calls)
    # Let background refreshes finish before the next test swaps the database.
    kill_switch._executor().submit(lambda: None).result(timeout=5)
    kill_switch.reset_cache()
    sandbox_jobs._inflight.clear()


async def _forever():
    await asyncio.sleep(3600)


@pytest.mark.asyncio
async def test_stop_session_cancels_run_tools_recon_and_sandbox_jobs(db_factory):
    sid = "sess-stop-1"
    run_task = asyncio.create_task(_forever())
    run_control.register_run(sid, run_task, 7)
    execution = tool_executions.start(run_id="run-1", session_id=sid, tool_name="execute_nuclei",
                                      factory=lambda: _forever(), hard_timeout=3600)
    other = tool_executions.start(run_id="run-2", session_id="someone-else", tool_name="execute_nuclei",
                                  factory=lambda: _forever(), hard_timeout=3600)
    recon_task = asyncio.create_task(_forever())
    recon_workers._registry[sid] = {"w1": SimpleNamespace(task=recon_task)}
    job_task = asyncio.create_task(_forever())
    sandbox_jobs.register("job-aaaaaaaaaaaa", session_id=sid, organization_id=7, task=job_task)
    await asyncio.sleep(0)

    effect = await kill_switch.stop_session(sid)

    assert effect["task_cancelled"] is True
    assert effect["tool_executions"] == 1 and effect["sandbox_jobs"] == 1 and effect["recon_workers"] == 1
    await asyncio.sleep(0)
    assert run_task.cancelled() and job_task.cancelled() and recon_task.cancelled()
    assert execution.status == "cancelled"
    assert not other.done  # another session's execution is untouched
    path, payload = db_factory.relay[0]
    assert path == "/cancel" and payload["job_ids"] == ["job-aaaaaaaaaaaa"]
    assert payload["end_session"] is True and payload["session_keys"] == [sandbox_jobs.session_key(sid)]
    assert run_control.is_stop_requested(sid)
    other.task.cancel()
    run_control.unregister_run(sid)


@pytest.mark.asyncio
async def test_stop_without_jobs_still_ends_the_session_container(db_factory):
    await kill_switch.stop_session("sess-idle")
    assert db_factory.relay and db_factory.relay[0][1]["end_session"] is True
    assert db_factory.relay[0][1]["job_ids"] == []


@pytest.mark.asyncio
async def test_emergency_stop_stops_org_runs_blocks_new_ones_and_is_audited(db_factory):
    mine, theirs = asyncio.create_task(_forever()), asyncio.create_task(_forever())
    run_control.register_run("org7-a", mine, 7)
    run_control.register_run("org8-a", theirs, 8)
    sandbox_jobs.register("job-bbbbbbbbbbbb", session_id="org7-b", organization_id=7, task=None)
    try:
        state = await kill_switch.engage(7, actor="admin@example.test", reason="scope incident")
        await asyncio.sleep(0)
        assert state["engaged"] is True and state["reason"] == "scope incident"
        assert state["effect"]["sessions"] == 2 and state["effect"]["sandbox_jobs"] == 1
        assert mine.cancelled() and not theirs.done()
        assert "Emergency stop is engaged" in kill_switch.refusal_for_org(7)
        assert kill_switch.refusal_for_org(8) == ""
        assert db_factory.audits[-1][0] == "agent.emergency_stop.engage"
        # Another run of the org (e.g. in this process after engage) stops at
        # its next checkpoint through the cached flag.
        late = asyncio.create_task(_forever())
        run_control.register_run("org7-late", late, 7)
        assert run_control.is_stop_requested("org7-late") is True
        assert run_control.is_stop_requested("org8-a") is False
        late.cancel()

        cleared = await kill_switch.clear(7, actor="admin@example.test")
        assert cleared["engaged"] is False and cleared["cleared_by"] == "admin@example.test"
        assert cleared["last_effect"]["sessions"] == 2
        assert kill_switch.refusal_for_org(7) == ""
        assert db_factory.audits[-1][0] == "agent.emergency_stop.clear"
    finally:
        theirs.cancel()
        for sid in ("org7-a", "org8-a", "org7-late"):
            run_control.unregister_run(sid)


@pytest.mark.asyncio
async def test_orchestrator_and_sandbox_refuse_while_engaged(db_factory, monkeypatch):
    from app.services.agent import custom_probe, orchestrator
    from app.services.agent.tools import current_organization_id

    await kill_switch.engage(9, actor="a", reason="")
    assert "Emergency stop" in await orchestrator._emergency_stop_refusal(9)
    assert await orchestrator._emergency_stop_refusal(10) == ""

    async def boom(*_a, **_k):
        raise AssertionError("relay must not be called")

    monkeypatch.setattr(custom_probe, "_post_to_relay_once", boom)
    token = current_organization_id.set(9)
    try:
        out = await custom_probe._post_to_relay({"command": "id"}, ["example.com"], 10)
    finally:
        current_organization_id.reset(token)
    assert out["ok"] is False and out["error"] == "emergency_stop"


def test_cached_check_never_blocks_and_refreshes_in_background(db_factory):
    kill_switch._executor().submit(lambda: None).result(timeout=5)
    kill_switch.reset_cache()
    # Unknown: returns False immediately and schedules a refresh.
    assert kill_switch.org_halted_cached(11) is False
    # The refresh just scheduled shares the single StaticPool connection; its
    # close() rolls back, which could undo the insert below if they overlap.
    kill_switch._executor().submit(lambda: None).result(timeout=5)
    db = db_factory.factory()
    db.add(AgentEmergencyStop(organization_id=12, engaged=True, reason="x", last_effect={}))
    db.commit()
    db.close()
    # Drop anything another test's background checkpoint cached for org 12
    # before the row existed; the next call must schedule a fresh refresh.
    kill_switch._executor().submit(lambda: None).result(timeout=5)
    kill_switch.reset_cache()
    assert kill_switch.org_halted_cached(12) is False
    # Each stale call schedules a refresh; a refresh that fails (shared test
    # database under load) leaves the cache empty and the next call retries.
    import time as _time

    deadline = _time.monotonic() + 10
    while True:
        # The call above (or the previous round) scheduled a refresh; wait for
        # the single-worker executor to finish it, then read the cache. Never
        # reset between scheduling and reading: a fast refresh would be wiped.
        kill_switch._executor().submit(lambda: None).result(timeout=5)
        if kill_switch.org_halted_cached(12):
            break
        if _time.monotonic() >= deadline:
            try:
                direct = kill_switch.status(12)
            except Exception as exc:  # pragma: no cover - diagnostic only
                direct = repr(exc)
            raise AssertionError(
                f"cache never refreshed to halted; direct read={direct!r} "
                f"session={kill_switch._session!r} pool={kill_switch._pool!r}")
        # A refresh that failed (shared test DB under load) or a stale "not
        # halted" cached by another test: drop it and schedule a fresh one.
        kill_switch.reset_cache()
        kill_switch.org_halted_cached(12)
        _time.sleep(0.02)


def test_handle_agent_error_maps_emergency_stop_to_423():
    from fastapi import HTTPException

    from app.api.routes.agent import _handle_agent_error

    with pytest.raises(HTTPException) as info:
        _handle_agent_error("Emergency stop is engaged for this organization: ...")
    assert info.value.status_code == 423


@pytest.fixture
def client(db_factory, monkeypatch):
    from app.api.deps import get_db, require_admin, require_viewer
    from app.api.routes import sandbox_control

    admin = SimpleNamespace(id=1, email="admin@example.test", username="admin", organization_id=7,
                            is_superuser=False, role=UserRole.ADMIN)
    app = FastAPI()
    app.include_router(sandbox_control.router)

    def db_dep():
        db = db_factory.factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_admin] = lambda: admin
    app.dependency_overrides[require_viewer] = lambda: admin
    return TestClient(app)


def test_emergency_stop_routes(client, db_factory):
    assert client.get("/agent/emergency-stop").json()["engaged"] is False
    engaged = client.post("/agent/emergency-stop", json={"reason": "  stop now "}).json()
    assert engaged["engaged"] is True and engaged["reason"] == "stop now"
    assert engaged["engaged_by"] == "admin@example.test"
    assert client.get("/agent/emergency-stop").json()["engaged"] is True
    assert client.post("/agent/emergency-stop/clear").json()["engaged"] is False
    actions = [a for a, _ in db_factory.audits]
    assert actions == ["agent.emergency_stop.engage", "agent.emergency_stop.clear"]


def test_stop_route_reports_what_it_stopped(monkeypatch):
    from app.api.routes import agent as agent_routes

    monkeypatch.setattr(agent_routes, "_require_session_org", lambda db, user, sid: 7)

    async def fake_stop(session_id, **_kw):
        return {"session_id": session_id, "task_cancelled": True, "recon_workers": 0,
                "tool_executions": 2, "sandbox_jobs": 1}

    monkeypatch.setattr(kill_switch, "stop_session", fake_stop)
    out = asyncio.run(agent_routes.stop_agent_run("s-1", current_user=SimpleNamespace(id=1), db=None))
    assert out["cancelled"] is True and out["stopped"]["tool_executions"] == 2
    assert agent_routes._stop_cleanups == {}
    assert settings.AGENT_EGRESS_DENIAL_NOTES is True


# ---------------------------------------------------------- s2: fail closed


def _broken_db(monkeypatch):
    def boom():
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(kill_switch, "_session", boom)


def test_unreadable_state_without_cache_blocks_new_runs_and_jobs(db_factory, monkeypatch):
    kill_switch._executor().submit(lambda: None).result(timeout=5)
    kill_switch.reset_cache()
    _broken_db(monkeypatch)
    current = kill_switch.state(21)
    assert current == {"halted": True, "reason": "", "known": False}
    assert kill_switch.is_halted(21) is True
    assert kill_switch.refusal_for_org(21) == kill_switch.UNKNOWN_REFUSAL
    assert "could not be verified" in kill_switch.UNKNOWN_REFUSAL
    # No organization: nothing to check, nothing blocked.
    assert kill_switch.refusal_for_org(None) == ""


def test_unreadable_state_uses_a_recent_cached_read_only(db_factory, monkeypatch):
    kill_switch._executor().submit(lambda: None).result(timeout=5)
    kill_switch.reset_cache()
    assert kill_switch.refusal_for_org(22) == ""  # a successful read caches "clear"
    _broken_db(monkeypatch)
    assert kill_switch.refusal_for_org(22) == ""  # recent read still decides
    with kill_switch._cache_lock:
        halted, reason, _ = kill_switch._cache[22]
        kill_switch._cache[22] = (halted, reason, -1e9)  # make it ancient
    assert kill_switch.refusal_for_org(22) == kill_switch.UNKNOWN_REFUSAL


def test_cached_path_reports_unknown_as_asked_and_never_blocks(db_factory, monkeypatch):
    kill_switch._executor().submit(lambda: None).result(timeout=5)
    kill_switch.reset_cache()
    _broken_db(monkeypatch)
    import time as _time

    started = _time.monotonic()
    assert kill_switch.org_halted_cached(23) is False  # running loops keep going
    assert kill_switch.org_halted_cached(23, unknown=True) is True  # gates for new work
    assert _time.monotonic() - started < 1.0
    kill_switch._executor().submit(lambda: None).result(timeout=5)
    # The failed refresh cached nothing.
    assert kill_switch.org_halted_cached(23, unknown=True) is True


@pytest.mark.asyncio
async def test_gates_fail_closed_when_the_check_itself_raises(db_factory, monkeypatch):
    from app.services.agent import custom_probe, orchestrator, run_queue
    from app.services.agent.tools import current_organization_id

    def explode(_org):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(kill_switch, "refusal_for_org", explode)
    monkeypatch.setattr(kill_switch, "is_halted", explode)
    assert await orchestrator._emergency_stop_refusal(5) == kill_switch.UNKNOWN_REFUSAL
    assert run_queue._halted(5) is True

    async def boom(*_a, **_k):
        raise AssertionError("relay must not be called")

    monkeypatch.setattr(custom_probe, "_post_to_relay_once", boom)
    token = current_organization_id.set(5)
    try:
        out = await custom_probe._post_to_relay({"command": "id"}, ["example.com"], 10)
    finally:
        current_organization_id.reset(token)
    assert out["ok"] is False and out["error"] == "emergency_stop"
    assert "could not be verified" in out["detail"]


def test_unknown_state_maps_to_503_and_run_work_names_it(db_factory, monkeypatch):
    from fastapi import HTTPException

    from app.api.routes import agent_run_work
    from app.api.routes.agent import _handle_agent_error

    with pytest.raises(HTTPException) as info:
        _handle_agent_error(kill_switch.UNKNOWN_REFUSAL)
    assert info.value.status_code == 503
    kill_switch.reset_cache()
    _broken_db(monkeypatch)
    assert "could not be verified" in agent_run_work._halted(31)
