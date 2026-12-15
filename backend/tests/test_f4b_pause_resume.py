"""f4b: real pause/resume (P36/E63), the chat bridge commands (P14/P15) and the
pause timeout. Side questions are in test_f4b_side_questions.py."""

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_db, require_analyst, require_viewer
from app.models.agent_run_pause import AgentRunPause
from app.services.agent import (
    fireteam_service, operator_constraints, orchestrator, run_control, run_pause, run_work,
    specialist_control,
)
from app.services.agent.fireteam_service import SpecialistProfile, ToolInvocation
from app.services.agent.tools import current_organization_id, current_session_id

ORG = 7


@pytest.fixture
def pause_db(monkeypatch, tmp_path):
    # File database: threads get their own connections (a shared in-memory
    # connection can lose a write made from another thread).
    engine = create_engine(f"sqlite:///{tmp_path / 'pause.db'}",
                           connect_args={"check_same_thread": False, "timeout": 30})
    AgentRunPause.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(run_pause, "_db_factory", factory)
    monkeypatch.setattr(run_pause, "POLL_SECONDS", 0.01)
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    yield SimpleNamespace(factory=factory, audits=audits)
    for sid in list(run_pause._pauses):
        run_pause.purge_session_state(sid)


async def _live_run(session_id):
    """A registered run task for ``session_id`` (what invoke registers)."""
    task = asyncio.create_task(asyncio.sleep(3600))
    run_control.register_run(session_id, task, ORG)
    return task


def _stop_run(session_id, task):
    task.cancel()
    run_control.unregister_run(session_id, task)
    run_control.clear_stop(session_id)
    run_pause.purge_session_state(session_id)


def _rows(factory, session_id):
    with factory() as db:
        return [(r.status, r.checkpoint or {}, r.ended_reason) for r in
                db.query(AgentRunPause).filter(AgentRunPause.session_id == session_id)
                .order_by(AgentRunPause.id).all()]


async def _until(predicate, timeout=20.0):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() > deadline:
            raise AssertionError("condition not reached")
        await asyncio.sleep(0.01)


# ---------------------------------------------------------------- the gate


@pytest.mark.asyncio
async def test_pause_needs_a_live_run_and_is_not_doubled(pause_db):
    with pytest.raises(LookupError):
        run_pause.request_pause("nope", organization_id=ORG, by="ana")
    task = await _live_run("s-double")
    try:
        with pytest.raises(LookupError):  # another org's run
            run_pause.request_pause("s-double", organization_id=ORG + 1, by="ana")
        view = run_pause.request_pause("s-double", organization_id=ORG, by="ana", reason="lunch")
        assert view["state"] == "pausing" and view["paused_by"] == "ana"
        with pytest.raises(ValueError):
            run_pause.request_pause("s-double", organization_id=ORG, by="ana")
        assert _rows(pause_db.factory, "s-double")[0][0] == "pausing"
        out = run_pause.request_resume("s-double", organization_id=ORG, by="bob")
        assert out["resume_mode"] == "live"
        assert _rows(pause_db.factory, "s-double")[0][0] == "resumed"
        assert run_pause.request_resume("s-double", organization_id=ORG, by="bob") is None
    finally:
        _stop_run("s-double", task)


@pytest.mark.asyncio
async def test_commander_holds_saves_a_checkpoint_and_a_stop_overrides(pause_db, monkeypatch):
    saved = []
    import app.services.agent.run_snapshot as rs

    monkeypatch.setattr(rs, "save_run_snapshot", lambda org, sid, st: saved.append((org, sid)))
    sid = "s-think"
    task = await _live_run(sid)
    try:
        run_pause.request_pause(sid, organization_id=ORG, by="ana")
        state = {"user_id": "1", "session_id": sid, "organization_id": ORG,
                 "current_iteration": 3, "current_phase": "attack",
                 "token_usage": {"total_tokens": 1234, "cost_usd": 0.5},
                 "execution_trace": [{"tool_name": "execute_httpx", "tool_output": "200 OK /admin",
                                      "iteration": 3}]}
        think = asyncio.create_task(orchestrator.AgentOrchestrator()._think_node(state))
        await _until(lambda: _rows(pause_db.factory, sid)[0][0] == "paused")
        status, checkpoint, _ = _rows(pause_db.factory, sid)[0]
        assert saved == [(ORG, sid)]  # the run snapshot (brain, work items) was saved
        assert checkpoint["iteration"] == 3 and checkpoint["token_usage"]["total_tokens"] == 1234
        assert checkpoint["held"] == ["commander"]
        assert checkpoint["trace"][0]["tool"] == "execute_httpx"
        assert not think.done()  # held: no model call
        view = run_pause.view_for(sid, ORG)
        assert view["state"] == "paused" and view["source"] == "local"
        run_control.mark_stopped(sid)  # stop / kill wins over pause
        result = await asyncio.wait_for(think, 5)
        assert result["task_complete"] and result["completion_reason"] == "Stopped by operator"
        run_pause.end_run(sid, stopped=True)
        assert _rows(pause_db.factory, sid)[0][0] == "stopped"
    finally:
        _stop_run(sid, task)


@pytest.mark.asyncio
async def test_pause_timeout_stops_the_run_with_paused_timeout(pause_db, monkeypatch):
    import app.services.agent.run_snapshot as rs

    monkeypatch.setattr(rs, "save_run_snapshot", lambda *a: None)
    clock = {"t": 1_800_000_000.0}
    monkeypatch.setattr(run_pause, "now", lambda: clock["t"])
    sid = "s-timeout"
    task = await _live_run(sid)
    try:
        run_pause.request_pause(sid, organization_id=ORG, by="ana")
        state = {"user_id": "1", "session_id": sid, "organization_id": ORG,
                 "current_iteration": 1, "execution_trace": []}
        think = asyncio.create_task(orchestrator.AgentOrchestrator()._think_node(state))
        await _until(lambda: "commander" in (run_pause._pauses.get(sid).held if sid in run_pause._pauses else {}))
        clock["t"] += run_pause.max_pause_seconds() + 1
        result = await asyncio.wait_for(think, 5)
        assert result["completion_reason"].startswith("paused_timeout")
        assert run_control.is_stop_requested(sid)
        assert _rows(pause_db.factory, sid)[0][0] == "timed_out"
        assert any(a[0] == "agent.run.pause_timeout" for a in pause_db.audits)
    finally:
        _stop_run(sid, task)


def test_deadline_clock_stops_while_paused(monkeypatch):
    clock = {"t": 1_000.0}
    monkeypatch.setattr(run_work, "now", lambda: clock["t"])
    run_work.arm_deadline("s-dl", ORG, 600)
    clock["t"] += 100
    assert run_work.pause_deadline("s-dl") == 500
    clock["t"] += 10_000
    view = run_work.deadline_view("s-dl")
    assert view["paused"] and view["remaining_seconds"] == 500
    assert run_work.deadline_reason("s-dl") is None
    assert run_work.resume_deadline("s-dl") == 500
    clock["t"] += 499
    assert run_work.deadline_reason("s-dl") is None
    clock["t"] += 2
    assert run_work.deadline_reason("s-dl")
    run_work.clear_deadline("s-dl")


@pytest.mark.asyncio
async def test_pause_aware_wait_does_not_count_paused_time(pause_db):
    sid = "s-wait"
    task = await _live_run(sid)
    try:
        slow = asyncio.create_task(asyncio.sleep(0.5))
        run_pause.request_pause(sid, organization_id=ORG, by="ana")

        async def resume_later():
            await asyncio.sleep(0.4)
            run_pause.request_resume(sid, organization_id=ORG, by="ana")

        resumer = asyncio.create_task(resume_later())
        done, pending = await run_pause.wait({slow}, 0.3, sid)
        assert slow in done and not pending  # 0.3s budget + 0.4s paused > 0.5s
        await resumer
        other = asyncio.create_task(asyncio.sleep(0.5))
        done, pending = await run_pause.wait({other}, 0.1, sid)
        assert not done and other in pending
        other.cancel()
        with pytest.raises(asyncio.TimeoutError):
            await run_pause.wait_run(asyncio.sleep(0.5), 0.05, sid)
    finally:
        _stop_run(sid, task)


# ---------------------------------------------------------------- specialists


class Manager:
    _credential_testing_allowed = False
    _oob_callbacks_allowed = False

    def get_tool(self, name):
        def tool():
            pass
        return tool


@pytest.fixture
def spec_ctx(monkeypatch, pause_db):
    org = current_organization_id.set(ORG)
    sid = current_session_id.set("s-spec")

    async def fake_block(org_id, session_id):
        return ""

    monkeypatch.setattr(operator_constraints, "constraints_block_async", fake_block)
    yield pause_db
    current_organization_id.reset(org)
    current_session_id.reset(sid)


@pytest.mark.asyncio
async def test_specialist_holds_after_its_inflight_tool_and_resumes(spec_ctx, monkeypatch):
    calls = []
    in_tool, release_tool = asyncio.Event(), asyncio.Event()

    async def fake_llm(_llm, messages, **_kwargs):
        calls.append(messages[-1].content)
        if len(calls) == 1:
            return SimpleNamespace(content=json.dumps({"tool_calls": [{"tool": "safe_tool", "args": {}}]}))
        return SimpleNamespace(content=json.dumps({"done": True, "summary": "finished after resume"}))

    async def fake_invoke(_m, name, args, **_k):
        in_tool.set()
        await release_tool.wait()
        return ToolInvocation(tool=name, args=args, success=True, summary="tool result kept")

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    run_task = await _live_run("s-spec")
    try:
        profile = SpecialistProfile(name="lane", role="r", allowed_tools=["safe_tool"],
                                    max_iterations=10, max_tools_per_iteration=1)
        spec = asyncio.create_task(fireteam_service._run_specialist(
            profile, "mission", ["https://a.test"], llm=None, tools_manager=Manager()))
        await asyncio.wait_for(in_tool.wait(), 10)
        run_pause.request_pause("s-spec", organization_id=ORG, by="ana")
        release_tool.set()  # the in-flight tool finishes while the run is pausing
        await _until(lambda: _rows(spec_ctx.factory, "s-spec")[0][0] == "paused")
        assert len(calls) == 1  # no new model call while paused
        [row] = specialist_control.list_specialists("s-spec")
        assert row["tool_count"] == 1
        assert run_pause.request_resume("s-spec", organization_id=ORG, by="ana")["resume_mode"] == "live"
        report = await asyncio.wait_for(spec, 10)
        assert report.summary == "finished after resume"
        assert [t.summary for t in report.tool_calls] == ["tool result kept"]
        assert "tool result kept" in calls[1]
    finally:
        _stop_run("s-spec", run_task)


@pytest.mark.asyncio
async def test_held_specialist_ends_when_the_run_is_stopped(spec_ctx, monkeypatch):
    async def fake_llm(_llm, messages, **_kwargs):
        raise AssertionError("no model call while paused")

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    run_task = await _live_run("s-spec")
    try:
        run_pause.request_pause("s-spec", organization_id=ORG, by="ana")
        profile = SpecialistProfile(name="lane", role="r", allowed_tools=["safe_tool"],
                                    max_iterations=10, max_tools_per_iteration=1)
        spec = asyncio.create_task(fireteam_service._run_specialist(
            profile, "mission", ["https://a.test"], llm=None, tools_manager=Manager()))
        await _until(lambda: _rows(spec_ctx.factory, "s-spec")[0][0] == "paused")
        run_control.mark_stopped("s-spec")
        report = await asyncio.wait_for(spec, 10)
        assert report.rewrite_hint.startswith("operator_stopped")
    finally:
        _stop_run("s-spec", run_task)


# ---------------------------------------------------------------- dead process


def test_sweep_times_out_a_pause_whose_process_ended(pause_db, monkeypatch):
    from datetime import datetime, timedelta

    with pause_db.factory() as db:
        db.add(AgentRunPause(organization_id=ORG, session_id="s-gone", status="paused",
                             paused_at=datetime.utcnow() - timedelta(days=2),
                             max_until=datetime.utcnow() - timedelta(days=1)))
        db.commit()
    assert run_pause.pause_state(ORG, "s-gone") == "paused"
    assert run_pause.sweep_expired(ORG) == 1
    assert _rows(pause_db.factory, "s-gone")[0][0] == "timed_out"
    assert run_pause.pause_state(ORG, "s-gone") is None


def test_begin_run_closes_a_stale_pause_row(pause_db):
    from datetime import datetime

    with pause_db.factory() as db:
        db.add(AgentRunPause(organization_id=ORG, session_id="s-stale", status="paused",
                             paused_at=datetime.utcnow()))
        db.commit()
    run_pause.begin_run("s-stale", ORG)
    assert _rows(pause_db.factory, "s-stale")[0] == ("stopped", {}, "superseded by a new run")


def test_run_list_shows_paused_status(pause_db):
    from datetime import datetime

    from app.services import platform_queries

    with pause_db.factory() as db:
        db.add(AgentRunPause(organization_id=ORG, session_id="s-list", status="paused",
                             paused_at=datetime.utcnow()))
        db.commit()
    row = SimpleNamespace(id="r1", session_id="s-list", organization_id=ORG, objective="o",
                          mode="agent", status="running", reason="", started_at=None, ended_at=None)
    out = platform_queries.run_dict(row)
    assert out["status"] == "paused" and out["operator_pause"] == "paused"
    other = SimpleNamespace(**{**row.__dict__, "organization_id": ORG + 1})
    assert platform_queries.run_dict(other)["status"] == "running"


def test_pause_is_routed_to_the_owner_process(pause_db, monkeypatch):
    sent = []

    class FakeCoordinator:
        def request(self, owner, op, payload):
            sent.append((owner, op, payload))
            return {"state": "pausing", "session_id": payload["session_id"]}

    from app.services import coordination

    monkeypatch.setattr(run_pause, "_remote_owner", lambda sid: "proc-b")
    monkeypatch.setattr(coordination, "get", lambda: FakeCoordinator())
    out = run_pause.request_pause("s-remote", organization_id=ORG, by="ana")
    assert out["state"] == "pausing" and sent[0][:2] == ("proc-b", "run.pause")
    run_pause.request_resume("s-remote", organization_id=ORG, by="ana")
    assert sent[1][1] == "run.resume" and sent[1][2]["organization_id"] == ORG


# ---------------------------------------------------------------- routes


@pytest.fixture
def api(monkeypatch, pause_db):
    from app.api.routes import agent_run_work as routes
    from app.models.agent_conversation import AgentConversation
    from app.models.agent_run_ledger import AgentRunLedger
    from app.models.organization import Organization  # noqa: F401
    from app.models.user import User  # noqa: F401

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (AgentConversation, AgentRunLedger, AgentRunPause):
        model.__table__.create(engine, checkfirst=True)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(run_pause, "_db_factory", factory)
    monkeypatch.setattr(routes, "_org", lambda db, user, sid: ORG)
    flags = {"halted": False}
    monkeypatch.setattr(routes, "_halted", lambda org: flags["halted"])
    revived = []

    async def fake_revive(sid, org, conv, note, run_max_seconds=None):
        revived.append((sid, note, run_max_seconds))
        return True

    monkeypatch.setattr(routes, "revive_run", fake_revive)
    user = SimpleNamespace(id=1, email="lead@example.test", username="lead", organization_id=ORG,
                           is_superuser=False)
    app = FastAPI()
    app.include_router(routes.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    for dep in (require_viewer, require_analyst):
        app.dependency_overrides[dep] = lambda: user
    with TestClient(app) as client:
        yield SimpleNamespace(client=client, factory=factory, flags=flags, revived=revived,
                              audits=pause_db.audits)


def _register_on_portal(client, session_id):
    """Register a live run task on the TestClient's event loop."""
    async def _register():
        task = asyncio.get_running_loop().create_task(asyncio.sleep(3600))
        run_control.register_run(session_id, task, ORG)
        return task

    return client.portal.call(_register)


def test_pause_and_resume_routes(api):
    c = api.client
    assert c.post("/agent/sessions/s-r/pause", json={}).status_code == 409  # not running
    task = _register_on_portal(c, "s-r")
    try:
        r = c.post("/agent/sessions/s-r/pause", json={"reason": "change window"})
        assert r.status_code == 200 and r.json()["state"] == "pausing"
        assert c.post("/agent/sessions/s-r/pause", json={}).status_code == 409
        view = c.get("/agent/sessions/s-r/pause").json()
        assert view["paused"] and view["reason"] == "change window" and view["running"]
        r = c.post("/agent/sessions/s-r/resume")
        assert r.status_code == 200 and r.json()["resume_mode"] == "live"
        assert c.post("/agent/sessions/s-r/resume").status_code == 409
        actions = [a[0] for a in api.audits]
        assert "agent.run.pause" in actions and "agent.run.resume" in actions
        assert "agent.run.pause_refused" in actions and "agent.run.resume_refused" in actions
    finally:
        task.cancel()
        run_control.unregister_run("s-r", task)
        run_pause.purge_session_state("s-r")


def test_resume_rebuilds_a_paused_run_whose_process_ended(api):
    from datetime import datetime, timedelta

    from app.models.agent_conversation import AgentConversation

    with api.factory() as db:
        db.add(AgentConversation(session_id="s-dead", user_id=1, organization_id=ORG, mode="agent"))
        db.add(AgentRunPause(organization_id=ORG, session_id="s-dead", status="paused",
                             paused_at=datetime.utcnow(),
                             max_until=datetime.utcnow() + timedelta(hours=1),
                             checkpoint={"deadline_remaining_seconds": 300,
                                         "trace": [{"tool": "fireteam_dispatch"}]}))
        db.commit()
    hook_calls = []
    run_pause.ADMISSION_HOOK = lambda sid, org: hook_calls.append(sid) or (False, "concurrency cap")
    try:
        r = api.client.post("/agent/sessions/s-dead/resume")
        assert r.status_code == 429 and "cap" in r.json()["detail"]
    finally:
        run_pause.ADMISSION_HOOK = None
    r = api.client.post("/agent/sessions/s-dead/resume")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["resume_mode"] == "rebuilt" and body["revived"] is True
    [(sid, note, seconds)] = api.revived
    assert sid == "s-dead" and seconds == 300 and "fireteam_dispatch" in note
    assert _rows(api.factory, "s-dead")[0][0] == "resumed"
    assert api.client.post("/agent/sessions/s-dead/resume").status_code == 409


def test_pause_is_refused_under_emergency_stop_and_when_disabled(api, monkeypatch):
    api.flags["halted"] = True
    r = api.client.post("/agent/sessions/s-h/pause", json={})
    assert r.status_code == 409 and "emergency" in r.json()["detail"]
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_RUN_PAUSE_ENABLED", False)
    assert api.client.post("/agent/sessions/s-h/pause", json={}).status_code == 404


# ---------------------------------------------------------------- chat bridge heuristic


@pytest.mark.parametrize("text,question", [
    ("what is it doing?", True),
    ("why did it skip /admin", True),
    ("status", True),
    ("is the login form covered?", True),
    ("focus on the admin API", False),
    ("can you test /admin?", False),
    ("please check the export endpoint?", False),
    ("do not touch /billing", False),
    ("the reset token looks predictable", False),
])
def test_bridge_question_heuristic(text, question):
    from app.services.chat_bridge import looks_like_question

    assert looks_like_question(text) is question
