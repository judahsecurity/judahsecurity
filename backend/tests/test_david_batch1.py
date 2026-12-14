"""David gap batch 1: approval-gated tools, planner kill/steer, time and
budget awareness, per-intent pause and rerun-blocked."""

from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import DAVID_MODELS
from app.services.agent.david import agent_worker as aw
from app.services.agent.david import approvals
from app.services.agent.david import graph_store as gs
from app.services.agent.david import hostlock
from app.services.agent.david import outcome
from app.services.agent.david import state as S


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in DAVID_MODELS:
        model.__table__.create(engine)
    s = sessionmaker(bind=engine)()
    yield s
    s.close()


def _factory(db):
    class _NoClose:
        def __init__(self, s):
            self._s = s

        def __getattr__(self, k):
            return getattr(self._s, k)

        def close(self):
            pass

    return lambda: _NoClose(db)


def _run(db):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, payload={"statement": "Prove SQLi on https://shop.test/"})
    gs.save_run_context(db, run.id, scope_targets=["https://shop.test/"])
    it = gs.add_node(db, run.id, kind=S.KIND_INTENT, state=S.INTENT_RUNNING, payload={"summary": "probe"},
                     parents=[goal.id], parent_edge=S.EDGE_SPAWNS)
    return run.id, goal, it


# --- approval-gated tools -----------------------------------------------------


@pytest.mark.asyncio
async def test_pending_approval_reaches_ui_and_marks_the_intent(db):
    run_id, _, it = _run(db)
    seen = []

    async def ui(msg):
        seen.append(msg)

    cb = approvals.make_callback(ui, _factory(db))
    tok = hostlock.current_intent.set((it.id, "t"))
    try:
        await cb({"type": "pending_confirmation", "token": "tok1", "tool_name": "execute_sqlmap",
                  "tool_args": {"args": "-u https://shop.test/?id=1"}, "expires_at": 123})
        await cb({"type": "thinking", "thought": "x"})
    finally:
        hostlock.current_intent.reset(tok)
    assert [m["type"] for m in seen] == ["pending_confirmation", "thinking"]
    assert seen[0]["intent_id"] == it.id and seen[0]["agent"] == "david"
    p = gs.get_node(db, run_id, it.id).payload
    assert p["awaiting_approval"]["tool"] == "execute_sqlmap"
    log = gs.run_context(db, run_id)["approval_log"]
    assert log[0]["status"] == "pending" and log[0]["intent_id"] == it.id

    # Approved: the call ran; the wait clears and the log records it.
    assert approvals.settle(db, run_id, it.id, "execute_sqlmap", {"success": True, "output": "ok"}) == ""
    assert gs.get_node(db, run_id, it.id).payload["awaiting_approval"] is None
    assert gs.run_context(db, run_id)["approval_log"][0]["status"] == "approved"


@pytest.mark.asyncio
async def test_denied_or_expired_approval_is_told_and_recorded_as_blocked(db):
    run_id, _, it = _run(db)
    approvals.requested(db, it.id, {"token": "tok2", "tool_name": "execute_sqlmap"})
    note = approvals.settle(db, run_id, it.id, "execute_sqlmap",
                            {"success": False, "error": "confirmation_expired"})
    assert "nobody approved it in time" in note and "ask_operator" in note
    blocked = [f for f in gs.nodes_by_kind(db, run_id, S.KIND_FACT) if f.origin == "approval"]
    assert blocked[0].payload["outcome"] == "blocked"
    assert "approves execute_sqlmap" in blocked[0].payload["revisit_condition"]
    assert gs.run_context(db, run_id)["approval_log"][0]["status"] == "expired"
    note = approvals.settle(db, run_id, it.id, "run_intruder_batch", {"success": False, "error": "policy_denied"})
    assert "did not allow" in note
    rec = outcome.build(db, run_id)
    assert rec["approvals"]["counts"] == {"expired": 1, "denied by policy": 1}


@pytest.mark.asyncio
async def test_worker_relays_the_approval_outcome(db):
    run_id, _, it = _run(db)

    class TM:
        async def execute(self, tool, args):
            return {"success": False, "output": "Confirmation denied for 'execute_ffuf'.",
                    "error": "confirmation_denied"}

    r = aw._Run(db=db, run_id=run_id, intent=it, tools_manager=TM())
    msg = await aw._call_tool(r, "execute_ffuf", {"args": "-u https://shop.test/FUZZ"}, list(aw.WORKER_TOOLS))
    assert "did not allow execute_ffuf" in msg


# --- planner kill / steer -----------------------------------------------------

from app.services.agent.david import controls as C  # noqa: E402
from app.services.agent.david import planner as P  # noqa: E402
from app.services.agent.david.budget import Budget, RunBudget  # noqa: E402


def test_planner_kills_and_steers_live_work_within_limits(db):
    run_id, goal, it = _run(db)
    op = gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_OPEN, origin="operator_retest",
                     payload={"summary": "retest"})
    done = gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_DONE, payload={"summary": "old"})
    out = P.apply_plan(db, run_id, {
        "kill": [{"intent_id": it.id, "reason": "superseded by the confirmed finding"},
                 {"intent_id": op.id, "reason": "x"}, {"intent_id": done.id, "reason": "x"}],
        "steer": [{"intent_id": op.id, "message": "focus on the id parameter"},
                  {"intent_id": done.id, "message": "x"}],
    }, 1)
    assert out.killed == 1 and out.steered == 1 and out.changed
    node = gs.get_node(db, run_id, it.id)
    assert node.state == S.INTENT_STOPPED and node.payload["killed_by"] == "planner"
    assert node.blocked_reason.startswith("planner: superseded")
    assert any("requested by the operator" in f for f in out.feedback)
    assert any("already done" in f for f in out.feedback)
    assert gs.get_node(db, run_id, op.id).payload["planner_steer"] == ["focus on the id parameter"]
    # Planner guidance reaches the worker labelled as the planner's, not trusted operator text.
    assert gs.pop_steer(db, run_id, op.id) == []
    assert gs.pop_steer(db, run_id, op.id, key="planner_steer") == ["focus on the id parameter"]
    ctx = P._planner_context(db, run_id)
    assert '"by": "operator"' in ctx


# --- time and budget awareness ------------------------------------------------


def test_worker_start_uses_a_rolling_cost_estimate():
    rb = RunBudget(run=Budget(tokens=200_000, turns=100), worker_tokens=50_000, worker_turns=10)
    assert rb.worker_estimate() == (50_000, 10)
    rb.observe_worker(8_000, 3)
    rb.observe_worker(12_000, 4)
    assert rb.worker_estimate() == (10_000, 4)
    rb.run.spend(tokens=170_000, turns=0)  # ~30k left: a 50k-assumed worker would not start
    assert rb.can_start_worker()
    rb.run.spend(tokens=25_000, turns=0)
    assert not rb.can_start_worker()
    rb.observe_worker(0, 0)  # an empty outcome does not drag the estimate down
    assert rb.worker_estimate() == (10_000, 4)


def test_planner_sees_the_run_clock_and_focus_mode(db):
    from app.services.agent.david import engine as E

    run_id, _, _ = _run(db)
    rb = RunBudget(run=Budget(tokens=100_000, turns=100))
    control = E.EngineControl()
    E._save_clock(_factory(db), run_id, rb, control)
    ctx = P._planner_context(db, run_id)
    assert '"tokens_left": 100000' in ctx and "FOCUS MODE" not in ctx
    rb.run.spend(tokens=80_000, turns=10)
    control.meter = SimpleNamespace(price_limit_usd=4.0, cost_usd=1.0)
    E._save_clock(_factory(db), run_id, rb, control)
    clock = gs.run_context(db, run_id)["clock"]
    assert clock["fraction_left"] == 0.2 and clock["focus"] and clock["limit_usd"] == 4.0
    assert "FOCUS MODE" in P._planner_context(db, run_id)


# --- per-intent pause / resume, rerun blocked ---------------------------------


def test_operator_pauses_and_resumes_one_intent(db):
    run_id, _, it = _run(db)
    assert C.pause_intent(db, run_id, it.id, "hold this").ok
    node = gs.get_node(db, run_id, it.id)
    assert node.state == S.INTENT_PAUSED and node.unclaim_token == "" and node.payload["paused_by"] == "operator"
    assert gs.claim_next_intent(db, run_id, owner="w") is None
    assert not C.pause_intent(db, run_id, it.id).ok
    res = C.resume_intent(db, run_id, it.id)
    assert res.ok and gs.get_node(db, run_id, it.id).state == S.INTENT_OPEN
    # A worker's question is answered, not resumed.
    q = gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_PAUSED, payload={"question": "OTP?"})
    assert not C.resume_intent(db, run_id, q.id).ok


def test_rerun_blocked_queues_each_blocked_intent_once(db):
    run_id, goal, _ = _run(db)
    b1 = gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_BLOCKED, payload={"summary": "a", "goal_id": goal.id})
    b2 = gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_BLOCKED, payload={"summary": "b", "goal_id": goal.id})
    res = C.rerun_blocked(db, run_id)
    assert res.ok and "queued 2" in res.message
    reruns = {str((n.payload or {}).get("rerun_of")) for n in gs.nodes_by_kind(db, run_id, S.KIND_INTENT)}
    assert {b1.id, b2.id} <= reruns
    assert not C.rerun_blocked(db, run_id).ok  # already rerun
