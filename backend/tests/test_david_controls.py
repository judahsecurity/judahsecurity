"""David ARTEX-parity, step 3: operator controls over a run's graph."""

import json
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import (
    DavidActivity, DavidAnchor, DavidEdge, DavidHostState, DavidNode, DavidRun,
)
from app.services.agent.david import agent_worker as aw
from app.services.agent.david import controls as C
from app.services.agent.david import graph_store as gs
from app.services.agent.david import ledger
from app.services.agent.david import state as S
from app.services.agent.david.budget import Budget


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (DavidRun, DavidNode, DavidEdge, DavidAnchor, DavidActivity, DavidHostState):
        model.__table__.create(engine)
    s = sessionmaker(bind=engine)()
    yield s
    s.close()


def _run(db):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, payload={"statement": "Prove SSTI on https://shop.test"})
    return run.id, goal


def _intent(db, run_id, goal, state=S.INTENT_OPEN, **payload):
    return gs.add_node(db, run_id, kind=S.KIND_INTENT, state=state,
                       payload={"summary": "probe", "goal_id": goal.id, **payload},
                       parents=[goal.id], parent_edge=S.EDGE_SPAWNS)


def test_answer_reopens_a_paused_intent_and_wakes_a_stopped_run(db):
    run_id, goal = _run(db)
    paused = _intent(db, run_id, goal, state=S.INTENT_PAUSED, question="CAPTCHA?")
    assert not C.answer_intent(db, run_id, paused.id, "  ").ok
    gs.set_run_status(db, run_id, "needs_attention", "waiting for the operator")
    res = C.answer_intent(db, run_id, paused.id, "solved it")
    assert res.ok and res.resume_required
    node = gs.get_node(db, run_id, paused.id)
    assert node.state == S.INTENT_OPEN and node.payload["operator_answer"] == "solved it"
    assert gs.get_run(db, run_id).status == "interrupted"
    assert not C.answer_intent(db, run_id, paused.id, "again").ok  # no longer paused
    hints = [h for h in gs.nodes_by_kind(db, run_id, S.KIND_HINT) if h.origin == "operator"]
    assert hints and hints[0].payload["action"] == "answered"


def test_steer_queues_and_refuses_finished_work(db):
    run_id, goal = _run(db)
    live = _intent(db, run_id, goal)
    for i in range(12):
        assert C.steer_intent(db, run_id, live.id, f"msg {i}").ok
    assert gs.get_node(db, run_id, live.id).payload["steer"][-1] == "msg 11"
    assert len(gs.get_node(db, run_id, live.id).payload["steer"]) == C.STEER_KEEP
    done = _intent(db, run_id, goal, state=S.INTENT_DONE)
    assert not C.steer_intent(db, run_id, done.id, "x").ok
    # Steering is not in the read API's payload.
    snap = gs.graph_snapshot(db, run_id)
    assert all("steer" not in n["payload"] for n in snap["nodes"])


def test_kill_rejects_the_running_workers_write_back(db):
    run_id, goal = _run(db)
    _intent(db, run_id, goal)
    claimed = gs.claim_next_intent(db, run_id, "w")
    token = claimed.unclaim_token
    assert C.kill_intent(db, run_id, claimed.id, "wrong host").ok
    node = gs.get_node(db, run_id, claimed.id)
    assert node.state == S.INTENT_STOPPED and node.payload["cancel_cause"] == C.CANCEL_OPERATOR_KILL
    assert not gs.finish_intent(db, run_id, claimed.id, token, state=S.INTENT_DONE)
    assert not C.kill_intent(db, run_id, claimed.id).ok


@pytest.mark.asyncio
async def test_generic_worker_stops_at_its_next_turn_after_a_kill(db):
    run_id, goal = _run(db)
    _intent(db, run_id, goal)
    intent = gs.claim_next_intent(db, run_id, "w")
    calls = {"n": 0}

    async def ainvoke(messages):
        calls["n"] += 1
        C.kill_intent(db, run_id, intent.id)
        return SimpleNamespace(content=json.dumps({"thought": "keep going"}), usage_metadata={})

    report = await aw.run_generic_intent(db, run_id, intent, llm=SimpleNamespace(ainvoke=ainvoke),
                                         tools_manager=SimpleNamespace(tools={}),
                                         budget=Budget(tokens=10_000, turns=10))
    assert calls["n"] == 1 and report.stop_reason == S.StopReason.OPERATOR


def test_rerun_copies_finished_work_and_reopens_its_hypothesis(db):
    run_id, goal = _run(db)
    hyp, _ = ledger.open_hypothesis(db, run_id, "message renders templates")
    ledger.close_hypothesis(db, run_id, hyp.id, "escaped", state=S.HYP_REFUTED)
    old = _intent(db, run_id, goal, state=S.INTENT_EXHAUSTED, hypothesis="message renders templates",
                  hypothesis_id=hyp.id)
    assert not C.rerun_intent(db, run_id, _intent(db, run_id, goal).id).ok  # still open
    gs.set_run_status(db, run_id, "done", "finished")
    res = C.rerun_intent(db, run_id, old.id)
    # Adding work to a finished run makes it resumable ("continue").
    assert res.ok and res.resume_required and gs.get_run(db, run_id).status == "interrupted"
    new = gs.get_node(db, run_id, res.node_id)
    assert new.state == S.INTENT_OPEN and new.payload["rerun_of"] == old.id
    assert new.payload["hypothesis_id"] == hyp.id
    assert gs.get_node(db, run_id, hyp.id).state == S.HYP_OPEN


def test_deepen_and_retest_queue_linked_intents_and_record_the_verdict(db):
    run_id, goal = _run(db)
    finding = gs.add_node(db, run_id, kind=S.KIND_FINDING, state="confirmed", payload=S.FindingPayload(
        title="SSTI", target="https://shop.test/greeting", vuln_class="ssti", verified=True).to_dict())
    gs.add_edge(db, run_id, finding.id, goal.id, S.EDGE_PROVES)
    deep = C.deepen_finding(db, run_id, finding.id, "look for file reads")
    assert deep.ok
    dn = gs.get_node(db, run_id, deep.node_id)
    assert dn.payload["parent_ids"] == [finding.id] and "file reads" in dn.payload["summary"]
    assert dn.payload["goal_id"] == goal.id

    rt = C.retest_finding(db, run_id, finding.id)
    assert rt.ok
    rn = gs.get_node(db, run_id, rt.node_id)
    gs.update_node_state(db, run_id, rn.id, S.INTENT_DONE, payload_updates={"outcome": {"verdict": "killed"}})
    assert C.sync_retests(db, run_id) == 1
    assert C.sync_retests(db, run_id) == 0
    assert gs.get_node(db, run_id, finding.id).payload["retest"]["verdict"] == "killed"
    assert not C.deepen_finding(db, run_id, "finding_nope").ok


def test_pause_resume_cancel(db):
    run_id, goal = _run(db)
    live = _intent(db, run_id, goal)
    assert C.pause_run(db, run_id).ok and gs.get_run(db, run_id).status == "paused"
    assert not C.pause_run(db, run_id).ok
    res = C.resume_run(db, run_id)
    assert res.ok and res.resume_required and gs.get_run(db, run_id).status == "interrupted"
    assert C.cancel_run(db, run_id).ok
    assert gs.get_run(db, run_id).status == "stopped"
    assert gs.get_node(db, run_id, live.id).state == S.INTENT_STOPPED
    assert not C.resume_run(db, run_id).ok


def test_planner_sees_operator_actions_as_trusted_notes(db):
    from app.services.agent.david.planner import _planner_context

    run_id, goal = _run(db)
    live = _intent(db, run_id, goal)
    C.steer_intent(db, run_id, live.id, "focus on the admin panel")
    assert "Operator actions (trusted)" in _planner_context(db, run_id)
    assert "focus on the admin panel" in _planner_context(db, run_id)


@pytest.mark.asyncio
async def test_engine_names_the_operator_wait(db):
    from app.services.agent.david.engine import _waiting_reason

    run_id, goal = _run(db)
    _intent(db, run_id, goal, state=S.INTENT_PAUSED, question="Solve the CAPTCHA?")
    reason = _waiting_reason(lambda: db, run_id)
    assert reason.startswith("waiting for the operator") and "CAPTCHA" in reason
