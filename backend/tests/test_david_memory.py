"""David ARTEX-parity, step 4: memory (traces, brief, todo, digests, lessons)."""

import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import (  # noqa: F401
    DAVID_MODELS,
    DavidActivity, DavidAnchor, DavidEdge, DavidHostState, DavidLesson, DavidLessonEvidence,
    DavidNode, DavidRun,
)
from app.services.agent.david import activity as act
from app.services.agent.david import agent_worker as aw
from app.services.agent.david import graph_store as gs
from app.services.agent.david import lessons as L
from app.services.agent.david import memory as M
from app.services.agent.david import planner as P
from app.services.agent.david import state as S


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in DAVID_MODELS:
        model.__table__.create(engine)
    s = sessionmaker(bind=engine)()
    yield s
    s.close()


def _run(db, org=1):
    run = gs.create_run(db, session_id="s", organization_id=org, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, payload={"statement": "Prove SSTI on https://shop.test"})
    return run.id, goal


def _intent(db, run_id, parent, state=S.INTENT_DONE, summary="probe", edge=S.EDGE_SPAWNS, **payload):
    return gs.add_node(db, run_id, kind=S.KIND_INTENT, state=state,
                       payload={"summary": summary, "outcome": {"verdict": "killed"}, **payload},
                       parents=[parent.id], parent_edge=edge)


def _fact(db, run_id, intent, summary="seen"):
    return gs.add_node(db, run_id, kind=S.KIND_FACT, state="confirmed", payload={"summary": summary},
                       parents=[intent.id], parent_edge=S.EDGE_YIELDS)


def _http(db, run_id, intent_id, path, body):
    out = json.dumps({"response": {"status": 200, "url": f"https://shop.test{path}", "body_preview": body}})
    return act.record(db, run_id, intent_id, "replay_http_request",
                      {"url": f"https://shop.test{path}", "method": "GET"}, {"success": True, "output": out})


# --- traces -------------------------------------------------------------------


def test_trace_list_get_and_search(db):
    run_id, goal = _run(db)
    a = _intent(db, run_id, goal, summary="probe search")
    b = _intent(db, run_id, goal, summary="probe login")
    s1 = _http(db, run_id, a.id, "/search", "Results for 49 widgets")
    _http(db, run_id, a.id, "/search?q=x", "Results for x")
    _http(db, run_id, b.id, "/login", "Invalid password")

    listed = M.list_traces(db, run_id)
    assert listed[0] == {"intent_id": a.id, "steps": 2, "state": S.INTENT_DONE, "summary": "probe search"}

    trace = M.get_trace(db, run_id, a.id, [s1.id])
    assert "2 steps" in trace and f"== {s1.id}" in trace and "49 widgets" in trace

    hits = M.search_traces(db, run_id, "results 49")
    assert s1.id in hits and "login" not in hits
    assert "no recorded step" in M.search_traces(db, run_id, "nothing-like-this")
    assert "refused" in M.search_traces(db, run_id, "x")
    # Another run's traces are not visible.
    other, _ = _run(db)
    assert "no recorded step" in M.search_traces(db, other, "widgets")


def test_worker_memory_actions_dispatch(db):
    run_id, goal = _run(db)
    a = _intent(db, run_id, goal)
    _http(db, run_id, a.id, "/p", "hello world")
    assert "hello world" in aw.memory_action(db, run_id, {"search_traces": {"query": "hello"}})
    assert "Trace of" in aw.memory_action(db, run_id, {"get_trace": {"intent_id": a.id}})
    assert a.id in aw.memory_action(db, run_id, {"list_traces": {}})
    assert "no digest" in aw.memory_action(db, run_id, {"expand_digest": {"id": "nope"}})
    assert aw.memory_action(db, run_id, {"finish": {}}) is None


# --- task brief ---------------------------------------------------------------


def test_task_brief_shows_peers_but_not_self(db):
    run_id, goal = _run(db)
    me = _intent(db, run_id, goal, state=S.INTENT_RUNNING, summary="me")
    peer = _intent(db, run_id, goal, state=S.INTENT_PAUSED, summary="peer", question="MFA code?")
    _fact(db, run_id, me, "the template engine is jinja2")
    brief = M.task_brief(db, run_id, exclude_intent=me.id)
    assert [p["id"] for p in brief["peer_intents"]] == [peer.id]
    assert brief["peer_intents"][0]["question"] == "MFA code?"
    assert brief["latest_facts"][0]["summary"] == "the template engine is jinja2"
    assert brief["open_goals"][0]["id"] == goal.id
    proj = aw.projection(db, run_id, me, ["https://shop.test"])
    assert "Task brief" in proj and "peer" in proj


# --- planner todo -------------------------------------------------------------


def test_planner_todo_replaces_keeps_and_renders(db):
    run_id, _ = _run(db)
    P.apply_plan(db, run_id, {"todo": [{"text": "map /api", "done": True}, "probe  /search  q", 7]}, 1)
    assert gs.run_context(db, run_id)["planner_todo"] == [
        {"text": "map /api", "done": True}, {"text": "probe /search q", "done": False}]
    P.apply_plan(db, run_id, {"intents": []}, 2)  # no todo key: kept
    assert len(gs.run_context(db, run_id)["planner_todo"]) == 2
    ctx = P._planner_context(db, run_id)
    assert "Your todo" in ctx and "[x] map /api" in ctx
    P.apply_plan(db, run_id, {"todo": []}, 3)  # explicit empty list clears it
    assert "Your todo" not in P._planner_context(db, run_id)


# --- cold-graph compaction ----------------------------------------------------


def _branches(db, run_id, goal, n=3):
    out = []
    for i in range(n):
        it = _intent(db, run_id, goal, summary=f"old probe {i}")
        out.append((it, _fact(db, run_id, it, f"old fact {i}")))
    return out


def test_compaction_folds_only_cold_nodes(db):
    run_id, goal = _run(db)
    cold = _branches(db, run_id, goal, 3)
    # A live intent built on a fact keeps that fact and its producer hot.
    base_it = _intent(db, run_id, goal, summary="base probe")
    base_fact = _fact(db, run_id, base_it, "base fact")
    live = _intent(db, run_id, goal, state=S.INTENT_OPEN, summary="next step")
    gs.add_edge(db, run_id, live.id, base_fact.id, S.EDGE_DERIVED_FROM)
    # A fact that proves a goal never folds.
    prover_it = _intent(db, run_id, goal, summary="prover")
    prover = _fact(db, run_id, prover_it, "proving fact")
    gs.add_edge(db, run_id, prover.id, goal.id, S.EDGE_PROVES)

    assert M.compact(db, run_id, min_cold=100) == 0  # below the threshold
    made = M.compact(db, run_id, min_cold=2)
    assert made == 1
    covered = M.covered_ids(db, run_id)
    for it, f in cold:
        assert it.id in covered and f.id in covered
    for keep in (base_it, base_fact, live, prover, goal):
        assert keep.id not in covered
    # The prover's intent is settled and cold: it folds with its siblings
    # (same anchor, the goal), while the proving fact itself stays visible.
    assert prover_it.id in covered
    assert M.compact(db, run_id, min_cold=2) == 0  # idempotent

    ctx = P._planner_context(db, run_id)
    assert "old fact 0" not in ctx.split("Digests of settled branches")[0]
    assert "Digests of settled branches" in ctx and "4 settled intent(s) (killed 4), 3 fact(s)" in ctx
    assert "base fact" in ctx


def test_digest_retires_when_a_member_turns_hot(db):
    run_id, goal = _run(db)
    cold = _branches(db, run_id, goal, 2)
    assert M.compact(db, run_id, min_cold=2) == 1
    (digest,) = M.active_digests(db, run_id)
    revived = _intent(db, run_id, goal, state=S.INTENT_OPEN, summary="revisit")
    gs.add_edge(db, run_id, revived.id, cold[0][1].id, S.EDGE_DERIVED_FROM)
    assert M.maintain(db, run_id) == 1
    assert gs.get_node(db, run_id, digest.id).state == S.DIGEST_RETIRED
    assert M.covered_ids(db, run_id) == {}


def test_expand_digest_via_planner_reply(db):
    run_id, goal = _run(db)
    _branches(db, run_id, goal, 2)
    M.compact(db, run_id, min_cold=2)
    (digest,) = M.active_digests(db, run_id)
    applied = P.apply_plan(db, run_id, {"expand": [digest.id, "digest_nope"]}, 1)
    assert applied.expanded == 1 and applied.changed
    assert any("digest_nope" in f for f in applied.feedback)
    ctx = P._planner_context(db, run_id)
    assert "Expanded digests you asked for" in ctx and "old fact 1" in ctx
    assert "Expanded digests" not in P._planner_context(db, run_id)  # shown once
    again = P.apply_plan(db, run_id, {"expand": [digest.id]}, 2)
    assert again.expanded == 0 and not again.changed  # no endless expand loop
    assert "old probe 0" in M.expand_digest(db, run_id, digest.id)


def test_snapshot_and_state_accept_digests(db):
    run_id, goal = _run(db)
    _branches(db, run_id, goal, 2)
    M.compact(db, run_id, min_cold=2)
    snap = gs.graph_snapshot(db, run_id)
    assert any(n["kind"] == S.KIND_DIGEST for n in snap["nodes"])
    assert sum(1 for e in snap["edges"] if e["type"] == S.EDGE_COVERS) == 4


# --- cross-run lessons --------------------------------------------------------


def _finding(db, run_id, intent, *, target="https://shop.test/search", state="confirmed", verified=True,
             **extra):
    return gs.add_node(db, run_id, kind=S.KIND_FINDING, state=state, vuln_class="ssti",
                       payload={"title": "SSTI in q", "target": target, "vuln_class": "ssti",
                                "verified": verified, "proof": S.PROOF_BOUND_TRAFFIC, **extra},
                       parents=[intent.id], parent_edge=S.EDGE_YIELDS)


def _proven_run(db, org=1, **finding):
    run_id, goal = _run(db, org)
    gs.save_run_context(db, run_id, proof_bar=S.PROOF_BOUND_TRAFFIC, scope_targets=["https://shop.test"])
    it = _intent(db, run_id, goal)
    return run_id, _finding(db, run_id, it, **finding)


def test_lesson_extraction_is_evidence_gated_and_idempotent(db):
    run_id, _ = _proven_run(db)
    _unverified_run, _ = _proven_run(db, verified=False, target="https://shop.test/other")
    assert L.extract_run(db, run_id) == 1
    assert L.extract_run(db, run_id) == 1
    assert L.extract_run(db, _unverified_run) == 0
    (lesson,) = db.query(DavidLesson).all()
    assert (lesson.kind, lesson.host, lesson.support, lesson.status) == ("positive", "shop.test", 1, "candidate")
    assert lesson.action.startswith("Confirmed ssti at /search")
    # A second run proving the same thing adds support, not a new lesson.
    run2, _ = _proven_run(db)
    L.extract_run(db, run2)
    db.refresh(lesson)
    assert lesson.support == 2 and db.query(DavidLesson).count() == 1


def test_lesson_selection_is_scoped_to_org_and_host(db):
    run_id, _ = _proven_run(db)
    L.extract_run(db, run_id)
    assert [x.host for x in L.select(db, 1, ["https://shop.test/x"])] == ["shop.test"]
    assert L.select(db, 2, ["https://shop.test"]) == []
    assert L.select(db, 1, ["https://other.test"]) == []
    assert L.select(db, 1, []) == []


def test_dismissal_withdraws_and_retires(db):
    run_id, f = _proven_run(db)
    L.extract_run(db, run_id)
    gs.update_node_state(db, run_id, f.id, "dismissed")
    L.extract_run(db, run_id)
    kinds = {x.kind: x for x in db.query(DavidLesson).all()}
    assert kinds["positive"].status == "retired" and kinds["positive"].support == 0
    assert kinds["negative"].support == 1
    assert kinds["negative"].action.endswith("(prior dismissed)")
    ev = db.query(DavidLessonEvidence).filter_by(lesson_id=kinds["positive"].id).one()
    assert ev.withdrawn_at is not None  # withdrawn, not deleted
    assert [x.kind for x in L.select(db, 1, ["https://shop.test"])] == ["negative"]


def test_retest_verdicts_shape_lessons(db):
    run_id, f = _proven_run(db, retest={"verdict": "proven", "intent_id": "intent_r1",
                                                "negative_control": {"activity_id": "act_c"}})
    L.extract_run(db, run_id)
    (pos,) = db.query(DavidLesson).all()
    assert pos.support == 2  # the finding and the reproducing retest
    gs.patch_payload(db, run_id, f.id, {"retest": {"verdict": "killed", "intent_id": "intent_r2"}})
    L.extract_run(db, run_id)
    kinds = {x.kind: x for x in db.query(DavidLesson).all()}
    assert kinds["caution"].support == 1 and "did not reproduce" in kinds["caution"].action
    db.refresh(pos)
    assert pos.support == 1  # the finding's own evidence withdrawn; the earlier retest stays


def test_prepare_modes(db):
    old, _ = _proven_run(db)
    L.extract_run(db, old)
    run_id, _ = _run(db)
    assert L.prepare(db, run_id, "off", ["https://shop.test"]) == ""
    assert "lessons_selected" not in gs.run_context(db, run_id)
    assert L.prepare(db, run_id, "shadow", ["https://shop.test"]) == ""
    ctx = gs.run_context(db, run_id)
    assert ctx["lessons_mode"] == "shadow" and len(ctx["lessons_selected"]) == 1
    block = L.prepare(db, run_id, "inject", ["https://shop.test"])
    assert "LESSONS FROM EARLIER RUNS" in block and "Confirmed ssti" in block
    assert "not proof" in block


def test_lesson_scope_keeps_ports_apart(db):
    run_id, _ = _proven_run(db, target="http://127.0.0.1:8765/greeting")
    L.extract_run(db, run_id)
    assert [x.host for x in L.select(db, 1, ["http://127.0.0.1:8765"])] == ["127.0.0.1:8765"]
    assert L.select(db, 1, ["http://127.0.0.1:8766"]) == []
    assert L.scope_host("https://shop.test:443/x") == "shop.test"
    assert L.scope_host("http://shop.test:80") == "shop.test"


# --- model-written digest bodies (ARTEX parity) --------------------------------


class _DigestLLM:
    def __init__(self, text="Probes 0-1 found no injection on /search; see intent ids."):
        self.text = text
        self.calls = []

    async def ainvoke(self, messages):
        from types import SimpleNamespace

        self.calls.append(messages)
        return SimpleNamespace(content=self.text, usage_metadata={})


def _factory(db):
    class _NoClose:
        def __init__(self, s):
            self._s = s

        def __getattr__(self, k):
            return getattr(self._s, k)

        def close(self):
            pass

    return lambda: _NoClose(db)


@pytest.mark.asyncio
async def test_model_writes_digest_body_and_planner_sees_it(db):
    run_id, goal = _run(db)
    _branches(db, run_id, goal, 2)
    assert M.compact(db, run_id, min_cold=2) == 1
    (digest,) = M.active_digests(db, run_id)
    llm = _DigestLLM()
    assert await M.write_digest_bodies(_factory(db), run_id, llm) == 1
    sent = llm.calls[0][1].content
    assert "old fact 0" in sent and "untrusted" in sent.lower()
    p = gs.get_node(db, run_id, digest.id).payload
    assert p["body"].startswith("Probes 0-1") and p["body_signature"] == p["signature"]
    assert "Probes 0-1 found no injection" in P._planner_context(db, run_id)
    assert M.digests_needing_body(db, run_id) == []  # written once


@pytest.mark.asyncio
async def test_digest_body_dropped_when_branch_revived(db):
    run_id, goal = _run(db)
    cold = _branches(db, run_id, goal, 2)
    M.compact(db, run_id, min_cold=2)
    (digest,) = M.active_digests(db, run_id)

    class Reviving(_DigestLLM):
        async def ainvoke(self, messages):
            revived = _intent(db, run_id, goal, state=S.INTENT_OPEN, summary="revisit")
            gs.add_edge(db, run_id, revived.id, cold[0][1].id, S.EDGE_DERIVED_FROM)
            M.maintain(db, run_id)
            return await super().ainvoke(messages)

    assert await M.write_digest_bodies(_factory(db), run_id, Reviving()) == 0
    assert "body" not in gs.get_node(db, run_id, digest.id).payload


@pytest.mark.asyncio
async def test_digest_scheduling_single_flight_and_cooldown(db):
    import asyncio

    run_id, goal = _run(db)
    _branches(db, run_id, goal, 2)
    M.compact(db, run_id, min_cold=2)
    now = [1000.0]
    llm = _DigestLLM()
    assert M.schedule_digest_bodies(_factory(db), run_id, llm, clock=lambda: now[0])
    assert not M.schedule_digest_bodies(_factory(db), run_id, llm, clock=lambda: now[0])  # running
    await M._digest_tasks[run_id] if run_id in M._digest_tasks else None
    await asyncio.sleep(0)
    assert run_id not in M._digest_running
    assert M.digests_needing_body(db, run_id) == []
    assert not M.schedule_digest_bodies(_factory(db), run_id, llm, clock=lambda: now[0] + 120)  # nothing due
    assert not M.schedule_digest_bodies(_factory(db), run_id, None)
    M.cancel_digest_bodies(run_id)
