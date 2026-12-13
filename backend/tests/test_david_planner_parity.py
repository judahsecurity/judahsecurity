"""David ARTEX-parity, step 2: the planner's ledgers and validation, the
seed intent, the discovery gate, and the event-driven scheduler.
In-memory SQLite and scripted models; no live target.
"""

import asyncio
import json
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import (
    DavidActivity, DavidAnchor, DavidEdge, DavidHostState, DavidNode, DavidRun,
)
from app.services.agent.david import activity as act
from app.services.agent.david import graph_store as gs
from app.services.agent.david import hostlock
from app.services.agent.david import ledger
from app.services.agent.david import planner as P
from app.services.agent.david import state as S
from app.services.agent.david.budget import Budget, RunBudget


@pytest.fixture
def Session():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    for model in (DavidRun, DavidNode, DavidEdge, DavidAnchor, DavidActivity, DavidHostState):
        model.__table__.create(engine)
    return sessionmaker(bind=engine)


@pytest.fixture
def db(Session):
    s = Session()
    yield s
    s.close()


class FakeLLM:
    def __init__(self, *responses):
        self.responses = [r if isinstance(r, str) else json.dumps(r) for r in responses] or ["{}"]
        self.calls = 0
        self.seen = []

    async def ainvoke(self, messages):
        self.seen.append(messages)
        r = self.responses[min(self.calls, len(self.responses) - 1)]
        self.calls += 1
        return SimpleNamespace(content=r)


def _run(db, statement="Prove SSTI on https://shop.test/greeting", vuln_class="ssti"):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL,
                       payload=S.GoalPayload(statement=statement, vuln_class=vuln_class).to_dict(),
                       vuln_class=vuln_class)
    gs.save_run_context(db, run.id, scope_targets=["https://shop.test"])
    return run.id, goal


def _observed_fact(db, run_id, quote="<p>49</p>", body="<h1>Greeting</h1><p>49</p>", intent_id="i1"):
    row = act.record(db, run_id, intent_id, "replay_http_request",
                     {"url": "https://shop.test/greeting?message={{7*7}}"},
                     {"success": True, "output": json.dumps({"response": {
                         "status": 200, "url": "https://shop.test/greeting", "body_preview": body,
                         "length": len(body)}})})
    return gs.add_node(db, run_id, kind=S.KIND_FACT, state="confirmed", payload=S.FactPayload(
        summary="7*7 rendered", evidence_quote=quote, confidence=S.CONFIDENCE_OBSERVED,
        source=S.SOURCE_TOOL_OUTPUT, provenance=S.PROVENANCE_RECORDED,
        provenance_activity_id=row.id, scope={"host": "shop.test", "path": "/greeting"},
    ).to_dict())


# --- hypothesis ledger --------------------------------------------------------


def test_hypothesis_reuse_variant_refusal_and_reopen(db):
    run_id, _ = _run(db)
    h, why = ledger.open_hypothesis(db, run_id, "The message parameter of /greeting is rendered by Jinja2")
    assert h is not None and not why
    again, _ = ledger.open_hypothesis(db, run_id, "the message parameter of /greeting is rendered by jinja2!")
    assert again.id == h.id  # a rewording of an open hypothesis reuses it

    assert ledger.close_hypothesis(db, run_id, h.id, "") == "closing a hypothesis needs a reason"
    assert ledger.close_hypothesis(db, run_id, h.id, "output is HTML-escaped literally") == ""
    refused, why = ledger.open_hypothesis(db, run_id, "The message parameter of /greeting is rendered by Jinja2 engine")
    assert refused is None and h.id in why and "reopen" in why

    old_fact = _observed_fact(db, run_id)  # recorded before... the close? No: after. Make one older.
    old_fact.created_at = gs.utcnow().replace(year=2000)
    db.commit()
    assert "new_evidence" in ledger.reopen_hypothesis(db, run_id, h.id, "try again", [old_fact.id])
    assert "reason" in ledger.reopen_hypothesis(db, run_id, h.id, "", [old_fact.id])
    fresh = _observed_fact(db, run_id)
    assert ledger.reopen_hypothesis(db, run_id, h.id, "a new param reflects", [fresh.id]) == ""
    node = gs.get_node(db, run_id, h.id)
    assert node.state == S.HYP_OPEN and node.payload["reopened"] == 1
    assert node.payload["new_evidence"] == [fresh.id]


def test_sync_hypotheses_supports_and_refutes(db):
    run_id, goal = _run(db)
    h1, _ = ledger.open_hypothesis(db, run_id, "alpha works")
    h2, _ = ledger.open_hypothesis(db, run_id, "beta works")
    for hyp, verdict in ((h1, "proven"), (h2, "killed")):
        gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_DONE, payload={
            "summary": hyp.payload["statement"], "hypothesis_id": hyp.id,
            "outcome": {"verdict": verdict, "summary": "checked"},
        }, parents=[goal.id], parent_edge=S.EDGE_SPAWNS)
    assert ledger.sync_hypotheses(db, run_id) == 2
    assert gs.get_node(db, run_id, h1.id).state == S.HYP_SUPPORTED
    refuted = gs.get_node(db, run_id, h2.id)
    assert refuted.state == S.HYP_REFUTED and "checked" in refuted.payload["close_reason"]


# --- planner reply validation -------------------------------------------------


def test_apply_plan_validates_parents_and_links_hypothesis(db):
    run_id, goal = _run(db)
    fact = _observed_fact(db, run_id)
    out = P.apply_plan(db, run_id, {"intents": [{
        "goal_id": goal.id, "summary": "Probe message for SSTI", "hypothesis": "message renders templates",
        "parent_ids": [fact.id, "fact_bogus", goal.id], "consumes": ["Session:User!"], "gains": ["rce"],
        "wait_for_lease": "https://shop.test/x", "not_before_seconds": 30,
    }]}, 1)
    assert out.created == 1
    assert sum("not a fact or finding" in f for f in out.feedback) == 2
    intent = gs.nodes_by_kind(db, run_id, S.KIND_INTENT)[0]
    p = intent.payload
    assert p["parent_ids"] == [fact.id] and p["goal_id"] == goal.id
    assert p["consumes"] == ["session:user"] and p["capability_gaps"] == ["session:user"]
    assert p["wait_for_lease"] == "shop.test" and p["not_before"]
    edges = {(e.type, e.dst_id) for e in gs.edges_from(db, run_id, intent.id)}
    assert (S.EDGE_TESTS, p["hypothesis_id"]) in edges and (S.EDGE_DERIVED_FROM, fact.id) in edges


def test_apply_plan_rejects_settled_hypothesis_and_its_rewording(db):
    run_id, goal = _run(db)
    h, _ = ledger.open_hypothesis(db, run_id, "message renders templates")
    ledger.close_hypothesis(db, run_id, h.id, "escaped")
    out = P.apply_plan(db, run_id, {"intents": [
        {"goal_id": goal.id, "summary": "Retry it", "hypothesis_id": h.id},
        {"goal_id": goal.id, "summary": "Retry differently", "hypothesis": "Message renders templates."},
    ]}, 1)
    assert out.created == 0 and len(out.feedback) == 2
    assert all("reopen" in f for f in out.feedback)


def test_feedback_reaches_the_next_planner_round(db):
    run_id, goal = _run(db)
    llm = FakeLLM({"intents": [{"goal_id": goal.id, "summary": "x", "parent_ids": ["nope"]}]},
                  {"intents": []})
    asyncio.run(P.propose_intents(db, run_id, llm, Budget(tokens=10_000, turns=5), 1))
    asyncio.run(P.propose_intents(db, run_id, llm, Budget(tokens=10_000, turns=5), 2))
    second = str(llm.seen[1][-1].content)
    assert "partly refused" in second and "'nope'" in second


def test_prove_goal_with_an_observed_cited_fact(db):
    run_id, goal = _run(db)
    fact = _observed_fact(db, run_id)
    out = P.apply_plan(db, run_id, {"prove_goal": [{"goal_id": goal.id, "fact_id": fact.id}]}, 1)
    assert out.goals_proven == 1
    assert gs.get_node(db, run_id, goal.id).state == S.GOAL_MET


def test_prove_goal_refusals(db):
    run_id, goal = _run(db)
    bad = _observed_fact(db, run_id, quote="<p>50</p>")
    ok, why = P.prove_goal_with_fact(db, run_id, goal.id, bad.id)
    assert not ok and "verbatim" in why
    good = _observed_fact(db, run_id)
    gs.save_run_context(db, run_id, proof_bar=S.PROOF_PLATFORM)
    ok, why = P.prove_goal_with_fact(db, run_id, goal.id, good.id)
    assert not ok and "platform finding" in why
    gs.save_run_context(db, run_id, proof_bar=S.PROOF_BOUND_TRAFFIC)
    gs.update_node_state(db, run_id, good.id, "confirmed", payload_updates={"negative": True})
    assert not P.prove_goal_with_fact(db, run_id, goal.id, good.id)[0]
    other_run, other_goal = _run(db, statement="Prove SSTI on https://evil.test/")
    fact = _observed_fact(db, other_run)
    ok, why = P.prove_goal_with_fact(db, other_run, other_goal.id, fact.id)
    assert not ok and "asset" in why


def test_wait_must_cite_pending_work(db):
    run_id, goal = _run(db)
    out = P.apply_plan(db, run_id, {"wait": {"reason": "login first", "prerequisites": ["intent_x"]}}, 1)
    assert not out.waiting and "wait refused" in out.feedback[0]
    pending = gs.add_node(db, run_id, kind=S.KIND_INTENT, payload={"summary": "log in"},
                          parents=[goal.id], parent_edge=S.EDGE_SPAWNS)
    out = P.apply_plan(db, run_id, {"wait": {"reason": "login first", "prerequisites": [pending.id]}}, 1)
    assert out.waiting and pending.id in out.wait_reason


# --- capabilities and lease waits at claim time --------------------------------


def test_capabilities_are_held_after_a_proven_gain(db):
    run_id, goal = _run(db)
    assert ledger.held_capabilities(db, run_id) == set()
    gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_DONE, payload={
        "summary": "login", "gains": ["session:user"], "outcome": {"verdict": "proven"}})
    gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_DONE, payload={
        "summary": "admin", "gains": ["session:admin"], "outcome": {"verdict": "killed"}})
    assert ledger.held_capabilities(db, run_id) == {"session:user"}


def test_enforce_mode_and_lease_waits_skip_at_claim(db):
    from app.services.agent.david.engine import EngineControl, _claim_skip

    run_id, goal = _run(db)
    gs.add_node(db, run_id, kind=S.KIND_INTENT, priority=9, payload={
        "summary": "needs admin", "consumes": ["session:admin"]})
    gs.add_node(db, run_id, kind=S.KIND_INTENT, priority=8, payload={
        "summary": "needs lease", "wait_for_lease": "shop.test"})
    gs.add_node(db, run_id, kind=S.KIND_INTENT, priority=1, payload={"summary": "free"})
    hostlock.acquire(db, run_id, "shop.test", "someone")

    shadow = _claim_skip(db, run_id, EngineControl(capability_mode="shadow"))
    first = gs.claim_next_intent(db, run_id, "w", skip=shadow)
    assert first.payload["summary"] == "needs admin"  # shadow: gaps do not block

    enforce = _claim_skip(db, run_id, EngineControl(capability_mode="enforce"))
    gs.add_node(db, run_id, kind=S.KIND_INTENT, priority=9, payload={
        "summary": "needs admin 2", "consumes": ["session:admin"]})
    nxt = gs.claim_next_intent(db, run_id, "w", skip=enforce)
    assert nxt.payload["summary"] == "free"  # lease held, capability missing: both skipped
    hostlock.release_for_intent(db, run_id, "someone")
    nxt = gs.claim_next_intent(db, run_id, "w", skip=_claim_skip(db, run_id, EngineControl(capability_mode="enforce")))
    assert nxt.payload["summary"] == "needs lease"


# --- discovery gate and seed ----------------------------------------------------


def _activity(db, run_id, tool, url="", method="GET", ok=True):
    out = {"success": ok, "output": json.dumps({"response": {"status": 200, "url": url, "body_preview": "x",
                                                              "length": 1}}) if url else "done"}
    args = {"url": url, "method": method} if url else {}
    act.record(db, run_id, "i", tool, args, out)


def test_discovery_status_tracks_the_five_checks(db):
    run_id, _ = _run(db)
    assert ledger.missing_discovery(db, run_id) == list(ledger.DISCOVERY_CHECKS)
    _activity(db, run_id, "execute_ffuf")
    _activity(db, run_id, "replay_http_request", "https://shop.test/api/v1/users")
    _activity(db, run_id, "get_parameter_inventory")
    for m in ("GET", "POST", "PUT"):
        _activity(db, run_id, "replay_http_request", "https://shop.test/api/v1/users", method=m)
    assert ledger.missing_discovery(db, run_id) == ["docs_js"]
    _activity(db, run_id, "replay_http_request", "https://shop.test/static/app.js")
    assert ledger.missing_discovery(db, run_id) == []


@pytest.mark.asyncio
async def test_plan_round_gates_an_empty_plan_on_missing_discovery(Session):
    db = Session()
    run_id, goal = _run(db)
    llm = FakeLLM({"intents": []})
    res = await P.plan_round(db, run_id, llm, Budget(tokens=10_000, turns=10), 1, discovery_gate=True)
    assert res.intents_created == 1 and res.graph_changed
    intent = gs.nodes_by_kind(db, run_id, S.KIND_INTENT)[0]
    assert intent.origin == "discovery_gate" and "wordlist" in intent.payload["hypothesis"]
    # Not while work is in flight, and at most DISCOVERY_GATE_MAX times.
    res = await P.plan_round(db, run_id, llm, Budget(tokens=10_000, turns=10), 2, discovery_gate=True)
    assert res.intents_created == 0
    gs.update_node_state(db, run_id, intent.id, S.INTENT_EXHAUSTED)
    for n in range(3, 6):
        await P.plan_round(db, run_id, llm, Budget(tokens=10_000, turns=10), n, discovery_gate=True)
        for i in gs.nodes_by_kind(db, run_id, S.KIND_INTENT, [S.INTENT_OPEN]):
            gs.update_node_state(db, run_id, i.id, S.INTENT_EXHAUSTED)
    gated = [i for i in gs.nodes_by_kind(db, run_id, S.KIND_INTENT) if i.origin == "discovery_gate"]
    assert len(gated) == P.DISCOVERY_GATE_MAX
    db.close()


def test_seed_intent_once_with_a_bigger_budget(Session):
    from app.services.agent.david.engine import EngineControl, _seed_intent

    db = Session()
    run_id, _ = _run(db)
    db.close()
    control = EngineControl(seed=True)
    assert _seed_intent(Session, run_id, control, 1)
    assert not _seed_intent(Session, run_id, control, 2)
    db = Session()
    seed = gs.nodes_by_kind(db, run_id, S.KIND_INTENT)[0]
    assert seed.origin == "seed" and seed.priority == 10 and seed.payload["budget_fraction"] == 0.2
    assert seed.payload["hypothesis_id"]
    db.close()
    rb = RunBudget(run=Budget(tokens=1_000_000, turns=100))
    assert rb.worker_budget(0.2).tokens > rb.worker_budget().tokens
    assert rb.worker_budget(0.2).tokens <= 200_000


# --- event-driven scheduler -----------------------------------------------------


@pytest.mark.asyncio
async def test_event_scheduler_fills_slots_without_waiting_for_the_slowest(Session):
    from app.services.agent.david.engine import EngineControl, run_engine
    from app.services.agent.david.worker import WorkerDeps

    db = Session()
    run_id, goal = _run(db, statement="Prove IDOR on https://shop.test/api/orders", vuln_class="authorization")
    goal = SimpleNamespace(id=goal.id)
    db.close()
    planner = FakeLLM({"intents": [
        {"goal_id": goal.id, "summary": "slow probe", "hypothesis": "slow path"},
        {"goal_id": goal.id, "summary": "fast probe one", "hypothesis": "fast one"},
        {"goal_id": goal.id, "summary": "fast probe two", "hypothesis": "fast two"},
    ]}, {"intents": []})
    order = []
    release_slow = asyncio.Event()

    async def worker(*, profile, mission, targets, llm, tools_manager):
        if "slow" in mission:
            await release_slow.wait()
        order.append(mission.split("\n")[0])
        if len(order) == 2:
            release_slow.set()
        return SimpleNamespace(summary="ok", key_findings=[], tool_calls=[1], verdict="killed",
                               stop_reason="done", error=None, rewrite_hint="", token_usage={})

    async def no_verify(_):
        return []

    deps = WorkerDeps(llm=None, tools_manager=SimpleNamespace(), specialist_runner=worker,
                      verify_candidates=no_verify)
    control = EngineControl(max_rounds=20, max_concurrency=2, no_progress_limit=2, scheduler="events",
                            planner_debounce_seconds=0.0)
    result = await asyncio.wait_for(run_engine(
        Session, run_id, planner_llm=planner, worker_deps=deps,
        run_budget=RunBudget(run=Budget(tokens=1_000_000, turns=100)), control=control,
        targets=["https://shop.test"],
    ), timeout=20)
    # With two slots, the third intent ran while the slow one was still going.
    assert order[:2] == ["fast probe one", "fast probe two"] and order[2] == "slow probe"
    assert result.status == "needs_attention"


@pytest.mark.asyncio
async def test_event_scheduler_proves_a_goal(Session):
    from app.services.agent.david.engine import EngineControl, run_engine
    from app.services.agent.david.worker import WorkerDeps

    db = Session()
    run_id, goal = _run(db, statement="Prove IDOR on https://shop.test/api/orders", vuln_class="authorization")
    goal = SimpleNamespace(id=goal.id)
    db.close()
    planner = FakeLLM({"intents": [{"goal_id": goal.id, "summary": "Swap orderId", "vuln_class": "authorization"}]})

    async def worker(**_):
        return SimpleNamespace(summary="read another tenant's order", key_findings=[], tool_calls=[1],
                               verdict="proven", stop_reason="done", error=None, rewrite_hint="",
                               token_usage={})

    async def verify(_):
        return [{"title": "IDOR", "target": "https://shop.test/api/orders", "vuln_class": "authorization",
                 "finding_id": "f1", "candidate_id": "c1", "verified": True, "severity": "high"}]

    deps = WorkerDeps(llm=None, tools_manager=SimpleNamespace(), specialist_runner=worker,
                      verify_candidates=verify)
    control = EngineControl(max_rounds=10, max_concurrency=2, scheduler="events", planner_debounce_seconds=0.0)
    result = await asyncio.wait_for(run_engine(
        Session, run_id, planner_llm=planner, worker_deps=deps,
        run_budget=RunBudget(run=Budget(tokens=1_000_000, turns=100)), control=control,
        targets=["https://shop.test"],
    ), timeout=20)
    assert result.status == "done" and result.goals_met == 1 and result.findings == 1


@pytest.mark.asyncio
async def test_valid_wait_is_not_a_stall_while_its_work_runs(Session):
    from app.services.agent.david.engine import EngineControl, run_engine
    from app.services.agent.david.worker import WorkerDeps

    db = Session()
    run_id, goal = _run(db, statement="Prove IDOR on https://shop.test/api/orders", vuln_class="authorization")
    goal = SimpleNamespace(id=goal.id)
    db.close()
    state = {"n": 0}

    class Planner:
        async def ainvoke(self, messages):
            state["n"] += 1
            if state["n"] == 1:
                return SimpleNamespace(content=json.dumps({"intents": [
                    {"goal_id": goal.id, "summary": "long login flow", "hypothesis": "login works"}]}))
            d = Session()
            try:
                ids = [i.id for i in gs.nodes_by_kind(d, run_id, S.KIND_INTENT)]
            finally:
                d.close()
            return SimpleNamespace(content=json.dumps({"wait": {"reason": "login first", "prerequisites": ids}}))

    async def worker(**_):
        return SimpleNamespace(summary="still logging in", key_findings=[], tool_calls=[1], verdict="killed",
                               stop_reason="done", error=None, rewrite_hint="", token_usage={})

    async def no_verify(_):
        return []

    deps = WorkerDeps(llm=None, tools_manager=SimpleNamespace(), specialist_runner=worker,
                      verify_candidates=no_verify)
    control = EngineControl(max_rounds=6, max_concurrency=1, no_progress_limit=2)
    result = await run_engine(Session, run_id, planner_llm=Planner(), worker_deps=deps,
                              run_budget=RunBudget(run=Budget(tokens=1_000_000, turns=100)),
                              control=control, targets=["https://shop.test"])
    # Waiting on finished work is a stall: the run stops on the stall limit.
    assert result.status == "needs_attention" and "no progress" in result.reason
