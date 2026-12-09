"""David agent: exploration graph, goal gate, budgets, goal intake and the
planner/worker engine loop. Uses an in-memory SQLite database and fakes for
the LLM, the specialist runner and the verifier, so no live target or model
provider is needed.
"""

from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import DavidAnchor, DavidEdge, DavidNode, DavidRun
from app.services.agent.david import budget as B
from app.services.agent.david import goal_gate as gg
from app.services.agent.david import goals as goals_mod
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S


@pytest.fixture
def Session():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    for model in (DavidRun, DavidNode, DavidEdge, DavidAnchor):
        model.__table__.create(engine)
    return sessionmaker(bind=engine)


@pytest.fixture
def db(Session):
    s = Session()
    yield s
    s.close()


class FakeLLM:
    """Returns canned ``.content`` strings from ``ainvoke``, in order."""

    def __init__(self, *responses):
        self._responses = list(responses) or ["{}"]
        self.calls = 0

    async def ainvoke(self, messages):
        r = self._responses[min(self.calls, len(self._responses) - 1)]
        self.calls += 1
        return SimpleNamespace(content=r)


# --- graph store ------------------------------------------------------------


def test_create_run_seeds_begin_node(db):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    assert run.status == "running"
    begins = gs.nodes_by_kind(db, run.id, S.KIND_BEGIN)
    assert len(begins) == 1


def test_add_node_rejects_bad_state(db):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    with pytest.raises(ValueError):
        gs.add_node(db, run.id, kind=S.KIND_GOAL, payload={}, state="running")


def test_claim_lease_is_exclusive_and_token_guards_finish(db):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, payload={"statement": "g"})
    gs.add_node(
        db, run.id, kind=S.KIND_INTENT, payload={"summary": "i"},
        parents=[goal.id], parent_edge=S.EDGE_SPAWNS, priority=5,
    )
    first = gs.claim_next_intent(db, run.id, owner="w1")
    assert first is not None and first.state == S.INTENT_RUNNING and first.owner == "w1"
    # A second claim finds nothing: the only intent is leased.
    assert gs.claim_next_intent(db, run.id, owner="w2") is None
    # A stale token cannot close the intent.
    assert gs.finish_intent(db, run.id, first.id, "stale", state=S.INTENT_DONE) is False
    assert gs.finish_intent(db, run.id, first.id, first.unclaim_token, state=S.INTENT_DONE) is True
    assert gs.work_in_flight(db, run.id) is False


def test_priority_orders_claims(db):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    g = gs.add_node(db, run.id, kind=S.KIND_GOAL, payload={"statement": "g"})
    gs.add_node(db, run.id, kind=S.KIND_INTENT, payload={"summary": "low"}, parents=[g.id],
                parent_edge=S.EDGE_SPAWNS, priority=2)
    gs.add_node(db, run.id, kind=S.KIND_INTENT, payload={"summary": "high"}, parents=[g.id],
                parent_edge=S.EDGE_SPAWNS, priority=9)
    claimed = gs.claim_next_intent(db, run.id, owner="w")
    assert (claimed.payload or {})["summary"] == "high"


# --- goal gate --------------------------------------------------------------


def _observed_fact(**over):
    base = dict(
        summary="dumped 1200 user rows",
        evidence_quote="rows=1200",
        confidence=S.CONFIDENCE_OBSERVED,
        source=S.SOURCE_TOOL_OUTPUT,
        provenance=S.PROVENANCE_RECORDED,
    )
    base.update(over)
    return base


def test_fact_proves_requires_verbatim_quote():
    out = "sqlmap: available databases; rows=1200 extracted"
    assert gg.fact_proves(_observed_fact(), cited_output=out)
    assert not gg.fact_proves(_observed_fact(evidence_quote="rows=9999"), cited_output=out)


def test_fact_from_target_response_never_proves():
    out = "rows=1200"
    v = gg.fact_proves(_observed_fact(source=S.SOURCE_TARGET_RESPONSE), cited_output=out)
    assert not v and "target-response" in v.reason


def test_fact_needs_observed_and_recorded():
    out = "rows=1200"
    assert not gg.fact_proves(_observed_fact(confidence=S.CONFIDENCE_INFERRED), cited_output=out)
    assert not gg.fact_proves(_observed_fact(provenance=S.PROVENANCE_UNVERIFIED), cited_output=out)


def test_finding_proves_needs_verified_bound_and_not_dismissed():
    p = {"verified": True, "title": "x on https://a.test"}
    assert gg.finding_proves(p, finding_status="confirmed", has_bound_proof=True)
    assert not gg.finding_proves(p, finding_status="false_positive", has_bound_proof=True)
    assert not gg.finding_proves({"verified": False}, finding_status="confirmed", has_bound_proof=True)
    assert not gg.finding_proves(p, finding_status="confirmed", has_bound_proof=False)


def test_finding_host_must_match_goal_host():
    p = {"verified": True}
    assert not gg.finding_proves(
        p, finding_status="confirmed", has_bound_proof=True,
        target_host="shop.test", finding_host="evil.test",
    )


def test_run_complete_only_when_no_open_goal_and_drained():
    assert gg.run_is_complete(0, work_in_flight=False)
    assert not gg.run_is_complete(1, work_in_flight=False)
    assert not gg.run_is_complete(0, work_in_flight=True)


# --- budgets ----------------------------------------------------------------


def test_child_budget_keeps_a_reserve():
    parent = B.Budget(tokens=100_000, turns=20)
    child = B.child_budget(parent, want_tokens=90_000, want_turns=18)
    # Reserve is max(5% , 20k) = 20k tokens and 2 turns; child is capped below.
    assert child.tokens == 80_000
    assert child.turns == 18


def test_near_limit_and_single_wrapup():
    rb = B.RunBudget(run=B.Budget(tokens=10_000, turns=1))
    assert rb.near_limit()  # below both floors
    assert rb.take_wrapup() is True
    assert rb.take_wrapup() is False  # only once


# --- goal intake ------------------------------------------------------------


def test_ambiguity_gate():
    assert goals_mod.goal_ambiguity_reason("hi")  # too short
    assert goals_mod.goal_ambiguity_reason("enumerate subdomains of example.com and report")
    assert not goals_mod.goal_ambiguity_reason("Prove SQLi on https://shop.test/search?q=1")
    assert not goals_mod.goal_ambiguity_reason("Review the handbook for policy gaps " + goals_mod.TARGETLESS_MARKER)


def test_constraint_extraction_prefers_deny():
    cs = goals_mod.extract_constraints(
        "Test https://a.test. Do not touch the billing system. You may brute force logins."
    )
    kinds = {c.kind for c in cs}
    assert "deny" in kinds and "allow" in kinds
    deny = [c for c in cs if c.kind == "deny"][0]
    assert "billing" in deny.text


@pytest.mark.asyncio
async def test_derive_goals_parses_model_json():
    llm = FakeLLM(
        '{"goals":[{"statement":"Prove IDOR on https://shop.test/api/orders",'
        '"vuln_class":"authorization"}],"constraints":[{"kind":"deny","text":"no DoS"}]}'
    )
    intake = await goals_mod.derive_goals(llm, "Assess https://shop.test for access-control bugs")
    assert intake.ok
    assert intake.goals[0].vuln_class == "authorization"
    assert any(c.kind == "deny" for c in intake.constraints)


@pytest.mark.asyncio
async def test_derive_goals_rejects_vague_without_model_call():
    llm = FakeLLM('{"goals":[{"statement":"should not be used"}]}')
    intake = await goals_mod.derive_goals(llm, "poke around")
    assert not intake.ok and llm.calls == 0


# --- engine loop -------------------------------------------------------------


@pytest.mark.asyncio
async def test_engine_proves_goal_from_verified_finding(Session):
    from app.services.agent.david.budget import Budget, RunBudget
    from app.services.agent.david.engine import EngineControl, run_engine
    from app.services.agent.david.worker import WorkerDeps

    db_factory = Session

    db = Session()
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1,
                        objective="https://shop.test")
    run_id = run.id
    gs.add_node(
        db, run_id, kind=S.KIND_GOAL,
        payload=S.GoalPayload(
            statement="Prove IDOR on https://shop.test/api/orders",
            vuln_class="authorization",
        ).to_dict(),
        vuln_class="authorization", origin="goals", priority=6,
    )
    db.close()

    planner_llm = FakeLLM(
        '{"intents":[{"summary":"Test IDOR on /api/orders","specialist":"auth_logic",'
        '"vuln_class":"authorization","priority":8}]}'
    )

    async def fake_specialist(*, profile, mission, targets, llm, tools_manager):
        return SimpleNamespace(
            summary="Swapped orderId and read another tenant's order.",
            key_findings=["other-tenant order readable by swapping orderId"],
            tool_calls=[1, 2],
            verdict="proven",
            stop_reason="done",
            error=None,
            rewrite_hint="",
            token_usage={"total_tokens": 1500},
        )

    async def fake_verify(tools_manager):
        return [{
            "title": "IDOR on https://shop.test/api/orders",
            "severity": "high",
            "vuln_class": "authorization",
            "finding_id": "v1",
            "verified": True,
        }]

    deps = WorkerDeps(
        llm=None,
        tools_manager=SimpleNamespace(),
        specialist_runner=fake_specialist,
        verify_candidates=fake_verify,
    )
    control = EngineControl(max_rounds=10, max_concurrency=1, no_progress_limit=3)
    rb = RunBudget(run=Budget(tokens=1_000_000, turns=100))

    result = await run_engine(
        db_factory, run_id,
        planner_llm=planner_llm, worker_deps=deps, run_budget=rb, control=control,
        targets=["https://shop.test"],
    )

    assert result.status == "done", result.reason
    assert result.goals_met == 1
    assert result.findings == 1

    db = Session()
    goals = gs.nodes_by_kind(db, run_id, S.KIND_GOAL)
    assert goals[0].state == S.GOAL_MET
    assert (goals[0].payload or {}).get("proven_by_node_id")
    db.close()


# --- read API / legend completeness -----------------------------------------


def test_legend_matches_state_vocabulary():
    leg = S.legend()
    assert leg["node_kinds"] == list(S.NODE_KINDS)
    assert leg["edge_types"] == list(S.EDGE_TYPES)
    # Every kind has its state list, and they match exactly.
    assert set(leg["node_states"]) == set(S.NODE_KINDS)
    for kind in S.NODE_KINDS:
        assert leg["node_states"][kind] == list(S.NODE_STATES[kind])


def test_graph_snapshot_exposes_every_live_kind(db):
    """A snapshot must carry one entry per node, whatever its kind — so the
    read API never silently drops a kind the agent can produce."""
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, payload={"statement": "g"})
    intent = gs.add_node(db, run.id, kind=S.KIND_INTENT, payload={"summary": "i"},
                         parents=[goal.id], parent_edge=S.EDGE_SPAWNS)
    gs.add_node(db, run.id, kind=S.KIND_FACT, state="confirmed", payload={"summary": "f"},
                parents=[intent.id], parent_edge=S.EDGE_YIELDS)
    gs.add_node(db, run.id, kind=S.KIND_FINDING, state="confirmed",
                payload={"title": "x", "verified": True},
                parents=[intent.id], parent_edge=S.EDGE_YIELDS)
    gs.add_node(db, run.id, kind=S.KIND_HINT, state="active", payload={"text": "h"})
    snap = gs.graph_snapshot(db, run.id)
    kinds = {n["kind"] for n in snap["nodes"]}
    # begin (from create_run) + the five added kinds.
    assert kinds == {S.KIND_BEGIN, S.KIND_GOAL, S.KIND_INTENT, S.KIND_FACT,
                     S.KIND_FINDING, S.KIND_HINT}
    for n in snap["nodes"]:
        assert set(n) >= {"id", "kind", "state", "payload"}


@pytest.mark.asyncio
async def test_engine_needs_attention_when_no_proof(Session):
    from app.services.agent.david.budget import Budget, RunBudget
    from app.services.agent.david.engine import EngineControl, run_engine
    from app.services.agent.david.worker import WorkerDeps

    db = Session()
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1,
                        objective="https://shop.test")
    run_id = run.id
    gs.add_node(
        db, run_id, kind=S.KIND_GOAL,
        payload=S.GoalPayload(statement="Prove RCE on https://shop.test").to_dict(),
        origin="goals", priority=6,
    )
    db.close()

    # Planner proposes nothing; no intents, no findings -> stalls out.
    planner_llm = FakeLLM('{"intents":[]}')

    async def fake_specialist(**_):
        raise AssertionError("no intent should be claimed")

    async def fake_verify(_):
        return []

    deps = WorkerDeps(
        llm=None, tools_manager=SimpleNamespace(),
        specialist_runner=fake_specialist, verify_candidates=fake_verify,
    )
    control = EngineControl(max_rounds=10, max_concurrency=1, no_progress_limit=2)
    rb = RunBudget(run=Budget(tokens=1_000_000, turns=100))

    result = await run_engine(
        Session, run_id,
        planner_llm=planner_llm, worker_deps=deps, run_budget=rb, control=control,
    )
    assert result.status == "needs_attention"
    assert result.goals_met == 0
