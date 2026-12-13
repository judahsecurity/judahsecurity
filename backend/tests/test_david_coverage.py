"""David ARTEX-parity, step 6: the coverage ledger and completeness."""

import json
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import (
    DavidActivity, DavidAnchor, DavidCoverageCell, DavidEdge, DavidHostState, DavidNode, DavidRun,
)
from app.services.agent.david import activity as act
from app.services.agent.david import agent_worker as aw
from app.services.agent.david import coverage as C
from app.services.agent.david import graph_store as gs
from app.services.agent.david import planner as P
from app.services.agent.david import state as S
from app.services.agent.david.engine import EngineResult


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (DavidRun, DavidNode, DavidEdge, DavidAnchor, DavidActivity, DavidHostState, DavidCoverageCell):
        model.__table__.create(engine)
    s = sessionmaker(bind=engine)()
    yield s
    s.close()


def _run(db, mode="track", vuln_class="ssti"):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    gs.add_node(db, run.id, kind=S.KIND_GOAL, vuln_class=vuln_class,
                payload={"statement": "Prove SSTI on https://shop.test/greeting", "vuln_class": vuln_class})
    gs.save_run_context(db, run.id, scope_targets=["https://shop.test/greeting"],
                        proof_bar=S.PROOF_BOUND_TRAFFIC)
    C.start(db, run.id, mode, ["https://shop.test/greeting"])
    it = gs.add_node(db, run.id, kind=S.KIND_INTENT, state=S.INTENT_RUNNING, payload={"summary": "probe"})
    return run.id, it


def _http(db, run_id, intent_id, url, status=200):
    out = json.dumps({"response": {"status": status, "url": url, "body_preview": "hello there"}})
    return act.record(db, run_id, intent_id, "replay_http_request", {"url": url, "method": "GET"},
                      {"success": True, "output": out})


def test_seed_uses_goal_classes_or_defaults(db):
    run_id, _ = _run(db)
    assert [(c.surface, c.risk_class) for c in C.cells(db, run_id)] == [("shop.test/greeting", "ssti")]
    other, _ = _run(db, vuln_class="")
    assert len(C.cells(db, other)) == len(C.DEFAULT_CLASSES)
    off, _ = _run(db, mode="off")
    assert C.cells(db, off) == [] and C.mode(db, off) == "off"
    C.start(db, run_id, "track", ["https://shop.test/greeting"])  # a resume adds nothing
    assert len(C.cells(db, run_id)) == 1


def test_surfaces_from_activity_are_in_scope_and_answered(db):
    run_id, it = _run(db)
    _http(db, run_id, it.id, "https://shop.test/api/orders?id=1")
    _http(db, run_id, it.id, "https://shop.test/missing", status=404)
    _http(db, run_id, it.id, "https://evil.test/x")
    C.sync(db, run_id)
    assert sorted(c.surface for c in C.cells(db, run_id)) == ["shop.test/api/orders", "shop.test/greeting"]


def test_worker_outcomes_are_validated(db):
    run_id, it = _run(db)
    mine = _http(db, run_id, it.id, "https://shop.test/greeting?m={{7*7}}")
    other_it = gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_DONE, payload={"summary": "x"})
    theirs = _http(db, run_id, other_it.id, "https://shop.test/greeting")
    base = {"surface": "https://shop.test/greeting", "risk_class": "ssti"}
    assert not C.record(db, run_id, it.id, {**base, "status": "reported", "evidence": [mine.id]})[0]
    assert not C.record(db, run_id, it.id, {**base, "status": "no_issue_found", "evidence": []})[0]
    assert not C.record(db, run_id, it.id, {**base, "status": "no_issue_found", "evidence": [theirs.id]})[0]
    assert not C.record(db, run_id, it.id, {**base, "status": "ruled_out", "reason": "nope"})[0]
    assert not C.record(db, run_id, it.id, {"surface": "https://evil.test/", "risk_class": "ssti",
                                            "status": "ruled_out", "reason": "not our host at all"})[0]
    ok, msg = C.record(db, run_id, it.id, {**base, "status": "no_issue_found", "evidence": [mine.id]})
    assert ok and "no_issue_found" in msg
    assert C.is_complete(db, run_id)


def test_reported_findings_win_and_follow_up_stays_open(db):
    run_id, it = _run(db)
    gs.add_node(db, run_id, kind=S.KIND_FINDING, state="confirmed", vuln_class="ssti",
                payload={"title": "SSTI", "target": "https://shop.test/greeting", "vuln_class": "ssti",
                         "verified": True})
    assert C.sync(db, run_id) == 1
    mine = _http(db, run_id, it.id, "https://shop.test/greeting")
    ok, msg = C.record(db, run_id, it.id, {"surface": "https://shop.test/greeting", "risk_class": "ssti",
                                           "status": "no_issue_found", "evidence": [mine.id]})
    assert not ok and "reported" in msg  # never downgraded
    ok, _ = C.record(db, run_id, it.id, {"surface": "https://shop.test/greeting", "risk_class": "xss",
                                         "status": "needs_follow_up", "reason": "needs a logged-in session"})
    assert ok and not C.is_complete(db, run_id)
    assert C.summary(db, run_id)["open"] == 1


def test_waiver_needs_a_reason_and_cannot_hide_a_finding(db):
    run_id, _ = _run(db)
    assert not C.waive(db, run_id, "shop.test/greeting", "ssti", "no")[0]
    assert C.waive(db, run_id, "https://shop.test/greeting", "ssti", "operator accepts this risk")[0]
    assert C.is_complete(db, run_id)
    assert not C.waive(db, run_id, "shop.test/nope", "ssti", "operator accepts this risk")[0]


def test_enforce_mode_goal_is_met_only_by_the_ledger(db):
    run_id, it = _run(db, mode="enforce")
    cov_goal = next(g for g in gs.open_goals(db, run_id) if C.is_coverage_goal(g))
    # A verified finding on another class proves the SSTI goal, not the coverage goal.
    fact = gs.add_node(db, run_id, kind=S.KIND_FACT, state="confirmed", payload={"summary": "x"})
    assert not P.prove_goal_with_fact(db, run_id, cov_goal.id, fact.id)[0]
    P.prove_open_goals(db, run_id)
    assert gs.get_node(db, run_id, cov_goal.id).state == S.GOAL_OPEN
    mine = _http(db, run_id, it.id, "https://shop.test/greeting")
    C.record(db, run_id, it.id, {"surface": "https://shop.test/greeting", "risk_class": "ssti",
                                 "status": "no_issue_found", "evidence": [mine.id]})
    P.prove_open_goals(db, run_id)
    assert gs.get_node(db, run_id, cov_goal.id).state == S.GOAL_MET
    C.start(db, run_id, "enforce", [])  # no second coverage goal on resume
    assert sum(1 for g in gs.nodes_by_kind(db, run_id, S.KIND_GOAL) if C.is_coverage_goal(g)) == 1


def test_planner_sees_the_frontier_and_worker_can_record(db):
    run_id, it = _run(db)
    ctx = P._planner_context(db, run_id)
    assert "Coverage frontier" in ctx and "shop.test/greeting ssti [uncovered]" in ctx
    mine = _http(db, run_id, it.id, "https://shop.test/greeting")
    r = aw._Run(db=db, run_id=run_id, intent=it, tools_manager=None)
    import asyncio
    out = asyncio.run(aw._apply_reply(r, {"actions": [{"record_coverage": {
        "surface": "https://shop.test/greeting", "risk_class": "ssti", "status": "no_issue_found",
        "evidence": [mine.id]}}]}, [], aw.GenericWorkerConfig()))
    assert out == ["coverage recorded: shop.test/greeting ssti = no_issue_found"]
    assert "0 open" in P._planner_context(db, run_id)


def test_completeness_rule(db):
    run_id, it = _run(db)
    assert not C.completeness(db, run_id, "done", C.NATURAL_DONE_REASON)["complete"]  # cell open
    C.waive(db, run_id, "shop.test/greeting", "ssti", "operator accepts this risk")
    assert C.completeness(db, run_id, "done", C.NATURAL_DONE_REASON)["complete"]
    assert not C.completeness(db, run_id, "done", gs.TIME_LIMIT_REASON)["complete"]
    assert not C.completeness(db, run_id, "needs_attention", "no progress")["complete"]
    off, _ = _run(db, mode="off")
    assert C.completeness(db, off, "done", C.NATURAL_DONE_REASON)["complete"]


def test_answer_says_when_silence_is_not_clean(db):
    from app.services.agent.david.runner import _coverage_lines

    run_id, _ = _run(db, vuln_class="")
    lines = _coverage_lines(db, run_id, EngineResult(status="done", reason=gs.TIME_LIMIT_REASON))
    text = "\n".join(lines)
    assert "Incomplete run: the absence of a finding is not a clean result." in text
    assert f"0/{len(C.DEFAULT_CLASSES)} surface x class cells examined" in text
    assert "shop.test/greeting" in text
