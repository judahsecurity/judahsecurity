"""David gap batch 2: evidence roles, mid-run goals/constraints/hints, and
the advisory cross-run duplicate check."""

import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import DAVID_MODELS
from app.services.agent.david import activity as act
from app.services.agent.david import agent_worker as aw
from app.services.agent.david import controls as C
from app.services.agent.david import coverage as COV
from app.services.agent.david import graph_store as gs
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


URL = "https://shop.test/greeting"


def _run(db, session="s", org=1):
    run = gs.create_run(db, session_id=session, organization_id=org, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, vuln_class="ssti",
                       payload={"statement": f"Prove SSTI on {URL}", "vuln_class": "ssti"})
    gs.save_run_context(db, run.id, scope_targets=[URL], proof_bar=S.PROOF_BOUND_TRAFFIC)
    COV.start(db, run.id, "track", [URL])
    it = gs.add_node(db, run.id, kind=S.KIND_INTENT, state=S.INTENT_RUNNING, payload={"summary": "probe"},
                     parents=[goal.id], parent_edge=S.EDGE_SPAWNS)
    return run.id, goal, it


def _http(db, run_id, intent_id, body, q="x"):
    out = json.dumps({"response": {"status": 200, "url": f"{URL}?message={q}", "body_preview": body}})
    return act.record(db, run_id, intent_id, "replay_http_request",
                      {"url": f"{URL}?message={q}", "method": "GET"}, {"success": True, "output": out})


# --- evidence roles -------------------------------------------------------------


def test_quotes_must_come_from_proof_exchanges(db):
    run_id, _, it = _run(db)
    base = _http(db, run_id, it.id, "<p>Hello {{7*7}}</p>", "{{7*7}}-escaped")
    proof = _http(db, run_id, it.id, "<p>Hello 49</p>", "{{7*7}}")
    spec = {"target": URL, "poe_level": 3, "quotes": ["<p>Hello 49</p>"],
            "traffic": [{"activity_id": base.id, "role": "baseline", "note": "escaped input"},
                        {"activity_id": proof.id, "role": "proof", "note": "evaluated"}]}
    ok, why, rows = aw.verify_bound_finding(db, run_id, it.id, spec)
    assert ok, why
    # A quote that only appears in the baseline does not prove anything.
    bad = {**spec, "quotes": ["<p>Hello {{7*7}}</p>"]}
    assert "proof/verification" in aw.verify_bound_finding(db, run_id, it.id, bad)[1]
    only_base = {**spec, "traffic": [spec["traffic"][0]]}
    assert "at least one proof" in aw.verify_bound_finding(db, run_id, it.id, only_base)[1]
    odd = {**spec, "traffic": [{"activity_id": proof.id, "role": "magic"}]}
    assert "traffic role" in aw.verify_bound_finding(db, run_id, it.id, odd)[1]
    assert aw.traffic_refs({"activity_ids": [proof.id]}) == [
        {"activity_id": proof.id, "role": "proof", "note": ""}]


@pytest.mark.asyncio
async def test_finding_keeps_roles_and_optional_fields(db):
    run_id, _, it = _run(db)
    base = _http(db, run_id, it.id, "<p>Hello abc</p>", "abc")
    proof = _http(db, run_id, it.id, "<p>Hello 49</p>", "{{7*7}}")
    r = aw._Run(db=db, run_id=run_id, intent=it, tools_manager=None)
    msg = await aw.report_finding(r, {
        "title": "SSTI", "vuln_class": "ssti", "target": URL, "poe_level": 3, "quotes": ["<p>Hello 49</p>"],
        "traffic": [{"activity_id": base.id, "role": "baseline"}, {"activity_id": proof.id, "role": "proof"}],
        "counterevidence": "{{7*'7'}} also rendered", "confidence_rationale": "arithmetic evaluated"},
        aw.GenericWorkerConfig())
    assert "verified" in msg
    f = gs.nodes_by_kind(db, run_id, S.KIND_FINDING)[0].payload
    assert [t["role"] for t in f["traffic"]] == ["baseline", "proof"]
    assert f["counterevidence"].startswith("{{7") and f["confidence_rationale"] == "arithmetic evaluated"
    assert f["possible_duplicates"] == []


# --- cross-run duplicates -------------------------------------------------------


@pytest.mark.asyncio
async def test_same_root_cause_in_an_earlier_run_is_flagged_not_blocked(db):
    old_run, _, _ = _run(db, session="a")
    from app.services.agent.david.vocab import finding_fingerprint

    gs.add_node(db, old_run, kind=S.KIND_FINDING, state="confirmed", payload={
        **S.FindingPayload(title="SSTI earlier", vuln_class="ssti", target=URL, verified=True,
                           proof=S.PROOF_BOUND_TRAFFIC).to_dict(),
        "fingerprint": finding_fingerprint("ssti", URL, ""), "status": "fixed"})
    other_org, _, _ = _run(db, session="z", org=2)
    gs.add_node(db, other_org, kind=S.KIND_FINDING, state="confirmed", payload={
        **S.FindingPayload(title="other org", vuln_class="ssti", target=URL, verified=True).to_dict()})
    run_id, _, it = _run(db, session="b")
    proof = _http(db, run_id, it.id, "<p>Hello 49</p>", "{{7*7}}")
    r = aw._Run(db=db, run_id=run_id, intent=it, tools_manager=None)
    msg = await aw.report_finding(r, {"title": "SSTI again", "vuln_class": "ssti", "target": URL,
                                      "poe_level": 3, "quotes": ["<p>Hello 49</p>"],
                                      "activity_ids": [proof.id]}, aw.GenericWorkerConfig())
    assert "advisory: an earlier run recorded the same root cause" in msg and "marked fixed" in msg
    f = gs.nodes_by_kind(db, run_id, S.KIND_FINDING)[0].payload
    assert f["verified"] and [d["run_id"] for d in f["possible_duplicates"]] == [old_run]


# --- mid-run goals, constraints and hints ---------------------------------------


def test_operator_adds_goal_in_scope_and_coverage_follows(db):
    run_id, _, _ = _run(db)
    res = C.add_goal(db, run_id, "Prove SQL injection on https://shop.test/search", "sqli")
    assert res.ok
    goal = gs.get_node(db, run_id, res.node_id)
    assert goal.origin == "operator" and goal.payload["vuln_class"] == "sqli"
    assert any(c.risk_class == "sqli" for c in COV.cells(db, run_id))
    assert not C.add_goal(db, run_id, "Prove XSS on https://evil.test/x").ok
    assert not C.add_goal(db, run_id, "xss").ok


def test_operator_abandons_reopens_and_rewords_goals(db):
    run_id, goal, _ = _run(db)
    assert not C.update_goal(db, run_id, goal.id, "abandon").ok  # reason required
    assert C.update_goal(db, run_id, goal.id, "abandon", "out of the client's interest").ok
    assert gs.get_node(db, run_id, goal.id).state == S.GOAL_ABANDONED
    assert C.update_goal(db, run_id, goal.id, "reopen").ok
    assert not C.update_goal(db, run_id, goal.id, "edit", "Prove SSTI on https://evil.test/").ok
    assert C.update_goal(db, run_id, goal.id, "edit", f"Prove SSTI in the message parameter of {URL}").ok
    p = gs.get_node(db, run_id, goal.id).payload
    assert p["original_statement"].startswith("Prove SSTI on") and "message parameter" in p["statement"]


@pytest.mark.asyncio
async def test_constraints_reach_planner_and_worker_each_turn(db):
    run_id, _, it = _run(db)
    assert C.add_constraint(db, run_id, "No POST requests to /checkout").ok
    assert "No POST requests to /checkout" in aw._with_rules(db, run_id, "SYSTEM")
    seen = []

    class LLM:
        async def ainvoke(self, messages):
            from types import SimpleNamespace

            seen.append(messages[0].content)
            return SimpleNamespace(content="{}", usage_metadata={})

    from app.services.agent.david.budget import Budget

    await P._propose(db, run_id, LLM(), Budget(tokens=10**6, turns=10), 1)
    assert "No POST requests to /checkout" in seen[0]
    assert C.remove_constraint(db, run_id, 0).ok
    assert aw._with_rules(db, run_id, "SYSTEM") == "SYSTEM"
    assert C.add_hint(db, run_id, "The admin panel lives at /backstage").ok
    assert "/backstage" in P._planner_context(db, run_id)
