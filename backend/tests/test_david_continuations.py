"""David ARTEX-parity, step 7: continuations, retest negative control,
and the deterministic target fingerprint."""

import json

import pytest
from types import SimpleNamespace
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import (  # noqa: F401
    DAVID_MODELS,
    DavidActivity, DavidAnchor, DavidEdge, DavidHostState, DavidNode, DavidRun,
)
from app.services.agent.david import activity as act
from app.services.agent.david import agent_worker as aw
from app.services.agent.david import controls as C
from app.services.agent.david import fingerprint as F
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


def _run(db):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, payload={"statement": "Prove IDOR on https://shop.test"})
    return run.id, goal


def _running(db, run_id, goal, **payload):
    gs.add_node(db, run_id, kind=S.KIND_INTENT, payload={"summary": "probe", **payload},
                parents=[goal.id], parent_edge=S.EDGE_SPAWNS)
    return gs.claim_next_intent(db, run_id, owner="w")


def _http(db, run_id, intent_id, url, body="Order 42 belongs to alice"):
    out = json.dumps({"response": {"status": 200, "url": url, "body_preview": body}})
    return act.record(db, run_id, intent_id, "replay_http_request", {"url": url, "method": "GET"},
                      {"success": True, "output": out})


# --- continuations ------------------------------------------------------------


def test_fact_outcomes_checkpoints_and_revisit(db):
    run_id, goal = _run(db)
    it = _running(db, run_id, goal)
    row = _http(db, run_id, it.id, "https://shop.test/api/orders/42")
    inc = aw.record_fact(db, run_id, it.id, {
        "summary": "walked orders 1-40", "outcome": "incomplete",
        "checkpoint": {"done": "ids 1-40 as bob", "remaining": "ids 41-100", "junk": "x"}})
    blk = aw.record_fact(db, run_id, it.id, {
        "summary": "admin panel needs MFA", "outcome": "blocked", "revisit_condition": "operator supplies an MFA code"})
    fake = aw.record_fact(db, run_id, it.id, {"summary": "trust me", "outcome": "verified"})
    real = aw.record_fact(db, run_id, it.id, {"summary": "42 is alice's", "outcome": "verified",
                                              "activity_id": row.id, "evidence_quote": "belongs to alice"})
    assert inc.checkpoint == {"done": "ids 1-40 as bob", "remaining": "ids 41-100"}
    assert blk.revisit_condition == "operator supplies an MFA code"
    assert fake.outcome == "" and real.outcome == "verified"
    neg = aw.record_fact(db, run_id, it.id, {"summary": "no", "outcome": "negative"})
    assert neg.negative

    ctx = P._planner_context(db, run_id)
    assert "Continuations" in ctx and "remaining: ids 41-100" in ctx and "blocked until: operator supplies" in ctx
    assert "INCOMPLETE work, never a negative" in P._PLAN_SYSTEM


def test_unfinished_facts_cannot_prove_a_goal(db):
    run_id, goal = _run(db)
    it = _running(db, run_id, goal)
    row = _http(db, run_id, it.id, "https://shop.test/api/orders/42")
    aw.record_fact(db, run_id, it.id, {"summary": "partial", "outcome": "incomplete",
                                       "activity_id": row.id, "evidence_quote": "belongs to alice"})
    fact = gs.nodes_by_kind(db, run_id, S.KIND_FACT)[-1]
    ok, why = P.prove_goal_with_fact(db, run_id, goal.id, fact.id)
    assert not ok and "unfinished" in why


def test_continuations_page_through(db):
    run_id, goal = _run(db)
    it = _running(db, run_id, goal)
    for i in range(P.CONTINUATIONS_PAGE + 3):
        aw.record_fact(db, run_id, it.id, {"summary": f"step {i}", "outcome": "incomplete",
                                           "checkpoint": {"done": f"part {i}", "remaining": "rest"}})
    assert "page 1 of 2" in P._planner_context(db, run_id)
    P.apply_plan(db, run_id, {"continuations": {"page": 2}}, 1)
    ctx = P._planner_context(db, run_id)
    assert "page 2 of 2" in ctx and "step 0" in ctx
    assert "page 1 of 2" in P._planner_context(db, run_id)  # back to the newest next time


def test_wrap_up_prompt_asks_for_a_checkpoint():
    assert "checkpoint" in aw._WRAPUP_PROMPT and "revisit_condition" in aw._WRAPUP_PROMPT


# --- retest negative control --------------------------------------------------


@pytest.mark.asyncio
async def test_retest_proven_needs_a_negative_control(db):
    run_id, goal = _run(db)
    finding = gs.add_node(db, run_id, kind=S.KIND_FINDING, state="confirmed",
                          payload={"title": "IDOR", "target": "https://shop.test/api/orders/42", "verified": True})
    assert C.retest_finding(db, run_id, finding.id).ok
    it = gs.claim_next_intent(db, run_id, owner="w")
    assert it.payload["retest_of"] == finding.id and "negative" in it.payload["summary"]
    hit = _http(db, run_id, it.id, "https://shop.test/api/orders/42")
    control = _http(db, run_id, it.id, "https://shop.test/api/orders/7", body="Order 7 belongs to bob")
    r = aw._Run(db=db, run_id=run_id, intent=it, tools_manager=None)
    out = await aw._apply_reply(r, {"actions": [{"finish": {"verdict": "proven", "summary": "still there"}}]},
                                [], aw.GenericWorkerConfig())
    assert not r.finished and "negative_control" in out[0]
    out = await aw._apply_reply(r, {"actions": [{"finish": {
        "verdict": "proven", "summary": "still there",
        "negative_control": {"activity_id": control.id, "note": "bob's own order returns bob's data only"}}}]},
        [], aw.GenericWorkerConfig())
    assert r.finished and r.report.verdict == "proven"
    assert gs.get_node(db, run_id, it.id).payload["negative_control"]["activity_id"] == control.id
    assert hit.id  # the reproducing request is recorded too

    # The finding records the verdict with its control once the retest settles.
    gs.update_node_state(db, run_id, it.id, S.INTENT_DONE,
                         payload_updates={"outcome": {"verdict": "proven"}})
    C.sync_retests(db, run_id)
    fp = gs.get_node(db, run_id, finding.id).payload
    assert fp["retest_status"] == "reproduced" and fp["retest"]["negative_control"]["activity_id"] == control.id


@pytest.mark.asyncio
async def test_killed_retest_needs_a_control_to_count_as_fixed(db):
    run_id, goal = _run(db)
    plain = _running(db, run_id, goal)
    r = aw._Run(db=db, run_id=run_id, intent=plain, tools_manager=None)
    await aw._apply_reply(r, {"actions": [{"finish": {"verdict": "proven", "summary": "x"}}]}, [],
                          aw.GenericWorkerConfig())
    assert r.finished  # not a retest: no control needed

    finding = gs.add_node(db, run_id, kind=S.KIND_FINDING, state="confirmed",
                          payload={"title": "IDOR", "target": "https://shop.test/x", "verified": True})
    C.retest_finding(db, run_id, finding.id)
    it = gs.claim_next_intent(db, run_id, owner="w")
    gs.update_node_state(db, run_id, it.id, S.INTENT_DONE, payload_updates={"outcome": {"verdict": "killed"}})
    C.sync_retests(db, run_id)
    fp = gs.get_node(db, run_id, finding.id).payload
    assert fp["retest_status"] == "inconclusive" and "status" not in fp

    # With a valid control, a killed retest is "fixed".
    C.retest_finding(db, run_id, finding.id)
    it2 = gs.claim_next_intent(db, run_id, owner="w")
    r2 = aw._Run(db=db, run_id=run_id, intent=it2, tools_manager=None)
    control = _http(db, run_id, it2.id, "https://shop.test/x?id=me")
    bad = await aw._apply_reply(r2, {"actions": [{"finish": {
        "verdict": "killed", "summary": "gone", "negative_control": {"activity_id": "act_nope", "note": "x"}}}]},
        [], aw.GenericWorkerConfig())
    assert not r2.finished and "negative_control" in bad[0]
    await aw._apply_reply(r2, {"actions": [{"finish": {
        "verdict": "killed", "summary": "gone",
        "negative_control": {"activity_id": control.id, "note": "my own order still loads normally"}}}]},
        [], aw.GenericWorkerConfig())
    assert r2.finished
    gs.update_node_state(db, run_id, it2.id, S.INTENT_DONE, payload_updates={"outcome": {"verdict": "killed"}})
    C.sync_retests(db, run_id)
    fp = gs.get_node(db, run_id, finding.id).payload
    assert fp["retest_status"] == "fixed" and fp["status"] == "fixed"
    assert fp["platform_status"] == "no platform finding"


def test_conclusive_retest_upgrades_an_unverified_finding(db):
    run_id, goal = _run(db)
    finding = gs.add_node(db, run_id, kind=S.KIND_FINDING, state="confirmed",
                          payload={"title": "XSS", "target": "https://shop.test/q", "verified": False})
    C.retest_finding(db, run_id, finding.id)
    it = gs.claim_next_intent(db, run_id, owner="w")
    gs.update_node_state(db, run_id, it.id, S.INTENT_DONE, payload_updates={
        "outcome": {"verdict": "proven"}, "negative_control": {"activity_id": "act_x", "note": "benign"}})
    C.sync_retests(db, run_id)
    fp = gs.get_node(db, run_id, finding.id).payload
    assert fp["retest_status"] == "reproduced" and fp["verified"] is True
    assert fp["verify_reason"].startswith("retest ")


def test_fixed_write_back_respects_human_disposition(monkeypatch):
    from app.models.vulnerability import VulnerabilityStatus

    class Q:
        def __init__(self, vuln):
            self.vuln = vuln

        def filter(self, *a):
            return self

        def one_or_none(self):
            return self.vuln

    class DB:
        def __init__(self, vuln):
            self.vuln = vuln

        def query(self, model):
            return Q(self.vuln)

        def rollback(self):
            pass

    open_vuln = SimpleNamespace(status=VulnerabilityStatus.OPEN, resolved_at=None)
    assert C._mark_platform_fixed(DB(open_vuln), {"finding_id": "12"}, "i") == "resolved"
    assert open_vuln.status == VulnerabilityStatus.RESOLVED and open_vuln.resolved_at is not None
    accepted = SimpleNamespace(status=VulnerabilityStatus.ACCEPTED, resolved_at=None)
    assert C._mark_platform_fixed(DB(accepted), {"finding_id": "12"}, "i") == "left as accepted"
    assert accepted.status == VulnerabilityStatus.ACCEPTED
    assert C._mark_platform_fixed(DB(None), {"finding_id": "12"}, "i") == "platform finding not found"


# --- fingerprint --------------------------------------------------------------


class Site:
    tools = {}

    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    async def execute(self, tool, args):
        self.calls.append((tool, args))
        url = args["url"]
        page = self.pages.get(url)
        if page is None:
            return {"success": True, "output": json.dumps({"response": {"status": 404, "url": url, "body_preview": ""}})}
        status, final, headers, body = page
        return {"success": True, "output": json.dumps(
            {"response": {"status": status, "url": final, "headers": headers, "body_preview": body}})}


@pytest.mark.asyncio
async def test_fingerprint_records_one_fact_per_host(db):
    run_id, _ = _run(db)
    site = Site({
        "https://shop.test/": (302, "https://shop.test/", {"Location": "/home"}, ""),
        "https://shop.test/home": (200, "https://shop.test/home",
                                   {"Server": "nginx", "Content-Type": "text/html"},
                                   "<html><title> Shop  Home </title></html>"),
        "https://shop.test/login": (200, "https://shop.test/login", {"Content-Type": "text/html"}, "<form>"),
        "https://shop.test/docs": (401, "https://shop.test/docs", {"Content-Type": "application/json"}, '{"e":1}'),
    })
    assert await F.fingerprint_targets(db, run_id, site, ["https://shop.test/"]) == 1
    assert len(site.calls) == 6 and all(c[1]["method"] == "GET" for c in site.calls)
    assert all(c[1]["use_auth_session"] is False for c in site.calls)
    (fact,) = gs.nodes_by_kind(db, run_id, S.KIND_FACT)
    fp = fact.payload["fingerprint"]
    assert fp["title"] == "Shop Home" and fp["server"] == "nginx" and fp["kind"] == "html"
    assert fp["redirected_host"] == "" and fp["final_url"] == "https://shop.test/home"
    assert fp["paths"] == {"/login": {"status": 200, "kind": "html"}, "/docs": {"status": 401, "kind": "json"}}
    assert fact.payload["confidence"] == S.CONFIDENCE_INFERRED  # context, never proof
    # Recorded as activities; a resume does not fingerprint again.
    assert len(act.for_intent(db, run_id, "")) == 6
    assert await F.fingerprint_targets(db, run_id, site, ["https://shop.test/other"]) == 0


@pytest.mark.asyncio
async def test_fingerprint_unreachable_target(db):
    run_id, _ = _run(db)

    class Down:
        tools = {}

        async def execute(self, tool, args):
            return {"success": False, "output": "connection refused"}

    assert await F.fingerprint_targets(db, run_id, Down(), ["https://down.test"]) == 1
    (fact,) = gs.nodes_by_kind(db, run_id, S.KIND_FACT)
    assert "no HTTP response" in fact.payload["summary"]
    assert await F.fingerprint_targets(db, run_id, None, ["https://x.test"]) == 0


@pytest.mark.asyncio
async def test_fingerprint_notes_an_offsite_redirect_without_following_it(db):
    run_id, _ = _run(db)
    site = Site({"https://shop.test/": (301, "https://shop.test/", {"Location": "https://www.other.test/"}, "")})
    await F.fingerprint_targets(db, run_id, site, ["https://shop.test/"])
    assert all("other.test" not in c[1]["url"] for c in site.calls)
    (fact,) = gs.nodes_by_kind(db, run_id, S.KIND_FACT)
    assert fact.payload["fingerprint"]["redirected_host"] == "www.other.test"
    assert "canonical vhost mismatch" in fact.payload["summary"]
