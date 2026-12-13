"""David ARTEX-parity, step 8a: per-request isolation, test identities,
retarget, and finding fingerprints."""

import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import DAVID_MODELS, DavidActivity, DavidCredential
from app.services.agent.david import agent_worker as aw
from app.services.agent.david import controls as C
from app.services.agent.david import coverage
from app.services.agent.david import credentials as cred
from app.services.agent.david import graph_store as gs
from app.services.agent.david import memory as M
from app.services.agent.david import planner as P
from app.services.agent.david import state as S
from app.services.agent.david import vocab


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in DAVID_MODELS:
        model.__table__.create(engine)
    s = sessionmaker(bind=engine)()
    yield s
    s.close()


def _run(db, target="https://shop.test"):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, vuln_class="idor",
                       payload={"statement": f"Prove IDOR on {target}/api/orders", "vuln_class": "idor"})
    gs.save_run_context(db, run.id, scope_targets=[target])
    return run.id, goal


# --- isolation ----------------------------------------------------------------


def test_each_request_gets_its_own_tool_manager():
    from app.services.agent.david.runner import get_david_runner

    a, b = get_david_runner(), get_david_runner()
    assert a is not b and a.tool_manager is not b.tool_manager


# --- identities ---------------------------------------------------------------


def test_identity_is_validated_and_stored_encrypted(db):
    run_id, _ = _run(db)
    assert not cred.save(db, run_id, name="bad name!", target="https://shop.test", cookies={"s": "1"})[0]
    assert not cred.save(db, run_id, name="bob", target="https://evil.test", cookies={"s": "1"})[0]
    assert not cred.save(db, run_id, name="bob", target="https://shop.test")[0]  # no session material
    ok, _ = cred.save(db, run_id, name="bob", target="https://shop.test/app", cookies={"session": "sekrit-123"},
                      role="user", tenant="t1")
    assert ok
    row = db.get(DavidCredential, (run_id, "bob"))
    assert "sekrit-123" not in row.secret
    assert cred.describe(db, run_id) == [{"name": "bob", "target": "https://shop.test/app", "role": "user",
                                          "tenant": "t1", "origin": "operator"}]
    assert "sekrit" not in json.dumps(M.task_brief(db, run_id))
    assert M.task_brief(db, run_id)["test_identities"][0]["name"] == "bob"


@pytest.mark.asyncio
async def test_identities_reload_into_a_new_tool_manager(db):
    run_id, _ = _run(db)
    cred.save(db, run_id, name="alice", target="https://shop.test", headers={"Authorization": "Bearer t0k"},
              role="admin")

    class TM:
        def __init__(self):
            self.registered = []

        async def register_test_identity(self, name, target, **kw):
            self.registered.append((name, target, kw))

    tm = TM()
    assert await cred.load_into(db, run_id, tm) == 1
    name, target, kw = tm.registered[0]
    assert (name, target, kw["headers"], kw["role"]) == ("alice", "https://shop.test", {"Authorization": "Bearer t0k"}, "admin")
    assert await cred.load_into(db, run_id, object()) == 0


@pytest.mark.asyncio
async def test_worker_registered_identity_is_kept_and_redacted(db):
    run_id, goal = _run(db)
    gs.add_node(db, run_id, kind=S.KIND_INTENT, payload={"summary": "sign up"}, parents=[goal.id],
                parent_edge=S.EDGE_SPAWNS)
    it = gs.claim_next_intent(db, run_id, owner="w")

    class TM:
        tools = {t: None for t in aw.WORKER_TOOLS}

        async def execute(self, tool, args):
            return {"success": True, "output": json.dumps({"registered": args["name"]})}

    r = aw._Run(db=db, run_id=run_id, intent=it, tools_manager=TM())
    out = await aw._call_tool(r, "register_test_identity",
                              {"name": "carol", "target": "https://shop.test", "cookies": {"sid": "c00kie"}},
                              list(aw.WORKER_TOOLS))
    assert "identity 'carol' saved" in out
    (row,) = db.query(DavidActivity).filter(DavidActivity.tool == "register_test_identity").all()
    assert row.args["cookies"] == "[redacted]" and "c00kie" not in json.dumps(row.args)
    assert cred.describe(db, run_id)[0]["origin"] == "agent"
    assert cred.redact_args("replay_http_request", {"headers": {"x": "1"}}) == {"headers": {"x": "1"}}


# --- retarget -----------------------------------------------------------------


def test_retarget_moves_scope_goals_and_stops_old_work(db):
    run_id, goal = _run(db, "https://old.test")
    coverage.start(db, run_id, "track", ["https://old.test"])
    old_work = gs.add_node(db, run_id, kind=S.KIND_INTENT, payload={"summary": "probe https://old.test/api/orders/1"},
                           parents=[goal.id], parent_edge=S.EDGE_SPAWNS)
    neutral = gs.add_node(db, run_id, kind=S.KIND_INTENT, payload={"summary": "think about ids"},
                          parents=[goal.id], parent_edge=S.EDGE_SPAWNS)
    gs.set_run_status(db, run_id, "needs_attention", "x")
    assert not C.retarget_run(db, run_id, "new.test").ok  # needs an absolute URL
    res = C.retarget_run(db, run_id, "https://new.test", "the app moved")
    assert res.ok and res.resume_required
    assert gs.run_context(db, run_id)["scope_targets"] == ["https://new.test"]
    g = gs.get_node(db, run_id, goal.id).payload
    assert g["statement"] == "Prove IDOR on https://new.test/api/orders"
    assert g["original_statement"] == "Prove IDOR on https://old.test/api/orders"
    assert gs.get_node(db, run_id, old_work.id).state == S.INTENT_STOPPED
    assert gs.get_node(db, run_id, neutral.id).state == S.INTENT_OPEN
    cells = {(c.surface, c.status) for c in coverage.cells(db, run_id)}
    assert ("old.test/", "waived") in cells and ("new.test/", "") in cells
    assert gs.get_run(db, run_id).status == "interrupted"


# --- fingerprints ---------------------------------------------------------------


def test_class_vocabulary():
    assert vocab.normalize_class("SQL Injection") == "sqli"
    assert vocab.normalize_class("CWE-89") == "sqli"
    assert vocab.normalize_class("Template-Injection") == "ssti"
    assert vocab.normalize_class("stored_xss") == "stored_xss"
    assert vocab.normalize_class("") == ""
    assert vocab.normalize_path("/api/orders/42/items/3f2b8c1e-1d2e-4f5a-9b8c-7d6e5f4a3b2c") == \
        "/api/orders/{n}/items/{uuid}"


def test_fingerprint_axes():
    fp = vocab.finding_fingerprint
    assert fp("sqli", "https://shop.test/api/orders/1", "id") == fp("SQL injection", "https://SHOP.test/api/orders/2/", "ID")
    assert fp("sqli", "https://shop.test/a", "id") != fp("sqli", "https://shop.test/a", "q")
    assert fp("sqli", "https://shop.test:8443/a") != fp("sqli", "https://shop.test/a")
    assert fp("", "https://shop.test/a") == "" and fp("sqli", "") == ""


def test_dedup_uses_the_fingerprint(db):
    run_id, _ = _run(db)
    gs.add_node(db, run_id, kind=S.KIND_FINDING, state="confirmed", payload={
        "title": "SQLi", "vuln_class": "sql_injection", "target": "https://shop.test/api/orders/7",
        "parameter": "id", "verified": True})
    same = {"vuln_class": "sqli", "target": "https://shop.test/api/orders/9", "parameter": "id"}
    other_param = {**same, "parameter": "sort"}
    assert aw._same_finding(db, run_id, same) is not None
    assert aw._same_finding(db, run_id, other_param) is None
    assert aw._same_finding(db, run_id, {"vuln_class": "", "target": "https://shop.test/x"}) is None


def test_goal_matching_uses_normalized_classes(db):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, vuln_class="sql_injection",
                       payload={"statement": "Prove SQL injection on https://shop.test", "vuln_class": "sql_injection"})
    gs.add_node(db, run.id, kind=S.KIND_FINDING, state="confirmed", vuln_class="sqli", payload={
        "title": "SQLi", "vuln_class": "sqli", "target": "https://shop.test/q", "verified": True})
    assert P.prove_open_goals(db, run.id) == 1
    assert gs.get_node(db, run.id, goal.id).state == S.GOAL_MET
