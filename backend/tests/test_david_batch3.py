"""David gap batch 3: the heavier worker kit, probe exchanges as citable
proof, and scope growth to discovered subdomains."""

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
from app.services.agent.david import outcome
from app.services.agent.david import planner as P
from app.services.agent.david import scope as SC
from app.services.agent.david import state as S


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in DAVID_MODELS:
        model.__table__.create(engine)
    s = sessionmaker(bind=engine)()
    yield s
    s.close()


URL = "https://app.shop.test/greeting"


def _run(db):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    goal = gs.add_node(db, run.id, kind=S.KIND_GOAL, vuln_class="ssti",
                       payload={"statement": f"Prove SSTI on {URL}", "vuln_class": "ssti"})
    gs.save_run_context(db, run.id, scope_targets=[URL], proof_bar=S.PROOF_BOUND_TRAFFIC)
    COV.start(db, run.id, "track", [URL])
    it = gs.add_node(db, run.id, kind=S.KIND_INTENT, state=S.INTENT_RUNNING,
                     payload={"summary": "probe"}, parents=[goal.id], parent_edge=S.EDGE_SPAWNS)
    return run.id, goal, it


def _public(_host):
    return ["93.184.216.34"]


def _private(_host):
    return ["10.0.0.5"]


def _saw(db, run_id, intent_id, text):
    return act.record(db, run_id, intent_id, "execute_subfinder", {"args": "-d shop.test"},
                      {"success": True, "output": text})


# --- worker kit ------------------------------------------------------------------


def test_worker_kit_has_the_heavier_tools():
    for tool in ("sandbox_shell", "run_custom_probe", "execute_sqlmap", "execute_nuclei",
                 "execute_interactsh", "test_request_smuggling", "test_race_condition", "bypass_403"):
        assert tool in aw.WORKER_TOOLS


def test_kit_refusal_checks_cli_targets_only():
    allowed = ["app.shop.test"]
    assert SC.kit_refusal("execute_sqlmap", {"args": "-u https://app.shop.test/item?id=1 --batch"}, allowed) == ""
    assert "evil.test" in SC.kit_refusal("execute_sqlmap", {"args": "-u https://evil.test/?id=1"}, allowed)
    assert "other.test" in SC.kit_refusal("execute_nmap", {"args": "-sT other.test"}, allowed)
    # File names and versions are not hosts.
    assert SC.kit_refusal("execute_nuclei", {"args": "-u https://app.shop.test -t http/cves/x.yaml "
                                                     "-H 'User-Agent: Mozilla/5.0'"}, allowed) == ""
    # Discovery tools may name the registrable parent; scanners may not.
    assert SC.kit_refusal("execute_subfinder", {"args": "-d shop.test"}, allowed) == ""
    assert SC.kit_refusal("execute_sqlmap", {"args": "-u https://shop.test/"}, allowed) != ""
    # HTTP tools carry outside hosts as payloads (open redirect, SSRF): not checked here.
    assert SC.kit_refusal("replay_http_request", {"url": "https://app.shop.test/r?next=https://evil.test"},
                          allowed) == ""
    assert SC.kit_refusal("sandbox_shell", {"command": "curl https://evil.test"}, allowed) == ""


@pytest.mark.asyncio
async def test_out_of_scope_cli_call_is_refused_before_it_runs(db):
    run_id, _, it = _run(db)
    calls = []

    class TM:
        async def execute(self, tool, args):
            calls.append(tool)
            return {"success": True, "output": "ran"}

    r = aw._Run(db=db, run_id=run_id, intent=it, tools_manager=TM())
    msg = await aw._call_tool(r, "execute_sqlmap", {"args": "-u https://evil.test/?id=1"}, list(aw.WORKER_TOOLS))
    assert "not in this run's scope" in msg and calls == []
    msg = await aw._call_tool(r, "execute_sqlmap", {"args": "-u https://app.shop.test/?id=1"},
                              list(aw.WORKER_TOOLS))
    assert calls == ["execute_sqlmap"]


# --- probe exchanges as proof ------------------------------------------------------


class _Store:
    def __init__(self, records):
        self.records = records


@pytest.mark.asyncio
async def test_sandbox_shell_exchanges_become_citable_activities(db):
    run_id, _, it = _run(db)
    store = _Store({
        "ev_base": {"payload": {"request": {"method": "GET", "url": f"{URL}?message=hi"},
                                "response": {"status": 200, "body_preview": "<p>Hello hi</p>"}}},
        "ev_proof": {"payload": {"request": {"method": "GET", "url": f"{URL}?message={{{{7*7}}}}"},
                                 "response": {"status": 200, "headers": {"Content-Type": "text/html"},
                                              "body_preview": "<p>Hello \"49\" here</p>"}}},
    })

    class TM:
        _evidence_store = store

        async def execute(self, tool, args):
            return {"success": True, "output": json.dumps({
                "exit_code": 0, "stdout": "...",
                "exchanges": [{"evidence_id": "ev_base", "method": "GET", "url": f"{URL}?message=hi", "status": 200},
                              {"evidence_id": "ev_proof", "method": "GET", "url": URL, "status": 200}]})}

    r = aw._Run(db=db, run_id=run_id, intent=it, tools_manager=TM())
    msg = await aw._call_tool(r, "sandbox_shell", {"command": "curl ..."}, list(aw.WORKER_TOOLS))
    assert "Recorded exchanges" in msg
    rows = db.query(act.DavidActivity).filter_by(run_id=run_id, tool=act.PROBE_EXCHANGE_TOOL).all()
    assert len(rows) == 2
    base, proof = sorted(rows, key=lambda a: a.evidence_id)
    assert proof.status == 200 and proof.host == "app.shop.test" and proof.method == "GET"
    assert proof.mutating == 0 and proof.intent_id == it.id
    assert "Content-Type: text/html" in proof.output
    # A quote with double quotes matches the readable transcript verbatim.
    spec = {"target": URL, "poe_level": 3, "quotes": ['<p>Hello "49" here</p>'],
            "traffic": [{"activity_id": base.id, "role": "baseline"},
                        {"activity_id": proof.id, "role": "proof"}]}
    ok, why, _ = aw.verify_bound_finding(db, run_id, it.id, spec)
    assert ok, why
    rec = outcome.build(db, run_id)
    assert rec["tools"]["probe_exchanges"] == 2 and rec["tools"]["total"] == 1


# --- scope growth -----------------------------------------------------------------


def test_registrable_and_growth_parents():
    assert SC.registrable("a.b.example.com") == "example.com"
    assert SC.registrable("shop.example.co.uk") == "example.co.uk"
    assert SC.registrable("127.0.0.1") == "" and SC.registrable("localhost") == ""
    assert SC.growth_parents(["app.shop.test", "127.0.0.1"]) == ["shop.test"]
    # On a shared platform a run grows only under its own host.
    assert SC.growth_parents(["acme.github.io"]) == ["acme.github.io"]
    assert SC.growth_parents(["x.acme.herokuapp.com"]) == ["x.acme.herokuapp.com"]


def test_planner_adds_only_discovered_public_subdomains(db, monkeypatch):
    run_id, _, it = _run(db)
    monkeypatch.setattr(SC, "_resolve", _public)
    out = P.apply_plan(db, run_id, {"add_scope": [
        {"host": "api.shop.test", "reason": "seen in subfinder"},
        {"host": "evil.test", "reason": "x"},
        {"host": "admin.shop.test", "reason": ""},
    ]}, 1)
    assert out.scope_added == []
    fb = " | ".join(out.feedback)
    assert "does not appear in this run's recorded tool output" in fb
    assert "not a subdomain" in fb and "give a reason" in fb
    _saw(db, run_id, it.id, "api.shop.test\nadmin.shop.test\ninternal.shop.test")
    out = P.apply_plan(db, run_id, {"add_scope": [{"host": "api.shop.test", "reason": "seen in subfinder"}]}, 2)
    assert out.scope_added == ["api.shop.test"] and out.changed
    rc = gs.run_context(db, run_id)
    assert "https://api.shop.test" in rc["scope_targets"]
    assert rc["scope_added"][0]["by"] == "planner" and rc["scope_added"][0]["activity_id"]
    assert any(c.surface.startswith("api.shop.test") for c in COV.cells(db, run_id))
    assert SC.untested(db, run_id) == ["api.shop.test"]
    ctx = P._planner_context(db, run_id)
    assert "You may add discovered subdomains of: shop.test" in ctx
    assert "Added but not yet tested: api.shop.test" in ctx
    # A private address is refused even when discovered.
    monkeypatch.setattr(SC, "_resolve", _private)
    out = P.apply_plan(db, run_id, {"add_scope": [{"host": "internal.shop.test", "reason": "x"}]}, 3)
    assert out.scope_added == [] and "non-public address" in out.feedback[0]
    # Already in scope.
    assert "already in scope" in SC.growth_refusal(db, run_id, "api.shop.test", resolver=_public)[0]


def test_scope_growth_cap_and_off_switch(db, monkeypatch):
    run_id, _, it = _run(db)
    hosts = [f"h{i}.shop.test" for i in range(SC.SCOPE_GROWTH_MAX + 1)]
    _saw(db, run_id, it.id, "\n".join(hosts))
    for h in hosts[:SC.SCOPE_GROWTH_MAX]:
        assert SC.planner_add(db, run_id, [{"host": h, "reason": "found"}], resolver=_public)[0] == [h]
    added, refused = SC.planner_add(db, run_id, [{"host": hosts[-1], "reason": "found"}], resolver=_public)
    assert added == [] and "already added" in refused[0]
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_DAVID_SCOPE_GROWTH", "off")
    assert "off" in SC.growth_refusal(db, run_id, "z.shop.test", resolver=_public)[0]
    assert SC.render(db, run_id) == ""


def test_sync_registers_added_hosts_and_drops_removed_ones(db, monkeypatch):
    run_id, _, it = _run(db)
    _saw(db, run_id, it.id, "api.shop.test")
    SC.planner_add(db, run_id, [{"host": "api.shop.test", "reason": "found"}], resolver=_public)

    class TM:
        _assessment_scope: set = set()

    tm = TM()
    tm._assessment_scope = {"app.shop.test", "identity.shop.test"}
    SC.sync(db, run_id, tm)
    assert {"app.shop.test", "api.shop.test", "identity.shop.test"} <= tm._assessment_scope
    work = gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_OPEN,
                       payload={"summary": "probe https://api.shop.test/login"})
    res = C.remove_scope(db, run_id, "api.shop.test", "client asked")
    assert res.ok and "1 intent(s)" in res.message
    assert gs.get_node(db, run_id, work.id).state == S.INTENT_STOPPED
    SC.sync(db, run_id, tm)
    assert "api.shop.test" not in tm._assessment_scope
    assert "identity.shop.test" in tm._assessment_scope
    assert all(c.status == "waived" for c in COV.cells(db, run_id) if c.surface.startswith("api.shop.test"))
    # A removed host cannot be re-added by the planner.
    assert "removed" in SC.growth_refusal(db, run_id, "api.shop.test", resolver=_public)[0]
    # The original scope cannot be removed this way.
    assert not C.remove_scope(db, run_id, "app.shop.test").ok


def test_operator_adds_any_authorized_host(db):
    run_id, _, _ = _run(db)
    assert not C.add_scope(db, run_id, "partner.example").ok
    res = C.add_scope(db, run_id, "http://127.0.0.1:8765/app", "local lab")
    assert res.ok, res.message
    view = C.scope_view(db, run_id)
    assert "http://127.0.0.1:8765" in view["targets"]
    assert view["added"][0]["by"] == "operator" and view["untested"] == ["127.0.0.1"]
    assert not C.add_scope(db, run_id, "http://127.0.0.1:9999/").ok  # same host
    rec = outcome.build(db, run_id)
    assert rec["scope_added"][0]["host"] == "127.0.0.1"
