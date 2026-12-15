"""Hybrid worker: David's own worker leases Prowl coverage cells and runs the assigned probes."""

import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import DAVID_MODELS
from app.services.agent.david import agent_worker as aw
from app.services.agent.david import cells as C
from app.services.agent.david import graph_store as gs
from app.services.agent.david import hostlock
from app.services.agent.david import state as S

URL = "https://app.shop.test/login"


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in DAVID_MODELS:
        model.__table__.create(engine)
    s = sessionmaker(bind=engine)()
    yield s
    s.close()


def _cells():
    return [
        {"id": "c-sqli", "test_type": "sqli", "source": "parameter_inventory", "host": "app.shop.test",
         "path": "/login", "method": "POST", "parameter": "user", "status": "untested"},
        {"id": "c-cors", "test_type": "cors", "source": "surface_applicability", "host": "app.shop.test",
         "path": "/api/me", "status": "untested"},
        {"id": "c-csrf", "test_type": "csrf", "source": "surface_applicability", "host": "app.shop.test",
         "path": "/settings", "status": "untested"},
        {"id": "c-out", "test_type": "sqli", "source": "parameter_inventory", "host": "evil.test",
         "path": "/x", "status": "untested"},
        {"id": "c-done", "test_type": "xss", "source": "parameter_inventory", "host": "app.shop.test",
         "path": "/q", "status": "tested_negative"},
        {"id": "c-js", "test_type": "prototype_pollution", "source": "js_inventory", "host": "app.shop.test",
         "path": "/static/app.js", "status": "untested"},
    ]


class TM:
    def __init__(self):
        self._engagement_brain = {"coverage_cells": _cells()}
        self._capability_map = {"target": "https://app.shop.test"}
        self.calls = []

    async def execute(self, tool, args):
        self.calls.append((tool, dict(args)))
        return {"success": True, "output": json.dumps({"proof_confirmed": False, "status": 200})}


def _run(db):
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    gs.save_run_context(db, run.id, scope_targets=[URL], proof_bar=S.PROOF_BOUND_TRAFFIC)
    it = gs.add_node(db, run.id, kind=S.KIND_INTENT, state=S.INTENT_RUNNING, payload={"summary": "probe"})
    return run.id, it


def _out(msg):
    body = msg.split("\n", 1)[1]
    start = body.index("{")
    return json.loads(body[start:body.rindex("}") + 1])


def test_list_cells_filters_scope_status_and_maps_probes():
    tm = TM()
    out = C.list_cells(tm, ["app.shop.test"])
    ids = [c["id"] for c in out["cells"]]
    assert set(ids) == {"c-sqli", "c-cors", "c-csrf", "c-js"}  # not out of scope, not closed
    row = next(c for c in out["cells"] if c["id"] == "c-sqli")
    assert row["url"] == URL and "scoped_input_probe_assigned" in row["probe_tools"]
    assert next(c for c in out["cells"] if c["id"] == "c-js")["probe_tools"] == ["scoped_client_probe_assigned"]
    assert [c["id"] for c in C.list_cells(tm, ["app.shop.test"], test_type="cors")["cells"]] == ["c-cors"]
    assert C.list_cells(tm, ["other.test"])["note"]


def test_claim_lease_and_release():
    tm = TM()
    lease, why = C.claim(tm, "c-cors", "david:i1", ["app.shop.test"], held=0)
    assert not why and lease["probe_tools"] == ["scoped_cors_probe_assigned"]
    cell = C.find_cell(tm, "c-cors")
    assert cell["status"] == "leased" and cell["lease_id"] == lease["coverage_lease_id"]
    assert cell["lease_owner"] == "david:i1"
    assert C.claim(tm, "c-cors", "david:i2", ["app.shop.test"], held=0)[1] == "that cell is leased by another worker"
    assert "not in this run's scope" in C.claim(tm, "c-out", "david:i1", ["app.shop.test"], 0)[1]
    assert "not open" in C.claim(tm, "c-done", "david:i1", ["app.shop.test"], 0)[1]
    assert "release one first" in C.claim(tm, "c-sqli", "david:i1", ["app.shop.test"], C.MAX_CLAIMS_PER_INTENT)[1]
    assert C.release(tm, "c-cors", "wrong-lease") is False
    assert C.release(tm, "c-cors", lease["coverage_lease_id"], verdict="disproven") is True
    cell = C.find_cell(tm, "c-cors")
    assert cell["status"] == "inconclusive" and not cell["lease_id"]


@pytest.mark.asyncio
async def test_worker_claims_then_probes_and_releases_at_the_end(db):
    run_id, it = _run(db)
    tm = TM()
    r = aw._Run(db=db, run_id=run_id, intent=it, tools_manager=tm)
    allowed = list(aw.WORKER_TOOLS)

    refused = await aw._call_tool(r, "scoped_cors_probe_assigned",
                                  {"coverage_cell_id": "c-cors", "coverage_lease_id": "guess"}, allowed)
    assert "not leased to you" in refused and tm.calls == []

    listing = _out(await aw._call_tool(r, "probe_cells", {"test_type": "cors"}, allowed))
    assert [c["id"] for c in listing["cells"]] == ["c-cors"]
    lease = _out(await aw._call_tool(r, "claim_probe_cell", {"cell_id": "c-cors"}, allowed))
    pair = {"coverage_cell_id": "c-cors", "coverage_lease_id": lease["coverage_lease_id"]}
    msg = await aw._call_tool(r, "scoped_cors_probe_assigned", pair, allowed)
    assert "ok=True" in msg and tm.calls == [("scoped_cors_probe_assigned", pair)]

    _out(await aw._call_tool(r, "claim_probe_cell", {"cell_id": "c-sqli"}, allowed))
    assert aw.release_claims(tm, db, run_id, it.id, S.Verdict.INCONCLUSIVE.value) == 2
    assert C.find_cell(tm, "c-cors")["lease_id"] == "" and C.find_cell(tm, "c-sqli")["lease_id"] == ""
    assert gs.get_node(db, run_id, it.id).payload["probe_claims"] == {}


def test_cell_tools_appear_in_docs():
    docs = aw._tool_docs(["probe_cells", "claim_probe_cell", "release_probe_cell"])
    assert docs.count("**probe_cells**") == 1 and "coverage_lease_id" in docs


@pytest.mark.asyncio
async def test_mutating_cell_probe_needs_baseline_and_host_lease(db):
    """A CSRF probe writes: the mutation guard resolves its host from the cell."""
    run_id, it = _run(db)
    tm = TM()
    factory = sessionmaker(bind=db.get_bind())
    guard = hostlock.MutationGuard.install(tm, factory, run_id)
    assert guard is not None
    lease, _ = C.claim(tm, "c-csrf", "david:x", ["app.shop.test"], 0)
    args = {"coverage_cell_id": "c-csrf", "coverage_lease_id": lease["coverage_lease_id"],
            "field": "email", "readback_url": URL, "cleanup_url_template": URL}
    token = hostlock.current_intent.set((it.id, ""))
    try:
        assert "no read-only baseline for app.shop.test" in guard.refusal("scoped_csrf_assigned", args)
        hostlock.mark_baseline(db, run_id, "app.shop.test")
        assert guard.refusal("scoped_csrf_assigned", args) == ""
        assert "unknown" in guard.refusal("scoped_csrf_assigned", {**args, "coverage_cell_id": "nope",
                                                                    "readback_url": ""})
    finally:
        hostlock.current_intent.reset(token)


def test_classed_intent_gets_its_playbook_in_the_brief(db):
    run_id, _ = _run(db)
    goal = gs.add_node(db, run_id, kind=S.KIND_GOAL, vuln_class="ssti", payload={"statement": "Prove SSTI"})
    it = gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_OPEN,
                     payload={"summary": "probe greeting", "goal_id": goal.id})
    text = aw.projection(db, run_id, it)
    assert "Playbook for ssti" in text and "web_ssti" in text
    plain = gs.add_node(db, run_id, kind=S.KIND_INTENT, state=S.INTENT_OPEN, payload={"summary": "map"})
    assert "Playbook" not in aw.projection(db, run_id, plain)
    assert aw.class_playbook("no-such-class-xyz") == ""
