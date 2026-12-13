"""P13a engine memory stores: facts, exploration graph, traces, capabilities, frontier."""

from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.core.config import settings
from app.db.database import Base
from app.models import agent_engine_memory as m
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.organization import Organization
from app.services.agent import (
    asset_frontier, capability_ledger, engine_store, exploration_graph, fact_store,
    specialist_traces,
)

TABLES = [m.AgentFact, m.AgentGraphNode, m.AgentGraphEdge, m.AgentSpecialistTrace,
          m.AgentCapability, m.AgentCoverageWaiver, m.AgentLessonUsage, m.AgentDreamerState]


@pytest.fixture
def factory(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[Organization.__table__, Asset.__table__]
                             + [t.__table__ for t in TABLES])
    make = sessionmaker(bind=engine)
    monkeypatch.setattr(engine_store, "_session", make)
    exploration_graph._synced.clear()
    db = make()
    db.add_all([Organization(id=7, name="Acme"), Organization(id=8, name="Other")])
    db.commit()
    db.close()
    return make


def _asset(factory, value, org=7, status=AssetStatus.DISCOVERED, kind=AssetType.SUBDOMAIN):
    db = factory()
    a = Asset(name=value, value=value, asset_type=kind, organization_id=org, status=status)
    db.add(a)
    db.commit()
    db.refresh(a)
    db.close()
    return a.id


# ----------------------------------------------------------------- facts (E13)


def test_fact_scope_validation_and_scoped_negative_warning(factory):
    with pytest.raises(fact_store.FactError):
        fact_store.record_fact(7, "s1", summary="x", source="gut_feeling")
    with pytest.raises(fact_store.FactError):
        fact_store.record_fact(7, "s1", summary="x", observation_scope={"Actor": "anon"})
    with pytest.raises(fact_store.FactError):
        fact_store.record_fact(7, "s1", summary="x", observation_scope={"status_code": 999})
    out = fact_store.record_fact(
        7, "s1", summary="/admin is forbidden", outcome="negative", source="target_response",
        observation_scope={"host": "https://App.example.test", "path": "admin", "method": "get",
                           "actor": "anonymous", "status_code": "403",
                           "untested_dimensions": ["POST", "admin role"]})
    fact = out["fact"]
    assert fact["host"] == "app.example.test" and fact["path"] == "/admin"
    assert fact["method"] == "GET" and fact["status_code"] == 403
    assert fact["confidence"] == "observed" and fact["origin"] == "agent"
    assert "as anonymous on GET app.example.test/admin (403)" in fact["scope"]
    assert "untested: POST, admin role" in fact["scope"]
    assert out["warnings"] == [fact_store.GENERALISE_WARNING]
    again = fact_store.record_fact(
        7, "s1", summary="/admin is forbidden", outcome="negative", source="target_response",
        evidence_ids=["ev1"],
        observation_scope={"host": "app.example.test", "path": "/admin", "method": "GET",
                           "actor": "anonymous"})
    assert again["duplicate"] is True and again["fact"]["evidence_ids"] == ["ev1"]
    unscoped = fact_store.record_fact(7, "s1", summary="login is closed", outcome="negative")
    assert len(unscoped["warnings"]) == 2 and "actor, method, path" in unscoped["warnings"][1]
    # other org/session isolation
    assert fact_store.list_facts(8, "s1") == []
    assert len(fact_store.list_facts(7, "s1")) == 2
    assert fact_store.list_facts(7, "s1", q="forbidden")[0]["summary"] == "/admin is forbidden"


def test_dreamer_facts_are_never_verified(factory):
    out = fact_store.record_fact(7, "s1", summary="maybe idor", origin="dreamer", verified=True,
                                 source="inference", confidence="observed")
    assert out["fact"]["verified"] is False and out["fact"]["confidence"] == "inferred"
    with pytest.raises(fact_store.FactError):
        fact_store.record_fact(7, "s1", summary="x", origin="operator")


def test_fact_mirrors_into_graph_and_brain(factory):
    exploration_graph.upsert_node(7, "s1", ref="hyp:h1", kind="intent", title="IDOR on orders")
    out = fact_store.record_fact(7, "s1", summary="order ids are sequential", source="tool_output",
                                 intent_ref="hyp:h1", asset_ids=[3])
    node = exploration_graph.get_node(7, "s1", f"fact:{out['fact']['id']}")
    assert node["kind"] == "fact" and node["asset_ids"] == [3]
    assert node["incoming"][0]["ref"] == "hyp:h1" and node["incoming"][0]["edge"] == "yields"
    brain = {}
    fact_store.remember_in_brain(brain, out["fact"])
    text = fact_store.format_facts_for_prompt(brain["facts"])
    assert "order ids are sequential" in text and "positive" not in text
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    assert engagement_brain_from_dict(brain).to_dict()["facts"][0]["id"] == out["fact"]["id"]


def test_specialist_facts_ingest(factory):
    refs = fact_store.ingest_specialist_facts(
        7, "s1", "api_authz",
        [{"summary": "PUT /api/users/2 refused as user_a", "confidence": "observed",
          "outcome": "negative",
          "observation_scope": {"actor": "user_a", "method": "PUT", "path": "/api/users/2"}},
         "plain text conclusion", {"nothing": 1}], evidence_ids=["e1"])
    assert len(refs) == 2
    facts = fact_store.list_facts(7, "s1")
    assert {f["origin"] for f in facts} == {"specialist"}
    neg = [f for f in facts if f["outcome"] == "negative"][0]
    assert neg["source"] == "tool_output" and neg["actor"] == "user_a"


# ---------------------------------------------------------- graph (E11, E12)


def test_graph_upsert_merges_anchors_and_edges(factory):
    a = exploration_graph.upsert_node(7, "s1", ref="finding:1", kind="finding", title="IDOR",
                                      asset_ids=[1, 2])
    b = exploration_graph.upsert_node(7, "s1", ref="finding:1", kind="finding", title="IDOR v2",
                                      asset_ids=[2, 3], status="filed")
    assert a["id"] == b["id"] and b["asset_ids"] == [1, 2, 3] and b["title"] == "IDOR v2"
    with pytest.raises(ValueError):
        exploration_graph.upsert_node(7, "s1", ref="x", kind="planet", title="x")
    h = exploration_graph.upsert_node(7, "s1", ref="hyp:h", kind="intent", title="h")
    other = exploration_graph.upsert_node(7, "s2", ref="hyp:h", kind="intent", title="h")
    assert exploration_graph.add_edge(7, "s1", h["id"], a["id"], "yields") is True
    assert exploration_graph.add_edge(7, "s1", h["id"], a["id"], "yields") is False
    # cross-session edge refused
    assert exploration_graph.add_edge(7, "s1", h["id"], other["id"], "yields") is False
    graph = exploration_graph.list_graph(7, "s1")
    assert len(graph["nodes"]) == 2 and len(graph["edges"]) == 1
    assert [n["ref"] for n in exploration_graph.list_graph(7, "s1", asset_id=3)["nodes"]] == ["finding:1"]
    over = exploration_graph.overview(7, "s1")
    assert over["counts"]["finding"] == {"filed": 1} and over["edges"] == 1
    assert exploration_graph.get_node(8, "s1", a["id"]) is None


def test_sync_from_brain_is_idempotent_and_links(factory):
    asset_id = _asset(factory, "app.example.test")
    brain = {
        "target": "https://app.example.test",
        "hypotheses": [
            {"id": "h1", "title": "IDOR on orders", "status": "open", "specialist": "api_authz",
             "target": "https://app.example.test/api/orders"},
            {"id": "h2", "title": "chain", "status": "killed", "close_reason": "403",
             "parent_finding": "c1", "target": "https://app.example.test"},
        ],
        "candidates": [{"id": "c1", "title": "IDOR candidate", "status": "pending",
                        "hypothesis_id": "h1", "target": "https://app.example.test/x"}],
        "followup_proposals": [{"id": "fup-1", "status": "accepted", "test_class": "idor",
                                "parameter": "order_id", "rationale": "sequential"}],
        "gate_constants": [{"id": "g1", "method": "GET", "host": "app.example.test",
                            "path": "/search", "status": "active", "http_status": 200}],
    }
    written = exploration_graph.sync_from_brain(7, "s1", brain, objective="Test the shop",
                                                operator_hints=[{"id": 5, "kind": "hint",
                                                                 "text": "focus on orders",
                                                                 "origin": "human"}])
    assert written == 7
    assert exploration_graph.sync_from_brain(7, "s1", brain, objective="Test the shop") == 0
    h1 = exploration_graph.get_node(7, "s1", "hyp:h1")
    assert h1["asset_ids"] == [asset_id]
    assert {e["ref"] for e in h1["incoming"]} == {"goal:objective"}
    assert {(e["edge"], e["ref"]) for e in h1["outgoing"]} == {("yields", "candidate:c1")}
    h2 = exploration_graph.get_node(7, "s1", "hyp:h2")
    assert ("derived_from", "candidate:c1") in {(e["edge"], e["ref"]) for e in h2["incoming"]}
    assert exploration_graph.get_node(7, "s1", "hint:operator:5")["origin"] == "human"
    brain["hypotheses"][0]["status"] = "proven"
    assert exploration_graph.sync_from_brain(7, "s1", brain, objective="Test the shop") == 1
    assert exploration_graph.get_node(7, "s1", "hyp:h1")["status"] == "proven"


def test_dispatch_and_finding_nodes(factory):
    exploration_graph.upsert_node(7, "s1", ref="hyp:h1", kind="intent", title="h1")
    node = exploration_graph.record_dispatch(7, "s1", run_key="r1", specialist="xss",
                                             mission="probe search", verdict="killed",
                                             summary="no reflection", hypothesis_ids=["h1"])
    assert node["kind"] == "intent" and node["status"] == "killed"
    finding = exploration_graph.record_finding(7, "s1", finding_id=42, title="Stored XSS",
                                               asset_ids=[1, 5], hypothesis_ids=["h1"])
    assert finding["asset_ids"] == [1, 5]
    detail = exploration_graph.get_node(7, "s1", "hyp:h1")
    assert {(e["edge"], e["ref"]) for e in detail["outgoing"]} == {
        ("spawns", "dispatch:r1"), ("yields", "finding:42")}


def test_planning_waits(factory):
    with pytest.raises(ValueError):
        exploration_graph.record_planning_wait(7, "s1", reason="x", revisit_condition="")
    w = exploration_graph.record_planning_wait(7, "s1", reason="Need a second account",
                                               revisit_condition="operator adds user_b",
                                               checkpoint="IDOR candidates listed")
    exploration_graph.record_planning_wait(7, "s1", reason="Rate limited on /login",
                                           revisit_condition="after 10 minutes")
    waits = exploration_graph.open_planning_waits(7, "s1")
    assert [x["reason"] for x in waits] == ["Need a second account", "Rate limited on /login"]
    assert exploration_graph.open_planning_waits(7, "s1", q="user_b")[0]["id"] == w["id"]
    block = exploration_graph.planning_waits_block(7, "s1")
    assert "operator adds user_b" in block and "not proof" in block
    exploration_graph.resolve_planning_wait(7, "s1", w["id"], resolution="user_b added")
    assert len(exploration_graph.open_planning_waits(7, "s1")) == 1
    assert exploration_graph.resolve_planning_wait(7, "s1", 99999) is None


# ------------------------------------------------------------------ traces (E30)


def _call(tool, summary, ok=True, ev=()):
    return SimpleNamespace(tool=tool, args={"url": "https://a/x"}, success=ok, summary=summary,
                           error=None if ok else "boom", evidence_ids=list(ev))


def test_specialist_traces_persist_list_search(factory):
    specialist_traces.persist_tool_results(7, "s1", "run1", "sqli", [
        _call("scoped_string_sqli", "category param: quote error ORA-01756", ev=["e1"]),
        _call("execute_curl", "timeout", ok=False)])
    specialist_traces.persist_report(7, "s1", SimpleNamespace(
        run_key="run1", specialist="sqli", summary="Oracle error on category; boolean unproven",
        verdict="inconclusive", stop_reason="done", hypothesis_ids=["h1"], key_findings=[],
        progress="", tool_calls=[1, 2], duration_seconds=3.2, model="m", mission="m",
        error=None))
    specialist_traces.persist_tool_results(7, "s2", "run9", "xss", [_call("x", "ORA-01756")])
    runs = specialist_traces.list_runs(7, "s1")
    assert runs == [{"run_key": "run1", "specialist": "sqli", "tools": 2, "failed_tools": 1,
                     "report_id": runs[0]["report_id"], "verdict": "inconclusive",
                     "summary": "Oracle error on category; boolean unproven",
                     "last_at": runs[0]["last_at"]}]
    hits = specialist_traces.search(7, "s1", "ora-01756")
    assert len(hits) == 1 and hits[0]["evidence_ids"] == ["e1"] and "ORA-01756" in hits[0]["excerpt"]
    full = specialist_traces.get_output(7, "s1", hits[0]["id"], limit=200)
    assert full["summary"].startswith("category param") and full["next_offset"] is None
    assert specialist_traces.get_output(8, "s1", hits[0]["id"]) is None
    assert specialist_traces.get_output(7, "s1", "nope") is None


def test_trace_persistence_flag(factory, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_PERSIST_SPECIALIST_TRACES", False)
    assert specialist_traces.persist_tool_results(7, "s1", "r", "x", [_call("t", "y")]) == 0


# ------------------------------------------------------------ capabilities (E15)


def test_capability_ledger_rules_and_history(factory):
    with pytest.raises(capability_ledger.CapabilityError):
        capability_ledger.record_capability(7, "s1", status="held", holder="user_a", verb="read",
                                            object="/api/orders/{id}")
    with pytest.raises(capability_ledger.CapabilityError):
        capability_ledger.record_capability(7, "s1", status="closed", holder="anonymous",
                                            verb="read", object="/admin")
    req = capability_ledger.record_capability(7, "s1", status="required", holder="user_a",
                                              verb="read", object="/api/orders/{id}")
    held = capability_ledger.record_capability(7, "s1", status="held", holder="user_a",
                                               verb="read", object="/api/orders/{id}",
                                               proving_ids=["ev1", "42"])
    assert held["id"] == req["id"] and held["verified"] is True
    assert [h["to"] for h in held["history"]] == ["required", "held"]
    capability_ledger.record_capability(7, "s1", status="closed", holder="anonymous",
                                        verb="write", object="/api/settings",
                                        close_reason="401 without session")
    caps = capability_ledger.list_capabilities(7, "s1")
    block = capability_ledger.format_block(caps)
    assert block.index("[held]") < block.index("[closed]")
    assert "closed because 401 without session" in block
    node = exploration_graph.get_node(7, "s1", f"capability:{held['id']}")
    assert node["kind"] == "capability" and node["status"] == "held"


def test_directive_conflicts_and_strict_mode(factory, monkeypatch):
    capability_ledger.record_capability(7, "s1", status="closed", holder="anonymous",
                                        verb="write", object="/api/settings",
                                        close_reason="401 without session")
    assuming = SimpleNamespace(specialist="auth_logic", goal="Write /api/settings as anonymous",
                               assumption="anonymous can write /api/settings", test="",
                               target="https://app/api/settings", allowed_identities=[])
    unrelated = SimpleNamespace(specialist="auth_logic", goal="Read /api/settings as user_a",
                                assumption="", test="", target="", allowed_identities=["user_a"])
    closed = capability_ledger.list_capabilities(7, "s1", status="closed")
    assert len(capability_ledger.directive_conflicts(assuming, closed)) == 1
    assert capability_ledger.directive_conflicts(unrelated, closed) == []
    monkeypatch.setattr(settings, "AGENT_CAPABILITY_STRICT", False)
    assert capability_ledger.check_directive(7, "s1", assuming) is None
    monkeypatch.setattr(settings, "AGENT_CAPABILITY_STRICT", True)
    refusal = capability_ledger.check_directive(7, "s1", assuming)
    assert "assumes closed capability: anonymous write /api/settings" in refusal["reason"]


def test_fireteam_refuses_closed_capability_directive(factory, monkeypatch):
    import asyncio

    from app.services.agent import fireteam_service
    from app.services.agent.tools import set_tenant_context

    monkeypatch.setattr(settings, "AGENT_CAPABILITY_STRICT", True)
    capability_ledger.record_capability(7, "s-ft", status="closed", holder="anonymous",
                                        verb="delete", object="/api/users",
                                        close_reason="405 everywhere")
    directive = SimpleNamespace(specialist="api_authz", goal="delete /api/users as anonymous",
                                assumption="", test="", target="", allowed_identities=["anonymous"],
                                hypothesis_ids=["h9"], lease_id="L", coverage_cell_id="",
                                coverage_lease_id="")
    called = []

    async def _impl(*a, **k):
        called.append(1)

    monkeypatch.setattr(fireteam_service, "_run_specialist_impl", _impl)
    profile = fireteam_service.get_specialist("api_authz")

    async def _go():
        set_tenant_context(1, 7, session_id="s-ft")
        return await fireteam_service._run_specialist(profile, "m", [], None, None,
                                                      directive=directive)

    report = asyncio.run(_go())
    assert called == [] and report.verdict == "blocked"
    assert report.rewrite_hint == "capability_closed" and report.lease_id == "L"


def test_specialist_run_is_recorded(factory, monkeypatch):
    import asyncio

    from app.services.agent import fireteam_service
    from app.services.agent.tools import set_tenant_context

    exploration_graph.upsert_node(7, "s-rec", ref="hyp:h1", kind="intent", title="h1")

    async def _impl(profile, mission, targets, llm, tm, **k):
        return fireteam_service.SpecialistReport(
            specialist=profile.name, role="r", mission=mission, summary="done", verdict="killed",
            hypothesis_ids=["h1"], run_key="rk1",
            facts=[{"summary": "search ignores quotes", "confidence": "observed"}])

    monkeypatch.setattr(fireteam_service, "_run_specialist_impl", _impl)
    profile = fireteam_service.get_specialist("sqli")

    async def _go():
        set_tenant_context(1, 7, session_id="s-rec")
        return await fireteam_service._run_specialist(profile, "probe search",
                                                      ["https://a.test"], None, None)

    asyncio.run(_go())
    runs = specialist_traces.list_runs(7, "s-rec")
    assert runs[0]["run_key"] == "rk1" and runs[0]["verdict"] == "killed"
    node = exploration_graph.get_node(7, "s-rec", "dispatch:rk1")
    kinds = {(e["edge"], e["ref"].split(":")[0]) for e in node["outgoing"]}
    assert ("yields", "fact") in kinds
    assert ("spawns", "hyp:h1") in {(e["edge"], e["ref"]) for e in node["incoming"]}


# ------------------------------------------------------------------ frontier (E17)


def test_frontier_tested_untested_and_waivers(factory):
    a1 = _asset(factory, "app.example.test")
    a2 = _asset(factory, "api.example.test")
    a3 = _asset(factory, "old.example.test", status=AssetStatus.ARCHIVED)
    _asset(factory, "elsewhere.test")
    _asset(factory, "api.example.test", org=8)
    a5 = _asset(factory, "cdn.example.test")
    exploration_graph.upsert_node(7, "s1", ref="finding:1", kind="finding", title="x",
                                  asset_ids=[a5])
    result = asset_frontier.frontier(7, "s1", scope_hosts=["https://example.test"],
                                     tested_hosts=["app.example.test"])
    assert result["total"] == 3 and result["tested"] == 2
    assert [a["asset_id"] for a in result["untested"]] == [a2]
    assert a3 not in [a["asset_id"] for a in result["untested"]]
    with pytest.raises(ValueError):
        asset_frontier.add_waiver(7, asset_id=a2, reason="no")
    with pytest.raises(LookupError):
        asset_frontier.add_waiver(8, asset_id=a2, reason="belongs elsewhere")
    w = asset_frontier.add_waiver(7, asset_id=a2, reason="third-party hosted API", session_id="s1",
                                  created_by="ana")
    result = asset_frontier.frontier(7, "s1", scope_hosts=["example.test"],
                                     tested_hosts=["app.example.test"])
    assert result["untested"] == [] and result["waived"][0]["reason"] == "third-party hosted API"
    # session waiver does not apply to another session
    other = asset_frontier.frontier(7, "s2", scope_hosts=["example.test"],
                                    tested_hosts=["app.example.test"])
    assert [a["asset_id"] for a in other["untested"]] == [a2, a5]
    asset_frontier.revoke_waiver(7, w["id"], revoked_by="ana")
    assert asset_frontier.active_waivers(7, "s1") == []
    assert "Untested in-scope assets (2 of 3)" in asset_frontier.frontier_block(other)
    assert a1
