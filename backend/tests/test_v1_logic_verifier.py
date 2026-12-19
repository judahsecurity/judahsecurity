"""v1: business-logic and mass-assignment proof kinds, their scripted verifier,
and the ledger state of a proven claim that awaits verification.

The class-lab twins run on loopback. The benchmark at the end goes through the
real ``fireteam_dispatch`` with a scripted specialist (a fixed tool plan
instead of a model), the real independent verifier, the real publication gate
and the findings sink, and is scored with ``product_class_benchmark.score_case``.
"""

from __future__ import annotations

import json
import secrets
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.services.agent import logic_tamper
from app.services.agent.engagement_brain import engagement_brain_from_dict
from app.services.agent.evidence_store import VerificationRun, evidence_store, verification_run
from app.services.agent.independent_verify import (
    FindingCandidate,
    candidate_from_dict,
    finding_publish_allowed,
    publication_severity,
    run_independent_verifiers,
)
from app.services.agent.proof_policy import (
    PROOFS_BY_CLASS,
    inferred_vulnerability_class,
    proof_kind_allowed,
    validate_proof,
)
from tests.test_s9_logic_routing import (
    LAB,
    TARGET_CELL,
    ScriptedSpecialist,
    _ledger_rows,
    _observe,
    _Twin,
)

CART = {"write_url": "/api/cart/lines", "write_method": "POST", "body": {"item": "p-100", "count": 1},
        "field": "count", "readback_url": "/api/cart", "readback_field": "total"}
PROFILE = {"write_url": "/api/me", "write_method": "PATCH", "body": {"display_name": "Ann"},
           "field": "role", "readback_url": "/api/me"}


def _manager(twin, *, writes_open=True, delete_ok=True):
    from app.services.agent.assessment_scope import register_scope
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    register_scope(manager, twin.base)
    if not writes_open:
        manager._scoped_policy_applied = True
        manager._scoped_allow_writes = False
    if delete_ok:
        # The operator approved clearing the lab cart (request_delete_approval).
        manager._approved_delete_paths = {"/api/cart"}
    return manager


def _args(twin, spec, **extra):
    out = dict(spec)
    out["write_url"] = twin.base + spec["write_url"]
    out["readback_url"] = twin.base + spec["readback_url"]
    out["headers"] = {"X-Lab-Identity": "A"}
    return {**out, **extra}


async def _cart_probe(twin, manager, tamper=-3, **extra):
    return await manager.test_logic_tamper(**_args(
        twin, CART, mode="workflow", tamper_value=tamper,
        cleanup={"method": "DELETE", "url": twin.base + "/api/cart"}, **extra))


async def _profile_probe(twin, manager, value="s9-canary", **extra):
    return await manager.test_logic_tamper(**_args(
        twin, PROFILE, mode="mass_assignment", tamper_value=value, **extra))


def _submit(manager, klass, target, receipt_id, severity="medium"):
    from app.services.agent.engagement_brain import engagement_brain_from_dict as load
    from app.services.agent.independent_verify import submit_candidate

    brain = load(manager._engagement_brain)
    title = ("Business logic: negative quantity accepted on cart lines" if klass == "business_logic"
             else "Mass assignment: role writable on profile update")
    cand = submit_candidate(brain, title=title, target=target, severity=severity,
                            vulnerability_class=klass, evidence_ids=[receipt_id])
    manager._engagement_brain = brain.to_dict()
    return cand


def _live(manager, cid):
    brain = engagement_brain_from_dict(manager._engagement_brain)
    return next(c for c in (candidate_from_dict(r) for r in brain.candidates) if c and c.id == cid)


# ------------------------------------------------------------- proof policy

def test_proof_kinds_and_class_inference():
    assert "logic_tamper" in PROOFS_BY_CLASS["business_logic"]
    assert "quoted_replay" in PROOFS_BY_CLASS["business_logic"]
    assert PROOFS_BY_CLASS["mass_assignment"] == frozenset({"mass_assignment_readback", "state_change"})
    claim = SimpleNamespace(title="Mass assignment of role on PATCH /api/me", description="",
                            vulnerability_class="")
    assert inferred_vulnerability_class(claim) == "mass_assignment"
    assert proof_kind_allowed(claim, "mass_assignment_readback") == (True, "")
    # A class's kind never confirms another class.
    assert not proof_kind_allowed(claim, "logic_tamper")[0]
    authz = SimpleNamespace(title="Mass assignment leads to cross-user write", description="",
                            vulnerability_class="authorization")
    assert proof_kind_allowed(authz, "state_change") == (True, "")
    from app.services.agent.external_candidates import COVERAGE_TO_PROOF

    assert COVERAGE_TO_PROOF["business_logic"] == "business_logic"


@pytest.mark.asyncio
async def test_flag_off_refuses_tool_and_proof_kinds(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_LOGIC_TAMPER_PROOF", False)
    claim = SimpleNamespace(title="Business logic tamper", description="",
                            vulnerability_class="business_logic")
    assert not proof_kind_allowed(claim, "logic_tamper")[0]
    out = await logic_tamper.run_tool(SimpleNamespace(), mode="workflow")
    assert out["error"] == "logic_tamper_disabled"
    cand = FindingCandidate(id="c", title="t", evidence_ids=["x"])
    assert await logic_tamper.verify_candidate(SimpleNamespace(), cand, None) is None


def test_normalize_params_fails_closed():
    base = {"write_url": "http://a.test/x", "readback_url": "http://a.test/y", "body": {"n": 1},
            "field": "n", "tamper_value": -1}
    assert logic_tamper.normalize_params(base)[0]["control_value"] == 1
    for bad, why in (
        ({"write_method": "DELETE"}, "write_method"),
        ({"readback_url": "http://b.test/y"}, "origin"),
        ({"tamper_value": 1}, "differ"),
        ({"tamper_value": None}, "tamper_value"),
        ({"tamper_value": {"x": 1}}, "tamper_value"),
        ({"field": "a..b"}, "field"),
        ({"field": "lines.0"}, "field"),
        ({"mode": "mass_assignment"}, "already in body"),
        ({"mode": "mass_assignment", "field": "role", "control_value": "x"}, "control_value"),
        ({"cleanup": {"method": "GET", "url": "http://a.test/c"}}, "cleanup"),
        ({"cleanup": {"method": "DELETE", "url": "http://b.test/c"}}, "cleanup"),
        ({"body": "not json"}, "body"),
    ):
        params, reason = logic_tamper.normalize_params({**base, **bad})
        assert params is None and why in reason, (bad, reason)


def test_fresh_values_keep_kind_and_sign():
    for _ in range(50):
        value = logic_tamper.fresh_value("workflow", -3)
        assert isinstance(value, int) and value < 0 and value != -3
        assert logic_tamper.fresh_value("workflow", -1) < -1
        price = logic_tamper.fresh_value("workflow", 0.01)
        assert price > 0 and price != 0.01
        assert logic_tamper.fresh_value("workflow", 7) > 0
    assert logic_tamper.fresh_value("mass_assignment", True) is True
    assert logic_tamper.fresh_value("mass_assignment", "admin").startswith("prowl-")


def test_derive_quotes_widens_short_members():
    assert logic_tamper.derive_quotes('{"total": -75.0, "x": 1}', "total", -75.0) == ['"total": -75.0']
    assert logic_tamper.derive_quotes('{"n":-1,"ok":true}', "n", -1) == ['{"n":-1,']
    # A value that is only a prefix of the written number does not match.
    assert logic_tamper.derive_quotes('{"total": -75.05}', "total", -75.0) == []


# ------------------------------------------------------------- hunter tool

@pytest.mark.asyncio
async def test_tool_proves_the_positive_twins_and_restores_state():
    for bug_class, probe, spec in (("business_logic", _cart_probe, CART),
                                   ("mass_assignment", _profile_probe, PROFILE)):
        twin = _Twin(bug_class, True)
        try:
            manager = _manager(twin)
            out = await probe(twin, manager)
            assert out["success"] and out["proof_confirmed"], out
            assert out["cleanup_confirmed"] and out["residual"] == []
            record = evidence_store(manager).records[out["evidence_id"]]
            assert record["kind"] == logic_tamper.PROBE_KIND
            assert logic_tamper.receipt_check(evidence_store(manager), record["payload"]) == (True, "")
            # The twin is back where it started.
            status, text, *_ = twin.call("GET", spec["readback_url"])
            data = json.loads(text)
            assert (data["total"] == 0) if bug_class == "business_logic" else (data["role"] == "member")
        finally:
            twin.close()


@pytest.mark.asyncio
async def test_tool_refutes_the_near_miss_twins():
    for bug_class, probe, reason in (
            ("business_logic", _cart_probe, "not accepted"),
            ("mass_assignment", _profile_probe, "equals the control"),
    ):
        twin = _Twin(bug_class, False)
        try:
            out = await probe(twin, _manager(twin))
            assert out["success"] and not out["proof_confirmed"] and reason in out["reason"]
        finally:
            twin.close()
    # The negative cart ignores a client price: accepted, but no state change.
    twin = _Twin("business_logic", False)
    try:
        manager = _manager(twin)
        out = await manager.test_logic_tamper(**_args(
            twin, {**CART, "body": {"item": "p-100", "count": 1, "price": 25.0}, "field": "price"},
            mode="workflow", tamper_value=0.01,
            cleanup={"method": "DELETE", "url": twin.base + "/api/cart"}))
        assert not out["proof_confirmed"] and "equals the control" in out["reason"]
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_tool_without_cleanup_reports_residual_and_does_not_prove():
    twin = _Twin("business_logic", True)
    try:
        manager = _manager(twin)
        out = await manager.test_logic_tamper(**_args(twin, CART, mode="workflow", tamper_value=-3))
        # Lines accumulate: the tamper run starts from the control's state.
        assert not out["proof_confirmed"]
        assert "same state" in out["reason"]
        assert out["residual"] and "no cleanup request" in out["residual"][0]["reason"]
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_tool_refuses_closed_writes_and_unapproved_delete_is_residual():
    twin = _Twin("business_logic", True)
    try:
        closed = _manager(twin, writes_open=False)
        out = await _cart_probe(twin, closed)
        assert out["error"] == "needs_write_permission"
        assert out["reason"] == "needs write permission: POST /api/cart/lines"
        assert not evidence_store(closed).exchange_ids()
        # DELETE cleanup without a person's approval: nothing deleted, residual reported.
        unapproved = _manager(twin, delete_ok=False)

        async def decline(*_a, **_k):
            return False

        import app.services.agent.write_ledger as write_ledger

        original = write_ledger.ensure_delete_approved
        write_ledger.ensure_delete_approved = decline
        try:
            out = await _cart_probe(twin, unapproved)
        finally:
            write_ledger.ensure_delete_approved = original
        assert not out["proof_confirmed"] and not out["cleanup_confirmed"]
        assert "needs a person's approval" in out["residual"][0]["reason"]
        twin.call("DELETE", "/api/cart")
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_receipt_check_recomputes_from_exchanges_not_flags():
    twin = _Twin("business_logic", True)
    try:
        manager = _manager(twin)
        out = await _cart_probe(twin, manager)
        store = evidence_store(manager)
        payload = json.loads(json.dumps(store.records[out["evidence_id"]]["payload"]))
        checks = [
            ("tamper_value", 5, "tamper value"),
            ("quotes", ['"total": 25.0'], "quote"),
            ("quotes", [], "Quote"),
            ("readback_field", "balance", "equals the control"),
        ]
        for key, value, why in checks:
            bad = {**payload, key: value}
            ok, reason = logic_tamper.receipt_check(store, bad)
            assert not ok and why in reason, (key, reason)
        swapped = {**payload, "steps": {**payload["steps"],
                                        "post_tamper": payload["steps"]["post_control"]}}
        assert not logic_tamper.receipt_check(store, swapped)[0]
        # A forged response body is what the check reads; the flag is not.
        forged = dict(store.records[payload["steps"]["post_tamper"]])
        forged["payload"] = json.loads(json.dumps(forged["payload"]))
        forged["payload"]["response"]["body"] = forged["payload"]["response"]["body"].replace(
            "-75.0", "25.0")
        store._remember(forged)
        assert payload["proof_confirmed"] is True
        assert not logic_tamper.receipt_check(store, payload)[0]
    finally:
        twin.close()


# ------------------------------------------------------------- verifier

@pytest.mark.asyncio
async def test_verifier_confirms_with_fresh_canary_caps_severity_and_cleans_up(monkeypatch):
    # The publish re-check (a model verifier) is covered on its own below.
    monkeypatch.setattr("app.services.agent.independent_verify.publish_recheck_required",
                        lambda c: False)
    for bug_class, probe, spec, klass, kind in (
            ("business_logic", _cart_probe, CART, "business_logic", "logic_tamper"),
            ("mass_assignment", _profile_probe, PROFILE, "mass_assignment",
             "mass_assignment_readback")):
        twin = _Twin(bug_class, True)
        try:
            manager = _manager(twin)
            out = await probe(twin, manager)
            cand = _submit(manager, klass, twin.base + spec["write_url"], out["evidence_id"],
                           severity="critical")
            results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
            assert results[0]["status"] == "confirmed", results
            live = _live(manager, cand.id)
            assert live.status == "confirmed" and live.verified_severity == "high"
            store = evidence_store(manager)
            fresh = [store.records[e] for e in live.evidence_ids
                     if store.records.get(e, {}).get("kind") == logic_tamper.PROBE_KIND
                     and e != out["evidence_id"]]
            assert len(fresh) == 1
            hunter_value = store.records[out["evidence_id"]]["payload"]["tamper_value"]
            assert fresh[0]["payload"]["tamper_value"] != hunter_value
            assert fresh[0]["payload"]["canary"] == "fresh"
            assert fresh[0]["payload"]["cleanup_confirmed"] is True
            assert fresh[0]["verifier_run_id"] == live.verifier_run_id
            # Re-derive the same verdict from the stored proof.
            proof = {"kind": kind, "hunter_artifact_id": out["evidence_id"],
                     "artifact_id": fresh[0]["id"]}
            assert validate_proof(store, live, proof, [fresh[0]["id"]]) == (True, "")
            # Critical claim, capped at high; the publish re-check still applies.
            assert publication_severity(live) == "high"
        finally:
            twin.close()


@pytest.mark.asyncio
async def test_pair_rules_fail_closed():
    twin = _Twin("mass_assignment", True)
    try:
        manager = _manager(twin)
        first = await _profile_probe(twin, manager, value="s9-one")
        second = await _profile_probe(twin, manager, value="s9-one")
        third = await _profile_probe(twin, manager, value="s9-two")
        store = evidence_store(manager)
        target = twin.base + "/api/me"
        cand = FindingCandidate(id="c1", title="Mass assignment of role", target=target,
                                vulnerability_class="mass_assignment",
                                evidence_ids=[first["evidence_id"]])

        def check(hunter, verifier, **over):
            proof = {"kind": "mass_assignment_readback", "hunter_artifact_id": hunter,
                     "artifact_id": verifier}
            c = FindingCandidate(**{**cand.to_dict(), **over})
            return logic_tamper.proof_valid(store, c, proof, [verifier])

        assert check(first["evidence_id"], third["evidence_id"]) == (True, "")
        assert "fresh canary" in check(first["evidence_id"], second["evidence_id"])[1]
        assert "Distinct ordered" in check(third["evidence_id"], first["evidence_id"],
                                           evidence_ids=[third["evidence_id"]])[1]
        assert "Distinct ordered" in check(first["evidence_id"], first["evidence_id"])[1]
        assert "proves only" in check(first["evidence_id"], third["evidence_id"],
                                      vulnerability_class="business_logic")[1]
        assert "target" in check(first["evidence_id"], third["evidence_id"],
                                 target=twin.base + "/api/reports/staff")[1]
        # Hunter receipt not cited by the candidate.
        assert "Distinct ordered" in check(first["evidence_id"], third["evidence_id"],
                                           evidence_ids=[])[1]
        # A verifier receipt that changed the read-back path.
        moved = dict(store.records[third["evidence_id"]])
        moved["payload"] = {**moved["payload"], "readback_field": "display_name"}
        moved["id"] = secrets.token_hex(16)
        moved["created_at"] = time.time()
        store._remember(moved)
        assert "readback_field" in check(first["evidence_id"], moved["id"])[1]
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_verifier_needs_write_permission_and_negative_twin_stays_unconfirmed(monkeypatch):
    twin = _Twin("business_logic", True)
    try:
        manager = _manager(twin)
        out = await _cart_probe(twin, manager)
        cand = _submit(manager, "business_logic", twin.base + "/api/cart/lines", out["evidence_id"])
        # The operator closed writes after the hunter ran.
        manager._scoped_policy_applied = True
        manager._scoped_allow_writes = False
        sent = len(evidence_store(manager).exchange_ids())
        results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        assert results[0]["status"] == "inconclusive"
        live = _live(manager, cand.id)
        assert live.proof_gap["reason"] == "needs write permission: POST /api/cart/lines"
        assert len(evidence_store(manager).exchange_ids()) == sent
    finally:
        twin.close()

    # A hunter receipt that did not prove anything never reaches the scripted verifier.
    twin = _Twin("business_logic", False)
    try:
        manager = _manager(twin)
        out = await _cart_probe(twin, manager)
        cand = _submit(manager, "business_logic", twin.base + "/api/cart/lines", out["evidence_id"])
        run = VerificationRun("r-neg", cand.id, cand.revision, cand.nonce)
        token = verification_run.set(run)
        try:
            assert await logic_tamper.verify_candidate(manager, cand, run) is None
        finally:
            verification_run.reset(token)
    finally:
        twin.close()


@pytest.mark.asyncio
async def test_verifier_refuses_a_class_mismatch():
    twin = _Twin("mass_assignment", True)
    try:
        manager = _manager(twin)
        out = await _profile_probe(twin, manager)
        cand = _submit(manager, "business_logic", twin.base + "/api/me", out["evidence_id"])
        results = await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        assert results[0]["status"] == "inconclusive"
        assert "vulnerability_class='mass_assignment'" in _live(manager, cand.id).proof_gap["reason"]
    finally:
        twin.close()


def test_ledger_records_canaries_and_cleanup(monkeypatch):
    rows = []
    monkeypatch.setattr("app.services.agent.action_ledger.append_action",
                        lambda run, aid, event, tool, **kw: rows.append((event, tool, kw["detail"])))
    payload = {"write_url": "http://a.test/api/cart/lines", "write_method": "POST", "field": "count",
               "control_value": 1, "tamper_value": -3, "readback_url": "http://a.test/api/cart",
               "readback_field": "total", "steps": {"control": "e1", "tamper": "e2"},
               "statuses": {"control": 201, "tamper": 201}, "cleanup_confirmed": False,
               "residual": [{"field": "total", "now": -50.0, "original": 0, "reason": "x"}]}
    assert logic_tamper.ledger_record("run-1", payload, "ev") == 2
    assert [r[0] for r in rows] == ["logic_canary", "logic_canary", "logic_canary_cleanup"]
    assert "count=-3 -> 201" in rows[1][2] and "RESIDUAL" in rows[2][2]


def test_tool_is_registered_for_the_lanes_and_phases():
    from app.services.agent.fireteam_service import _SPECIALISTS_BY_NAME as PROFILES
    from app.services.agent.prompts import TOOL_PHASE_MAP
    from app.services.agent.tools import ASMToolsManager

    for lane in ("business_logic", "api_authz", "independent_verifier"):
        assert "test_logic_tamper" in PROFILES[lane].allowed_tools
    assert "test_logic_tamper" in TOOL_PHASE_MAP
    assert callable(ASMToolsManager().test_logic_tamper)


# ------------------------------------------------------------- awaiting verification

def test_proven_claim_awaits_verification_in_graph_ledger_and_run_work():
    from app.services.agent import penetration_task_graph as ptg
    from app.services.agent.action_ledger import hypothesis_coverage_state
    from app.services.agent.engagement_brain import EngagementBrain, Hypothesis
    from app.services.agent.run_work import STATE_AWAITING_VERIFICATION, classify, work_items

    brain = EngagementBrain(target="http://a.test")
    brain.hypotheses = [Hypothesis(id="h1", title="cart tamper", specialist="business_logic",
                                   assumption="a", test="t", pass_criteria="p",
                                   kill_criteria="k")]
    graph = ptg.sync_graph_from_brain(brain)
    lease = ptg.claim_next(graph)
    assert lease is not None
    ptg.apply_executor_summary(graph, brain, ptg.ExecutorSummary(
        specialist="business_logic", lease_id=lease.id, assigned_hypothesis_id="h1",
        verdict="proven", hypothesis_results=[{"hypothesis_id": "h1", "verdict": "proven",
                                               "evidence_ids": ["e1"], "evidence": "x"}]))
    node = graph.nodes["h1"]
    assert node.status == ptg.NODE_READY and node.awaiting_verification
    row = next(r for bucket in graph.snapshot().values() for r in bucket if r["id"] == "h1")
    assert row["ledger_status"] == ptg.AWAITING_VERIFICATION
    assert hypothesis_coverage_state(row["ledger_status"], ["e1"]) == "awaiting_verification"
    assert classify(node, graph) == STATE_AWAITING_VERIFICATION
    item = work_items(brain.to_dict())[0]
    assert item["state"] == "awaiting_verification" and not item["rerunnable"]
    # A proven claim without evidence, and a killed one, do not await anything.
    assert ptg.ledger_status(ptg.NODE_READY, False) == ptg.NODE_READY
    assert ptg.ledger_status(ptg.NODE_RUNNING, True) == ptg.NODE_RUNNING
    # The hypothesis turning proven (verifier confirmed) clears it.
    brain.hypotheses[0].status = "proven"
    graph = ptg.sync_graph_from_brain(brain)
    assert graph.nodes["h1"].status == ptg.NODE_PROVEN and not graph.nodes["h1"].awaiting_verification


def test_resync_keeps_returned_nodes_claimable():
    """Bug: a node the graph sent back (proven claim, weak-negative re-check)
    left its hypothesis in_progress; the next sync turned the ready node into a
    lease-less 'running' node that could never be claimed again."""
    from app.services.agent import penetration_task_graph as ptg
    from app.services.agent.engagement_brain import EngagementBrain, Hypothesis

    for verdict, evidence_ids in (("proven", ["e1"]), ("killed", ["e1"])):
        brain = EngagementBrain(target="http://a.test")
        brain.hypotheses = [Hypothesis(id="h1", title="t", specialist="business_logic",
                                       assumption="a", test="t", pass_criteria="p",
                                       kill_criteria="k")]
        graph = ptg.sync_graph_from_brain(brain)
        lease = ptg.claim_next(graph)
        ptg.apply_executor_summary(graph, brain, ptg.ExecutorSummary(
            specialist="business_logic", lease_id=lease.id, assigned_hypothesis_id="h1",
            verdict=verdict, tools_run=["test_logic_tamper"],
            hypothesis_results=[{"hypothesis_id": "h1", "verdict": verdict,
                                 "evidence_ids": evidence_ids, "evidence": "x"}]))
        if graph.nodes["h1"].status == ptg.NODE_KILLED:
            continue  # weak-negative re-check is off in this configuration
        assert brain.hypotheses[0].status == "in_progress"
        graph = ptg.sync_graph_from_brain(brain)
        assert graph.nodes["h1"].status == ptg.NODE_READY
        assert ptg.claim_next(graph) is not None
    # A hypothesis put in progress by hand on a never-run node still reads running.
    brain = EngagementBrain(target="http://a.test")
    brain.hypotheses = [Hypothesis(id="h2", title="t", specialist="injection", assumption="a",
                                   test="t", pass_criteria="p", kill_criteria="k",
                                   status="in_progress")]
    assert ptg.sync_graph_from_brain(brain).nodes["h2"].status == ptg.NODE_RUNNING


def test_verdict_clears_awaiting_flag():
    from app.services.agent.engagement_brain import EngagementBrain
    from app.services.agent.independent_verify import apply_verdict, submit_candidate

    for verdict, status in (("inconclusive", "ready"), ("confirmed", "proven")):
        brain = EngagementBrain(target="http://a.test")
        brain.task_graph = {"nodes": {"h1": {"id": "h1", "title": "t", "specialist": "business_logic",
                                             "status": "ready", "awaiting_verification": True}}}
        cand = submit_candidate(brain, title="Business logic tamper", target="http://a.test/x",
                                hypothesis_id="h1", vulnerability_class="business_logic")
        manager = SimpleNamespace(_engagement_brain=brain.to_dict(), _verify_receipts={})
        token = verification_run.set(VerificationRun("r1", cand.id, cand.revision, cand.nonce))
        try:
            if verdict == "confirmed":
                # Bypass proof validation: only the node bookkeeping is under test.
                import app.services.agent.proof_policy as policy

                saved = (policy.proof_kind_allowed, policy.validate_proof)
                policy.proof_kind_allowed = lambda *_a: (True, "")
                policy.validate_proof = lambda *_a: (True, "")
                store = evidence_store(manager)
                store.validate = lambda *_a, **_k: (True, "")
                try:
                    apply_verdict(manager, candidate_id=cand.id, verdict="confirmed", evidence="ok",
                                  proof={"kind": "logic_tamper"})
                finally:
                    policy.proof_kind_allowed, policy.validate_proof = saved
            else:
                apply_verdict(manager, candidate_id=cand.id, verdict=verdict, evidence="no")
        finally:
            verification_run.reset(token)
        node = engagement_brain_from_dict(manager._engagement_brain).task_graph["nodes"]["h1"]
        assert node["awaiting_verification"] is False and node["status"] == status
        if verdict != "confirmed":
            assert node["last_failure"].startswith("Independent verification inconclusive")


def test_ledger_round_trip_and_scorer(monkeypatch):
    from tests.test_agent_action_ledger import _isolated_ledger

    from app.services.agent import action_ledger
    from harness.local_harness.product_class_benchmark import miss_reason

    factory = _isolated_ledger(monkeypatch)
    run_id = action_ledger.start_run(session_id="v1", organization_id=12, user_id=7,
                                     objective="https://demo.example", mode="agent",
                                     budget_seconds=60)
    action_ledger.record_hypotheses(run_id, {
        "ready": [{"id": "h1", "title": "cart tamper", "status": "ready", "attempts": 1,
                   "evidence_ids": ["e1"], "awaiting_verification": True},
                  {"id": "h2", "title": "other", "status": "ready", "attempts": 0}],
    })
    action_ledger.finish_run(run_id, "partial", "Time budget reached")
    with factory() as db:
        report = action_ledger.latest_run(db, session_id="v1", organization_id=12, user_id=7)
    assert report["coverage"]["hypotheses_by_state"] == {"awaiting_verification": 1,
                                                         "skipped_by_budget": 1}
    metrics = {"verified_true_positives": 0, "false_positives": 0}
    assert miss_reason(polarity="positive", completed=True, hypotheses=report["hypotheses"],
                       metrics=metrics, expected_count=1) == "awaiting_verification"


# ------------------------------------------------------------- benchmark

class LogicSpecialist(ScriptedSpecialist):
    """The s9 scripted lane, with the receipt plan: test_logic_tamper, then
    record the cell and submit the receipt when it proves the tamper."""

    async def run(self, directive):
        from app.services.agent.fireteam_service import SpecialistReport

        brain = engagement_brain_from_dict(self.manager._engagement_brain)
        cell = next((c for c in brain.coverage_cells if c["id"] == directive.coverage_cell_id), {})
        hid = directive.hypothesis_ids[0] if directive.lease_id and directive.hypothesis_ids else ""
        kind = cell.get("test_type")
        calls, results, verdict = [], [], "inconclusive"
        if kind == "business_logic":
            from app.services.agent.vulnerability_catalog import MASS_ASSIGNMENT_CHECK

            mass = cell.get("check") == MASS_ASSIGNMENT_CHECK
            spec = PROFILE if mass else CART
            extra = ({"mode": "mass_assignment", "tamper_value": "s9-" + secrets.token_hex(4)} if mass
                     else {"mode": "workflow", "tamper_value": -3,
                           "cleanup": {"method": "DELETE", "url": self.base + "/api/cart"}})
            args = {**spec, "write_url": self.base + spec["write_url"],
                    "readback_url": self.base + spec["readback_url"],
                    "headers": {"X-Lab-Identity": LAB["X-Lab-Identity"]}, **extra,
                    **({"hypothesis_id": hid} if hid else {})}
            inv, out = await self.tool(directive, cell, "test_logic_tamper", **args)
            steps = out.get("steps") or {}
            # As the specialist loop does: the recorded exchanges the result names.
            inv.evidence_ids = [e["evidence_id"] for e in out.get("exchanges") or []]
            calls.append(inv)
            # A second, independent look: read the object back once more.
            inv2, back = await self.tool(directive, cell, "replay_http_request", method="GET",
                                         url=args["readback_url"], headers=dict(LAB),
                                         use_auth_session=False, hypothesis_id=hid or "")
            calls.append(inv2)
            if out.get("success") and steps.get("tamper"):
                proven = bool(out.get("proof_confirmed"))
                status = "in_focus" if proven else "tested_clean"
                await self.tool(directive, cell, "record_surface_coverage",
                                path=cell["path"], method=cell["method"], status=status,
                                test_type="business_logic", evidence_id=steps["tamper"],
                                reason="tamper accepted and read back" if proven else "",
                                coverage_cell_id=cell["id"],
                                coverage_lease_id=directive.coverage_lease_id)
                klass = "mass_assignment" if mass else "business_logic"
                if proven:
                    title = ("Mass assignment: role writable on profile update" if mass
                             else "Business logic: negative quantity accepted on cart lines")
                    await self.tool(directive, cell, "submit_finding_candidate",
                                    title=title, severity="medium", target=args["write_url"],
                                    vulnerability_class=klass, evidence_ids=[out["evidence_id"]],
                                    coverage_cell_id=cell["id"], hypothesis_id=hid or "",
                                    specialist=directive.specialist)
                verdict = "proven" if proven else "killed"
                if hid:
                    results = [{"hypothesis_id": hid, "verdict": verdict,
                                "evidence_ids": [*inv.evidence_ids, *inv2.evidence_ids],
                                "evidence": f"{klass} {verdict}: {out.get('reason') or 'tamper held'}"}]
        return SpecialistReport(
            specialist=directive.specialist, role=directive.specialist, mission="",
            summary=f"{kind}: {verdict}", tool_calls=calls, verdict=verdict,
            hypothesis_ids=[hid] if hid else [], hypothesis_results=results,
            evidence=f"{kind} {verdict}", assigned_hypothesis_id=hid,
            lease_id=directive.lease_id, coverage_cell_id=directive.coverage_cell_id,
            coverage_lease_id=directive.coverage_lease_id, stop_reason="done")


async def _dispatch(monkeypatch, bug_class, vulnerable, *, waves=4):
    from app.services.agent.fireteam_service import FireteamResult

    snapshots.clear()
    monkeypatch.setattr("app.services.agent.action_ledger.record_hypotheses",
                        lambda _run, snapshot: snapshots.append(json.loads(json.dumps(snapshot))))

    twin = _Twin(bug_class, vulnerable)
    try:
        cmap, brain = _observe(twin, bug_class)
        manager = _manager(twin)
        manager._capability_map = cmap.to_dict()
        manager._engagement_brain = brain.to_dict()
        method, path, kind = TARGET_CELL[bug_class]
        target = next(c for c in brain.coverage_cells
                      if (c["method"], c["path"], c["test_type"]) == (method, path, kind))
        lane = target["specialist"]
        script = LogicSpecialist(manager, twin.base)
        seen = []

        async def fake_fireteam(*, mission, directives, **_kwargs):
            seen.extend(directives.values())
            reports = [await script.run(d) for d in directives.values()]
            return FireteamResult(mission=mission, specialists_run=list(directives), reports=reports)

        monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", fake_fireteam)
        cell = target
        state = brain
        for _ in range(waves):
            await manager.fireteam_dispatch(mission=f"v1 {bug_class}", specialists=[lane],
                                            targets=[twin.base])
            state = engagement_brain_from_dict(manager._engagement_brain)
            leased = {d.coverage_cell_id for d in seen}
            worked = [c for c in state.coverage_cells
                      if c["id"] in leased and c["test_type"] == "business_logic"]
            done = [c for c in worked if c["status"] in {"in_focus", "tested_clean", "finding"}]
            if worked:
                cell = (done or worked)[0]
            if done:
                break
        # What the twin holds after the run (the cleanup check).
        readback = TWIN_READBACK[bug_class]
        after = json.loads(twin.call("GET", readback[0])[1]).get(readback[1])
        return twin.base, lane, state, cell, script, manager, after
    finally:
        twin.close()


# Every task-graph checkpoint fireteam_dispatch sent to the run ledger.
snapshots: list = []
TWIN_READBACK = {"business_logic": ("/api/cart", "total"), "mass_assignment": ("/api/me", "role")}
CLEAN_STATE = {"business_logic": 0, "mass_assignment": "member"}


def _publish(manager, brain, sink: Path):
    """The create_finding gate (finding_publish_allowed) plus the findings sink."""
    from app.services.agent.tools import _emit_finding_to_sink

    published = []
    for cand in (candidate_from_dict(r) for r in brain.candidates or []):
        if not cand or cand.status != "confirmed":
            continue
        severity = publication_severity(cand)
        ok, why = finding_publish_allowed(manager, title=cand.title, target=cand.target,
                                          severity=severity)
        if ok:
            _emit_finding_to_sink(title=cand.title, description=cand.description, severity=severity,
                                  target=cand.target, host=cand.target, evidence=cand.verifier_evidence,
                                  confirmed=True)
            published.append(cand)
    return published


def _score(case_id, base, brain, root: Path, manager, monkeypatch):
    from harness.local_harness.benchmark.class_lab_manifest import build_manifest
    from harness.local_harness.product_class_benchmark import score_case

    case = next(c for c in build_manifest(base)["cases"] if c["id"] == case_id)
    run_dir = root / case["run_dir"]
    run_dir.mkdir(parents=True)
    (run_dir / "product_assessment.json").write_text(json.dumps({
        "target": base, "scope": base, "complete": True,
        "ledger_metrics": {"receipt_complete": True}}))
    (run_dir / "agent_ledger.json").write_text(json.dumps(
        [{"status": "completed", "hypotheses": _ledger_rows(brain)}]))
    sink = run_dir / "findings.jsonl"
    sink.write_text("")
    monkeypatch.setenv("AEGIS_FINDINGS_SINK", str(sink))
    published = _publish(manager, brain, sink)
    return case, score_case(case, root), published


BENCHMARK: list[dict] = []


@pytest.mark.asyncio
@pytest.mark.parametrize("bug_class,lane", [("business_logic", "business_logic"),
                                            ("mass_assignment", "api_authz")])
async def test_twins_reach_verified_through_dispatch_verifier_and_scorer(
        monkeypatch, tmp_path, bug_class, lane):
    for vulnerable in (True, False):
        polarity = "positive" if vulnerable else "negative"
        base, claimed_by, brain, cell, script, manager, after = await _dispatch(
            monkeypatch, bug_class, vulnerable)
        assert claimed_by == lane and script.refused == []
        assert ("test_logic_tamper" in {c[2] for c in script.calls})
        case, scored, published = _score(f"{bug_class}-{polarity}", base, brain,
                                         tmp_path / polarity, manager, monkeypatch)
        store = evidence_store(manager)
        receipts = [r for r in store.records.values() if r.get("kind") == logic_tamper.PROBE_KIND]
        candidates = [c for c in (candidate_from_dict(r) for r in brain.candidates or []) if c]
        # Every canary the run wrote was restored (hunter and verifier).
        assert receipts and all(r["payload"]["cleanup_confirmed"] for r in receipts)
        assert after == CLEAN_STATE[bug_class]
        BENCHMARK.append({"case": case["id"], "lane": claimed_by, "cell": cell["status"],
                          "candidate": [c.status for c in candidates],
                          "receipts": len(receipts), "published": len(published),
                          "status": scored["status"], "miss": scored["miss_reason"],
                          "vtp": scored["metrics"]["verified_true_positives"]})
        if vulnerable:
            assert [c.status for c in candidates] == ["confirmed"]
            assert len(receipts) == 2  # hunter + fresh verifier
            assert receipts[0]["payload"]["tamper_value"] != receipts[1]["payload"]["tamper_value"]
            assert cell["status"] == "in_focus" and cell.get("verifier_run_id")
            assert len(published) == 1
            assert scored["metrics"]["verified_true_positives"] == 1
            assert scored["status"] == "pass" and scored["miss_reason"] is None, scored
            states = {h["state"] for h in _ledger_rows(brain) if h["specialist"] == case["specialist"]}
            assert "proven_with_evidence" in states and "awaiting_verification" not in states
            # The ledger checkpoint taken after verification already shows the
            # verified hypothesis (bug: it recorded the pre-verification graph).
            last = {row["id"]: row for bucket in snapshots[-1].values() for row in bucket}
            hid = candidates[0].hypothesis_id
            assert hid and last[hid]["ledger_status"] == "proven" and last[hid]["evidence_ids"]
        else:
            assert candidates == [] and published == []
            assert cell["status"] == "tested_clean" and cell["evidence_ids"]
            assert scored["status"] == "pass" and scored["negative_with_evidence"]
            assert scored["metrics"]["false_positives"] == 0
    print("\nv1 benchmark:", json.dumps(BENCHMARK[-2:], indent=1))


@pytest.mark.asyncio
async def test_high_severity_claim_waits_for_the_publish_recheck(monkeypatch):
    twin = _Twin("business_logic", True)
    try:
        manager = _manager(twin)
        out = await _cart_probe(twin, manager)
        cand = _submit(manager, "business_logic", twin.base + "/api/cart/lines", out["evidence_id"],
                       severity="high")
        monkeypatch.setattr("app.services.agent.independent_verify.publish_recheck_required",
                            lambda c: True)

        async def no_model(*_a, **_k):
            from app.services.agent.fireteam_service import SpecialistReport

            return SpecialistReport(specialist="independent_verifier", role="", mission="",
                                    summary="no model in this test")

        monkeypatch.setattr("app.services.agent.fireteam_service._run_specialist", no_model)
        await run_independent_verifiers([cand], llm=None, tools_manager=manager)
        live = _live(manager, cand.id)
        # The scripted verifier confirmed; the final re-check (a model verifier)
        # recorded nothing, so the candidate is not publishable.
        ok, why = finding_publish_allowed(manager, title=live.title, target=live.target,
                                          severity=publication_severity(live))
        assert not ok
    finally:
        twin.close()


def test_run_outcome_counts_claims_awaiting_verification(monkeypatch):
    from tests.test_agent_action_ledger import _isolated_ledger

    from app.services.agent import action_ledger, run_outcome

    factory = _isolated_ledger(monkeypatch)
    run_id = action_ledger.start_run(session_id="v1-out", organization_id=12, user_id=7,
                                     objective="https://demo.example", mode="agent",
                                     budget_seconds=60)
    action_ledger.record_hypotheses(run_id, {
        "ready": [{"id": "h1", "title": "a", "status": "ready", "attempts": 1,
                   "evidence_ids": ["e1"], "awaiting_verification": True}],
        "proven": [{"id": "h2", "title": "b", "status": "proven", "attempts": 1,
                    "evidence_ids": ["e2"]}],
    })
    monkeypatch.setattr(run_outcome, "session_findings", lambda *a: [])
    monkeypatch.setattr(run_outcome, "_usage", lambda *a: {"cost_usd": 0.0})
    monkeypatch.setattr(run_outcome, "_skill_misses", lambda *a: None)
    with factory() as db:
        out = run_outcome.build_outcome(db, 12, "v1-out")
    assert out["hypotheses"] == {"by_status": {"awaiting_verification": 1, "proven": 1},
                                 "awaiting_verification": 1}
