"""x2: negation audit (E96), worker debriefs (E95), reassessment (E90 ext.) and
worker projection (E27 ext.)."""

import json

import pytest

from app.core.config import settings
from app.services.agent import negation_audit, reassessment, worker_debrief, worker_projection
from app.services.agent.hunt_engine import Fact, HuntEngine, Intent, worker_mission

BASE = "https://shop.test"


@pytest.fixture(autouse=True)
def _flags(monkeypatch):
    for name in ("AGENT_NEGATION_AUDIT", "AGENT_WORKER_DEBRIEF", "AGENT_WORKER_STATE_PROJECTION",
                 "AGENT_PLANNER_REASSESSMENT"):
        monkeypatch.setattr(settings, name, True)
    monkeypatch.setattr(settings, "AGENT_WORKER_MUTATION_BUDGET", 3)


def _engine(**kw):
    return HuntEngine(plan=lambda _p: None, run_worker=lambda _i: None,
                      overview=lambda _i: "{}", in_scope=lambda _u: True,
                      specialists=["sqli", "xss", "api_authz", "injection"], scope_label=BASE,
                      objective="test", **kw)


def _intent(n, target="/item", parameter="id", specialist="sqli", **kw):
    row = dict(id=f"T{n}", title=f"task {n}", specialist=specialist, target=BASE + target,
               parameter=parameter, objective="o", round=1, status="done", verdict="killed",
               finished_at=float(n))
    row.update(kw)
    return Intent(**row)


# -- negation audit -------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "SQL injection is not possible on the target",
    "The application is not vulnerable to XSS",
    "No SQLi anywhere",
    "All payloads failed",
    "No more routes exist",
    "nothing exploitable found",
])
def test_universal_negatives_need_scoping(text):
    result = negation_audit.audit(text)
    assert result.universal and result.needs_scoping


@pytest.mark.parametrize("text", [
    "No CSRF token on the transfer form",
    "Rate limiting is not enforced on /login",
    "The session cookie has no HttpOnly flag",
    "The search endpoint reflects the q parameter",
])
def test_protection_absence_and_positives_are_left_alone(text):
    assert not negation_audit.audit(text).universal


def test_qualified_negative_is_kept():
    text = "id on /item is not injectable with boolean and time-based payloads as anonymous"
    result = negation_audit.audit(text)
    assert result.universal and not result.needs_scoping and result.missing == []


def test_structured_context_counts_as_qualifier():
    result = negation_audit.audit("not injectable using union and error-based payloads",
                                  target=BASE + "/item", parameter="id")
    assert not result.needs_scoping


def test_hunt_fact_universal_negative_is_scoped_and_reopenable():
    engine = _engine()
    fact = engine.add_fact(summary="SQL injection is not possible on this site", source="task",
                           confidence="observed", negative=True, evidence_ids=[],
                           target=BASE + "/item", parameter="id", verify_evidence=True)
    assert fact.summary.startswith(negation_audit.SCOPED_NEGATIVE_MARK)
    assert "untested: other techniques" in fact.summary
    assert fact.confidence == "inferred" and fact.negative
    # An inferred negative allows one re-check of the route.
    prior = _intent(1, yields=[fact.id], fact_seq=len(engine.facts))
    engine.intents.append(prior)
    retry = engine._accept({"title": "re-check", "specialist": "sqli",
                            "target": BASE + "/item", "parameter": "id", "objective": "o",
                            "parent_ids": [fact.id], "differs_by": "time-based variant"})
    assert retry is not None and retry.retry_of == "T1"


def test_audit_off_keeps_text(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_NEGATION_AUDIT", False)
    engine = _engine()
    fact = engine.add_fact(summary="No XSS anywhere", source="task", negative=True,
                           confidence="inferred", verify_evidence=True)
    assert fact.summary == "No XSS anywhere"


def test_scoped_hypothesis_close_reopens_with_a_reason_alone():
    from app.services.agent.engagement_brain import (
        EngagementBrain, Hypothesis, HypothesisGateError, update_hypothesis,
    )

    brain = EngagementBrain(target=BASE)
    brain.hypotheses.append(Hypothesis(id="h1", title="sqli on id", test="t", specialist="sqli",
                                       target=BASE + "/item", assumption="a",
                                       pass_criteria="p", kill_criteria="k"))
    update_hypothesis(brain, "h1", status="killed",
                      close_reason=negation_audit.SCOPED_NEGATIVE_MARK + "(only ...) no SQLi",
                      gate=True)
    with pytest.raises(HypothesisGateError):
        update_hypothesis(brain, "h1", status="open", gate=True)
    hyp = update_hypothesis(brain, "h1", status="open", gate=True,
                            reopen_reason="time-based technique was never tried")
    assert hyp.status == "open"
    # A normal close still needs new evidence.
    update_hypothesis(brain, "h1", status="killed", close_reason="the id is cast to int, "
                      "error page identical for quotes", gate=True)
    with pytest.raises(HypothesisGateError):
        update_hypothesis(brain, "h1", status="open", gate=True,
                          reopen_reason="time-based technique was never tried")


def test_record_fact_scopes_universal_negative(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.db.database import Base
    from app.models.agent_engine_memory import AgentFact
    from app.services.agent import fact_store

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[AgentFact.__table__])
    db = sessionmaker(bind=engine)()
    out = fact_store.record_fact(1, "s1", summary="The target is not vulnerable to SQL injection",
                                 source="inference", outcome="negative", db=db)
    assert out["fact"]["summary"].startswith(negation_audit.SCOPED_NEGATIVE_MARK)
    assert out["fact"]["confidence"] == "inferred"
    assert any(w.startswith("negation_scoped") for w in out["warnings"])
    kept = fact_store.record_fact(
        1, "s1", summary="q is not injectable with boolean payloads as anonymous",
        source="inference", outcome="negative",
        observation_scope={"host": "shop.test", "path": "/search", "method": "GET",
                           "actor": "anonymous"}, db=db)
    assert not kept["fact"]["summary"].startswith(negation_audit.SCOPED_NEGATIVE_MARK)
    db.close()


def test_record_fact_during_outage_is_not_negative(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.db.database import Base
    from app.models.agent_engine_memory import AgentFact
    from app.services.agent import fact_store, target_health

    monkeypatch.setattr(settings, "AGENT_TARGET_HEALTH", True)
    monkeypatch.setattr(settings, "AGENT_TARGET_OUTAGE_THRESHOLD", 3)
    target_health.reset_for_tests()
    health = target_health.monitor(1, "s2")
    health.observe(BASE + "/", status=200)
    for i in range(3):
        health.observe(f"{BASE}/{i}", status=504)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[AgentFact.__table__])
    db = sessionmaker(bind=engine)()
    out = fact_store.record_fact(1, "s2", summary="login is not injectable with quotes",
                                 source="inference", outcome="negative",
                                 observation_scope={"host": "shop.test", "path": "/login"}, db=db)
    assert out["fact"]["outcome"] == "neutral"
    assert out["fact"]["summary"].startswith("target_unavailable")
    db.close()
    target_health.reset_for_tests()


# -- debriefs -------------------------------------------------------------------

def test_debrief_normalize_bounds_redacts_and_checks_evidence():
    raw = {
        "deltas": [{"field": "Content-Length", "baseline": "512", "observed": "4096",
                    "evidence_ids": ["ev1", "ev-unknown"]}] * 10,
        "pivots": [{"lead": "admin link in error page", "target": BASE + "/admin",
                    "why": "linked", "evidence_ids": ["ev1"]}],
        "falsification": [
            {"claim": "SQL injection is not possible", "attempt": "sent one request",
             "result": "falsified", "evidence_ids": ["ev1"]},
            {"claim": "x", "attempt": "y", "result": "falsified", "evidence_ids": []},
            {"claim": "z", "attempt": "w", "result": "weird"},
        ],
        "mutations_used": 1,
        "unknown": "dropped",
    }
    out = worker_debrief.normalize(raw, known_evidence=lambda e: e == "ev1",
                                   target=BASE + "/item", parameter="id", mutations_observed=2)
    assert len(out["deltas"]) == worker_debrief.MAX_DELTAS
    assert out["deltas"][0]["evidence_ids"] == ["ev1"]
    assert out["falsification"][0]["claim"].startswith(negation_audit.SCOPED_NEGATIVE_MARK)
    assert out["falsification"][1]["result"] == "inconclusive"  # no evidence
    assert out["falsification"][2]["result"] == "inconclusive"
    assert out["mutations_used"] == 2 and out["mutation_budget_left"] == 1
    assert "unknown" not in out
    assert worker_debrief.normalize("not a dict") == {}


def test_debrief_guidance_and_planner_block():
    assert "Try to break your own idea first" in worker_debrief.prompt_guidance()
    assert "3 per task" in worker_debrief.prompt_guidance()
    done = _intent(1, debrief={"pivots": [{"lead": "debug endpoint", "target": BASE + "/debug",
                                           "why": "", "evidence_ids": ["e"]}],
                               "deltas": [{"field": "X-Cache", "baseline": "MISS",
                                           "observed": "HIT", "evidence_ids": ["e"]}]})
    block = worker_debrief.planner_block([done])
    assert "unpursued" in block and "/debug" in block and "X-Cache" in block
    taken = _intent(2, target="/debug", status="queued")
    assert "/debug" not in worker_debrief.planner_block([done, taken]).split("pivot")[-1] or \
        "pivot (unpursued)" not in worker_debrief.planner_block([done, taken])


@pytest.mark.asyncio
async def test_hunt_engine_records_debrief_and_shows_it_to_the_planner():
    prompts = []

    async def plan(prompt):
        prompts.append(prompt)
        if len(prompts) == 1:
            return json.dumps({"intents": [{"title": "probe", "specialist": "sqli",
                                            "target": BASE + "/item", "parameter": "id",
                                            "objective": "o"}]})
        return json.dumps({"done": True, "intents": []})

    async def run_worker(intent):
        return {"verdict": "inconclusive", "summary": "nothing yet",
                "debrief": {"pivots": [{"lead": "export endpoint in JS", "target": BASE + "/export",
                                        "why": "seen in bundle"}],
                            "mutations_used": 0}}

    engine = HuntEngine(plan=plan, run_worker=run_worker, overview=lambda _i: "{}",
                        in_scope=lambda _u: True, specialists=["sqli"], scope_label=BASE,
                        objective="t", debounce=0.0, planner_tick=0.5, max_seconds=20)
    await engine.run()
    assert engine.intents[0].debrief["pivots"][0]["target"] == BASE + "/export"
    assert "Debrief-driven planning" in prompts[0]
    assert any("export endpoint in JS" in p for p in prompts[1:])
    memory = engine.memory()
    assert memory["routes"][0]["debrief"]["pivots"]
    again = _engine(prior=memory)
    assert again.prior_routes[0].debrief["pivots"]


def test_fireteam_report_parses_debrief_with_owned_evidence():
    from app.services.agent.fireteam_service import (
        SpecialistReport, ToolInvocation, _fill_summary_contract, _merge_reports,
    )

    report = SpecialistReport(specialist="sqli", role="r", mission="m", summary="s")
    report.tool_calls = [ToolInvocation(tool="http_request", args={"method": "POST"},
                                        success=True, summary="", evidence_ids=["own1"])]
    _fill_summary_contract(report, {"debrief": {
        "deltas": [{"field": "status", "baseline": "200", "observed": "500",
                    "evidence_ids": ["own1", "foreign"]}]}})
    assert report.debrief["deltas"][0]["evidence_ids"] == ["own1"]
    assert report.debrief["mutations_used"] == 1
    assert "delta status: 200 -> 500" in _merge_reports("m", [report])


# -- reassessment ---------------------------------------------------------------

def test_fixation_on_route_and_class_across_specialists():
    intents = [_intent(1, specialist="sqli"), _intent(2, specialist="injection"),
               _intent(3, specialist="sqli")]
    # injection maps to no class, so only the two sqli tasks share a key.
    findings = reassessment.analyze(intents, [])
    assert not findings
    intents.append(_intent(4, specialist="sqli"))
    findings = reassessment.analyze(intents, [])
    assert findings[0]["kind"] == "fixation" and findings[0]["count"] == 3


def test_gain_resets_fixation():
    facts = [Fact(id="F1", summary="error-based leak of version", source="task",
                  confidence="observed", evidence_ids=["e"])]
    intents = [_intent(1), _intent(2, yields=["F1"]), _intent(3), _intent(4)]
    assert not reassessment.analyze(intents, facts)


def test_shallow_switching_needs_unpursued_leads():
    intents = [_intent(i, target=f"/r{i}", specialist=s)
               for i, s in enumerate(["sqli", "xss", "api_authz", "sqli"], start=1)]
    assert not reassessment.analyze(intents, [])
    intents[0].debrief = {"pivots": [{"lead": "hidden admin api", "target": BASE + "/api/admin"}]}
    findings = reassessment.analyze(intents, [])
    assert findings and findings[0]["kind"] == "shallow_switching"
    assert "hidden admin api" in findings[0]["leads"][0]


def test_reassessor_is_bounded_and_advisory():
    reassessor = reassessment.Reassessor()
    intents = [_intent(i) for i in range(1, 5)]
    intents[0].debrief = {"falsification": [{"claim": "boolean differential", "attempt": "a",
                                             "result": "falsified", "evidence_ids": ["e"]}]}
    brain = {"coverage_cells": [{"id": "c9", "status": "untested", "path": "/orders",
                                 "parameter": "id", "test_type": "idor"}]}
    first = reassessor.block(intents, [], brain)
    assert "fixation" in first and "already falsified" in first and "c9" in first
    assert "never stops the run" in first
    assert reassessor.block(intents, [], brain)
    assert reassessor.block(intents, [], brain) == ""  # shown at most MAX_SHOWS times


def test_reassessment_reaches_the_hunt_planner_prompt():
    engine = _engine()
    engine.intents = [_intent(i) for i in range(1, 5)]
    assert "Reassessment" in engine._prompt()


# -- projection -----------------------------------------------------------------

def test_projection_carries_state_facts_and_route_history():
    facts = [
        Fact(id="F1", summary="Login requires a CSRF token from GET /login", source="task",
             confidence="observed", evidence_ids=["e1"], target=BASE + "/login"),
        Fact(id="F2", summary="Rate limited after 5 attempts per minute", source="task",
             confidence="observed", evidence_ids=["e2"], target=BASE + "/login"),
        Fact(id="F3", summary="Page title is Shop", source="task", confidence="observed",
             evidence_ids=["e3"], target=BASE + "/"),
        Fact(id="F4", summary="Other host needs a token", source="task", confidence="observed",
             evidence_ids=["e4"], target="https://other.test/x"),
        Fact(id="F5", summary="id is not injectable with quotes", source="task",
             confidence="inferred", negative=True, target=BASE + "/item", parameter="id"),
    ]
    earlier = _intent(1, summary="quotes rejected", debrief={
        "falsification": [{"claim": "boolean differential", "attempt": "AND 1=1 vs 1=2",
                           "result": "falsified", "evidence_ids": ["e9"]}]})
    task = _intent(2, status="queued", verdict="", parents=["F1"])
    text = worker_projection.projection(task, facts=facts, intents=[earlier, task],
                                        stored=[{"id": "fact-7", "summary": "Requires header "
                                                 "X-Api-Key", "evidence_ids": ["e7"]}])
    assert "F2" in text and "Rate limited" in text and "fact-7" in text
    assert "F1" not in text  # already cited by the planner
    assert "F3" not in text and "F4" not in text
    assert "T1" in text and "boolean differential" in text and "F5" in text
    assert "UNTRUSTED" in text
    mission = worker_mission(task, facts, projection=text)
    assert mission.index("Run context") < mission.index("Worker rules")


def test_projection_off_and_bounded(monkeypatch):
    facts = [Fact(id=f"F{i}", summary=f"requires token {i}", source="task", confidence="observed",
                  evidence_ids=["e"], target=BASE + "/a") for i in range(30)]
    task = _intent(99, status="queued", verdict="")
    text = worker_projection.projection(task, facts=facts, intents=[task])
    assert text.count("requires token") == worker_projection.MAX_STATE_FACTS
    assert len(text) < worker_projection.MAX_CHARS + 400
    monkeypatch.setattr(settings, "AGENT_WORKER_STATE_PROJECTION", False)
    assert worker_projection.projection(task, facts=facts, intents=[task]) == ""


def test_stored_state_facts_reads_the_fact_store(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.db.database import Base
    from app.models.agent_engine_memory import AgentFact
    from app.services.agent import engine_store, fact_store

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[AgentFact.__table__])
    maker = sessionmaker(bind=engine)
    db = maker()
    fact_store.record_fact(1, "s", summary="Checkout requires a CSRF token header",
                           source="tool_output", outcome="positive", confidence="observed",
                           observation_scope={"host": "shop.test"}, evidence_ids=["e1"], db=db)
    db.close()
    monkeypatch.setattr(engine_store, "_session", maker)
    rows = worker_projection.stored_state_facts(1, "s", "shop.test")
    assert rows and "CSRF" in rows[0]["summary"]
