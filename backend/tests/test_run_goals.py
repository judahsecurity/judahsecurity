"""Run goals close only on verified, in-run proof (ARTEX task goals)."""

import asyncio
import json
from types import SimpleNamespace

from app.services.agent import run_goals
from app.services.agent.hunt_engine import HuntEngine, format_summary

SCOPE = "https://shop.test"


def _cand(cid, cls, title, status="confirmed", evidence=("ev-1",)):
    return {"id": cid, "vulnerability_class": cls, "title": title, "status": status,
            "evidence_ids": list(evidence)}


def _known(*ids):
    return lambda evidence_id: evidence_id in ids


def test_template_has_five_open_goals():
    goals = run_goals.template("web")
    assert [g.id for g in goals] == ["G1", "G2", "G3", "G4", "G5"]
    assert not run_goals.all_met(goals)


def test_confirmed_candidate_with_in_run_evidence_closes_goal():
    brain = {"candidates": [_cand("C1", "xss", "DOM XSS in search q")]}
    goals = run_goals.evaluate(run_goals.template(), brain, _known("ev-1"))
    g4 = next(g for g in goals if g.id == "G4")
    assert g4.status == "met" and g4.met_by == "C1" and g4.evidence_ids == ["ev-1"]


def test_pending_or_refuted_candidates_close_nothing():
    brain = {"candidates": [_cand("C1", "xss", "XSS", status="pending"),
                            _cand("C2", "xss", "XSS", status="refuted")]}
    goals = run_goals.evaluate(run_goals.template(), brain, _known("ev-1"))
    assert all(g.status == "open" for g in goals)


def test_confirmed_without_in_run_evidence_is_listed_as_unbound():
    brain = {"candidates": [_cand("C1", "exposure", "/ftp listing", evidence=("old-run",))]}
    goals = run_goals.evaluate(run_goals.template(), brain, _known("ev-1"))
    g5 = next(g for g in goals if g.id == "G5")
    assert g5.status == "open" and g5.unbound == ["C1"]
    assert "confirmed without in-run evidence" in run_goals.progress_text(goals)


def test_confirmed_without_any_evidence_does_not_count():
    brain = {"candidates": [_cand("C1", "exposure", "/ftp listing", evidence=())]}
    goals = run_goals.evaluate(run_goals.template(), brain, _known("ev-1"))
    assert next(g for g in goals if g.id == "G5").status == "open"


def test_pattern_narrows_goal():
    # A product-search SQLi is an injection, not an authentication bypass.
    brain = {"candidates": [_cand("C1", "sql_injection", "UNION SQLi in /rest/products/search")]}
    goals = {g.id: g for g in run_goals.evaluate(run_goals.template(), brain, _known("ev-1"))}
    assert goals["G3"].status == "met" and goals["G1"].status == "open"
    brain["candidates"].append(_cand("C2", "sql_injection", "SQLi login bypass as admin"))
    goals = {g.id: g for g in run_goals.evaluate(list(goals.values()), brain, _known("ev-1"))}
    assert goals["G1"].met_by == "C2"


def test_hygiene_classes_close_no_goal():
    brain = {"candidates": [_cand("C1", "missing_hsts", "HSTS missing"),
                            _cand("C2", "known_cve", "CVE-2024-1234")]}
    goals = run_goals.evaluate(run_goals.template(), brain, _known("ev-1"))
    assert all(g.status == "open" for g in goals)


def test_brain_round_trip_keeps_met_goals():
    brain = {"candidates": [_cand("C1", "authorization", "IDOR on /api/Users/2")]}
    run_goals.update_brain(brain, _known("ev-1"))
    assert brain["run_goals"]["met"] == 1
    # A later evaluation without that evidence (store reset) keeps the goal met.
    goals = run_goals.update_brain(brain, _known())
    assert next(g for g in goals if g.id == "G2").status == "met"


def test_mode_defaults_to_track():
    assert run_goals.mode(SimpleNamespace()) == "track"
    assert run_goals.mode(SimpleNamespace(AGENT_RUN_GOALS="ENFORCE")) == "enforce"
    assert run_goals.mode(SimpleNamespace(AGENT_RUN_GOALS="bogus")) == "track"


def _engine(plan, run_worker, goals):
    return HuntEngine(
        plan=plan, run_worker=run_worker, overview=lambda intents: "state",
        in_scope=lambda url: url.startswith(SCOPE), specialists=["xss"],
        scope_label=SCOPE, objective="Assess " + SCOPE, workers=1, max_rounds=5,
        max_intents=4, max_seconds=30, debounce=0, planner_tick=0.1, goals=goals)


def test_hunt_shows_goals_and_stops_when_all_met():
    brain = {"candidates": []}

    def goals():
        g = run_goals.update_brain(brain, _known("ev-1"))
        return {"text": run_goals.progress_text(g), "all_met": run_goals.all_met(g),
                "progress": run_goals.progress(g)}

    prompts = []

    async def plan(prompt):
        prompts.append(prompt)
        return json.dumps({"done": False, "intents": [
            {"title": f"probe {len(prompts)}", "specialist": "xss",
             "target": f"{SCOPE}/p{len(prompts)}", "objective": "test", "parent_ids": []}]})

    async def worker(intent):
        # The verifier confirms one finding per goal with in-run evidence.
        for cls, title in (("authorization", "auth bypass via JWT session"),
                           ("authorization", "IDOR"), ("sql_injection", "SQLi"),
                           ("xss", "XSS"), ("exposure", "exposed backup")):
            brain["candidates"].append(_cand(f"C{len(brain['candidates'])}", cls, title))
        return {"verdict": "confirmed", "summary": "done"}

    summary = asyncio.run(_engine(plan, worker, goals).run())
    assert "Run goals (0/5 met" in prompts[0]
    assert summary["stop_reason"] == "goals_met"
    assert summary["goals"]["met"] == 5
    assert "Run goals met by proof: 5/5" in format_summary(summary)


def test_hunt_without_goals_is_unchanged():
    async def plan(prompt):
        assert "Run goals (" not in prompt
        return json.dumps({"done": True, "intents": []})

    async def worker(intent):
        return {}

    summary = asyncio.run(_engine(plan, worker, None).run())
    assert summary["stop_reason"] != "goals_met" and summary["goals"] == {}


def test_orchestrator_complete_check_only_in_enforce_mode(monkeypatch):
    from app.core.config import settings
    from app.services.agent.orchestrator import AgentOrchestrator

    orch = object.__new__(AgentOrchestrator)
    # evidence_store() returns the manager's store when one is set.
    orch.tool_manager = SimpleNamespace(
        _evidence_store=SimpleNamespace(records={"ev-1": {"kind": "http"}}))
    classes = ["authorization", "authorization", "sql_injection", "xss", "exposure"]
    titles = ["JWT auth bypass", "IDOR", "SQLi", "XSS", "exposed config"]
    brain = {"candidates": [_cand(f"C{i}", c, t) for i, (c, t) in enumerate(zip(classes, titles))]}

    monkeypatch.setattr(settings, "AGENT_RUN_GOALS", "track", raising=False)
    assert orch._run_goals_met({"engagement_brain": brain}) is False
    monkeypatch.setattr(settings, "AGENT_RUN_GOALS", "enforce", raising=False)
    assert orch._run_goals_met({"engagement_brain": brain}) is True
    brain["candidates"].pop()  # exposure goal now open
    brain.pop("run_goals")
    assert orch._run_goals_met({"engagement_brain": brain}) is False
