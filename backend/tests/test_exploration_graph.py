"""Goal -> task -> fact -> finding graph (ARTEX A4)."""

import asyncio
import json

from app.services.agent import exploration_graph, run_goals
from app.services.agent.hunt_engine import HuntEngine

SCOPE = "https://shop.test"


def _edges(graph):
    return {(e["from"], e["to"], e["type"]) for e in graph["edges"]}


def test_merge_and_build_link_every_layer():
    facts = [
        {"id": "F1", "summary": "basket API takes a user id", "source": "first_pass",
         "confidence": "observed", "negative": False, "target": SCOPE + "/rest/basket/1"},
        {"id": "F2", "summary": "basket 2 readable with user 1 token", "source": "task",
         "confidence": "observed", "negative": False, "from_task": "T1",
         "evidence_ids": ["ev-9"]},
    ]
    tasks = [{"id": "T1", "title": "IDOR on basket", "specialist": "authz", "status": "done",
              "target": SCOPE + "/rest/basket/1", "parents": ["F1"], "yields": ["F2"],
              "goal": "G2", "candidates": ["C7"]}]
    stored = exploration_graph.merge_hunt(None, "h1", facts, tasks)
    brain = {"exploration": stored,
             "candidates": [{"id": "C7", "title": "IDOR on /rest/basket/{id}",
                             "status": "confirmed", "vulnerability_class": "authorization",
                             "target": SCOPE + "/rest/basket/2", "evidence_ids": ["ev-9"]}]}
    run_goals.update_brain(brain, lambda e: e == "ev-9")
    graph = exploration_graph.build(brain)
    f1 = exploration_graph.fact_node_id("basket API takes a user id", SCOPE + "/rest/basket/1")
    f2 = exploration_graph.fact_node_id("basket 2 readable with user 1 token")
    assert {
        ("goal:G2", "task:h1:T1", "spawns"),
        (f1, "task:h1:T1", "spawns"),
        ("task:h1:T1", f2, "yields"),
        ("task:h1:T1", "finding:C7", "yields"),
        ("finding:C7", "goal:G2", "proves"),
        ("finding:C7", "asset:shop.test", "touches"),
    } <= _edges(graph)
    assert graph["counts"]["goal"] == 5 and graph["counts"]["finding"] == 1
    summary = exploration_graph.summary(graph)
    g2 = next(g for g in summary["goals"] if g["id"] == "goal:G2")
    assert g2 == {"id": "goal:G2", "status": "met", "tasks": 1, "proved_by": ["finding:C7"]}


def test_a_fact_seen_in_two_hunts_is_one_node():
    row = {"id": "F1", "summary": "Login form posts JSON", "source": "task"}
    first = exploration_graph.merge_hunt(None, "h1", [row], [])
    again = exploration_graph.merge_hunt(first, "h2", [{**row, "id": "F4",
                                                        "source": "earlier_hunt"}],
                                         [{"id": "T1", "title": "x", "parents": ["F4"]}])
    facts = [n for n in again["nodes"] if n["type"] == "fact"]
    assert len(facts) == 1 and facts[0]["source"] == "task"
    assert (facts[0]["id"], "task:h2:T1", "spawns") in _edges(again)


def test_dangling_edges_are_dropped():
    stored = exploration_graph.merge_hunt(None, "h1", [], [
        {"id": "T1", "title": "x", "goal": "G9", "candidates": ["gone"]}])
    graph = exploration_graph.build({"exploration": stored})
    assert graph["edges"] == []


def test_hunt_records_goal_and_candidates_on_tasks():
    goals = run_goals.template()
    state = {"text": run_goals.progress_text(goals), "all_met": False,
             "progress": run_goals.progress(goals)}
    calls = {"n": 0}

    async def plan(prompt):
        calls["n"] += 1
        if calls["n"] > 1:
            return json.dumps({"done": True, "intents": []})
        assert '"goal": ""' in prompt and "Name the open run goal" in prompt
        return json.dumps({"done": False, "intents": [
            {"title": "basket IDOR", "specialist": "authz", "target": SCOPE + "/rest/basket/1",
             "objective": "read another basket", "parent_ids": [], "goal": "g2"},
            {"title": "made-up goal", "specialist": "authz", "target": SCOPE + "/x",
             "objective": "x", "parent_ids": [], "goal": "G42"}]})

    async def worker(intent):
        return {"verdict": "confirmed", "summary": "done",
                "candidates": ["C1"] if intent.title == "basket IDOR" else []}

    engine = HuntEngine(plan=plan, run_worker=worker, overview=lambda i: "state",
                        in_scope=lambda u: u.startswith(SCOPE), specialists=["authz"],
                        scope_label=SCOPE, objective="Assess", workers=1, max_rounds=3,
                        max_intents=4, max_seconds=30, debounce=0, planner_tick=0.1,
                        goals=lambda: state)
    summary = asyncio.run(engine.run())
    tasks = {t["title"]: t for t in summary["tasks"]}
    assert tasks["basket IDOR"]["goal"] == "G2" and tasks["basket IDOR"]["candidates"] == ["C1"]
    assert "goal" not in tasks["made-up goal"]


def test_prior_routes_keep_their_parents_goal_and_candidates():
    prior = {"facts": [{"id": "F1", "summary": "a fact", "confidence": "observed"}],
             "routes": [{"id": "T1", "title": "t", "specialist": "authz", "target": SCOPE,
                         "status": "done", "parents": ["F1"], "goal": "G2",
                         "candidates": ["C1"]}]}
    engine = HuntEngine(plan=None, run_worker=None, overview=lambda i: "", in_scope=lambda u: True,
                        specialists=["authz"], scope_label=SCOPE, objective="x", prior=prior)
    route = engine.prior_routes[0]
    assert route.parents == [engine.facts[0].id]
    assert route.goal == "G2" and route.candidates == ["C1"]
