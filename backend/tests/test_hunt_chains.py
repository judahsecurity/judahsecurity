"""Ordered chains: a task that names another in "after" waits for it, runs once
it yields a positive fact (and receives it), and is dropped if it yields none."""

import asyncio
import json

from app.services.agent.hunt_engine import HuntEngine, worker_mission

T = "https://shop.test"


def _engine(plans, reports, order):
    plans = list(plans)

    async def plan(prompt):
        return json.dumps(plans.pop(0)) if plans else json.dumps({"done": True, "intents": []})

    async def worker(intent):
        order.append((intent.id, worker_mission(intent, engine.facts)))
        await asyncio.sleep(0.01)
        return reports.get(intent.id, {"verdict": "killed", "facts": []})

    engine = HuntEngine(plan=plan, run_worker=worker, overview=lambda intents: "",
                        in_scope=lambda url: True, specialists=["api_authz", "sqli"],
                        scope_label=T, objective="t", max_seconds=30, debounce=0.01,
                        planner_tick=0.05)
    engine.add_fact(summary="login form at /login", source="first_pass")
    return engine


def _task(title, after="", **extra):
    return {"title": title, "specialist": "api_authz", "target": T + "/api", "parameter": title,
            "objective": "do it", "parent_ids": ["F1"], "after": after, **extra}


def test_second_step_waits_and_receives_the_first_steps_fact():
    order = []
    reports = {"T1": {"verdict": "proven", "facts": [
        {"summary": "Got a reset token for user carlos", "confidence": "observed",
         "negative": False, "detail": "token=abc123def"}]}}
    engine = _engine([{"intents": [_task("get token"), _task("use token", after="T1")]}],
                     reports, order)
    summary = asyncio.run(engine.run())
    assert [o[0] for o in order] == ["T1", "T2"]
    t2 = next(i for i in engine.intents if i.id == "T2")
    assert t2.status == "done" and t2.after == "T1"
    assert "token=abc123def" in order[1][1] and "next step of a chain" in order[1][1]
    assert summary["tasks"][1]["after"] == "T1"


def test_dependent_is_dropped_when_the_first_step_finds_nothing():
    order = []
    reports = {"T1": {"verdict": "killed", "facts": [
        {"summary": "no token leaked", "confidence": "observed", "negative": True}]}}
    engine = _engine([{"intents": [_task("get token"), _task("use token", after="T1"),
                                   _task("then escalate", after="T2")]}], reports, order)
    asyncio.run(engine.run())
    assert [o[0] for o in order] == ["T1"]
    statuses = {i.id: i.status for i in engine.intents}
    assert statuses == {"T1": "done", "T2": "skipped", "T3": "skipped"}


def test_after_must_name_a_known_task():
    engine = _engine([], {}, [])
    assert engine._accept(_task("orphan", after="T9")) is None
    assert "unknown task" in engine.rejected[-1]["reason"]
