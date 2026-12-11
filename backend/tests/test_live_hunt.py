"""Testing as leads appear: hunting during the crawl, live-traffic leads, and an
open hunt bounded by time, the request ceiling and model spend."""

import asyncio
import json
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.services.agent import live_hunt, observed_input_batch, streaming_first_pass as sfp
from app.services.agent import tester_loop
from app.services.agent.hunt_engine import HuntEngine
from app.services.deep_crawl_service import CrawlResult

TARGET = "https://shop.test"


# -- endpoint shapes and the inbox -----------------------------------------------

def test_endpoint_template():
    assert live_hunt.endpoint_template("/api/Users/21") == "/api/Users/{id}"
    assert live_hunt.endpoint_template(
        "/rest/basket/3f2b8c1e-1111-4222-8333-123456789abc/items") == "/rest/basket/{id}/items"
    assert live_hunt.endpoint_template("/catalog") == "/catalog"
    # Probe payloads in the path are not endpoints.
    assert live_hunt.endpoint_template("/a/..%2f..%2fetc%2fpasswd") is None
    assert live_hunt.endpoint_template("/q/'OR'1'='1") is None


def test_inbox_keeps_only_new_things():
    box = live_hunt.LeadInbox()
    pokes = []
    box.add_listener(lambda: pokes.append(1))
    known = {"/catalog"}
    # Known endpoint with its first params: nothing new.
    assert box.observe("GET", f"{TARGET}/catalog?category=Gin", 200, known=known) is None
    # A new parameter on a known endpoint.
    key = box.observe("GET", f"{TARGET}/catalog?category=Gin&sort=price", 200, known=known)
    assert key == "live:params:GET:/catalog:sort"
    # New endpoints, ids folded; repeats and static files and 404s ignored.
    assert box.observe("GET", f"{TARGET}/api/Users/1", 200, known=known) == "live:endpoint:GET:/api/Users/{id}"
    assert box.observe("GET", f"{TARGET}/api/Users/2", 200, known=known) is None
    assert box.observe("GET", f"{TARGET}/app.js", 200, known=known) is None
    assert box.observe("GET", f"{TARGET}/nope", 404, known=known) is None
    # A server error is a lead even on a known endpoint.
    assert box.observe("POST", f"{TARGET}/catalog", 500, known=known) == "live:5xx:POST:/catalog"
    facts = box.facts()
    assert len(facts) == 3 == len(pokes)
    assert all(f["source"] == "live_traffic" and f["key"].startswith("live:") for f in facts)
    assert "HTTP 500" in facts[-1]["summary"]


def test_observe_response_checks_scope_and_setting(monkeypatch):
    from app.services.agent.assessment_scope import register_scope
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    register_scope(manager, "shop.test")
    manager._capability_map = {"pages_visited": [f"{TARGET}/"]}
    monkeypatch.setattr(settings, "AGENT_HUNT_LIVE_TRAFFIC", False, raising=False)
    assert live_hunt.observe_response("GET", f"{TARGET}/admin", 200, manager=manager,
                                      session_id="s-live") is None
    monkeypatch.setattr(settings, "AGENT_HUNT_LIVE_TRAFFIC", True, raising=False)
    assert live_hunt.observe_response("GET", "https://other.example/admin", 200,
                                      manager=manager, session_id="s-live") is None
    assert live_hunt.observe_response("GET", f"{TARGET}/admin", 200, manager=manager,
                                      session_id="s-live") == "live:endpoint:GET:/admin"
    assert live_hunt.inbox("s-live").keys() == ["live:endpoint:GET:/admin"]


# -- the engine: notify and linger -------------------------------------------------

def _engine(plan, **kw):
    async def run_worker(intent):
        await asyncio.sleep(0)
        return {"verdict": "inconclusive", "summary": "ran", "key_findings": []}

    opts = dict(plan=plan, run_worker=run_worker, overview=lambda intents: "state",
                in_scope=lambda url: url.startswith(TARGET), specialists=["sqli", "explorer"],
                scope_label=TARGET, objective="Assess", workers=2, max_rounds=10,
                max_intents=10, max_seconds=20, debounce=0, planner_tick=0.1)
    opts.update(kw)
    return HuntEngine(**opts)


def test_idle_hunt_waits_for_a_new_lead_then_plans_it():
    facts = [{"key": "seed", "summary": "Seed lead on /catalog", "source": "map",
              "target": f"{TARGET}/catalog"}]
    prompts = []

    async def plan(prompt):
        prompts.append(prompt)
        if "/api/Users" in prompt and not any("api/Users" in p for p in prompts[:-1]):
            return json.dumps({"done": True, "intents": [{
                "specialist": "explorer", "title": "Probe users", "target": f"{TARGET}/api/Users",
                "parameter": "id", "objective": "Check access to other users' records",
                "parent_ids": ["F2"]}]})
        return json.dumps({"done": True, "intents": []})

    async def main():
        engine = _engine(plan, seed_facts=lambda: list(facts), linger_seconds=5)
        task = asyncio.create_task(engine.run())
        await asyncio.sleep(0.3)
        assert not task.done()  # lingering, not stopped
        facts.append({"key": "live:endpoint:GET:/api/Users/{id}", "source": "live_traffic",
                      "summary": "New endpoint seen in live traffic: GET /api/Users/{id}",
                      "target": f"{TARGET}/api/Users"})
        engine.notify()
        return await task

    summary = asyncio.run(main())
    assert summary["leads_received"] == 1
    assert [t["title"] for t in summary["tasks"]] == ["Probe users"]
    assert summary["stop_reason"] in ("planner_done", "idle")


def test_without_linger_an_idle_hunt_stops_at_once():
    async def plan(prompt):
        return json.dumps({"done": True, "intents": []})

    summary = asyncio.run(_engine(plan).run())
    assert summary["stop_reason"] == "planner_done" and summary["elapsed_seconds"] < 2


def test_should_stop_reason_is_reported():
    async def plan(prompt):
        return json.dumps({"done": False, "intents": []})

    summary = asyncio.run(_engine(plan, should_stop=lambda: "spend_limit").run())
    assert summary["stop_reason"] == "spend_limit"


# -- limits --------------------------------------------------------------------------

def test_spend_meter_and_stop_reasons(monkeypatch):
    from app.services.agent import action_ledger, request_budget

    monkeypatch.setattr(settings, "AGENT_HUNT_MAX_SPEND_USD", 1.0, raising=False)
    monkeypatch.setattr(request_budget, "active", lambda: None)
    manager = SimpleNamespace()
    token = action_ledger.active_run_id.set("run-1")
    try:
        meter = live_hunt.run_spend_meter(manager)
        assert live_hunt.hunt_stop_reason(manager, None) == ""
        response = SimpleNamespace(usage_metadata={"input_tokens": 1_000_000, "output_tokens": 0},
                                   response_metadata={})
        meter_token = live_hunt.hunt_spend_meter.set(meter)
        try:
            live_hunt.record_llm_spend(SimpleNamespace(model_name="claude-sonnet-4-5"), response)
        finally:
            live_hunt.hunt_spend_meter.reset(meter_token)
        assert meter["usd"] >= 1.0 and meter["calls"] == 1
        assert live_hunt.hunt_stop_reason(manager, None) == "spend_limit"
        # A new run starts a fresh meter.
        action_ledger.active_run_id.set("run-2")
        assert live_hunt.run_spend_meter(manager)["usd"] == 0
    finally:
        action_ledger.active_run_id.reset(token)
    monkeypatch.setattr(request_budget, "active", lambda: SimpleNamespace(exhausted=True))
    assert live_hunt.hunt_stop_reason(SimpleNamespace(), None) == "request_ceiling"


def test_tool_cap_fits_the_hunt(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_HUNT_AUTO_SECONDS", 1800, raising=False)
    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_HUNT_DURING_CRAWL", True, raising=False)
    # The old 600 s cap cancelled a 900 s hunt part way.
    assert live_hunt.tool_cap_seconds("run_hunt_engine", {"max_seconds": 900}, 600) >= 1020
    assert live_hunt.tool_cap_seconds("execute_deep_crawl", {}, 600) >= 600 + 1800
    assert live_hunt.tool_cap_seconds("execute_nmap", {}, 600) == 600
    monkeypatch.setattr(settings, "AGENT_HUNT_DURING_CRAWL", False, raising=False)
    assert live_hunt.tool_cap_seconds("execute_deep_crawl", {}, 600) == 600


def test_live_leads_start_a_hunt(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_HUNT_LIVE_TRAFFIC", True, raising=False)
    from app.services.agent.tools import current_session_id

    token = current_session_id.set("s-auto")
    try:
        state = {"mode": "agent", "engagement_brain": {}, "capability_map": {}}
        assert tester_loop._hunt_engine_step(state, [], TARGET) is None
        live_hunt.inbox().observe("GET", f"{TARGET}/api/Cards", 200, known=set())
        step = tester_loop._hunt_engine_step(state, [], TARGET)
    finally:
        current_session_id.reset(token)
    assert step["tool_args"]["signal_count"] == 1
    assert step["tool_args"]["max_rounds"] == 40 and step["tool_args"]["max_seconds"] >= 60


# -- hunting during the crawl ---------------------------------------------------------

class Manager:
    def __init__(self):
        self._capability_map = {}
        self._engagement_brain = None
        self._fallback_target = TARGET
        self.hunts = []
        self.map_at_hunt_end = None

    async def run_hunt_engine(self, **kwargs):
        self.hunts.append(kwargs)
        await asyncio.sleep(0.2)
        self.map_at_hunt_end = dict(self._capability_map)
        return {"success": True, "output": "Hunt engine: 1 planning rounds",
                "hunt": {"rounds": 1, "by_status": {"done": 1}, "stop_reason": "idle",
                         "leads_received": 2, "spend_usd": 0.1, "elapsed_seconds": 0.2}}


def test_hunt_starts_during_the_crawl_and_the_crawl_waits_for_it(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_STREAMING_FIRST_PASS", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_HUNT_DURING_CRAWL", True, raising=False)
    batches = []

    async def batch(manager, *, target, max_checks, max_seconds):
        batches.append(target)
        return {"results": []}

    monkeypatch.setattr(observed_input_batch, "run_observed_input_batch", batch)
    monkeypatch.setattr(tester_loop, "hunt_auto_args",
                        lambda state, target, trace=None: (
                            {"target": target, "signal_signature": "sig", "signal_count": 1}
                            if (state.get("capability_map") or {}).get("pages_visited") else None))
    manager = Manager()
    hunt_running_during_crawl = []

    async def crawl():
        result = CrawlResult(target=TARGET, scope=TARGET)
        result.pages_visited = [f"{TARGET}/", f"{TARGET}/catalog?category=Gin"]
        result.discovered_links = [{"url": f"{TARGET}/catalog", "query_keys": ["category"],
                                    "source_path": "/"}]
        sfp.report_crawl_progress(result)
        for _ in range(50):
            await asyncio.sleep(0.01)
            if manager.hunts:
                break
        hunt_running_during_crawl.append(bool(manager.hunts))
        return {"success": True, "output": "crawl done",
                "capability_map": {"target": TARGET,
                                   "pages_visited": [f"{TARGET}/", f"{TARGET}/late-page"]}}

    result = asyncio.run(sfp.run_with_streaming_first_pass(manager, TARGET, crawl))
    assert hunt_running_during_crawl == [True]
    assert len(manager.hunts) == 1
    # The crawl's final map reached the hunt before it ended.
    assert f"{TARGET}/late-page" in manager.map_at_hunt_end["pages_visited"]
    assert result["hunt_during_crawl"]["stop_reason"] == "idle"
    assert "Hunt started during the crawl" in result["output"]


def test_a_failed_crawl_cancels_its_hunt(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_STREAMING_FIRST_PASS", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_HUNT_DURING_CRAWL", True, raising=False)

    async def batch(manager, *, target, max_checks, max_seconds):
        return {"results": []}

    monkeypatch.setattr(observed_input_batch, "run_observed_input_batch", batch)
    monkeypatch.setattr(tester_loop, "hunt_auto_args",
                        lambda state, target, trace=None: {"target": target})
    manager = Manager()
    started = []

    async def slow_hunt(**kwargs):
        started.append(1)
        await asyncio.sleep(30)

    manager.run_hunt_engine = slow_hunt

    async def crawl():
        result = CrawlResult(target=TARGET, scope=TARGET)
        result.pages_visited = [f"{TARGET}/catalog?category=Gin"]
        result.discovered_links = [{"url": f"{TARGET}/catalog", "query_keys": ["category"],
                                    "source_path": "/"}]
        sfp.report_crawl_progress(result)
        for _ in range(50):
            await asyncio.sleep(0.01)
            if started:
                break
        raise RuntimeError("browser died")

    async def main():
        with pytest.raises(RuntimeError):
            await sfp.run_with_streaming_first_pass(manager, TARGET, crawl)
        await asyncio.sleep(0)
        return [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]

    leftover = asyncio.run(main())
    assert started and leftover == []
