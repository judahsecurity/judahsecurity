"""The pipeline starts the hunt engine by itself once the first pass has signals."""

from app.core.config import settings
from app.services.agent import tester_loop
from app.services.agent.fireteam_service import SpecialistReport, _fill_summary_contract
from app.services.agent.model_led import always_forced

TARGET = "https://shop.test/"


def _state(*outcomes):
    cells = [{"id": f"c{i}", "method": "GET", "path": "/catalog", "parameter": f"p{i}",
              "test_type": "sqli", "first_pass_outcome": outcome}
             for i, outcome in enumerate(outcomes)]
    return {"mode": "agent", "engagement_brain": {"coverage_cells": cells}}


def test_starts_on_signals_only_when_enabled(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", False, raising=False)
    assert tester_loop._hunt_engine_step(_state("proof_signal"), [], TARGET) is None

    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    assert tester_loop._hunt_engine_step(_state("tested_clean"), [], TARGET) is None
    step = tester_loop._hunt_engine_step(_state("proof_signal", "inconclusive"), [], TARGET)
    assert step["tool_name"] == "run_hunt_engine"
    assert step["tool_args"]["signal_count"] == 2 and step["tool_args"]["target"] == TARGET
    # Advisory steering must not defer it back to the model.
    assert always_forced(step)


def test_not_repeated_for_the_same_signals_and_capped(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    state = _state("proof_signal")
    step = tester_loop._hunt_engine_step(state, [], TARGET)
    trace = [{"tool_name": "run_hunt_engine", "tool_args": step["tool_args"], "success": True}]
    assert tester_loop._hunt_engine_step(state, trace, TARGET) is None

    # A new signal set gets another run. No count limit by default: time,
    # the request ceiling and spend bound the hunt instead.
    grown = _state("proof_signal", "proof_signal")
    second = tester_loop._hunt_engine_step(grown, trace, TARGET)
    assert second is not None
    trace.append({"tool_name": "run_hunt_engine", "tool_args": second["tool_args"]})
    third_state = _state("proof_signal", "proof_signal", "inconclusive")
    assert tester_loop._hunt_engine_step(third_state, trace, TARGET) is not None
    # An operator count limit still applies when set.
    monkeypatch.setattr(settings, "AGENT_HUNT_AUTO_MAX_RUNS", 2, raising=False)
    assert tester_loop._hunt_engine_step(third_state, trace, TARGET) is None
    # A hunt stopped by its spend limit is not retried on new leads.
    monkeypatch.setattr(settings, "AGENT_HUNT_AUTO_MAX_RUNS", 0, raising=False)
    spent = [{"tool_name": "run_hunt_engine", "tool_args": {}, "error": "hunt_spend_limit"}]
    assert tester_loop._hunt_engine_step(third_state, spent, TARGET) is None


def test_skipped_in_pilot_and_when_the_budget_is_spent(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    pilot = dict(_state("proof_signal"), mode="pilot")
    assert tester_loop._hunt_engine_step(pilot, [], TARGET) is None

    class Spent:
        exhausted = True

    from app.services.agent import request_budget
    monkeypatch.setattr(request_budget, "active", lambda: Spent())
    assert tester_loop._hunt_engine_step(_state("proof_signal"), [], TARGET) is None


def test_specialist_done_payload_keeps_facts():
    report = SpecialistReport(specialist="sqli", role="r", mission="m", summary="")
    _fill_summary_contract(report, {"verdict": "killed", "facts": [
        {"summary": "category not injectable with A, B, C", "negative": True,
         "confidence": "observed"}, {"no": "summary"}, "junk"]})
    assert [f["summary"] for f in report.facts] == ["category not injectable with A, B, C"]


def _pending_state(target="https://app.example.com"):
    """Two inputs still pending first-pass checks, one with a signal already."""
    return {
        "mode": "agent",
        "target_info": {"primary_target": target},
        "capability_map": {"target": target, "scope": target,
                           "forms": [{"method": "GET", "action": "/search", "inputs": ["q", "sort"]}]},
        "engagement_brain": {"coverage_cells": [
            {"id": "x1", "host": "app.example.com", "source": "parameter_inventory",
             "observation_source": "observed_form", "specialist": "xss", "test_type": "xss",
             "status": "untested"},
            {"id": "s1", "host": "app.example.com", "source": "parameter_inventory",
             "observation_source": "observed_form", "specialist": "sqli", "test_type": "sqli",
             "status": "in_focus", "first_pass_outcome": "proof_signal"},
        ]},
        "execution_trace": [{"tool_name": name, "success": True} for name in (
            "execute_deep_crawl", "recon_worker:ferox_dirs", "fingerprint_api",
            "fetch_lazy_chunks", "extract_js_endpoints", "sync_engagement_brain")],
    }


def test_hunt_preempts_first_pass_after_two_batches(monkeypatch):
    """The first pass used to keep its turn while any input was pending, so a
    run spent its whole testing budget in batches and never hunted."""
    from app.services.agent.tester_loop import forced_next_step

    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    state = _pending_state()
    assert forced_next_step(state)["tool_name"] == "probe_observed_input_batch"
    for _ in range(2):
        step = forced_next_step(state)
        state["execution_trace"].append({"tool_name": "probe_observed_input_batch",
                                         "success": True, "tool_args": step["tool_args"]})
    step = forced_next_step(state)
    assert step["tool_name"] == "run_hunt_engine"
    # After the hunt the pipeline moves on (here the queue made no progress,
    # so the existing no-progress guard skips a third identical batch); the
    # hunt does not repeat on the same signals.
    state["execution_trace"].append({"tool_name": "run_hunt_engine", "success": True,
                                     "tool_args": step["tool_args"]})
    assert forced_next_step(state)["tool_name"] != "run_hunt_engine"


def test_hunt_preempts_once_the_first_pass_used_its_budget_share(monkeypatch):
    from app.services.agent import request_budget as rb
    from app.services.agent.tester_loop import forced_next_step

    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_FIRST_PASS_BUDGET_SHARE", 0.35, raising=False)
    budget = rb.RequestBudget(limit=1500, reserve=900)  # testing share 900
    token = rb.current_request_budget.set(budget)
    try:
        budget.used, budget.discovery_used = 400, 300  # 100 testing requests used
        state = _pending_state()
        assert forced_next_step(state)["tool_name"] == "probe_observed_input_batch"
        budget.used = 300 + 320  # 320 of 900 testing requests: past the 35% share
        assert forced_next_step(state)["tool_name"] == "run_hunt_engine"
    finally:
        rb.current_request_budget.reset(token)


def test_first_pass_past_its_cap_hands_the_turn_to_the_input_wave(monkeypatch):
    """On ginandjuice.shop batches resumed after the hunt and spent the whole
    ceiling on XSS variants; the specialist wave never got a turn."""
    from app.services.agent import request_budget as rb
    from app.services.agent.tester_loop import forced_next_step

    monkeypatch.setattr(settings, "AGENT_HUNT_ENGINE", False, raising=False)
    monkeypatch.setattr(settings, "AGENT_FIRST_PASS_BUDGET_CAP", 0.5, raising=False)
    budget = rb.RequestBudget(limit=1500, reserve=900)  # testing share 900
    token = rb.current_request_budget.set(budget)
    try:
        budget.used, budget.discovery_used = 400, 300
        state = _pending_state()
        state["execution_trace"].append({"tool_name": "check_exposures", "success": True})
        assert forced_next_step(state)["tool_name"] == "probe_observed_input_batch"
        budget.used = 300 + 460  # 460 of 900 testing requests: past the 50% cap
        step = forced_next_step(state)
        assert step["tool_name"] == "fireteam_dispatch"
    finally:
        rb.current_request_budget.reset(token)
