"""Advisory steering for the assessment pipeline and hunt-discipline prompts."""

from app.services.agent import fireteam_service
from app.services.agent.model_led import (
    always_forced,
    format_pipeline_suggestion,
    pipeline_step_due,
)
from app.services.agent.prompts import HUNT_DISCIPLINE_GUIDANCE, render_system_prompt

from tests.test_agent_prompt_rendering import CONTEXT

FINGERPRINT = {"tool_name": "fingerprint_api", "tool_args": {}, "thought": "fingerprint"}
WAVE = {"tool_name": "fireteam_dispatch", "tool_args": {"specialists": ["sqli"]}, "thought": "wave"}


def _trace(*sources):
    return [{"tool_name": f"t{i}", "decision_source": s} for i, s in enumerate(sources)]


def test_pipeline_steps_are_advice_for_the_planner():
    assert not pipeline_step_due(FINGERPRINT)
    assert not pipeline_step_due(WAVE)
    assert not pipeline_step_due(None)


def test_map_and_proof_bookkeeping_are_always_forced():
    for name in ("execute_deep_crawl", "execute_interceptor", "independent_verify",
                 "submit_finding_candidate", "create_finding", "check_cve_applicability"):
        assert pipeline_step_due({"tool_name": name}), name
    crawl = {"tool_name": "scoped_browser_assessment", "tool_args": {"operation": "crawl"}}
    assert always_forced(crawl) and pipeline_step_due(crawl)
    xss = {"tool_name": "scoped_browser_assessment", "tool_args": {"operation": "check_xss"}}
    assert not always_forced(xss)


def test_suggestion_names_the_step_and_leaves_the_choice_to_the_planner():
    text = format_pipeline_suggestion(FINGERPRINT)
    assert "fingerprint_api" in text and "You decide" in text
    assert "completion stays blocked" in text.lower()
    assert "runs automatically" not in text


def test_hunt_discipline_prompt_is_always_on():
    from app.services.agent.prompts import render_system_prompt_parts

    assert HUNT_DISCIPLINE_GUIDANCE in render_system_prompt(**CONTEXT)
    # The orchestrator renders with the parts API; guidance sits in the cached static block.
    assert HUNT_DISCIPLINE_GUIDANCE in render_system_prompt_parts(**CONTEXT)[0]


def test_specialist_finish_rule_is_hunt_rule():
    rule = fireteam_service._specialist_finish_rule()
    assert "inconclusive, not killed" in rule
    rendered = fireteam_service._SPECIALIST_SYSTEM_PROMPT.format(
        epithet="e", role="r", directive="d", mission="m", targets="t",
        tool_list="x", memory="", max_iter=5, finish_rule=rule, suffix="",
    )
    assert "Do not exceed 5 iterations. Before finishing" in rendered


def _think(monkeypatch, *, trace, step=None):
    import asyncio
    from unittest.mock import AsyncMock

    from app.services.agent import recon_workers, tester_loop
    from app.services.agent.orchestrator import AgentOrchestrator

    async def no_recon(*_args, **_kwargs):
        return []

    class ModelCalled(Exception):
        pass

    def resolve_llm(*_args, **_kwargs):
        raise ModelCalled

    monkeypatch.setattr(recon_workers, "drain_completed", no_recon)
    monkeypatch.setattr(tester_loop, "forced_next_step", lambda _state: dict(step or FINGERPRINT))
    orch = AgentOrchestrator()
    orch._emit_status = AsyncMock()
    orch._resolve_llm = resolve_llm
    state = {
        "user_id": "7", "session_id": "steer", "mode": "agent",
        "current_iteration": 3, "current_phase": "exploitation", "execution_trace": trace,
        "target_info": {"primary_target": "https://app.example.com"},
        "capability_map": {"target": "https://app.example.com"},
        "original_objective": "Assess https://app.example.com",
    }
    try:
        return asyncio.run(orch._think_node(state)), False
    except ModelCalled:
        return None, True


def test_think_node_hands_pipeline_steps_to_the_planner(monkeypatch):
    from app.services.agent import orchestrator

    prompts = []
    real_render = orchestrator.render_system_prompt_parts

    def capture(**kwargs):
        prompts.append(kwargs.get("tool_recommendations", ""))
        return real_render(**kwargs)

    monkeypatch.setattr(orchestrator, "render_system_prompt_parts", capture)
    # However many of its own turns the planner has taken, the step stays advice.
    _, model_called = _think(monkeypatch, trace=_trace("forced", "model", "model", "model"))
    assert model_called
    assert "Suggested next step (advisory)" in prompts[-1]
    assert "fingerprint_api" in prompts[-1]


def test_think_node_still_forces_the_initial_map(monkeypatch):
    crawl = {"tool_name": "execute_deep_crawl", "tool_args": {}, "thought": "map"}
    result, model_called = _think(monkeypatch, trace=[], step=crawl)
    assert not model_called
    assert result["_decision"]["tool_name"] == "execute_deep_crawl"
