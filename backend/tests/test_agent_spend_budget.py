"""Run-level token/cost ceilings and the analysis model task."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.services.agent import orchestrator as orchestrator_module
from app.services.agent.model_router import LLMTask
from app.services.agent.orchestrator import AgentOrchestrator, _analyze_task


def _state(**usage):
    return {
        "session_id": "budget-test",
        "current_iteration": 1,
        "max_iterations": 50,
        "token_usage": {"total_tokens": 0, "cost_usd": 0.0, **usage},
        "_decision": {"action": "use_tool", "tool_name": "execute_httpx"},
    }


def _settings(monkeypatch, *, tokens=0, cost=0.0, task="recon"):
    s = orchestrator_module.settings
    monkeypatch.setattr(s, "AGENT_RUN_TOKEN_BUDGET", tokens, raising=False)
    monkeypatch.setattr(s, "AGENT_RUN_COST_BUDGET_USD", cost, raising=False)
    monkeypatch.setattr(s, "AGENT_ANALYZE_TASK", task, raising=False)


def test_budgets_off_by_default(monkeypatch):
    _settings(monkeypatch)
    state = _state(total_tokens=10_000_000, cost_usd=999.0)
    assert AgentOrchestrator._spend_budget_reason(state) is None


def test_token_budget_stops_the_loop(monkeypatch):
    _settings(monkeypatch, tokens=100_000)
    orch = AgentOrchestrator()
    assert orch._route_after_think(_state(total_tokens=99_999)) == "execute_tool"
    over = _state(total_tokens=100_000)
    assert "Token budget" in AgentOrchestrator._spend_budget_reason(over)
    assert orch._route_after_think(over) == "generate_response"
    assert orch._route_after_analyze(over) == "generate_response"


def test_cost_budget_stops_the_loop(monkeypatch):
    _settings(monkeypatch, cost=2.5)
    orch = AgentOrchestrator()
    assert orch._route_after_analyze(_state(cost_usd=2.49)) == "think"
    over = _state(cost_usd=2.5)
    assert "Cost budget" in AgentOrchestrator._spend_budget_reason(over)
    assert orch._route_after_analyze(over) == "generate_response"


@pytest.mark.parametrize("value,expected", [
    ("recon", LLMTask.RECON),
    ("OFFENSIVE", LLMTask.OFFENSIVE),
    ("", LLMTask.OFFENSIVE),
    ("not-a-task", LLMTask.OFFENSIVE),
])
def test_analyze_task_setting(monkeypatch, value, expected):
    _settings(monkeypatch, task=value)
    assert _analyze_task() == expected


@pytest.mark.asyncio
async def test_analysis_uses_configured_task(monkeypatch):
    _settings(monkeypatch, task="recon")
    orch = AgentOrchestrator()
    seen = []

    def fake_resolve(state, task):
        seen.append(task)
        return SimpleNamespace(model="claude-haiku-4-5")

    monkeypatch.setattr(orch, "_resolve_llm", fake_resolve)
    monkeypatch.setattr(
        orchestrator_module, "_ledger_llm_call",
        AsyncMock(return_value=SimpleNamespace(content='{"interpretation": "ok"}',
                                               usage_metadata=None,
                                               response_metadata={})),
    )
    state = {
        "session_id": "analyze-task", "current_phase": "informational",
        "target_info": {"primary_target": "https://example.test"},
        "_current_step": {"tool_name": "execute_httpx", "tool_args": {},
                          "tool_output": "200 OK", "success": True, "iteration": 1},
        "execution_trace": [],
    }
    await orch._analyze_output_node(state)
    assert seen == [LLMTask.RECON]
    calls = state["token_usage"]["calls"]
    assert calls and calls[-1]["task"] == LLMTask.RECON
