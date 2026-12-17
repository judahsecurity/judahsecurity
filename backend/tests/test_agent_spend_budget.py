"""Run-level token and cost ceilings."""

from app.services.agent import orchestrator as orchestrator_module
from app.services.agent.orchestrator import AgentOrchestrator


def _state(**usage):
    return {
        "session_id": "budget-test",
        "current_iteration": 1,
        "max_iterations": 50,
        "token_usage": {"total_tokens": 0, "cost_usd": 0.0, **usage},
        "_decision": {"action": "use_tool", "tool_name": "execute_httpx"},
    }


def _settings(monkeypatch, *, tokens=0, cost=0.0):
    s = orchestrator_module.settings
    monkeypatch.setattr(s, "AGENT_RUN_TOKEN_BUDGET", tokens, raising=False)
    monkeypatch.setattr(s, "AGENT_RUN_COST_BUDGET_USD", cost, raising=False)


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
