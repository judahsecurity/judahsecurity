"""The planner sees time and spend left (ARTEX taskclock parity)."""

from types import SimpleNamespace

from app.services.agent import orchestrator


def test_run_clock_line(monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_PRICE_LIMIT_USD", 20)
    me = SimpleNamespace(_turn_time_remaining=lambda: 34 * 60 + 5)
    line = orchestrator.AgentOrchestrator._run_clock_line(
        me, {"token_usage": {"cost_usd": 4.1}, "current_iteration": 12, "max_iterations": 100})
    assert line == "Run clock: 34 min left; $4.10 of $20.00 spent; iteration 12/100"
    me = SimpleNamespace(_turn_time_remaining=lambda: None)
    monkeypatch.setattr(settings, "AGENT_PRICE_LIMIT_USD", 0)
    assert orchestrator.AgentOrchestrator._run_clock_line(me, {}) == ""
