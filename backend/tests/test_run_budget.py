"""Hierarchical run budgets (E19, E20)."""

import asyncio
from types import SimpleNamespace

from app.core.config import settings
from app.services.agent.auto_prompter import classify_failure
from app.services.agent.fireteam_service import (
    SpecialistProfile,
    SpecialistReport,
    _record_specialist_usage,
    run_fireteam,
)
from app.services.agent.orchestrator import AgentOrchestrator
from app.services.agent.run_budget import (
    ADMISSION_DENIED_HINT,
    RunBudget,
    current_run_budget,
    sync_run_budget,
)


def _on(monkeypatch, *, cost=0.0, tokens=0, reserve=0.1):
    monkeypatch.setattr(settings, "AGENT_HIERARCHICAL_BUDGET", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_RUN_COST_BUDGET_USD", cost, raising=False)
    monkeypatch.setattr(settings, "AGENT_RUN_TOKEN_BUDGET", tokens, raising=False)
    monkeypatch.setattr(settings, "AGENT_BUDGET_WRAPUP_RESERVE", reserve, raising=False)


def test_clamp_to_run_remainder_minus_reserve():
    budget = RunBudget(cost_cap_usd=10.0, token_cap=100_000, spent_usd=6.0,
                       spent_tokens=50_000, reserve=0.1)
    spend, tokens, turns = budget.clamp(spend_usd=5.0, tokens=0, turns=20)
    assert round(spend, 6) == 3.0           # 10 * 0.9 - 6
    assert tokens == 40_000                 # 90k - 50k
    assert turns == 20                      # no per-call average yet
    budget.charge(tokens=1000, cost_usd=0.5)
    _, _, turns = budget.clamp(spend_usd=5.0, turns=20)
    assert turns == 5                       # 2.5 left / 0.5 per call
    # A smaller own limit wins.
    assert budget.clamp(spend_usd=1.0)[0] == 1.0
    # An empty remainder is a tiny limit, never "unlimited" (0).
    spent = RunBudget(cost_cap_usd=1.0, token_cap=10, spent_usd=5.0, spent_tokens=50)
    spend, tokens, _ = spent.clamp(spend_usd=0.0, tokens=0)
    assert 0 < spend < 1e-6 and tokens == 1


def test_unbounded_run_leaves_limits_alone():
    budget = RunBudget()
    assert budget.clamp(spend_usd=2.0, tokens=0, turns=12) == (2.0, 0, 12)
    assert budget.admit_specialist() == (True, "")


def test_admission_control_uses_running_average():
    budget = RunBudget(cost_cap_usd=10.0, spent_usd=7.5, reserve=0.1)
    assert budget.admit_specialist()[0]     # no history yet
    budget.record_specialist(2.0)
    ok, why = budget.admit_specialist()     # 1.5 spendable < 2.0 average
    assert not ok and "average specialist cost" in why
    budget.spent_usd = 9.0
    ok, why = budget.admit_specialist()
    assert not ok and "final-round reserve" in why


def test_restore_from_persisted_token_usage():
    usage = {"cost_usd": 4.0, "total_tokens": 1234,
             "specialist_runs": {"count": 3, "cost_usd": 3.0, "calls": 12, "call_cost_usd": 3.0}}
    budget = RunBudget(cost_cap_usd=10.0)
    budget.sync_from_usage(usage)
    assert budget.spent_usd == 4.0 and budget.spent_tokens == 1234
    assert budget.average_specialist_cost() == 1.0
    assert budget.average_call_cost() == 0.25
    # In-flight charges above the persisted value are kept.
    budget.charge(cost_usd=1.0)
    budget.sync_from_usage(usage)
    assert budget.spent_usd == 5.0


def test_sync_attaches_to_manager_only_when_enabled(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_HIERARCHICAL_BUDGET", False, raising=False)
    manager = SimpleNamespace()
    assert sync_run_budget(manager, {"cost_usd": 1.0}) is None
    assert not hasattr(manager, "_run_budget")
    _on(monkeypatch, cost=5.0)
    budget = sync_run_budget(manager, {"cost_usd": 1.0}, price_limit_usd=3.0)
    assert budget is manager._run_budget
    assert budget.cost_cap_usd == 3.0       # smaller of run cap and price limit
    assert current_run_budget(manager) is budget


def test_planner_stops_at_reserve(monkeypatch):
    _on(monkeypatch, cost=10.0, reserve=0.2)
    under = {"token_usage": {"cost_usd": 7.9, "total_tokens": 0}}
    over = {"token_usage": {"cost_usd": 8.0, "total_tokens": 0}}
    assert AgentOrchestrator._spend_budget_reason(under) is None
    assert "final round" in AgentOrchestrator._spend_budget_reason(over)


def test_specialist_usage_is_charged_to_run(monkeypatch):
    _on(monkeypatch, cost=10.0)
    manager = SimpleNamespace(_pending_llm_usage=[])
    sync_run_budget(manager, {"cost_usd": 0.0})
    report = SpecialistReport(specialist="x", role="x", mission="m", summary="")
    response = SimpleNamespace(content="{}", usage_metadata={"input_tokens": 1000, "output_tokens": 100},
                               response_metadata={})
    _record_specialist_usage(report, response, llm=SimpleNamespace(model="claude-sonnet-4-6"),
                             task="offensive", tools_manager=manager)
    assert manager._run_budget.spent_tokens == 1100
    assert manager._run_budget.call_count == 1


def test_fireteam_admission_denied_report(monkeypatch):
    _on(monkeypatch, cost=10.0)
    manager = SimpleNamespace(_pending_llm_usage=[])
    budget = sync_run_budget(manager, {"cost_usd": 8.5})
    budget.record_specialist(1.0)  # avg 1.0 > 0.5 spendable
    started = []

    async def specialist(profile, mission, targets, llm, tools_manager,
                         directive=None, execution_progress=None):
        started.append(profile.name)
        return SpecialistReport(specialist=profile.name, role="", mission=mission, summary="ok")

    monkeypatch.setattr("app.services.agent.fireteam_service._run_specialist", specialist)
    result = asyncio.run(run_fireteam(
        mission="m", targets=["https://h.test"],
        specialists=[SpecialistProfile(name="a", role="a", allowed_tools=[])],
        llm=None, tools_manager=manager, member_timeout_sec=5, wave_timeout_sec=5,
    ))
    assert started == []
    report = result.reports[0]
    assert report.rewrite_hint == ADMISSION_DENIED_HINT and report.stop_reason == "exhausted"
    summary = SimpleNamespace(verdict="retry", soliloquy=False, tools_run=0, stop_reason="exhausted",
                              summary=report.summary, evidence="", rewrite_hint=report.rewrite_hint)
    assert classify_failure(summary, report) is None


def test_fireteam_records_specialist_cost(monkeypatch):
    _on(monkeypatch, cost=10.0)
    manager = SimpleNamespace(_pending_llm_usage=[])
    budget = sync_run_budget(manager, {"cost_usd": 0.0})

    async def specialist(profile, mission, targets, llm, tools_manager,
                         directive=None, execution_progress=None):
        return SpecialistReport(specialist=profile.name, role="", mission=mission, summary="ok",
                                token_usage={"cost_usd": 0.75})

    monkeypatch.setattr("app.services.agent.fireteam_service._run_specialist", specialist)
    asyncio.run(run_fireteam(
        mission="m", targets=["https://h.test"],
        specialists=[SpecialistProfile(name="a", role="a", allowed_tools=[])],
        llm=None, tools_manager=manager, member_timeout_sec=5, wave_timeout_sec=5,
    ))
    assert budget.specialist_runs()["count"] == 1
    assert budget.average_specialist_cost() == 0.75


def test_specialist_without_directive_stops_at_run_remainder(monkeypatch):
    import json

    from app.services.agent import fireteam_service, orchestrator
    from app.services.agent.fireteam_service import ToolInvocation, _run_specialist

    _on(monkeypatch, cost=1.0, reserve=0.1)
    calls = []

    async def fake_llm(*_args, **_kwargs):
        return SimpleNamespace(content=json.dumps({"tool_calls": [{"tool": "safe_tool", "args": {}}]}))

    async def fake_invoke(_manager, name, args, **_kwargs):
        calls.append(name)
        return ToolInvocation(tool=name, args=args, success=True, summary="ok")

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    # Every model call costs $0.25.
    monkeypatch.setattr(fireteam_service, "_record_specialist_usage",
                        lambda report, *_a, **_k: 0.25)

    class Manager:
        _credential_testing_allowed = False
        _oob_callbacks_allowed = False
        _pending_llm_usage: list = []

    manager = Manager()
    sync_run_budget(manager, {"cost_usd": 0.4})   # 0.9 - 0.4 = 0.5 spendable
    report = asyncio.run(_run_specialist(
        SpecialistProfile(name="probe", role="Safe test", allowed_tools=["safe_tool"],
                          max_iterations=10, max_tools_per_iteration=1),
        "m", ["https://app.example.test"], llm=None, tools_manager=manager,
    ))
    assert report.stop_reason == "exhausted"
    assert "spend" in report.rewrite_hint
    assert len(calls) == 1          # second model call hit the $0.50 clamp
    assert report.reported_spend_usd == 0.5
