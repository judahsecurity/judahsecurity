import json
from types import SimpleNamespace

import pytest

from app.services.agent.autonomy_limits import (
    AutonomyLimits, AutonomyRequestGate, current_autonomy_limits, limits_from_config,
)
from app.services.agent.fireteam_service import (
    SpecialistProfile, _SpecialistBudget, _out_of_scope_url, _run_specialist, _safe_invoke,
)
from app.services.agent.operation_directive import OperationDirective


def test_scheduled_limits_are_bounded():
    limits = limits_from_config({
        "max_specialist_tool_calls": 999,
        "max_specialist_seconds": 9999,
        "max_parallel_specialists": 99,
    })
    assert limits == AutonomyLimits(40, 600, 6)


@pytest.mark.asyncio
async def test_recon_gate_rejects_start_after_budget():
    gate = AutonomyRequestGate(max_starts=1, interval_ms=0)
    assert await gate.acquire() is True
    assert await gate.acquire() is False


@pytest.mark.asyncio
async def test_specialist_explicit_cross_host_url_is_rejected_before_tool_execution():
    class Manager:
        called = False

        async def execute(self, *_args):
            self.called = True
            return {"success": True}

    manager = Manager()
    assert _out_of_scope_url({"url": "https://outside.test/api"}, "https://app.example.test") == "outside.test"
    receipt = await _safe_invoke(
        manager, "replay_http_request", {"url": "https://outside.test/api"},
        scope_target="https://app.example.test",
    )
    assert receipt.error == "specialist_scope_denied"
    assert manager.called is False


@pytest.mark.asyncio
async def test_specialist_contract_denies_identity_action_and_request_overrun():
    class Manager:
        calls = 0

        async def execute(self, *_args):
            self.calls += 1
            return {"success": True, "output": "ok"}

    directive = OperationDirective(
        specialist="api_authz", epithet="API", target="https://app.example.test",
        goal="Check", allowed_hosts=["app.example.test"],
        allowed_identities=["anonymous"], allowed_actions=["read"],
        max_requests=1, interval_ms=0,
    )
    budget = _SpecialistBudget(directive)
    manager = Manager()
    denied_identity = await _safe_invoke(
        manager, "get_coverage", {"identity": "owner"}, budget=budget,
    )
    assert denied_identity.error == "specialist_identity_denied"
    denied_action = await _safe_invoke(
        manager, "mutate_captured_request", {}, budget=budget,
    )
    assert denied_action.error == "specialist_action_denied"
    allowed = await _safe_invoke(manager, "get_coverage", {}, budget=budget)
    assert allowed.success is True
    exhausted = await _safe_invoke(manager, "get_coverage", {}, budget=budget)
    assert exhausted.error == "specialist_request_budget_exhausted"
    assert manager.calls == 1


@pytest.mark.asyncio
async def test_ordinary_specialist_can_read_and_probe_without_scheduled_limits():
    class Manager:
        calls = []

        async def execute(self, name, _args):
            self.calls.append(name)
            return {"success": True, "output": "ok"}

    directive = OperationDirective(
        specialist="sqli", epithet="SQLi", target="https://app.example.test",
        goal="Check the observed input",
    )
    budget = _SpecialistBudget(directive)
    manager = Manager()
    assert (await _safe_invoke(
        manager, "get_parameter_inventory", {"identity": "anonymous"}, budget=budget,
    )).success
    assert (await _safe_invoke(manager, "scoped_input_probe_assigned", {}, budget=budget)).success
    denied = await _safe_invoke(manager, "mutate_captured_request", {}, budget=budget)
    assert denied.error == "specialist_action_denied"
    assert manager.calls == ["get_parameter_inventory", "scoped_input_probe_assigned"]


@pytest.mark.asyncio
async def test_specialist_stops_at_tool_call_budget(monkeypatch):
    from app.services.agent import fireteam_service, orchestrator

    calls = []

    async def fake_llm(*_args, **_kwargs):
        return SimpleNamespace(content=json.dumps({
            "tool_calls": [{"tool": "safe_tool", "args": {}} for _ in range(3)],
        }))

    async def fake_invoke(_manager, name, args, **_kwargs):
        calls.append(name)
        return fireteam_service.ToolInvocation(
            tool=name, args=args, success=True, summary="ok",
        )

    class Manager:
        _credential_testing_allowed = False
        _oob_callbacks_allowed = False

        def get_tool(self, name):
            def tool():
                pass
            return tool

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    token = current_autonomy_limits.set(AutonomyLimits(2, 10, 1))
    try:
        report = await _run_specialist(
            SpecialistProfile(name="bounded", role="Safe test", allowed_tools=["safe_tool"],
                              max_iterations=5, max_tools_per_iteration=4),
            "Assess one target", ["https://app.example.test"], llm=None,
            tools_manager=Manager(),
            directive=OperationDirective(
                specialist="bounded", epithet="Bounded", target="https://app.example.test",
                goal="Check", max_tool_calls=2, max_seconds=10,
            ),
        )
    finally:
        current_autonomy_limits.reset(token)
    assert calls == ["safe_tool", "safe_tool"]
    assert report.verdict == "inconclusive"
    assert "tool calls" in report.summary


@pytest.mark.asyncio
async def test_specialist_sees_remaining_limits_and_a_warning_near_the_end(monkeypatch):
    from app.services.agent import fireteam_service, orchestrator

    seen = []

    async def fake_llm(_llm, messages, **_kwargs):
        seen.append(messages[-1].content)
        return SimpleNamespace(content=json.dumps({
            "tool_calls": [{"tool": "safe_tool", "args": {}}],
        }))

    async def fake_invoke(_manager, name, args, **_kwargs):
        # A different result each call, so the loop guard does not step in.
        return fireteam_service.ToolInvocation(tool=name, args=args, success=True,
                                               summary=f"ok {len(seen)}")

    class Manager:
        _credential_testing_allowed = False
        _oob_callbacks_allowed = False

        def get_tool(self, name):
            def tool():
                pass
            return tool

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    await _run_specialist(
        SpecialistProfile(name="bounded", role="Safe test", allowed_tools=["safe_tool"],
                          max_iterations=5, max_tools_per_iteration=1),
        "Assess one target", ["https://app.example.test"], llm=None,
        tools_manager=Manager(),
        directive=OperationDirective(
            specialist="bounded", epithet="Bounded", target="https://app.example.test",
            goal="Check", max_tool_calls=5, max_seconds=600,
        ),
    )
    # Tool feedback only: the opening and any wrap-up prompt are plain text.
    feedback = [json.loads(c) for c in seen[1:] if c.startswith("{")]
    limits = [f["limits"] for f in feedback]
    # The tool-call cap (5) ends the run; turns may be scaled above it.
    assert [lim["tool_calls_left"] for lim in limits] == [4, 3, 2, 1]
    turns = [lim["turns_left"] for lim in limits]
    assert turns == list(range(turns[0], turns[0] - len(turns), -1))
    assert all(0 < lim["seconds_left"] <= 600 for lim in limits)
    assert "note" not in limits[0] and "note" not in limits[1]
    assert all("finish with done=true" in lim["note"] for lim in limits[2:])
