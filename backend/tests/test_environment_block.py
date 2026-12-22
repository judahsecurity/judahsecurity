"""Environmental failures stop a specialist once and are remembered per engagement."""

import json
from types import SimpleNamespace

import pytest

from app.services.agent import environment_block as eb


@pytest.mark.parametrize("error, fix_word", [
    ("execute_nmap is not installed on this worker. Do not retry it", "binary"),
    ("probe runner unreachable: ConnectError", "probe runner"),
    ("assessment proxy unreachable: ConnectTimeout", "assessment proxy"),
    ("Browser automation service not available: boom", "service"),
    ("Playwright not installed. Run: pip install playwright", "Playwright"),
])
def test_classifies_environmental_errors(error, fix_word):
    fix = eb.classify("execute_nmap", error)
    assert fix and fix_word in fix


@pytest.mark.parametrize("error", [
    "", "Connection refused", "HTTP 500 from target", "ReadTimeout",
    "loop_guard:fail_loop", "Specialist contract denied: scope",
])
def test_target_behaviour_is_not_environmental(error):
    assert eb.classify("execute_curl", error) is None


def test_block_is_engagement_wide_and_counted():
    manager = SimpleNamespace(_engagement_brain={})
    assert eb.block(manager, "execute_nmap", "install nmap")
    assert not eb.block(manager, "execute_nmap", "again")
    assert eb.blocked_tools(manager) == {"execute_nmap": "install nmap"}
    assert manager._engagement_brain["gate_events"]["environment_blocked_tools"] == 1


def test_startup_seeds_from_the_mcp_missing_binaries_once():
    calls = []

    class MCP:
        def unavailable_tools(self):
            calls.append(1)
            return ["execute_naabu"]

    manager = SimpleNamespace(_get_mcp_server=lambda: MCP())
    assert "execute_naabu" in eb.startup_blocks(manager)
    eb.startup_blocks(manager)
    assert calls == [1]


@pytest.mark.asyncio
async def test_specialist_stops_on_an_environmental_turn_and_peers_skip_the_tool(monkeypatch):
    from app.services.agent import fireteam_service, orchestrator
    from app.services.agent.fireteam_service import SpecialistProfile, _run_specialist

    prompts, invoked = [], []

    async def fake_llm(_llm, messages, **_kwargs):
        prompts.append(str(messages[0].content))
        return SimpleNamespace(content=json.dumps({
            "tool_calls": [{"tool": "execute_nuclei", "args": {"args": "-u https://app.test"}}],
        }))

    async def fake_invoke(_manager, name, args, **_kwargs):
        invoked.append(name)
        return fireteam_service.ToolInvocation(
            tool=name, args=args, success=False, summary="",
            error=f"{name} is not installed on this worker. Do not retry it")

    class Manager:
        _credential_testing_allowed = False
        _oob_callbacks_allowed = False
        _engagement_brain = {}

        def get_tool(self, name):
            async def tool(**_):
                return "ok"
            return tool

    manager = Manager()
    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    profile = SpecialistProfile(name="scan", role="Test",
                                allowed_tools=["execute_nuclei", "replay_http_request"],
                                max_iterations=6, max_tools_per_iteration=2)
    first = await _run_specialist(profile, "Scan", ["https://app.test"], llm=None,
                                  tools_manager=manager)
    assert first.verdict == "blocked" and "operator:" in first.rewrite_hint
    assert invoked == ["execute_nuclei"]          # one call, not a turn budget of them
    assert "execute_nuclei" in eb.blocked_tools(manager)

    second = await _run_specialist(profile, "Scan", ["https://app.test"], llm=None,
                                   tools_manager=manager)
    assert invoked == ["execute_nuclei"]          # never sent again
    assert "Not available in this environment (do not call): execute_nuclei" in prompts[-1]
    # Calling the hidden tool is not a profile gap: the environment hid it.
    assert "scan:execute_nuclei" not in manager._engagement_brain.get("tool_gaps", {})
    assert second.verdict != "proven"


@pytest.mark.asyncio
async def test_specialist_shows_steering_before_its_next_model_call(monkeypatch):
    from app.services.agent import fireteam_service, orchestrator
    from app.services.agent.fireteam_service import SpecialistProfile, _run_specialist

    seen = []
    queue = [[], ["switch to the UUID ids"], []]

    async def fake_llm(_llm, messages, **_kwargs):
        seen.append(str(messages[-1].content))
        if len(seen) >= 2:
            return SimpleNamespace(content=json.dumps({"done": True, "summary": "ok",
                                                       "verdict": "inconclusive"}))
        return SimpleNamespace(content=json.dumps({
            "tool_calls": [{"tool": "replay_http_request", "args": {}}]}))

    async def fake_invoke(_manager, name, args, **_kwargs):
        return fireteam_service.ToolInvocation(tool=name, args=args, success=True, summary="200")

    class Manager:
        _credential_testing_allowed = False
        _oob_callbacks_allowed = False

        def get_tool(self, name):
            async def tool(**_):
                return "ok"
            return tool

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    report = await _run_specialist(
        SpecialistProfile(name="w", role="Test", allowed_tools=["replay_http_request"],
                          max_iterations=4, max_tools_per_iteration=1),
        "Check", ["https://app.test"], llm=None, tools_manager=Manager(),
        steering=lambda: queue.pop(0) if queue else [],
    )
    assert seen[1].startswith("Steering received") and "switch to the UUID ids" in seen[1]
    assert report.steering_notes == ["switch to the UUID ids"]


def test_operator_steers_reach_every_running_specialist_once():
    from app.services.agent import run_control

    sid = "steer-broadcast"
    run_control.queue_steer(sid, "old note before the specialist started")
    a = run_control.specialist_steering(sid)
    b = run_control.specialist_steering(sid)
    assert a() == [] and b() == []
    run_control.queue_steer(sid, "focus on /api/v2")
    assert a() == ["Operator: focus on /api/v2"]
    assert b() == ["Operator: focus on /api/v2"]   # broadcast, not consumed
    assert a() == []
    # The commander's own queue still gets both notes.
    assert run_control.drain_steers(sid) == ["old note before the specialist started",
                                             "focus on /api/v2"]
    assert run_control.specialist_steering(None)() == []


@pytest.mark.asyncio
async def test_specialists_see_the_runs_lessons(monkeypatch):
    from app.services.agent import fireteam_service, orchestrator
    from app.services.agent.fireteam_service import SpecialistProfile, _run_specialist

    prompts = []

    async def fake_llm(_llm, messages, **_kwargs):
        prompts.append(str(messages[0].content))
        return SimpleNamespace(content=json.dumps({"done": True, "summary": "ok",
                                                   "verdict": "inconclusive"}))

    class Manager:
        _credential_testing_allowed = False
        _oob_callbacks_allowed = False
        _lessons_brief = "## Lessons from earlier findings on this target\n- recheck the fixed IDOR"

        def get_tool(self, name):
            async def tool(**_):
                return "ok"
            return tool

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    await _run_specialist(SpecialistProfile(name="w", role="Test", allowed_tools=[],
                                            max_iterations=1, max_tools_per_iteration=1),
                          "Check", ["https://app.test"], llm=None, tools_manager=Manager())
    assert "recheck the fixed IDOR" in prompts[0]
