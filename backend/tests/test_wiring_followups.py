"""Follow-ups that connect the agent efficiency pieces to each other."""

from app.services.agent.action_ledger import _LOGIC_TOOLS, _MAPPING_TOOLS
from app.services.agent.artifact_tools import ARTIFACT_TOOLS
from app.services.agent.loop_guard import Attempt, call_route, check_sweep
from app.services.agent.protocol_common import PROTOCOL_TOOLS


def test_every_protocol_tool_has_a_coverage_stage():
    staged = _MAPPING_TOOLS | _LOGIC_TOOLS
    assert set(PROTOCOL_TOOLS) <= staged
    assert staged <= set(PROTOCOL_TOOLS) | set(ARTIFACT_TOOLS)
    assert not _MAPPING_TOOLS & _LOGIC_TOOLS


def test_route_read_from_a_single_url_shell_command():
    route = call_route("sandbox_shell", {
        "command": "curl -s 'https://app.example.com/api/login?u=1' -d 'pin=0001'",
    })
    assert route == "POST https://app.example.com/api/login"
    assert call_route("sandbox_shell", {"command": "curl -X put https://a.test/x/"}) == "PUT https://a.test/x"
    assert call_route("sandbox_shell", {"command": "curl https://a.test/x"}) == "ANY https://a.test/x"


def test_multi_route_or_url_free_commands_have_no_route():
    assert call_route("sandbox_shell", {"command": "curl https://a.test/x && curl https://a.test/y"}) == ""
    assert call_route("sandbox_shell", {"command": "ls -la /tmp"}) == ""
    # Several values against one route in one call is one call, still one route.
    assert call_route("sandbox_shell", {
        "command": "for p in 1 2; do curl 'https://a.test/x?p='$p; done",
    }) == "ANY https://a.test/x"


def test_sweep_guard_catches_shell_pin_sweep():
    history = [
        Attempt(
            tool="sandbox_shell",
            args={"command": f"curl -s https://app.example.com/api/pin -d 'pin={pin:04d}'"},
            success=True,
            output='{"ok": false, "error": "invalid pin"}',
        )
        for pin in range(5)
    ]
    verdict = check_sweep(
        "sandbox_shell",
        {"command": "curl -s https://app.example.com/api/pin -d 'pin=0005'"},
        history,
    )
    assert verdict is not None and verdict.kind == "sweep_loop"
    assert verdict.route == "POST https://app.example.com/api/pin"


def test_specialists_read_the_planners_cold_view_without_advancing_it(monkeypatch):
    from app.core.config import settings
    from app.services.agent import cold_graph

    cold_graph.reset_cold_graph_state()
    monkeypatch.setattr(settings, "AGENT_COLD_GRAPH_COMPACTION", "on", raising=False)
    brain = {"hypotheses": [{"id": "h1", "status": "killed", "title": "x",
                             "target": "https://app.example.com/a"}]}
    assert cold_graph.latest_view(7, "s1") is None
    view = cold_graph.cold_view_for_state(
        {"engagement_brain": brain, "organization_id": 7, "session_id": "s1"},
        llm_factory=lambda: None,
    )
    assert view is not None
    round_no = view.round_no
    assert cold_graph.latest_view(7, "s1") is view
    assert cold_graph.latest_view(7, "s1").round_no == round_no
    assert cold_graph.latest_view(7, "other") is None
    monkeypatch.setattr(settings, "AGENT_COLD_GRAPH_COMPACTION", "off", raising=False)
    assert cold_graph.latest_view(7, "s1") is None
    cold_graph.reset_cold_graph_state()


def test_taint_follows_the_specialist_not_its_teammates():
    import asyncio

    from app.services.agent.action_ledger import active_run_id
    from app.services.agent.governance import hooks

    async def specialist(name, read_injection, seen):
        token = hooks.current_worker.set(name)
        try:
            if read_injection:
                hooks.taint_tracker().mark(hooks.task_key(), "injection in tool output", "high")
            await asyncio.sleep(0)
            seen[name] = hooks.build_context(None, "execute_curl").tainted
        finally:
            hooks.current_worker.reset(token)

    async def wave():
        seen = {}
        await asyncio.gather(specialist("a", True, seen), specialist("b", False, seen))
        return seen

    run = active_run_id.set("run-wiring-taint")
    try:
        assert hooks.task_key() == "run:run-wiring-taint"
        seen = asyncio.run(wave())
        assert seen == {"a": True, "b": False}
        # The commander's own calls are not escalated by a specialist's taint...
        assert hooks.build_context(None, "execute_curl").tainted is False
        # ...but a run-level taint (the commander read it) reaches every worker.
        hooks.taint_tracker().mark(hooks.run_key(), "commander read injection", "high")
        seen = asyncio.run(wave())
        assert seen == {"a": True, "b": True}
    finally:
        hooks.taint_tracker().clear("run:run-wiring-taint")
        active_run_id.reset(run)
