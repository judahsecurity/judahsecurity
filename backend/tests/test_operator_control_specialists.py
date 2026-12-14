"""P5: constraints reach specialist prompts; per-specialist steer, kill, ask_operator."""

import asyncio
import json
from types import SimpleNamespace

import pytest

from app.services.agent import fireteam_service, operator_constraints, orchestrator, specialist_control
from app.services.agent.fireteam_service import SpecialistProfile, ToolInvocation, run_fireteam
from app.services.agent.operation_directive import OperationDirective
from app.services.agent.tools import current_organization_id, current_session_id


class Manager:
    _credential_testing_allowed = False
    _oob_callbacks_allowed = False

    def get_tool(self, name):
        def tool():
            pass
        return tool


def _profile(name):
    return SpecialistProfile(name=name, role="Test lane", allowed_tools=["safe_tool"],
                             max_iterations=40, max_tools_per_iteration=1)


@pytest.fixture
def session_ctx(monkeypatch):
    org = current_organization_id.set(7)
    sid = current_session_id.set("sess-p5")
    blocks = {"text": ""}

    async def fake_block(org_id, session_id):
        assert (org_id, session_id) == (7, "sess-p5")
        return blocks["text"]

    monkeypatch.setattr(operator_constraints, "constraints_block_async", fake_block)
    yield blocks
    current_organization_id.reset(org)
    current_session_id.reset(sid)


def _wait_for(predicate, timeout=15.0):
    async def _loop():
        deadline = asyncio.get_running_loop().time() + timeout
        while not predicate():
            if asyncio.get_running_loop().time() > deadline:
                raise AssertionError("condition not reached")
            await asyncio.sleep(0.01)
    return _loop()


@pytest.mark.asyncio
async def test_constraints_reach_every_specialist_prompt_and_updates_follow(session_ctx, monkeypatch):
    session_ctx["text"] = operator_constraints.format_block(
        [{"id": 1, "kind": "deny", "text": "Never call /billing", "origin": "human", "active": True}])
    seen = []

    async def fake_llm(_llm, messages, **_kwargs):
        seen.append([getattr(m, "content", "") for m in messages])
        if len(seen) == 1:
            session_ctx["text"] = operator_constraints.format_block(
                [{"id": 2, "kind": "deny", "text": "Also skip /admin", "origin": "human", "active": True}])
            return SimpleNamespace(content=json.dumps({"tool_calls": [{"tool": "safe_tool", "args": {}}]}))
        return SimpleNamespace(content=json.dumps({"done": True, "summary": "ok"}))

    async def fake_invoke(_m, name, args, **_k):
        return ToolInvocation(tool=name, args=args, success=True, summary="ok")

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    directive = OperationDirective(specialist="lane", epithet="Lane", target="https://app.example.test",
                                   goal="Check one thing", max_seconds=30)
    report = await fireteam_service._run_specialist(
        _profile("lane"), "mission", ["https://app.example.test"], llm=None,
        tools_manager=Manager(), directive=directive)
    assert report.summary == "ok"
    system_prompt = seen[0][0]
    assert operator_constraints.BLOCK_BEGIN in system_prompt and "Never call /billing" in system_prompt
    # The OperationDirective block and the constraints share the one system prompt.
    assert "Check one thing" in system_prompt
    assert any("Also skip /admin" in c and "changed" in c for c in seen[1])
    # Nothing left registered after the run.
    assert specialist_control.list_specialists("sess-p5") == []


@pytest.mark.asyncio
async def test_kill_stops_one_specialist_and_the_wave_goes_on(session_ctx, monkeypatch):
    gate = asyncio.Event()
    calls = {"victim": 0, "survivor": 0}

    async def fake_llm(_llm, messages, **_kwargs):
        name = "victim" if "victim" in messages[0].content else "survivor"
        if name == "survivor" and calls["survivor"] >= 2:
            return SimpleNamespace(content=json.dumps({"done": True, "summary": "survivor done"}))
        return SimpleNamespace(content=json.dumps({"tool_calls": [{"tool": "safe_tool", "args": {"who": name}}]}))

    async def fake_invoke(_m, name, args, **_k):
        who = args["who"]
        calls[who] += 1
        if who == "victim":
            await gate.wait()  # long-running tool: the kill lands while it is in flight
        else:
            await asyncio.sleep(0.05)
        return ToolInvocation(tool=name, args=args, success=True, summary="ok")

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    victim = SpecialistProfile(name="victim", role="victim lane", allowed_tools=["safe_tool"],
                               max_iterations=40, max_tools_per_iteration=1, epithet="victim")
    survivor = SpecialistProfile(name="survivor", role="survivor lane", allowed_tools=["safe_tool"],
                                 max_iterations=40, max_tools_per_iteration=1, epithet="survivor")
    directives = {
        "victim": OperationDirective(specialist="victim", epithet="victim", target="https://a.test",
                                     goal="g", lease_id="lease-v", hypothesis_ids=["h-v"]),
        "survivor": OperationDirective(specialist="survivor", epithet="survivor",
                                       target="https://a.test", goal="g"),
    }
    wave = asyncio.create_task(run_fireteam("m", ["https://a.test"], [victim, survivor], llm=None,
                                            tools_manager=Manager(), directives=directives,
                                            member_timeout_sec=20, wave_timeout_sec=20))

    def victim_inflight():
        rows = [s for s in specialist_control.list_specialists("sess-p5") if s["specialist"] == "victim"]
        return bool(rows and rows[0]["tool_inflight"])

    await _wait_for(victim_inflight)
    [row] = [s for s in specialist_control.list_specialists("sess-p5") if s["specialist"] == "victim"]
    assert row["lease_id"] == "lease-v" and row["hypothesis_ids"] == ["h-v"]
    out = specialist_control.kill("sess-p5", row["id"], reason="wrong lane", by="ana")
    assert out["cancelled"] is True and out["tool_inflight"] is True
    result = await wave
    assert not wave.cancelled()
    reports = {r.specialist: r for r in result.reports}
    assert reports["survivor"].summary == "survivor done" and reports["survivor"].error is None
    killed = reports["victim"]
    assert killed.verdict == "blocked" and killed.error is None
    assert killed.rewrite_hint == "operator_killed_inflight"
    assert "wrong lane" in killed.summary and killed.lease_id == "lease-v"

    # Task graph: an in-flight kill is quarantined like an expired lease.
    from app.services.agent.engagement_brain import EngagementBrain, Hypothesis
    from app.services.agent.penetration_task_graph import (
        NODE_BLOCKED, apply_executor_summary, graph_from_dict, parse_executor_summary,
        sync_graph_from_brain,
    )

    brain = EngagementBrain(target="https://a.test", hypotheses=[Hypothesis(
        id="h-v", title="t", assumption="a", test="t", pass_criteria="p", kill_criteria="k",
        specialist="victim")])
    graph = sync_graph_from_brain(brain)
    node = graph.nodes["h-v"]
    node.status, node.lease_id = "running", "lease-v"
    apply_executor_summary(graph, brain, parse_executor_summary(killed))
    node = graph_from_dict(brain.task_graph).nodes["h-v"]
    assert node.status == NODE_BLOCKED and node.recovery_required is True and node.lease_id == ""

    # Without a tool in flight the node is just blocked, no quarantine.
    killed.rewrite_hint = "operator_killed"
    node.status, node.lease_id, node.recovery_required = "running", "lease-v", False
    graph = graph_from_dict(brain.task_graph)
    graph.nodes["h-v"].status, graph.nodes["h-v"].lease_id = "running", "lease-v"
    graph.nodes["h-v"].recovery_required = False
    apply_executor_summary(graph, brain, parse_executor_summary(killed))
    node = graph.nodes["h-v"]
    assert node.status == NODE_BLOCKED and node.recovery_required is False
    assert node.blocked_reason == "Stopped by operator"


@pytest.mark.asyncio
async def test_steer_holds_the_next_batch_and_reaches_the_specialist(session_ctx, monkeypatch):
    seen = []
    chosen = asyncio.Event()
    release = asyncio.Event()

    async def fake_llm(_llm, messages, **_kwargs):
        seen.append(messages[-1].content)
        if len(seen) == 1:
            chosen.set()
            await release.wait()  # the operator steers while the model is "thinking"
            return SimpleNamespace(content=json.dumps({"tool_calls": [{"tool": "safe_tool", "args": {}}]}))
        return SimpleNamespace(content=json.dumps({"done": True, "summary": "re-planned"}))

    ran = []

    async def fake_invoke(_m, name, args, **_k):
        ran.append(name)
        return ToolInvocation(tool=name, args=args, success=True, summary="ok")

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    task = asyncio.create_task(fireteam_service._run_specialist(
        _profile("lane"), "mission", ["https://a.test"], llm=None, tools_manager=Manager()))
    await asyncio.wait_for(chosen.wait(), 15)
    [row] = specialist_control.list_specialists("sess-p5")
    out = specialist_control.steer("sess-p5", row["id"], "Stop fuzzing; check /api/v2 auth")
    assert out["delivered"] == "queued"
    release.set()
    report = await asyncio.wait_for(task, 15)
    assert ran == []  # the chosen batch was held
    assert "OPERATOR MESSAGE" in seen[1] and "/api/v2" in seen[1] and "NOT run" in seen[1]
    assert report.summary == "re-planned"
    with pytest.raises(LookupError):
        specialist_control.steer("sess-p5", row["id"], "too late")
    with pytest.raises(LookupError):
        specialist_control.steer("other-session", row["id"], "x")


@pytest.mark.asyncio
async def test_ask_operator_pauses_until_answered(session_ctx, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_SPECIALIST_ASK_OPERATOR", True)
    seen, events = [], []
    specialist_control.set_status_sink("sess-p5", lambda e: _record(events, e))

    async def fake_llm(_llm, messages, **_kwargs):
        seen.append(messages[-1].content)
        if len(seen) == 1:
            assert "ask_operator(question" in messages[0].content
            return SimpleNamespace(content=json.dumps({"tool_calls": [{"tool": "ask_operator", "args": {
                "question": "Which tenant may I use?", "screenshot_ref": "shot-1.png"}}]}))
        return SimpleNamespace(content=json.dumps({"done": True, "summary": "answered"}))

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    task = asyncio.create_task(fireteam_service._run_specialist(
        _profile("lane"), "mission", ["https://a.test"], llm=None, tools_manager=Manager()))
    await _wait_for(lambda: bool(specialist_control.pending_questions("sess-p5")))
    [question] = specialist_control.pending_questions("sess-p5")
    assert question["question"] == "Which tenant may I use?" and question["screenshot_ref"] == "shot-1.png"
    assert events and events[0]["type"] == "specialist_question"
    # A message into the waiting specialist answers it.
    out = specialist_control.steer("sess-p5", question["specialist_id"], "Use tenant B only")
    assert out["delivered"] == "answer"
    report = await asyncio.wait_for(task, 15)
    assert report.summary == "answered"
    assert "Use tenant B only" in seen[1]
    specialist_control.set_status_sink("sess-p5", None)


async def _record(events, event):
    events.append(event)


@pytest.mark.asyncio
async def test_ask_operator_timeout_ends_blocked(session_ctx, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_SPECIALIST_ASK_OPERATOR", True)
    monkeypatch.setattr(specialist_control, "ask_timeout_seconds", lambda: 0.05)

    async def fake_llm(_llm, messages, **_kwargs):
        return SimpleNamespace(content=json.dumps({"tool_calls": [{"tool": "ask_operator",
                                                                   "args": {"question": "OTP?"}}]}))

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    report = await fireteam_service._run_specialist(
        _profile("lane"), "mission", ["https://a.test"], llm=None, tools_manager=Manager())
    assert report.verdict == "blocked" and report.stop_reason == "blocked"
    assert report.rewrite_hint == "operator_question_timeout" and "OTP?" in report.summary


@pytest.mark.asyncio
async def test_ask_operator_off_by_default(session_ctx, monkeypatch):
    seen = []

    async def fake_llm(_llm, messages, **_kwargs):
        seen.append(messages)
        if len(seen) == 1:
            assert "ask_operator(question" not in messages[0].content
            return SimpleNamespace(content=json.dumps({"tool_calls": [{"tool": "ask_operator",
                                                                       "args": {"question": "?"}}]}))
        return SimpleNamespace(content=json.dumps({"done": True, "summary": "self-decided"}))

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    report = await fireteam_service._run_specialist(
        _profile("lane"), "mission", ["https://a.test"], llm=None, tools_manager=Manager())
    assert report.summary == "self-decided"
    assert "not available" in seen[1][-1].content
