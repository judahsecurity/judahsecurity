"""Operators can stop or redirect one running specialist; retries resume."""

import json
from types import SimpleNamespace

import pytest

from app.services.agent import fireteam_service, orchestrator, run_control, tools
from app.services.agent.engagement_brain import Hypothesis
from app.services.agent.fireteam_service import SpecialistProfile, _run_specialist
from app.services.agent.penetration_task_graph import (
    NODE_BLOCKED, NODE_READY, NODE_RETRY, NODE_RUNNING, ExecutorSummary, PenetrationTaskGraph, TaskNode, apply_executor_summary,
    format_executor_slice,
)
from test_agent_efficiency import TARGET, _directive, _Manager


@pytest.fixture
def session():
    sid = "specialist-control"
    token = tools.current_session_id.set(sid)
    yield sid
    tools.current_session_id.reset(token)
    run_control._specialist_steers.clear()
    run_control._specialist_stops.clear()
    run_control._steers.pop(sid, None)
    run_control._stop_requested.discard(sid)


def test_steers_addressed_to_a_specialist_are_routed_to_it(session):
    run_control.queue_steer(session, "@xss focus on the search box")
    run_control.queue_steer(session, "@XSS: also try the comment form")
    run_control.queue_steer(session, "@nobody_like_this do something")
    run_control.queue_steer(session, "check the admin panel next")
    assert run_control.drain_specialist_steers(session, "xss") == [
        "focus on the search box", "also try the comment form"]
    assert run_control.drain_steers(session) == [
        "@nobody_like_this do something", "check the admin panel next"]


def test_stop_is_consumed_once(session):
    run_control.queue_steer(session, "@sqli stop")
    assert run_control.specialist_stop_requested(session, "sqli") is True
    assert run_control.specialist_stop_requested(session, "sqli") is False
    assert run_control.drain_specialist_steers(session, "sqli") == []


def _patch(monkeypatch, reply):
    calls, prompts = [], []

    async def fake_llm(_llm, messages, *, kind="", **_kwargs):
        prompts.append((kind, [getattr(m, "content", "") for m in messages]))
        return SimpleNamespace(content=json.dumps(reply(kind, len(prompts))))

    async def fake_invoke(_manager, name, args, **_kwargs):
        calls.append(name)
        return fireteam_service.ToolInvocation(tool=name, args=args, success=True, summary="ok")

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    return calls, prompts


def _xss_profile():
    return SpecialistProfile(name="xss", role="XSS", max_iterations=4, max_tools_per_iteration=2,
                             allowed_tools=["safe_tool", "submit_finding_candidate", "save_note"])


def _probe(kind, _n):
    if kind == "agent_specialist_wrapup":
        return {"done": True, "summary": "wrote up", "progress": "tested /search q"}
    return {"tool_calls": [{"tool": "safe_tool", "args": {}}]}


@pytest.mark.asyncio
async def test_operator_steer_reaches_the_specialist_at_its_next_turn(session, monkeypatch):
    calls, prompts = _patch(monkeypatch, _probe)
    run_control.queue_steer(session, "@xss focus on /search")
    await _run_specialist(_xss_profile(), "Assess", [TARGET], llm=None,
                          tools_manager=_Manager(), directive=_directive(specialist="xss"))
    first_turn = prompts[0][1]
    assert any("OPERATOR STEER" in text and "focus on /search" in text for text in first_turn)


@pytest.mark.asyncio
async def test_stopped_specialist_writes_up_and_reports_exhausted(session, monkeypatch):
    calls, prompts = _patch(monkeypatch, _probe)
    run_control.queue_steer(session, "@xss stop")
    report = await _run_specialist(_xss_profile(), "Assess", [TARGET], llm=None,
                                   tools_manager=_Manager(),
                                   directive=_directive(specialist="xss"))
    assert calls == []
    assert report.stop_reason == "exhausted" and report.rewrite_hint == "stopped_by_operator"
    assert [kind for kind, _ in prompts] == ["agent_specialist_wrapup"]


@pytest.mark.asyncio
async def test_stopping_the_whole_run_makes_no_further_model_call(session, monkeypatch):
    calls, prompts = _patch(monkeypatch, _probe)
    run_control._stop_requested.add(session)
    report = await _run_specialist(_xss_profile(), "Assess", [TARGET], llm=None,
                                   tools_manager=_Manager(),
                                   directive=_directive(specialist="xss"))
    assert calls == [] and prompts == []
    assert report.stop_reason == "exhausted"


def _brain_with_node(status, last_failure=""):
    hyp = Hypothesis(id="h1", title="Reflected XSS in q", assumption="", test="Inject in q",
                     pass_criteria="alert", kill_criteria="encoded", specialist="xss")
    graph = PenetrationTaskGraph()
    graph.nodes["h1"] = TaskNode(id="h1", title=hyp.title, specialist="xss", status=status,
                                 last_failure=last_failure, attempts=1)
    return SimpleNamespace(hypotheses=[hyp], task_graph=graph.to_dict(),
                           credentials=[], approaches=[])


@pytest.mark.parametrize("next_status", [NODE_RETRY, NODE_READY, NODE_RUNNING])
def test_exhausted_task_retry_resumes_from_its_progress(next_status):
    node = TaskNode(id="h1", title="t", specialist="xss", status="running", lease_id="L1")
    graph = PenetrationTaskGraph()
    graph.nodes["h1"] = node
    apply_executor_summary(graph, SimpleNamespace(hypotheses=[], task_graph={}), ExecutorSummary(
        specialist="xss", lease_id="L1", stop_reason="exhausted",
        progress="tested q with 3 payloads; next: attribute context"))
    # The scheduler moves it on to ready (and running once re-leased).
    assert node.status in (NODE_RETRY, NODE_READY) and not node.lease_id
    brain = _brain_with_node(next_status, node.last_failure)
    text = format_executor_slice(brain, "xss")
    assert "resume: the previous attempt ran out of budget" in text
    assert "tested q with 3 payloads; next: attribute context" in text
    assert "do not redo it" in text


def test_other_retry_reasons_are_shown_as_previous_attempt():
    text = format_executor_slice(
        _brain_with_node(NODE_RETRY, "No evidence-backed result for this hypothesis"), "xss")
    assert "previous attempt: No evidence-backed result" in text
    assert "previous attempt" not in format_executor_slice(_brain_with_node(NODE_READY), "xss")
    assert "resume" not in format_executor_slice(
        _brain_with_node(NODE_BLOCKED, "Budget exhausted before a result; progress: x"), "xss")
