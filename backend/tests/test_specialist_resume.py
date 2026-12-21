"""A retried task continues its earlier transcript instead of starting over."""

import json
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from app.services.agent import specialist_resume as sr


def test_task_key_prefers_route_then_directive():
    assert sr.task_key("sqli", route="https://a.test/p|q") == "sqli|route|https://a.test/p|q"
    directive = SimpleNamespace(hypothesis_ids=["h2", "h1"], coverage_cell_id="c9")
    assert sr.task_key("sqli", directive=directive) == "sqli|task|h1,h2|c9"
    assert sr.task_key("sqli", directive=SimpleNamespace(hypothesis_ids=[], coverage_cell_id="")) == ""
    assert sr.task_key("sqli") == ""


def test_save_keeps_a_bounded_tail_that_starts_at_a_human_turn():
    manager = SimpleNamespace()
    big = "x" * (sr.MAX_CHARS // 2)
    messages = [SystemMessage(content="sys"), HumanMessage(content="open"),
                AIMessage(content=big), HumanMessage(content=big), AIMessage(content="last")]
    assert sr.save(manager, "k", messages, "out of turns")
    kept = sr.take(manager, "k")["messages"]
    assert isinstance(kept[0], HumanMessage) and kept[-1].content == "last"
    assert not any(isinstance(m, SystemMessage) for m in kept)
    assert sr.take(manager, "k") is None          # resumed once


def test_only_budget_and_environment_stops_are_resumable():
    assert sr.resumable(SimpleNamespace(stop_reason="exhausted", tool_calls=[1], progress="p"))
    assert sr.resumable(SimpleNamespace(stop_reason="blocked", tool_calls=[1],
                                        rewrite_hint="environment: x cannot run"))
    assert not sr.resumable(SimpleNamespace(stop_reason="blocked", tool_calls=[1],
                                            rewrite_hint="loop guard: kept failing"))
    assert not sr.resumable(SimpleNamespace(stop_reason="done", tool_calls=[1]))
    assert not sr.resumable(SimpleNamespace(stop_reason="exhausted", tool_calls=[]))


@pytest.mark.asyncio
async def test_second_run_of_a_route_continues_the_first(monkeypatch):
    from app.services.agent import fireteam_service, orchestrator
    from app.services.agent.fireteam_service import SpecialistProfile, _run_specialist

    calls = []

    async def fake_llm(_llm, messages, **_kwargs):
        calls.append([str(m.content) for m in messages])
        return SimpleNamespace(content=json.dumps({
            "tool_calls": [{"tool": "replay_http_request", "args": {"n": len(calls)}}]}))

    async def fake_invoke(_manager, name, args, **_kwargs):
        return fireteam_service.ToolInvocation(tool=name, args=args, success=True,
                                               summary=f"probe {args.get('n')} done")

    async def no_wrapup(*_a, **_k):
        return None

    class Manager:
        _credential_testing_allowed = False
        _oob_callbacks_allowed = False

        def get_tool(self, name):
            async def tool(**_):
                return "ok"
            return tool

    manager = Manager()
    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    monkeypatch.setattr(fireteam_service, "_wrap_up_specialist", no_wrapup)
    profile = SpecialistProfile(name="w", role="Test", allowed_tools=["replay_http_request"],
                                max_iterations=2, max_tools_per_iteration=1)
    first = await _run_specialist(profile, "Check q", ["https://a.test/s"], llm=None,
                                  tools_manager=manager, resume_key="https://a.test/s|q")
    assert first.stop_reason == "exhausted" and not first.resumed
    calls.clear()
    second = await _run_specialist(profile, "Check q", ["https://a.test/s"], llm=None,
                                   tools_manager=manager, resume_key="https://a.test/s|q")
    assert second.resumed
    transcript = "\n".join(calls[0])
    assert "probe 1 done" in transcript and "Continue from where it stopped" in transcript
    # A different route starts fresh.
    calls.clear()
    third = await _run_specialist(profile, "Check r", ["https://a.test/s"], llm=None,
                                  tools_manager=manager, resume_key="https://a.test/s|r")
    assert not third.resumed and "probe 1 done" not in "\n".join(calls[0])
