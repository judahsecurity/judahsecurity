"""h1: worker (seed) budget floor and runner timeout vs run deadline."""

import asyncio

import httpx
import pytest

from app.core.config import settings
from app.services.agent.hunt_engine import MIN_WORKER_SECONDS, worker_time_budget
from app.services.agent.orchestrator import tool_timeout_error


def test_worker_budget_is_configured_not_a_share_of_the_hunt():
    # A 1200 s hunt: a 20 % share would be 240 s; the worker gets its own 540 s.
    assert worker_time_budget(540, 1200 - 20) == 540
    # Clamped to what the hunt has left, never below the floor.
    assert worker_time_budget(540, 100) == 100
    assert worker_time_budget(540, 5) == MIN_WORKER_SECONDS
    assert worker_time_budget(540, -30) == MIN_WORKER_SECONDS


def test_default_worker_budget_outlasts_one_slow_completion():
    # Specialist model calls time out at 120 s (tools._cheap_llm).
    assert settings.AGENT_HUNT_WORKER_SECONDS >= 4 * 120


def test_tool_timeout_names_the_run_deadline_only_when_it_cut_the_call():
    own_cap = tool_timeout_error("execute_nuclei", 600, 600, None)
    assert "exceeded its 600s" in own_cap and "deadline" not in own_cap
    own_cap_with_time_left = tool_timeout_error("execute_nuclei", 600, 600, 3000)
    assert "exceeded its 600s" in own_cap_with_time_left
    deadline = tool_timeout_error("execute_nuclei", 42, 600, 42)
    assert "run deadline" in deadline and "not because the tool failed" in deadline


def test_runner_transport_timeout_is_a_runner_outage_not_a_deadline(monkeypatch):
    from app.services.agent import custom_probe

    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_URL", "http://runner.invalid")
    monkeypatch.setattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "t" * 32)

    class Client:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, *a, **k):
            raise httpx.ReadTimeout("slow runner")

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    out = asyncio.run(custom_probe._post_to_relay_once({"source": "print(1)"}, ["t.test"], 5))
    assert out["ok"] is False
    assert out["error"] == "probe runner unreachable: ReadTimeout"
    assert "deadline" not in out["error"]


@pytest.mark.parametrize("remaining,expected", [(None, False), (10_000, False), (30, True)])
def test_deadline_message_selection(remaining, expected):
    timeout = 600 if remaining is None else max(1.0, min(600, remaining))
    text = tool_timeout_error("t", timeout, 600, remaining)
    assert ("run deadline" in text) is expected


def test_converse_keeps_tool_results_before_interleaved_text():
    """ARTEX 17c136ee: a summary turn between a tool call and its result."""
    from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

    from app.services.agent.bedrock_gateway import to_converse_messages

    msgs = [SystemMessage(content="sys"), HumanMessage(content="go"),
            AIMessage(content="", tool_calls=[{"id": "t1", "name": "probe", "args": {}}]),
            HumanMessage(content="[summary of earlier turns]"),
            ToolMessage(content="result", tool_call_id="t1")]
    _, out = to_converse_messages(msgs)
    last = out[-1]
    assert last["role"] == "user"
    assert "toolResult" in last["content"][0]
    assert last["content"][1] == {"text": "[summary of earlier turns]"}
    # Plain alternation is untouched.
    _, plain = to_converse_messages([HumanMessage(content="a"), AIMessage(content="b")])
    assert plain == [{"role": "user", "content": [{"text": "a"}]},
                     {"role": "assistant", "content": [{"text": "b"}]}]
