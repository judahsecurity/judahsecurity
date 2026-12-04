"""Specialist conversations (hunt workers, verifier) are cached turn by turn."""

from langchain_anthropic import ChatAnthropic
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI

from app.services.agent.prompt_cache import adapt_messages, conversation_breakpoints

HISTORY = [SystemMessage(content="rules " * 50), HumanMessage(content="start"),
           AIMessage(content='{"tool": "x"}'), HumanMessage(content='{"result": 1}')]


def _anthropic():
    return ChatAnthropic(model="claude-sonnet-5-5", api_key="test-key")


def test_system_and_newest_message_are_breakpoints():
    out = conversation_breakpoints(_anthropic(), HISTORY)
    assert out[0].content[0]["cache_control"] == {"type": "ephemeral"}
    assert out[-1].content[0]["cache_control"] == {"type": "ephemeral"}
    assert out[1].content == "start" and out[2].content == '{"tool": "x"}'
    # The stored history is untouched, so the breakpoint moves each turn.
    assert HISTORY[0].content.startswith("rules") and HISTORY[-1].content == '{"result": 1}'


def test_markers_reach_the_anthropic_request():
    llm = _anthropic()
    payload = llm._get_request_payload(conversation_breakpoints(llm, HISTORY))
    marked = [block for message in payload["messages"] for block in message["content"]
              if isinstance(message["content"], list) and block.get("cache_control")]
    system = payload["system"]
    assert len(marked) == 1 and marked[0]["text"] == '{"result": 1}'
    assert isinstance(system, list) and system[0]["cache_control"] == {"type": "ephemeral"}


def test_other_providers_get_plain_messages():
    openai = ChatOpenAI(model="gpt-test", api_key="test-key")
    assert conversation_breakpoints(openai, HISTORY) == HISTORY
    # A fallback chain that lands on a non-Anthropic model drops the markers.
    flat = adapt_messages(openai, conversation_breakpoints(_anthropic(), HISTORY))
    assert all(isinstance(m.content, str) for m in flat)
    assert flat[-1].content == '{"result": 1}'


def test_decision_tool_is_not_forced_on_models_that_reject_it():
    from app.services.agent.model_router import DECISION_TOOL_KWARG, per_model_kwargs

    tool = {"type": "function", "function": {"name": "submit_decision", "description": "d",
                                             "parameters": {"type": "object", "properties": {}}}}
    new = per_model_kwargs(ChatAnthropic(model="claude-opus-5-5", api_key="k"),
                           {DECISION_TOOL_KWARG: tool})
    old = per_model_kwargs(ChatAnthropic(model="claude-sonnet-4-6", api_key="k"),
                           {DECISION_TOOL_KWARG: tool})
    assert new["tool_choice"] == {"type": "auto"}
    assert old["tool_choice"] == {"type": "tool", "name": "submit_decision"}
