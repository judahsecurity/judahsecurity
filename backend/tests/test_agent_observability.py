"""Redaction, cost, and engagement replay — no secrets in exported traces."""

from app.services.agent.observability import (
    estimate_cost_usd,
    redact_value,
    replay_from_execution_trace,
    usage_from_llm_response,
)


def test_redact_secret_keys_and_bearer():
    raw = {
        "Authorization": "Bearer super-secret-token",
        "cookie": "session=abc",
        "url": "https://app.example.com/login",
        "body": "Cookie: sessionid=xyz; Path=/",
    }
    out = redact_value(raw)
    assert out["Authorization"] == "[redacted]"
    assert out["cookie"] == "[redacted]"
    assert "example.com" in out["url"]
    assert "[redacted]" in out["body"]
    assert "xyz" not in out["body"]


def test_replay_drops_raw_tool_output():
    replay = replay_from_execution_trace(
        [
            {
                "iteration": 1,
                "thought": "Probe login",
                "tool_name": "execute_httpx",
                "tool_output": "Set-Cookie: session=stealme; Authorization: Bearer aabbcc",
                "success": True,
                "actionable_findings": ["Open /login"],
            }
        ],
        token_usage={"input_tokens": 1000, "output_tokens": 50, "cost_usd": 0.0038},
    )
    step = replay["steps"][0]
    assert step["tool_name"] == "execute_httpx"
    assert step["evidence"] == ["Open /login"]
    assert "stealme" not in (step["output_preview"] or "")
    assert "aabbcc" not in (step["output_preview"] or "")
    assert replay["cost_usd"] == 0.0038


def test_usage_from_langchain_style_message():
    class Msg:
        usage_metadata = {"input_tokens": 10, "output_tokens": 4}

    assert usage_from_llm_response(Msg()) == {"input_tokens": 10, "output_tokens": 4}


def test_sonnet_cost_matches_vanguard_table():
    # 1M in + 1M out at $3 / $15
    assert estimate_cost_usd("claude-sonnet-4-6", 1_000_000, 1_000_000) == 18.0


def test_model_id_reads_through_resilient_fallback_wrapper():
    from types import SimpleNamespace

    from app.services.agent.model_router import ResilientFallbackChatModel
    from app.services.agent.observability import model_id

    wrapped = ResilientFallbackChatModel(
        primary=SimpleNamespace(model="claude-haiku-4-5"),
        primary_label="anthropic:claude-haiku-4-5",
    )
    assert model_id(wrapped) == "claude-haiku-4-5"

    # Primary exposes no model attribute: fall back to the label, unprefixed.
    label_only = ResilientFallbackChatModel(
        primary=SimpleNamespace(),
        primary_label="openai:gpt-4o-mini",
    )
    assert model_id(label_only) == "gpt-4o-mini"


def test_cost_prices_provider_prefixed_label_by_bare_model():
    assert estimate_cost_usd("anthropic:claude-haiku-4-5", 1_000_000, 1_000_000) == 6.0
    assert estimate_cost_usd("openai:gpt-4o-mini", 1_000_000, 1_000_000) == 0.75
    # Ollama tags keep their colon.
    assert estimate_cost_usd("ollama:qwen2.5:14b", 1_000_000, 1_000_000) == 0.0
    assert estimate_cost_usd("qwen2.5:14b", 1_000_000, 1_000_000) == 0.0
