"""Regressions for failures seen in a ginandjuice.shop assessment run."""
import pytest

from app.services.agent.llm_factory import _model_pins_temperature, build_chat_model


@pytest.mark.parametrize("provider,model,pinned", [
    ("kimi", "kimi-k3", True),
    ("kimi", "kimi-k2.5", True),
    ("kimi", "kimi-k2-thinking", True),
    ("kimi", "kimi-k2-0905-preview", False),
    ("openrouter", "moonshotai/kimi-k3", True),
    ("openai", "o3-mini", True),
    ("openai", "gpt-5", True),
    ("openai", "gpt-4o", False),
    ("anthropic", "claude-sonnet-4-6", False),
])
def test_pinned_temperature_models(provider, model, pinned):
    assert _model_pins_temperature(provider, model) is pinned


def test_kimi_k3_is_built_without_temperature():
    llm = build_chat_model("kimi", "kimi-k3", "sk-test", temperature=0, use_cache=False)
    assert getattr(llm, "temperature", None) is None


def test_gpt4o_keeps_temperature():
    llm = build_chat_model("openai", "gpt-4o", "sk-test", temperature=0, use_cache=False)
    assert llm.temperature == 0


def test_relative_script_paths_resolve_against_target():
    from app.services.agent.tools import ASMToolsManager as AgentTools

    tools = AgentTools.__new__(AgentTools)
    tools._capability_map = {"target": "https://ginandjuice.shop"}
    got = tools._absolutize_script_urls(
        "/resources/js/deparam.js, https://ginandjuice.shop/a.js\nresources/x.js"
    ).split("\n")
    assert got == [
        "https://ginandjuice.shop/resources/js/deparam.js",
        "https://ginandjuice.shop/a.js",
        "https://ginandjuice.shop/resources/x.js",
    ]
