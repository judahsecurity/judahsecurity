"""Model list keeps the per-model token limits providers report."""

from types import SimpleNamespace

from app.services.agent import llm_profiles
from app.services.agent.llm_profiles import list_models, list_models_detailed, model_limits


def _profile(fmt="openai_compatible", base_url="https://gw.example.com/v1"):
    return SimpleNamespace(provider_format=fmt, base_url=base_url, get_api_key=lambda: "test-key-123",
                           get_extra_headers=lambda: {}, egress_proxy="")


def test_limits_prefer_model_fields_then_top_provider():
    assert model_limits({"id": "a", "context_window": 200000, "context_length": 1,
                         "max_output_tokens": 8192}) == {"context_window": 200000,
                                                         "max_output_tokens": 8192}
    # OpenRouter shape.
    assert model_limits({"id": "b", "top_provider": {"context_length": 65536,
                                                     "max_completion_tokens": 4096}}) == {
        "context_window": 65536, "max_output_tokens": 4096}
    assert model_limits({"id": "c", "context_length": 32768,
                         "top_provider": {"context_length": 1}}) == {"context_window": 32768}
    # Anthropic shape.
    assert model_limits({"id": "d", "max_input_tokens": 200000, "max_tokens": 64000}) == {
        "context_window": 200000, "max_output_tokens": 64000}


def test_limits_ignore_junk_values():
    junk = {"id": "x", "context_window": "128000", "max_output_tokens": True,
            "context_length": -5, "top_provider": {"context_length": 2**40,
                                                   "max_completion_tokens": 1.5}}
    assert model_limits(junk) == {}
    assert model_limits({"id": "y", "context_length": 4096.0}) == {"context_window": 4096}
    assert model_limits("nope") == {}
    assert model_limits({"id": "z", "top_provider": "bad"}) == {}


def test_list_models_detailed_openai_and_ids_only_wrapper(monkeypatch):
    monkeypatch.setattr(llm_profiles, "needs_guard", lambda fmt, url: False)
    rows = {"data": [{"id": "m2", "context_length": 1000}, {"id": "m1"}, {"id": ""},
                     "garbage", {"id": "m2", "context_length": 5}]}
    ids, limits = list_models_detailed(_profile(), http_get=lambda url, headers: rows)
    assert ids == ["m1", "m2"]
    assert limits == {"m2": {"context_window": 1000}}
    assert list_models(_profile(), http_get=lambda url, headers: rows) == ["m1", "m2"]


def test_list_models_detailed_anthropic(monkeypatch):
    monkeypatch.setattr(llm_profiles, "needs_guard", lambda fmt, url: False)
    data = {"data": [{"id": "claude-x", "max_input_tokens": 200000, "max_tokens": 32000}]}
    ids, limits = list_models_detailed(_profile("anthropic", "https://api.anthropic.com"),
                                       http_get=lambda url, headers: data)
    assert ids == ["claude-x"]
    assert limits["claude-x"] == {"context_window": 200000, "max_output_tokens": 32000}
