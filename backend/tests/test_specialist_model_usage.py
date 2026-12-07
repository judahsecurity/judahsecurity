"""A specialist run records the model the router assigned it."""

import json
from types import SimpleNamespace

import pytest

from app.services.agent import model_router
from app.services.agent.model_router import LLMTask, get_llm_for_task


@pytest.fixture(autouse=True)
def _router(monkeypatch):
    monkeypatch.setattr(model_router, "resolve_llm_key",
                        lambda _db, p, _org=None: {"anthropic": "sk-ant-test"}.get(p))
    monkeypatch.setattr(model_router, "_settings_key_for_provider", lambda _p: None)
    monkeypatch.setattr(model_router, "ollama_fallback_available", lambda: False)
    monkeypatch.setattr(model_router, "ollama_is_reachable", lambda *_a, **_k: False)
    monkeypatch.setattr(
        model_router, "build_chat_model",
        lambda provider, model, _key, **_kw: SimpleNamespace(provider=provider, model=model),
    )
    monkeypatch.setattr(model_router.settings, "AI_PROVIDER", "anthropic", raising=False)
    monkeypatch.setattr(model_router.settings, "ANTHROPIC_MODEL", "claude-sonnet-4-6", raising=False)
    model_router.reset_provider_breakers()
    yield
    model_router.reset_provider_breakers()


@pytest.mark.asyncio
async def test_specialist_records_assigned_model_in_token_usage(monkeypatch):
    from app.services.agent import fireteam_service, orchestrator
    from app.services.agent.fireteam_service import SpecialistProfile, _run_specialist
    from app.services.agent.observability import add_usage_records

    async def fake_llm(*_args, **_kwargs):
        return SimpleNamespace(
            content=json.dumps({"done": True, "summary": "nothing found"}),
            usage_metadata={"input_tokens": 1000, "output_tokens": 100},
        )

    class Manager:
        _credential_testing_allowed = False
        _oob_callbacks_allowed = False

        def __init__(self):
            self._pending_llm_usage = []

        def get_tool(self, _name):
            return None

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    llm = get_llm_for_task(None, 1, LLMTask.RECON, agent_config={})
    label = model_router.resolved_model_label(llm)
    assert label.startswith("anthropic:")
    manager = Manager()
    report = await _run_specialist(
        SpecialistProfile(name="web_recon", role="Recon", allowed_tools=[], llm_task="recon"),
        "Map the app", ["https://app.example.test"], llm=llm, tools_manager=manager,
    )
    assert report.model == label
    assert report.token_usage["calls"][0]["model"] == label
    assert report.token_usage["calls"][0]["task"] == "recon"
    assert report.token_usage["cost_usd"] > 0

    state = {"token_usage": None}
    assert add_usage_records(state, manager._pending_llm_usage) == 1
    call = state["token_usage"]["calls"][0]
    assert (call["model"], call["agent"]) == (label, "web_recon")
    assert state["token_usage"]["input_tokens"] == 1000
    assert fireteam_service.SpecialistReport(specialist="x", role="", mission="", summary="").model == ""
