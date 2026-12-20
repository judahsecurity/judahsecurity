"""Workers' extra arguments no longer fail a call; ceiling-refused tools are hidden."""

import asyncio
import json

from app.services.agent.tools import ASMToolsManager, fit_tool_arguments, note_ignored_arguments


async def _tool(url: str, parameter: str = "", identity: str = "anonymous"):
    return json.dumps({"ok": True, "url": url, "parameter": parameter})


async def _open_tool(url: str, **kwargs):
    return {"ok": True}


def test_fit_drops_only_unknown_arguments():
    kept, ignored = fit_tool_arguments(_tool, {"url": "u", "prioritize": True, "methods": ["GET"]})
    assert kept == {"url": "u"} and ignored == ["methods", "prioritize"]
    # **kwargs tools receive everything.
    assert fit_tool_arguments(_open_tool, {"url": "u", "x": 1}) == ({"url": "u", "x": 1}, [])


def test_note_keeps_json_results_parseable():
    out = note_ignored_arguments(json.dumps({"ok": True}), ["prioritize"])
    data = json.loads(out)
    assert data["ignored_arguments"] == ["prioritize"] and "Ignored" in data["note"]
    assert note_ignored_arguments({"a": 1}, ["x"])["ignored_arguments"] == ["x"]
    assert note_ignored_arguments("plain text", ["x"]).endswith("[Ignored unsupported arguments: x.]")
    assert note_ignored_arguments("unchanged", []) == "unchanged"


def test_dispatcher_runs_the_call_and_reports_ignored_arguments(monkeypatch):
    manager = ASMToolsManager()
    calls = []

    async def save_note(content: str = "", tags: str = ""):
        calls.append(content)
        return json.dumps({"saved": True})

    monkeypatch.setattr(manager, "get_tool", lambda name: save_note if name == "save_note" else None)
    result = asyncio.run(manager._execute_impl("save_note", {"content": "lead", "priority": "high"}))
    assert calls == ["lead"]
    assert result["success"] is True
    assert json.loads(result["output"])["ignored_arguments"] == ["priority"]


def test_missing_required_argument_still_fails_with_a_hint(monkeypatch):
    manager = ASMToolsManager()

    async def needs_url(url: str):
        return "ok"

    monkeypatch.setattr(manager, "get_tool", lambda name: needs_url)
    result = asyncio.run(manager._execute_impl("needs_url", {"other": 1}))
    assert result["success"] is False and "accepts: url" in result["output"]


import pytest  # noqa: E402
from types import SimpleNamespace  # noqa: E402


@pytest.mark.asyncio
async def test_specialists_do_not_see_ceiling_refused_tools(monkeypatch):
    from app.services.agent import fireteam_service, orchestrator
    from app.services.agent import request_budget as rb
    from app.services.agent.fireteam_service import SpecialistProfile, _run_specialist

    seen_prompts, called = [], []

    async def fake_llm(_llm, messages, **_kwargs):
        seen_prompts.append(str(messages[0].content))
        return SimpleNamespace(content=json.dumps({
            "tool_calls": [{"tool": "execute_curl", "args": {"args": "-s https://app.example.test"}}],
        }))

    async def fake_invoke(_manager, name, args, **_kwargs):
        called.append(name)
        return fireteam_service.ToolInvocation(tool=name, args=args, success=True, summary="ok")

    class Manager:
        _credential_testing_allowed = False
        _oob_callbacks_allowed = False

        def get_tool(self, name):
            async def tool(**_):
                return "ok"
            return tool

    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    token = rb.current_request_budget.set(rb.RequestBudget(limit=500, reserve=300))
    try:
        await _run_specialist(
            SpecialistProfile(name="probe", role="Test", allowed_tools=["execute_curl", "replay_http_request"],
                              max_iterations=1, max_tools_per_iteration=2),
            "Check one input", ["https://app.example.test"], llm=None, tools_manager=Manager(),
        )
    finally:
        rb.current_request_budget.reset(token)
    assert "Request ceiling active" in seen_prompts[0] and "execute_curl" in seen_prompts[0]
    assert "execute_curl" not in called  # not offered, so the call is refused before execution


@pytest.mark.asyncio
async def test_a_tool_the_profile_lacks_is_counted_as_a_gap(monkeypatch):
    from app.services.agent import fireteam_service, orchestrator
    from app.services.agent.fireteam_service import SpecialistProfile, _run_specialist

    replies = []

    async def fake_llm(_llm, messages, **_kwargs):
        replies.append(str(messages[-1].content))
        return SimpleNamespace(content=json.dumps({
            "tool_calls": [{"tool": "sandbox_browser", "args": {}}],
        }))

    async def fake_invoke(_manager, name, args, **_kwargs):
        raise AssertionError("a refused tool must not run")

    class Manager:
        _credential_testing_allowed = False
        _oob_callbacks_allowed = False
        _engagement_brain = {}

        def get_tool(self, name):
            async def tool(**_):
                return "ok"
            return tool

    manager = Manager()
    monkeypatch.setattr(orchestrator, "_ledger_llm_call", fake_llm)
    monkeypatch.setattr(fireteam_service, "_safe_invoke", fake_invoke)
    await _run_specialist(
        SpecialistProfile(name="probe", role="Test", allowed_tools=["replay_http_request"],
                          max_iterations=2, max_tools_per_iteration=2),
        "Check one input", ["https://app.example.test"], llm=None, tools_manager=manager,
    )
    assert manager._engagement_brain["tool_gaps"]["probe:sandbox_browser"] >= 1
    assert any("allowed (sandbox_browser)" in r for r in replies[1:])
