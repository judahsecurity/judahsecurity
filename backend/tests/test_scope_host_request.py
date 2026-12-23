"""request_scope_host: a person adds a host to scope mid-run; nothing else can."""

import asyncio

import pytest

from app.services.agent import confirmation_service
from app.services.agent.tools import ASMToolsManager, scope_request_host


def test_scope_request_always_reaches_a_human(monkeypatch):
    monkeypatch.setattr(confirmation_service, "_load_policy", lambda org: {
        "tool_confirmation_enabled": False, "agent_autonomous_auto_approve": True,
        "tool_confirmation_reviewer": "ai",
        "tool_confirmation_policy": {"request_scope_host": "auto"}})
    token = confirmation_service._autonomous_mode.set(True)
    try:
        decision = asyncio.run(confirmation_service.gate(
            "request_scope_host", {"host": "login.shop.test", "reason": "SSO redirect"}, 1, "s1"))
    finally:
        confirmation_service._autonomous_mode.reset(token)
    assert decision["decision"] == "confirm" and decision["ai_review"] is False


def test_tool_adds_the_host_only_after_a_human_approval(monkeypatch):
    from app.services.agent.assessment_scope import allowed_hosts, register_scope

    manager = ASMToolsManager()
    register_scope(manager, "shop.test", publish=False)
    refused = asyncio.run(manager.request_scope_host("login.shop.test", "SSO"))
    assert refused["success"] is False and "login.shop.test" not in allowed_hosts(manager)
    token = confirmation_service.human_approved_tool.set("request_scope_host")
    try:
        ok = asyncio.run(manager.request_scope_host("Login.Shop.Test.", "SSO redirect"))
    finally:
        confirmation_service.human_approved_tool.reset(token)
    assert ok["success"] and ok["host"] == "login.shop.test"
    assert "login.shop.test" in allowed_hosts(manager)
    # The approval is spent: a second host needs its own decision.
    again = asyncio.run(manager.request_scope_host("api.shop.test", "x"))
    assert again["success"] is False


@pytest.mark.parametrize("value, ok", [
    ("api.example.com", True), ("API.Example.com.", True),
    ("https://api.example.com", False), ("api.example.com/x", False), ("*.example.com", False),
    ("10.0.0.5", False), ("::1", False), ("localhost", False), ("db.internal", False),
    ("printer.local", False), ("nodot", False), ("bad_label.example.com", False), ("", False),
])
def test_host_validation(value, ok):
    assert bool(scope_request_host(value)) is ok


def test_tool_is_documented_phased_and_given_to_specialists():
    from app.services.agent.prompts import TOOL_PHASE_MAP, get_phase_tools

    assert TOOL_PHASE_MAP["request_scope_host"] == ["informational", "exploitation", "post_exploitation"]
    assert "**request_scope_host**" in get_phase_tools("exploitation")
