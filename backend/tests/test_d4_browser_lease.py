"""d4 (T42): within one session the shared browser is leased to one agent at a
time (idle window); another agent gets a clear refusal, read-only still works."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

from app.core.config import settings
from app.services.agent import shared_browser as sb
from app.services.agent import specialist_control

_spec = importlib.util.spec_from_file_location(
    "shared_browser_takeover_d4", Path(__file__).with_name("test_shared_browser_takeover.py"))
_helpers = importlib.util.module_from_spec(_spec)
sys.modules["shared_browser_takeover_d4"] = _helpers
_spec.loader.exec_module(_helpers)
env = _helpers.env
ok_chain, NAV, SPEC = _helpers.ok_chain, _helpers.NAV, _helpers.SPEC
READ = [{"action": "get_source"}]


def handle(hid, status="running"):
    return SimpleNamespace(id=hid, specialist=f"web-{hid}", status=status, killed=False)


async def as_agent(h, coro_fn):
    token = specialist_control.current_handle.set(h)
    try:
        return await coro_fn()
    finally:
        specialist_control.current_handle.reset(token)


def test_second_agent_is_refused_until_idle(env, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER_AGENT_LEASE_SECONDS", 60, raising=False)
    a, b = handle("a1"), handle("b2")

    async def run():
        s = await sb.get_or_create("sess-1", 7)
        calls: list = []
        first = await as_agent(a, lambda: sb.run_agent_call(s, SPEC, NAV, ok_chain(calls)))
        assert first["success"]
        refused = await as_agent(b, lambda: sb.run_agent_call(s, SPEC, NAV, ok_chain(calls)))
        assert refused["error"] == "shared_browser_agent_lease"
        assert refused["lease_holder"] == "web-a1 (a1)"
        assert "in use by another agent" in refused["output"]
        assert 0 < refused["retryable_after_seconds"] <= 60
        # commander is another agent too
        assert (await sb.run_agent_call(s, SPEC, NAV, ok_chain(calls)))["error"] == \
            "shared_browser_agent_lease"
        # read-only actions are not leased
        assert (await as_agent(b, lambda: sb.run_agent_call(s, {"actions": READ}, READ,
                                                             ok_chain(calls))))["success"]
        # the holder keeps going
        assert (await as_agent(a, lambda: sb.run_agent_call(s, SPEC, NAV, ok_chain(calls))))["success"]
        view = sb.state("sess-1")
        assert view["agent_lease"]["holder"] == "web-a1 (a1)"
        assert len(calls) == 3
        # idle window over: the other agent takes the lease
        s.agent_lease.last_used -= 61
        assert (await as_agent(b, lambda: sb.run_agent_call(s, SPEC, NAV, ok_chain(calls))))["success"]
        assert s.agent_lease.key == "specialist:b2"
        # a finished holder releases at once
        b.status = "done"
        assert (await as_agent(a, lambda: sb.run_agent_call(s, SPEC, NAV, ok_chain(calls))))["success"]
        b.status = "running"
        a.killed = True
        assert (await as_agent(b, lambda: sb.run_agent_call(s, SPEC, NAV, ok_chain(calls))))["success"]

    asyncio.run(run())


def test_lease_off_with_zero_seconds(env, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER_AGENT_LEASE_SECONDS", 0, raising=False)

    async def run():
        s = await sb.get_or_create("sess-1", 7)
        for h in (handle("a"), handle("b"), None):
            assert (await as_agent(h, lambda: sb.run_agent_call(s, SPEC, NAV, ok_chain([]))))["success"]

    asyncio.run(run())
