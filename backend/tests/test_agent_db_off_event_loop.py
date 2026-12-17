"""Ledger writes and database-only tools run off the shared event loop."""

import asyncio
import inspect
import threading

import pytest

from app.services.agent import action_ledger, tools
from app.services.agent.tools import ASMToolsManager, _in_worker_thread


@pytest.mark.asyncio
async def test_ledger_write_runs_in_a_worker_thread(monkeypatch):
    seen = []
    monkeypatch.setattr(
        action_ledger, "append_action",
        lambda run_id, action_id, event, tool, **kw: seen.append(
            (threading.get_ident(), run_id, event, tool, kw)),
    )

    await action_ledger.append_action_async("run-1", "a1", "started", "agent_plan", phase="recon")

    thread_id, *call = seen[0]
    assert thread_id != threading.get_ident()
    assert call == ["run-1", "started", "agent_plan", {"phase": "recon"}]


@pytest.mark.asyncio
async def test_ledger_write_without_a_run_still_reaches_append_action(monkeypatch):
    seen = []
    monkeypatch.setattr(action_ledger, "append_action", lambda *args, **kw: seen.append(args))
    await action_ledger.append_action_async(None, "a1", "skipped", "queue_early_interceptor")
    assert seen == [(None, "a1", "skipped", "queue_early_interceptor")]


@pytest.mark.asyncio
async def test_database_tool_runs_off_the_loop_with_tenant_context():
    loop_thread = threading.get_ident()
    tools.set_tenant_context(7, 42)

    class Probe:
        @_in_worker_thread
        def lookup(self, asset_id: int) -> tuple:
            return threading.get_ident(), tools.get_tenant_context(), asset_id

    thread_id, tenant, asset_id = await Probe().lookup(asset_id=5)
    assert thread_id != loop_thread
    assert tenant == (7, 42) and asset_id == 5


@pytest.mark.parametrize("name", [
    "query_assets", "query_vulnerabilities", "query_ports", "query_technologies",
    "analyze_attack_surface", "rank_attack_surface", "get_asset_details", "search_cve",
    "add_asset", "create_scan", "save_note", "load_prior_hunt",
])
def test_threaded_tools_stay_awaitable_and_keep_their_signature(name):
    method = getattr(ASMToolsManager, name)
    assert inspect.iscoroutinefunction(method)
    # The argument-mismatch hint reads the real parameters through the wrapper.
    assert "self" in inspect.signature(method).parameters
    assert method.__doc__


@pytest.mark.asyncio
async def test_slow_database_tool_does_not_stall_other_coroutines():
    class Slow:
        @_in_worker_thread
        def query(self):
            threading.Event().wait(0.3)
            return "done"

    ticks = []

    async def ticker():
        for _ in range(5):
            ticks.append(1)
            await asyncio.sleep(0.02)

    result, _ = await asyncio.gather(Slow().query(), ticker())
    assert result == "done" and len(ticks) == 5
