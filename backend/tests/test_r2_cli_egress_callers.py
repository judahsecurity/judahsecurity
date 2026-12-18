"""r2: callers of the CLI egress jobs (screenshots, agent tool calls, worker,
port network test)."""

import asyncio
import types

import pytest

from app.services import cli_egress


class _Scope:
    def check(self, target):
        from app.services.target_scope import never_refusal, target_host

        host = target_host(target)
        if never_refusal(host):
            return False, never_refusal(host)
        ok = host == "example.com" or host.endswith(".example.com")
        return (True, "in scope") if ok else (False, "not an asset")


# -- screenshots (bulk route and scheduler) ---------------------------------------------


class _EyeWitness:
    def __init__(self):
        self.calls = []

    def check_installation(self):
        return {"installed": True}

    async def capture_screenshots(self, urls, org, config):
        self.calls.append(list(urls))
        return ["eyewitness:" + u for u in urls]


def _playwright(monkeypatch, available):
    from app.services import playwright_screenshot

    calls = []

    async def capture(urls, org, **kw):
        calls.append((list(urls), kw.get("scope")))
        return ["playwright:" + u for u in urls]

    monkeypatch.setattr(playwright_screenshot, "_check_playwright_available", lambda: available)
    monkeypatch.setattr(playwright_screenshot, "capture_screenshots_playwright", capture)
    return calls


def test_scoped_screenshots_use_pinned_playwright(monkeypatch):
    from app.services.screenshot_service import capture_scoped_screenshots

    calls = _playwright(monkeypatch, True)
    ew = _EyeWitness()
    scope = _Scope()
    results, engine, reason = asyncio.run(capture_scoped_screenshots(
        ["https://a.example.com", "https://evil.test", "http://169.254.169.254/"], 1,
        scope=scope, service=ew))
    assert engine == "playwright" and reason == ""
    assert results == ["playwright:https://a.example.com"]
    assert calls == [(["https://a.example.com"], scope)] and ew.calls == []


def test_scoped_screenshots_skip_eyewitness_with_a_reason(monkeypatch):
    from app.services.screenshot_service import EYEWITNESS_UNPINNED_REASON, capture_scoped_screenshots

    _playwright(monkeypatch, False)
    ew = _EyeWitness()
    results, engine, reason = asyncio.run(capture_scoped_screenshots(
        ["https://a.example.com"], 1, scope=_Scope(), service=ew))
    assert results == [] and engine is None and reason == EYEWITNESS_UNPINNED_REASON
    assert ew.calls == []
    # no scope: nothing at all
    results, engine, reason = asyncio.run(capture_scoped_screenshots(
        ["https://a.example.com"], 1, scope=None, service=ew))
    assert results == [] and "scope" in reason and ew.calls == []


def test_eyewitness_runs_only_with_browser_pinning_off(monkeypatch):
    from app.core.config import settings
    from app.services.screenshot_service import capture_scoped_screenshots

    _playwright(monkeypatch, False)
    monkeypatch.setattr(settings, "SCREENSHOT_PIN_BROWSER", False)
    ew = _EyeWitness()
    results, engine, reason = asyncio.run(capture_scoped_screenshots(
        ["https://a.example.com", "https://evil.test"], 1, scope=_Scope(), service=ew))
    assert engine == "eyewitness" and ew.calls == [["https://a.example.com"]]


def test_scheduler_records_the_skip_reason(monkeypatch):
    from app.services import target_scope
    from app.workers import screenshot_scheduler

    _playwright(monkeypatch, False)
    monkeypatch.setattr(target_scope, "load_org_scope", lambda org: _Scope())
    sched = screenshot_scheduler.ScreenshotScheduler.__new__(screenshot_scheduler.ScreenshotScheduler)
    sched.service = _EyeWitness()
    results, reason = asyncio.run(sched._capture(None, ["https://a.example.com"], 1,
                                                 types.SimpleNamespace(timeout=30)))
    assert results == [] and "Playwright" in reason and sched.service.calls == []


# -- agent tool calls -----------------------------------------------------------------------


def test_agent_call_job_holds_clis_to_the_run_scope(monkeypatch):
    from app.services import target_scope
    from app.services.agent import tool_target_scope
    from app.services.mcp import server

    monkeypatch.setattr(target_scope, "agent_enforced", lambda: True)

    async def loaded(org):
        return None

    monkeypatch.setattr(target_scope, "ensure_loaded", loaded)
    monkeypatch.setattr(target_scope, "cached_scope", lambda org: (_Scope(), True))
    monkeypatch.setattr(tool_target_scope, "call_run_scope",
                        lambda: (["app.example.com"], frozenset({"granted.example.net"})))

    async def go():
        cm = await server._cli_egress_job("execute_katana", 7)
        with cm as egress:
            policy = egress.policy
            assert policy.refusal("app.example.com") is None
            assert policy.refusal("api.example.com") is None  # same registrable domain
            assert policy.refusal("granted.example.net") is None
            assert "outside" in policy.refusal("evil.test")
            assert policy.refusal("169.254.169.254")
            return egress

    egress = asyncio.run(go())
    assert egress.started is None  # nothing launched: no proxy was started
    assert asyncio.run(server._cli_egress_job("x", None)).__class__.__name__ == "nullcontext"


def test_agent_call_job_refuses_when_the_scope_is_unreadable(monkeypatch):
    from app.core.subprocess_env import scanner_env
    from app.services import target_scope
    from app.services.agent import tool_target_scope
    from app.services.mcp import server

    monkeypatch.setattr(target_scope, "agent_enforced", lambda: True)

    async def loaded(org):
        return None

    monkeypatch.setattr(target_scope, "ensure_loaded", loaded)
    monkeypatch.setattr(target_scope, "cached_scope", lambda org: (None, False))
    monkeypatch.setattr(tool_target_scope, "call_run_scope", lambda: None)

    async def go():
        with await server._cli_egress_job("execute_curl", 7):
            with pytest.raises(cli_egress.EgressRefused, match="scope"):
                scanner_env(["curl", "https://app.example.com"])

    asyncio.run(go())


# -- worker ---------------------------------------------------------------------------------


def test_worker_job_organization_comes_from_the_message_or_its_scan():
    from app.workers.scanner_worker import ScannerWorker

    worker = ScannerWorker.__new__(ScannerWorker)
    worker.SessionLocal = None
    assert asyncio.run(worker._job_organization_id({"organization_id": 5})) == 5
    assert asyncio.run(worker._job_organization_id({"config": {"organization_id": 6}})) == 6
    assert asyncio.run(worker._job_organization_id({"scan_id": 1})) is None


def test_worker_wraps_every_job_in_an_org_egress_job():
    import inspect

    from app.workers.scanner_worker import ScannerWorker

    src = inspect.getsource(ScannerWorker.process_message)
    route = src.index("async with cli_egress.org_job(")
    assert route < src.index("handle_nuclei_scan") < src.index("handle_workflow_run")


# -- port network test ----------------------------------------------------------------------


def test_network_test_route_needs_an_in_scope_target(monkeypatch):
    from fastapi import HTTPException

    from app.api.routes import ports
    from app.services import target_scope

    def refuse(db, *, organization_id, targets, action, user=None, **kw):
        raise HTTPException(status_code=403, detail=f"Target {targets[0]} is outside")

    monkeypatch.setattr(target_scope, "refuse_unless_in_scope", refuse)
    user = types.SimpleNamespace(is_superuser=False, organization_id=3, role="analyst")
    with pytest.raises(HTTPException) as err:
        asyncio.run(ports.test_network_connectivity(target="169.254.169.254", organization_id=None,
                                                    db=None, current_user=user))
    assert err.value.status_code == 403
