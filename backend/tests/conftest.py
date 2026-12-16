"""Shared test fixtures/config for the backend test suite.

Sets the minimum environment required to import `app.*` modules. `SECRET_KEY`
has no default in `app.core.config.Settings`, so it must be present before any
module that imports `settings` is loaded.
"""

import os

os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
# Most pipeline tests pin the crawl/first-pass/enrichment/fireteam order. The
# once-per-target exposure check (on by default in production) sits between
# first pass and enrichment; test_exposure_check.py turns it on where tested.
os.environ.setdefault("AGENT_EXPOSURE_CHECK", "false")
# Per-call llm_usage rows are written by a background thread to the app DB;
# tests that cover the write path turn it on against their own sqlite engine.
os.environ.setdefault("LLM_USAGE_LOG_ENABLED", "false")
# Notification channel emission writes delivery rows from a background pool;
# tests that cover it switch it on explicitly (test_notification_channels.py).
os.environ.setdefault("NOTIFICATION_CHANNELS_ENABLED", "false")
# Event triggers match every emitted event on a background pool against the
# app DB; test_run_triggers.py drives matching directly.
os.environ.setdefault("AGENT_RUN_TRIGGERS_ENABLED", "false")
# The run queue admission worker (f4a); test_run_queue.py drives admission directly.
os.environ.setdefault("AGENT_RUN_QUEUE_WORKER", "false")
# Control-plane state stays process-local unless a test builds its own
# coordinators (test_coordination.py), even when REDIS_URL is set in the env.
os.environ.setdefault("COORDINATION_BACKEND", "memory")
# s3: agent runs are held to the organization's scope (on by default in
# production). Most agent tests set an organization context without modelling
# its assets; test_s3_agent_target_scope.py turns the check on where tested.
os.environ.setdefault("AGENT_RUN_ORG_SCOPE", "false")
# m3: the startup re-check of scan schedules; test_m3_schedule_scope.py drives it.
os.environ.setdefault("SCAN_SCHEDULE_SCOPE_STARTUP_CHECK", "false")


import sys as _sys

import pytest as _pytest


@_pytest.fixture(autouse=True)
def _reset_agent_tenant_context():
    """Start each test without a tenant or ledger run left behind by an earlier test.

    Sync tests share one context, so a ``set_tenant_context`` call in one test
    would otherwise make later tests in the same worker run real per-user
    permission checks against the app database.
    """
    tools = _sys.modules.get("app.services.agent.tools")
    if tools is not None:
        for name in ("current_user_id", "current_organization_id", "current_session_id", "current_seed_target"):
            var = getattr(tools, name, None)
            if var is not None:
                var.set(None)
    for module, names in (("app.services.agent.write_ledger", ("current_write_run",)),
                          ("app.services.agent.action_ledger", ("active_run_id",))):
        mod = _sys.modules.get(module)
        for name in names:
            var = getattr(mod, name, None) if mod is not None else None
            if var is not None:
                var.set(None)
    yield
