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
