"""Shared test fixtures/config for the backend test suite.

Sets the minimum environment required to import `app.*` modules. `SECRET_KEY`
has no default in `app.core.config.Settings`, so it must be present before any
module that imports `settings` is loaded.
"""

import os

os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_loop_guard():
    """loop_guard keeps per-run state in-process; isolate every test."""
    try:
        from app.services.agent import loop_guard
    except Exception:
        yield
        return
    loop_guard.reset()
    yield
    loop_guard.reset()
