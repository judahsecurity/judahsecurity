"""Shared test fixtures/config for the backend test suite.

Sets the minimum environment required to import `app.*` modules. `SECRET_KEY`
has no default in `app.core.config.Settings`, so it must be present before any
module that imports `settings` is loaded.
"""

import os

os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")


import pytest  # noqa: E402


@pytest.fixture
def bounded_depth():
    """Run under the scheduled-autonomy BOUNDED depth (base budgets)."""
    from app.services.agent.autonomy_limits import AutonomyLimits, current_autonomy_limits

    token = current_autonomy_limits.set(AutonomyLimits())
    try:
        yield
    finally:
        current_autonomy_limits.reset(token)
