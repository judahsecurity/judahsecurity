"""Every agent run is a deep, autonomous Prowl run; bounded-pilot sessions are retired."""

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.api.routes import agent as agent_routes
from app.services.agent.assessment_depth import BOUNDED, DEEP, assessment_depth


class _Query:
    def __init__(self, row):
        self.row = row

    def filter(self, *_args):
        return self

    def first(self):
        return self.row


class _Db:
    def __init__(self, row):
        self.row = row

    def query(self, _model):
        return _Query(self.row)


def test_retired_pilot_conversation_cannot_continue():
    with pytest.raises(HTTPException) as exc:
        agent_routes._check_retired_mode(_Db(SimpleNamespace(mode="pilot")), "s1")
    assert exc.value.status_code == 409


@pytest.mark.parametrize("mode", [None, "agent", "assist"])
def test_other_conversations_continue(mode):
    row = None if mode is None else SimpleNamespace(mode=mode)
    agent_routes._check_retired_mode(_Db(row), "s1")


def test_query_request_ignores_legacy_mode_fields():
    request = agent_routes.AgentQueryRequest(
        question="Assess https://app.example.com",
        mode="assist", pilot={"target": "x"}, assessment_mode="standard",
    )
    assert not hasattr(request, "mode") and not hasattr(request, "assessment_mode")


def test_runs_are_deep_unless_scheduled_autonomy():
    from app.services.agent.autonomy_limits import current_autonomy_limits

    assert assessment_depth() is DEEP
    token = current_autonomy_limits.set(object())
    try:
        assert assessment_depth() is BOUNDED
    finally:
        current_autonomy_limits.reset(token)
