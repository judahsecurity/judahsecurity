"""Planner flags: server defaults, a per-org override, fixed for the run."""

import pytest

from app.core.config import settings
from app.services.agent import orchestrator, planner_flags


@pytest.fixture
def server_off(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_NATIVE_DECISION", False)
    monkeypatch.setattr(settings, "AGENT_FOLD_OUTPUT_ANALYSIS", False)
    monkeypatch.setattr(settings, "AGENT_TOOL_DOCS_MODE", "full")
    monkeypatch.setattr(settings, "AGENT_CACHE_SITUATION", False)
    monkeypatch.setattr(settings, "AGENT_PARALLEL_TOOLS", False)
    monkeypatch.setattr(settings, "AGENT_WRAP_UP", False)
    monkeypatch.setattr(settings, "AGENT_LOOP_BREAKERS", False)
    monkeypatch.setattr(settings, "AGENT_FINDING_FINGERPRINTS", False)


def test_server_defaults_follow_settings(server_off, monkeypatch):
    assert planner_flags.server_defaults() == {
        "native_decision": False, "fold_output_analysis": False, "tool_docs_mode": "full",
        "cache_situation": False, "parallel_tools": False, "wrap_up": False,
        "loop_breakers": False, "finding_fingerprints": False}
    monkeypatch.setattr(settings, "AGENT_TOOL_DOCS_MODE", "Index")
    assert planner_flags.server_defaults()["tool_docs_mode"] == "index"
    monkeypatch.setattr(settings, "AGENT_TOOL_DOCS_MODE", "bogus")
    assert planner_flags.server_defaults()["tool_docs_mode"] == "full"


def test_org_override_beats_server_default(server_off):
    flags = planner_flags.resolve({"native_decision": True, "tool_docs_mode": "index"})
    assert flags == {"native_decision": True, "fold_output_analysis": False,
                     "tool_docs_mode": "index", "cache_situation": False,
                     "parallel_tools": False, "wrap_up": False,
        "loop_breakers": False, "finding_fingerprints": False}


def test_override_can_turn_a_server_flag_off(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_FOLD_OUTPUT_ANALYSIS", True)
    assert planner_flags.resolve({"fold_output_analysis": False})["fold_output_analysis"] is False
    assert planner_flags.resolve({"fold_output_analysis": None})["fold_output_analysis"] is True


def test_bad_stored_overrides_are_ignored(server_off):
    flags = planner_flags.resolve({"native_decision": "yes", "turbo": True, "tool_docs_mode": 3})
    assert flags == planner_flags.server_defaults()
    assert planner_flags.resolve("not a dict") == planner_flags.server_defaults()


@pytest.mark.parametrize("bad", [[1], {"turbo": True}, {"native_decision": 1},
                                 {"tool_docs_mode": "partial"}])
def test_validate_rejects_bad_overrides(bad):
    with pytest.raises(ValueError):
        planner_flags.validate_overrides(bad)


def test_validate_drops_cleared_flags():
    assert planner_flags.validate_overrides(None) == {}
    assert planner_flags.validate_overrides(
        {"native_decision": None, "tool_docs_mode": " Full "}) == {"tool_docs_mode": "full"}


def test_load_for_org_reads_agent_settings(server_off, monkeypatch):
    from app.db import database
    from app.models.project_settings import MODULE_AGENT, ProjectSettings

    class Session:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    seen = []

    def get_config(db, org_id, module):
        seen.append((org_id, module))
        return {"planner_flags": {"fold_output_analysis": True}}

    monkeypatch.setattr(database, "SessionLocal", Session)
    monkeypatch.setattr(ProjectSettings, "get_config", staticmethod(get_config))
    assert planner_flags.load_for_org("7")["fold_output_analysis"] is True
    assert seen == [(7, MODULE_AGENT)]
    assert planner_flags.load_for_org(None) == planner_flags.server_defaults()


def test_load_for_org_falls_back_when_settings_unreadable(server_off, monkeypatch):
    from app.db import database

    def broken():
        raise RuntimeError("db down")

    monkeypatch.setattr(database, "SessionLocal", broken)
    assert planner_flags.load_for_org(7) == planner_flags.server_defaults()


def test_run_state_flags_win_and_old_states_use_server_defaults(server_off, monkeypatch):
    run = {"planner_flags": {"native_decision": True, "fold_output_analysis": True,
                             "tool_docs_mode": "index"}}
    assert planner_flags.from_state(run)["tool_docs_mode"] == "index"
    assert orchestrator._fold_output_analysis(run) is True
    assert orchestrator._fold_output_analysis({**run, "mode": "pilot"}) is False
    assert orchestrator._fold_output_analysis({}) is False
    assert planner_flags.from_state(None) == planner_flags.server_defaults()

    monkeypatch.setattr(settings, "AGENT_FOLD_OUTPUT_ANALYSIS", True)
    # A run keeps the flags it started with even when the server default changes.
    assert orchestrator._fold_output_analysis({"planner_flags": {"fold_output_analysis": False}}) is False


def test_decision_binding_follows_the_run_flag(server_off):
    class Model:
        bound = None

        def bind_tools(self, tools, tool_choice=None):
            self.bound = tool_choice
            return "bound"

    model = Model()
    assert orchestrator._prepare_decision_llm(model) is model
    assert orchestrator._prepare_decision_llm(model, native=False) is model
    assert orchestrator._prepare_decision_llm(model, native=True) == "bound"
    assert model.bound == orchestrator.DECISION_TOOL_NAME
