"""h1: compact planner control-state view (AGENT_PLANNER_COMPACT_VIEW)."""

import asyncio
import re
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.services.agent import planner_view as pv
from app.services.agent import prompts
from app.services.agent.engagement_brain import format_engagement_brain_for_prompt


def _brain():
    return {
        "target": "https://t.test", "phase": "exploitation",
        "hypotheses": [
            {"id": "h1", "title": "IDOR on orders", "status": "open", "specialist": "auth_logic",
             "assumption": "a", "test": "t", "pass_criteria": "p", "kill_criteria": "k"},
            {"id": "h2", "title": "SQLi in search proven", "status": "proven",
             "specialist": "sqli", "evidence": "ev-1", "assumption": "a", "test": "t",
             "pass_criteria": "p", "kill_criteria": "k"},
        ],
        "facts": [{"id": 1, "summary": "OLD FACT about admin", "outcome": "negative",
                   "source": "inference", "origin": "agent", "confidence": "inferred",
                   "scope": "", "evidence_ids": []}],
        "approaches": [{"technique": "OLD APPROACH union", "target": "/s", "result": "blocked"}],
        "candidates": [{"id": "c1", "title": "Pending XSS", "severity": "high",
                        "status": "pending"}],
    }


def test_flag_defaults_off():
    assert settings.AGENT_PLANNER_COMPACT_VIEW is False
    assert pv.compact_enabled() is False


def test_default_brain_view_unchanged_and_compact_drops_history():
    full = format_engagement_brain_for_prompt(_brain())
    assert full == format_engagement_brain_for_prompt(_brain(), compact=False)
    assert "OLD FACT about admin" in full and "OLD APPROACH union" in full
    assert "SQLi in search proven (ev-1)" in full
    compact = format_engagement_brain_for_prompt(_brain(), compact=True)
    for gone in ("OLD FACT about admin", "OLD APPROACH union", "SQLi in search proven (ev-1)"):
        assert gone not in compact
    # Control state stays: queue, findings, counts.
    assert "IDOR on orders" in compact and "Pending XSS" in compact
    assert "Facts: 1 recent" in compact and "Proven: 1" in compact
    assert "Approaches tried: 1" in compact


def _tool_names(text):
    return set(re.findall(r"\b(list_facts|graph_overview|get_node|list_planning_waits|"
                          r"list_untested_assets|get_engagement_brain|node_detail)\b", text))


def test_prompt_and_tool_docs_agree_in_both_modes():
    docs = prompts.get_phase_tools("exploitation")
    assert pv.GRAPH_OVERVIEW_DOC_DEFAULT in docs
    all_docs = prompts.all_tool_docs()
    # Default mode: no compact claims anywhere, docs unchanged.
    assert pv.apply_tool_docs(docs, False) == docs
    assert pv.turn_note(False) == ""
    assert "compact turn view" not in pv.apply_tool_docs(docs, False)
    # Compact mode: the note and the docs describe the same pull-on-demand view.
    compact_docs = pv.apply_tool_docs(docs, True)
    assert pv.GRAPH_OVERVIEW_DOC_COMPACT in compact_docs
    assert pv.GRAPH_OVERVIEW_DOC_DEFAULT not in compact_docs
    assert "compact" in pv.GRAPH_OVERVIEW_DOC_COMPACT
    note = pv.turn_note(True)
    named = _tool_names(note) | _tool_names(
        format_engagement_brain_for_prompt(_brain(), compact=True))
    assert named == set(pv.ON_DEMAND_TOOLS)
    for name in pv.ON_DEMAND_TOOLS:
        assert name in all_docs, name          # every tool the note names is a commander tool
        assert name in note
    # The compact graph_overview doc only names tools the note names.
    assert _tool_names(pv.GRAPH_OVERVIEW_DOC_COMPACT) <= set(pv.ON_DEMAND_TOOLS)


def test_index_mode_summary_keeps_compact_meaning():
    docs = pv.apply_tool_docs(prompts.get_phase_tools("exploitation"), True)
    index = prompts.render_tool_docs(docs, "index")
    line = next(l for l in index.splitlines() if "graph_overview" in l)
    assert "compact" in line


def test_checkpoint_read_error_stays_visible(monkeypatch):
    from app.services.agent import exploration_graph

    def boom(*a, **k):
        raise RuntimeError("db gone")

    monkeypatch.setattr(exploration_graph, "open_planning_waits", boom)
    line = pv.checkpoints_line(7, "s1")
    assert "unavailable" in line and "RuntimeError" in line and "list_planning_waits" in line
    monkeypatch.setattr(exploration_graph, "open_planning_waits", lambda *a, **k: [{}, {}])
    assert pv.checkpoints_line(7, "s1") == "Open planning checkpoints: 2 (list_planning_waits)."
    monkeypatch.setattr(exploration_graph, "open_planning_waits", lambda *a, **k: [])
    assert pv.checkpoints_line(7, "s1") == "Open planning checkpoints: 0."


def test_compact_memory_block_keeps_guard_state_and_counts(monkeypatch):
    from app.services.agent import exploration_graph

    monkeypatch.setattr(exploration_graph, "open_planning_waits", lambda *a, **k: [{}])
    frontier = {"total": 5, "untested": [{"asset_id": 1, "value": "a.t"},
                                         {"asset_id": 2, "value": "b.t"}]}
    text = pv.compact_memory_block(7, "s1", frontier, "## Capability ledger\n- [closed] x")
    assert "Untested in-scope assets: 2 of 5" in text and "a.t" not in text
    assert "Capability ledger" in text and "Open planning checkpoints: 1" in text


@pytest.mark.parametrize("compact", [False, True])
def test_orchestrator_memory_block_modes(monkeypatch, compact):
    from app.services.agent import asset_frontier, capability_ledger, exploration_graph
    from app.services.agent.orchestrator import AgentOrchestrator

    monkeypatch.setattr(settings, "AGENT_PLANNER_MEMORY_BLOCK", True)
    monkeypatch.setattr(settings, "AGENT_PLANNER_COMPACT_VIEW", compact)
    monkeypatch.setattr(exploration_graph, "sync_from_brain", lambda *a, **k: None)
    monkeypatch.setattr(exploration_graph, "planning_waits_block",
                        lambda *a, **k: "## Open planning checkpoints\n- [1] parked thing")
    monkeypatch.setattr(exploration_graph, "open_planning_waits",
                        lambda *a, **k: [{"id": 1}])
    monkeypatch.setattr(capability_ledger, "list_capabilities", lambda *a, **k: [])
    monkeypatch.setattr(capability_ledger, "format_block", lambda rows: "## Capability ledger")
    monkeypatch.setattr(asset_frontier, "frontier_for_manager",
                        lambda *a, **k: {"total": 3, "untested": [{"asset_id": 9,
                                                                   "value": "z.t"}]})
    import app.services.agent.operator_constraints as oc
    monkeypatch.setattr(oc, "list_constraints", lambda *a, **k: [])
    orch = AgentOrchestrator.__new__(AgentOrchestrator)
    orch.tool_manager = SimpleNamespace(_engagement_brain={})
    text = asyncio.run(orch._engine_memory_block({}, 7, "s1"))
    assert "Capability ledger" in text
    if compact:
        assert "parked thing" not in text and "Open planning checkpoints: 1" in text
        assert "z.t" not in text and "Untested in-scope assets: 1 of 3" in text
    else:
        assert "parked thing" in text and "z.t" in text
