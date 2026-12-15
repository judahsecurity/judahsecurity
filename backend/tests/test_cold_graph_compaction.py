import asyncio
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.services.agent import cold_graph
from app.services.agent.cold_graph import (
    ColdParams,
    approach_id,
    cold_view_for_state,
    extract_nodes,
    group_blocks,
    hot_set,
    on_planner_round,
    reset_cold_graph_state,
)
from app.services.agent.engagement_brain import format_engagement_brain_for_prompt

PARAMS = ColdParams(cold_rounds=2, min_block=2, max_block=4, min_uncovered=2, cooldown_s=0.0)


def _hyp(hid, status="killed", target="https://app.example.com/api/x", parent="", evidence="no diff"):
    return {"id": hid, "title": f"card {hid}", "assumption": "a", "test": "t",
            "pass_criteria": "p", "kill_criteria": "k", "specialist": "authz",
            "status": status, "target": target, "evidence": evidence,
            "parent_hypothesis_id": parent}


def _brain(hyps, approaches=(), graph_nodes=None, candidates=()):
    return {
        "target": "https://app.example.com",
        "hypotheses": list(hyps),
        "approaches": list(approaches),
        "candidates": list(candidates),
        "task_graph": {"nodes": graph_nodes or {}},
    }


class FakeLLM:
    def __init__(self, text="Tested IDOR on /api/x; killed (h1, h2).", fail=False):
        self.text, self.fail, self.calls = text, fail, []

    async def ainvoke(self, messages):
        self.calls.append(messages)
        if self.fail:
            raise RuntimeError("boom")
        return SimpleNamespace(content=self.text)


@pytest.fixture(autouse=True)
def _reset():
    reset_cold_graph_state()
    yield
    reset_cold_graph_state()


def test_open_proven_and_candidate_cards_stay_hot_with_ancestors():
    brain = _brain([
        _hyp("root"),
        _hyp("child", status="open", parent="root"),
        _hyp("proven", status="proven"),
        _hyp("cand"),
        _hyp("dead1"),
        _hyp("kid", parent="child"),
    ], candidates=[{"id": "c1", "status": "pending", "hypothesis_id": "cand"}])
    nodes = extract_nodes(brain)
    hot = hot_set(nodes)
    # live node, its ancestor, its direct child, proven and candidate-linked
    assert {"child", "root", "kid", "proven", "cand"} <= hot
    assert "dead1" not in hot


def test_graph_lease_or_retry_keeps_killed_card_hot():
    brain = _brain([_hyp("a"), _hyp("b")], graph_nodes={
        "a": {"status": "retry"}, "b": {"status": "killed", "lease_id": "L1"}})
    assert hot_set(extract_nodes(brain)) == {"a", "b"}


def test_grouping_by_lineage_then_host_and_split():
    brain = _brain([
        _hyp("p1"), _hyp("c1", parent="p1"),
        _hyp("x1", target="https://other.example.com/"),
        _hyp("x2", target="https://other.example.com/y"),
        _hyp("lone", target="https://third.example.com/"),
    ])
    nodes = extract_nodes(brain)
    blocks = group_blocks(set(nodes), nodes, {}, PARAMS)
    members = sorted(b.members for b in blocks)
    assert members == [("c1", "p1"), ("x1", "x2")]  # lone singleton is not folded

    many = _brain([_hyp(f"n{i}", parent="n0" if i else "") for i in range(6)])
    nodes = extract_nodes(many)
    blocks = group_blocks(set(nodes), nodes, {}, PARAMS)
    assert [len(b.members) for b in blocks] == [4, 2]


def test_eligibility_needs_r_rounds_and_touch_resets_clock():
    brain = _brain([_hyp("a"), _hyp("b")])
    v1 = on_planner_round(brain, scope="s", params=PARAMS)
    v2 = on_planner_round(brain, scope="s", params=PARAMS)
    assert v1.eligible == 0 and v2.eligible == 0
    v3 = on_planner_round(brain, scope="s", params=PARAMS)
    assert v3.eligible == 2
    brain["hypotheses"][0]["evidence"] = "new evidence"
    v4 = on_planner_round(brain, scope="s", params=PARAMS)
    assert v4.eligible == 1  # touched node restarted its cold clock


@pytest.mark.asyncio
async def test_background_digest_is_reused_until_signature_changes():
    brain = _brain([_hyp("a"), _hyp("b"), _hyp("open1", status="open")])
    llm = FakeLLM()
    for _ in range(2):
        on_planner_round(brain, scope="s", llm_factory=lambda: llm, params=PARAMS)
    view = on_planner_round(brain, scope="s", llm_factory=lambda: llm, params=PARAMS)
    assert view.digests == []  # never blocks: the pass runs in the background
    st = cold_graph._SCOPES["s"]
    await st.task
    view = on_planner_round(brain, scope="s", llm_factory=lambda: llm, params=PARAMS)
    assert len(view.digests) == 1 and view.covered_ids == {"a", "b"}
    assert len(llm.calls) == 1
    # Same signature: reused, no new call.
    view = on_planner_round(brain, scope="s", llm_factory=lambda: llm, params=PARAMS)
    assert len(view.digests) == 1 and len(llm.calls) == 1
    # A member changes: digest no longer applies; members render as before.
    brain["hypotheses"][1]["evidence"] = "changed"
    view = on_planner_round(brain, scope="s", llm_factory=lambda: llm, params=PARAMS)
    assert view.digests == []
    # Open card is never covered.
    assert "open1" not in view.covered_ids


@pytest.mark.asyncio
async def test_llm_failure_leaves_rendering_unchanged():
    brain = _brain([_hyp("a"), _hyp("b")])
    llm = FakeLLM(fail=True)
    for _ in range(3):
        on_planner_round(brain, scope="s", llm_factory=lambda: llm, params=PARAMS)
    await cold_graph._SCOPES["s"].task
    view = on_planner_round(brain, scope="s", llm_factory=lambda: llm, params=PARAMS)
    assert view.digests == []


@pytest.mark.asyncio
async def test_prompt_renders_digest_with_ids_instead_of_cold_bodies():
    approaches = [{"technique": f"t{i}", "target": "https://app.example.com/api/x",
                   "result": "failed", "detail": ""} for i in range(10)]
    graph = {"a": {"id": "a", "title": "card a", "specialist": "authz", "status": "killed",
                   "evidence_ids": ["ev-1"]},
             "b": {"id": "b", "title": "card b", "specialist": "authz", "status": "killed"}}
    brain = _brain([_hyp("a"), _hyp("b")], approaches=approaches, graph_nodes=graph)
    llm = FakeLLM("Authz on /api/x killed (a, b).")
    for _ in range(3):
        on_planner_round(brain, scope="s", llm_factory=lambda: llm, params=PARAMS)
    await cold_graph._SCOPES["s"].task
    view = on_planner_round(brain, scope="s", llm_factory=lambda: llm, params=PARAMS)
    assert {"a", "b", approach_id("t0", approaches[0]["target"], "failed", "")} <= view.covered_ids

    plain = format_engagement_brain_for_prompt(brain)
    text = format_engagement_brain_for_prompt(brain, cold_view=view)
    assert "Settled work, compacted" in text and "Authz on /api/x killed" in text
    assert "ev-1" in text  # evidence ids survive from the data, not the model
    assert "killed in digests: 2" in text and "killed in digests" not in plain
    # The newest 8 approaches stay hot and are still listed.
    assert "t9 @" in text and "t2 @" in text
    # Data is unchanged.
    assert len(brain["approaches"]) == 10 and len(brain["hypotheses"]) == 2


def test_flag_modes(monkeypatch):
    brain = _brain([_hyp("a")])
    state = {"engagement_brain": brain, "organization_id": 1, "session_id": "x"}
    monkeypatch.setattr(settings, "AGENT_COLD_GRAPH_COMPACTION", "off", raising=False)
    assert cold_view_for_state(state, llm_factory=lambda: None) is None
    monkeypatch.setattr(settings, "AGENT_COLD_GRAPH_COMPACTION", "autonomy", raising=False)
    assert cold_view_for_state(state, llm_factory=lambda: None) is None
    from app.services.agent.autonomy_limits import AutonomyLimits, current_autonomy_limits
    token = current_autonomy_limits.set(AutonomyLimits())
    try:
        assert cold_view_for_state(state, llm_factory=lambda: None) is not None
    finally:
        current_autonomy_limits.reset(token)
    monkeypatch.setattr(settings, "AGENT_COLD_GRAPH_COMPACTION", "on", raising=False)
    assert cold_view_for_state(state, llm_factory=lambda: None) is not None


def test_no_running_loop_means_no_pass():
    brain = _brain([_hyp("a"), _hyp("b")])
    for _ in range(4):
        view = on_planner_round(brain, scope="sync", llm_factory=lambda: FakeLLM(), params=PARAMS)
    assert view.digests == [] and cold_graph._SCOPES["sync"].task is None
    assert asyncio  # keep import used
