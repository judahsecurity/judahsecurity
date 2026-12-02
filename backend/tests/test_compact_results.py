"""Tool results stay small and valid: a digest instead of the whole engagement
brain, and sandbox results that keep their evidence ids within the limit."""

import asyncio
import json

from app.core.config import settings
from app.services.agent.compact_results import (
    brain_digest, compact_sandbox_result, select_exchanges,
)
from app.services.agent.evidence_store import evidence_store
from app.services.agent.tools import ASMToolsManager


def _big_brain():
    return {
        "phase": "attack",
        "hypotheses": [{"id": f"h{i}", "title": f"Hypothesis {i} " + "x" * 200, "status":
                        "open" if i % 3 else "killed", "specialist": "xss", "priority": "high",
                        "assumption": "a" * 300, "test": "t" * 300, "pass_criteria": "p",
                        "kill_criteria": "k"} for i in range(60)],
        "candidates": [{"id": f"c{i}", "title": f"Candidate {i}", "status": "pending",
                        "description": "d" * 800, "evidence_ids": ["e"] * 10} for i in range(40)],
        "coverage_cells": [{"id": f"cell{i}", "status": "untested", "path": f"/p{i}",
                            "parameter": "query:q", "reason": "r" * 100} for i in range(400)],
        "next_steps": ["step one", "step two", "step three", "step four"],
        "confirmed_findings": ["f1"],
    }


def test_brain_digest_is_small_and_keeps_what_the_planner_needs():
    brain = _big_brain()
    digest = brain_digest(brain)
    assert len(json.dumps(brain)) > 150_000
    assert len(json.dumps(digest)) < 3_000
    assert digest["hypotheses"] == {"open": 40, "killed": 20}
    assert digest["candidates"] == {"pending": 40}
    assert digest["coverage_cells"] == {"untested": 400}
    assert [c["id"] for c in digest["recent_candidates"]] == ["c35", "c36", "c37", "c38", "c39"]
    assert len(digest["open_hypotheses"]) == 5 and digest["next_steps"][0] == "step one"
    assert digest["full_state"] == "get_engagement_brain"


def test_engagement_tool_returns_digest_not_brain(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SELF_CHALLENGE", False, raising=False)
    manager = ASMToolsManager()
    manager._engagement_brain = _big_brain()
    out = asyncio.run(manager.log_engagement_approach(
        technique="union select", target="https://shop.test/catalog", result="failed"))
    data = json.loads(out)  # valid JSON: nothing cut mid-object
    assert "engagement_brain" not in data and data["engagement"]["candidates"] == {"pending": 40}


def test_compact_flag_off_restores_full_brain(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_COMPACT_TOOL_RESULTS", False, raising=False)
    manager = ASMToolsManager()
    manager._engagement_brain = {"phase": "recon", "hypotheses": []}
    assert manager._brain_digest() == {"phase": "recon", "hypotheses": []}


def test_select_exchanges_keeps_errors_and_one_per_endpoint():
    rows = [{"evidence_id": f"e{i}", "method": "GET", "url": f"https://a.test/p?id={i}",
             "status": 200} for i in range(300)]
    rows[150]["status"] = 500
    rows[151]["url"] = "https://a.test/other"
    chosen = select_exchanges(rows)
    ids = [r["evidence_id"] for r in chosen]
    assert len(chosen) <= 30 and "e150" in ids and "e151" in ids and "e299" in ids
    assert ids == sorted(ids, key=lambda x: int(x[1:]))  # original order
    assert select_exchanges(rows[:10]) == rows[:10]


def test_sandbox_result_stays_valid_json_and_spills_stdout():
    spilled = []

    def spill(text):
        spilled.append(text)
        return "ev-stdout"

    result = {
        "ok": True, "exit_code": 0, "stdout": "line\n" * 20_000, "stderr": "",
        "egress": [{"method": "GET", "host": "a.test", "port": 443, "allowed": True}] * 199
        + [{"method": "GET", "host": "x.oast.fun", "port": 443, "allowed": False,
            "reason": "out of scope"}],
        "exchanges": [{"evidence_id": f"e{i}", "method": "GET", "url": f"https://a.test/p{i % 7}",
                       "status": 200 if i != 240 else 500, "length": 10} for i in range(250)],
        "exchanges_dropped": 3,
    }
    text = compact_sandbox_result(result, max_chars=20_000, spill=spill)
    data = json.loads(text)
    assert len(text) <= 20_000
    assert data["stdout_truncated"] and data["stdout_evidence_id"] == "ev-stdout"
    assert spilled and len(spilled[0]) == 100_000
    assert data["egress"]["requests"] == 200 and data["egress"]["blocked"] == 1
    assert data["egress"]["blocked_examples"][0]["host"] == "x.oast.fun"
    ids = [r["evidence_id"] for r in data["exchanges"]]
    assert "e240" in ids and data["exchanges_recorded"] == 250
    assert "search_evidence" in data["exchanges_note"]
    assert "rerun" in data["exchanges_dropped_note"].lower()


def test_small_sandbox_result_is_unchanged_apart_from_egress_summary():
    result = {"ok": True, "stdout": "hello", "exchanges": [{"evidence_id": "e1", "status": 200}]}
    data = json.loads(compact_sandbox_result(result, max_chars=20_000))
    assert data["stdout"] == "hello" and data["exchanges"] == [{"evidence_id": "e1", "status": 200}]
    assert "exchanges_note" not in data


def test_manager_spills_stdout_to_evidence():
    manager = ASMToolsManager()
    text = manager._sandbox_result_text({"ok": True, "stdout": "z" * 60_000})
    data = json.loads(text)
    record = evidence_store(manager).records[data["stdout_evidence_id"]]
    assert record["kind"] == "sandbox_stdout" and len(record["payload"]["stdout"]) == 60_000
