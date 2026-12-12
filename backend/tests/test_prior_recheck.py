"""Known findings: rechecked once per run, and labelled in the report.

On ginandjuice.shop the first pass skipped the known catalog SQL injection
(it already had a published finding), so the report neither retested nor
mentioned it, and it called the pre-existing X-Original-URL finding "filed".
"""

import asyncio
import json

from app.core.config import settings
from app.services.agent import run_outcome
from app.services.agent.report_ledger import findings_ledger
from app.services.agent.tester_loop import _prior_recheck_step
from app.services.agent.tools import ASMToolsManager

T = "https://shop.test"
PRIOR = {"id": f"prior-findings-{T}", "kind": "prior_findings", "target": T,
         "findings": [
             {"finding_id": 433764, "origin": T, "path": "/catalog", "parameter": "category",
              "class": "sql_injection", "title": "SQL injection in catalog category"},
             {"finding_id": 635000, "origin": T, "path": "/", "parameter": "",
              "class": "request_url_override", "title": "Request URL override honoured"},
         ]}


def test_pipeline_rechecks_once_when_enabled(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_PRIOR_RECHECK", True, raising=False)
    state = {"mode": "agent", "engagement_brain": {}}
    step = _prior_recheck_step(state, [], T + "/")
    assert step["tool_name"] == "recheck_prior_findings"
    assert _prior_recheck_step(state, [{"tool_name": "recheck_prior_findings"}], T + "/") is None
    done = {"mode": "agent", "engagement_brain": {"recon_observations": [
        {"kind": "prior_recheck", "target": T}]}}
    assert _prior_recheck_step(done, [], T + "/") is None
    monkeypatch.setattr(settings, "AGENT_PRIOR_RECHECK", False, raising=False)
    assert _prior_recheck_step(state, [], T + "/") is None


def test_recheck_replays_each_known_finding_and_records_verdicts():
    manager = ASMToolsManager()
    manager._engagement_brain = {"recon_observations": [dict(PRIOR)]}
    manager._capability_map = {"target": T + "/"}
    replayed = []

    async def replay(finding_id, **_):
        replayed.append(finding_id)
        verdict = "reproduced" if finding_id == 433764 else "inconclusive"
        return json.dumps({"finding_id": finding_id, "verdict": verdict,
                           "reason": "" if verdict == "reproduced" else "no recorded proof"})

    manager.replay_finding_proof = replay
    result = asyncio.run(manager.recheck_prior_findings(T + "/"))
    assert result["success"] and replayed == [433764, 635000]
    assert [row["verdict"] for row in result["prior_recheck"]] == ["reproduced", "inconclusive"]
    observation = next(row for row in manager._engagement_brain["recon_observations"]
                       if row["kind"] == "prior_recheck")
    assert observation["target"] == T and len(observation["findings"]) == 2
    assert "#433764 SQL injection in catalog category: reproduced" in result["output"]


def test_ledger_separates_new_from_pre_existing_findings():
    run_outcome.reset()
    run_outcome.begin("run-1")
    run_outcome.note_finding(707999, "low", run_id="run-1")
    run_outcome.note_finding(635000, "medium", run_id="run-1")  # evidence added to a known one
    brain = {"recon_observations": [dict(PRIOR), {
        "kind": "prior_recheck", "target": T, "findings": [
            {"finding_id": 433764, "title": "SQL injection in catalog category",
             "verdict": "reproduced", "reason": ""}]}]}
    text = findings_ledger({"engagement_brain": brain}, "run-1")
    assert "- #707999 (low)" in text
    assert "#433764 SQL injection in catalog category: still reproduces" in text
    assert ("#635000 Request URL override honoured: not rechecked in this run; "
            "this run's evidence was added to it") in text
    assert "#635000 (medium)" not in text


def test_ledger_says_nothing_was_filed_when_nothing_was():
    run_outcome.reset()
    text = findings_ledger({"engagement_brain": {"recon_observations": [dict(PRIOR)]}}, "run-2")
    assert "Published in this run: none." in text
    assert findings_ledger({"engagement_brain": {}}, "run-3") == ""
