"""AGENT_EARLY_ATTACK_WAVE: attack recon leads while the browser walk runs."""

import asyncio
import pytest

from app.core.config import settings
from app.services.agent import recon_workers
from app.services.agent.engagement_brain import EngagementBrain, Hypothesis
from app.services.agent.tester_loop import forced_next_step

URL = "https://app.example.com"


def _hyp(hid, specialist, path):
    return Hypothesis(
        id=hid, title=hid, assumption="a", test="t", pass_criteria="p",
        kill_criteria="k", specialist=specialist, status="open",
        priority="medium", target=f"{URL}{path}", source="recon",
    )


def _state(*, hypotheses=(), trace=(), job="job-123", mode="agent"):
    return {
        "mode": mode,
        "session_id": "early-wave-test",
        "original_objective": URL,
        "interceptor_job_id": job,
        "target_info": {"primary_target": URL},
        "capability_map": {"target": URL},
        "engagement_brain": EngagementBrain(
            target=URL, hypotheses=list(hypotheses),
        ).to_dict(),
        "execution_trace": list(trace),
    }


@pytest.fixture
def early_on(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_EARLY_ATTACK_WAVE", True, raising=False)
    monkeypatch.setattr(recon_workers, "has_pending", lambda _sid: False)


READY = [_hyp("h-api", "api_authz", "/api/v1/users"), _hyp("h-js", "spa_client", "/static/app.js")]


def test_off_by_default_walk_comes_first(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_EARLY_ATTACK_WAVE", False, raising=False)
    step = forced_next_step(_state(hypotheses=READY))
    assert step["tool_name"] == "execute_interceptor"


def test_ready_recon_leads_dispatch_before_the_walk(early_on):
    step = forced_next_step(_state(hypotheses=READY))
    assert step["tool_name"] == "fireteam_dispatch"
    assert set(step["tool_args"]["specialists"]) == {"api_authz", "spa_client"}
    assert step["tool_args"]["mode"] == "attack"
    assert step["tool_args"]["targets"] == [URL]
    assert step["thought"].startswith("Early wave")


def test_only_one_early_wave_then_the_walk(early_on):
    trace = [{"tool_name": "fireteam_dispatch", "success": True,
              "tool_args": {"hypothesis_signature": "x"}}]
    step = forced_next_step(_state(hypotheses=READY, trace=trace))
    assert step["tool_name"] == "execute_interceptor"


def test_no_early_wave_without_a_background_walk(early_on):
    # Without a queued Interceptor job the crawl would not run in the
    # background, so an early wave would only delay it.
    step = forced_next_step(_state(hypotheses=READY, job=None))
    assert step["tool_name"] == "execute_deep_crawl"


def test_no_early_wave_outside_agent_mode(early_on):
    step = forced_next_step(_state(hypotheses=READY, mode="chat"))
    assert step["tool_name"] == "execute_interceptor"


def test_waits_once_for_running_recon_without_collecting(early_on, monkeypatch):
    monkeypatch.setattr(recon_workers, "has_pending", lambda _sid: True)
    step = forced_next_step(_state())
    assert step == {
        "tool_name": "wait_recon_workers",
        "tool_args": {"timeout_sec": 30, "collect": False},
        "thought": step["thought"],
    }
    waited = [{"tool_name": "wait_recon_workers", "success": True,
               "tool_args": {"timeout_sec": 30, "collect": False}}]
    assert forced_next_step(_state(trace=waited))["tool_name"] == "execute_interceptor"


def test_nothing_ready_and_recon_done_goes_to_the_walk(early_on):
    assert forced_next_step(_state())["tool_name"] == "execute_interceptor"


def test_wait_without_drain_leaves_results_for_ingestion():
    sid = "early-wave-drain-test"
    record = recon_workers.WorkerRecord(
        id="w1", kind="httpx_tech", url=URL, status="completed",
        brief="200 OK", started_at=0.0, finished_at=1.0,
    )
    recon_workers._registry[sid] = {"w1": record}
    try:
        rows = asyncio.run(recon_workers.wait_workers(sid, timeout_sec=1, drain=False))
        assert [r["worker_id"] for r in rows] == ["w1"]
        assert rows[0]["drained"] is False
        drained = asyncio.run(recon_workers.drain_completed(sid))
        assert [d["worker_id"] for d in drained] == ["w1"]
    finally:
        recon_workers._registry.pop(sid, None)
