"""x2 (T80): target outage detection, pause and target_unavailable outcomes."""

import asyncio
import json
import time

import httpx
import pytest

from app.core.config import settings
from app.services.agent import target_health
from app.services.agent.target_health import TargetHealth, TargetUnavailable

BASE = "https://app.test"


@pytest.fixture(autouse=True)
def _on(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_TARGET_HEALTH", True)
    monkeypatch.setattr(settings, "AGENT_TARGET_OUTAGE_THRESHOLD", 5)
    monkeypatch.setattr(settings, "AGENT_TARGET_OUTAGE_PROBE_SECONDS", 0.05)
    monkeypatch.setattr(settings, "AGENT_TARGET_OUTAGE_WAIT_SECONDS", 0.3)
    target_health.reset_for_tests()
    yield
    target_health.reset_for_tests()


def _fail(health, n, paths=("/a", "/b"), status=503):
    for i in range(n):
        health.observe(f"{BASE}{paths[i % len(paths)]}", status=status)


def test_streak_needs_prior_health_two_routes_and_threshold():
    health = TargetHealth(1, "s")
    _fail(health, 10)
    assert health.state(BASE) == "up"  # never answered normally: not an outage
    health.observe(BASE + "/", status=200)
    _fail(health, 4)
    assert health.state(BASE) == "up"
    health.observe(BASE + "/", status=200)
    _fail(health, 6, paths=("/only",))
    assert health.state(BASE) == "up"  # one route failing is a route problem
    health.observe(BASE + "/", status=200)
    _fail(health, 4)
    assert health.observe(BASE + "/b", error="ConnectError") == "suspect"
    assert health.state(BASE) == "suspect" and health.in_outage(BASE + "/x")
    assert health.notes[-1]["kind"] == "suspect"
    # Another host is unaffected.
    assert health.state("https://other.test/") == "up"


def test_500_and_normal_answers_reset_the_streak():
    health = TargetHealth(1, "s")
    health.observe(BASE + "/", status=200)
    _fail(health, 4)
    health.observe(BASE + "/x", status=500)  # app error from a payload: not an outage
    _fail(health, 4)
    assert health.state(BASE) == "up"


@pytest.mark.asyncio
async def test_liveness_probe_clears_a_false_suspicion():
    health = TargetHealth(1, "s")
    health.observe(BASE + "/", status=200)
    _fail(health, 5)
    probes = []

    async def prober(url):
        probes.append(url)
        return True

    await health.gate(BASE + "/next", prober)
    assert probes == [BASE + ":443/"] or probes[0].endswith("app.test:443/")
    assert health.state(BASE) == "up"
    assert health.notes[-1]["kind"] == "recovered"


@pytest.mark.asyncio
async def test_down_host_pauses_then_raises_bounded_and_resumes():
    health = TargetHealth(1, "s")
    health.observe(BASE + "/", status=200)
    _fail(health, 5)
    calls = []

    async def dead(url):
        calls.append(url)
        return False

    started = time.monotonic()
    with pytest.raises(TargetUnavailable) as err:
        await health.gate(BASE + "/next", dead)
    assert time.monotonic() - started < 2.0
    assert "target_unavailable" in str(err.value)
    assert health.state(BASE) == "down" and 1 <= len(calls) <= 10
    assert health.hosts[target_health.origin_key(BASE)].unavailable == 1
    # The host comes back: the next gate probes, recovers and lets work resume.
    async def alive(url):
        return True

    await asyncio.sleep(0.06)
    await health.gate(BASE + "/next", alive)
    assert health.state(BASE) == "up"
    window = list(health.hosts[target_health.origin_key(BASE)].windows)[-1]
    assert window[1] is not None
    # Outcome during the closed window is still target_unavailable.
    assert health.in_outage(BASE + "/a", at=window[0] + 0.0001)
    assert not health.in_outage(BASE + "/a", at=window[1] + 10)


@pytest.mark.asyncio
async def test_parallel_waiters_share_one_probe():
    health = TargetHealth(1, "s")
    health.observe(BASE + "/", status=200)
    _fail(health, 5)
    calls = []

    async def slow_alive(url):
        calls.append(url)
        await asyncio.sleep(0.05)
        return True

    await asyncio.gather(*(health.gate(BASE + f"/{i}", slow_alive) for i in range(5)))
    assert len(calls) == 1 and health.state(BASE) == "up"


def test_outcome_during_outage_and_planner_block():
    from app.services.agent import tools

    org_token = tools.current_organization_id.set(7)
    sid_token = tools.current_session_id.set("sess-1")
    try:
        target_health.observe(BASE + "/", status=200)
        for i in range(5):
            target_health.observe(f"{BASE}/{i}", error="ReadTimeout")
        assert target_health.outcome_during_outage(BASE + "/z") == "target_unavailable"
        assert target_health.outcome_during_outage(
            BASE + "/z", start=time.time() - 5, end=time.time()) == "target_unavailable"
        assert target_health.host_in_outage("app.test", organization_id=7, session_id="sess-1")
        block = target_health.planner_block(7, "sess-1")
        assert "Target health" in block and "app.test" in block and "UNTRUSTED" in block
        # Another session of the same org sees nothing.
        assert target_health.planner_block(7, "sess-2") == ""
        assert not target_health.host_in_outage("app.test", organization_id=8,
                                                 session_id="sess-1")
    finally:
        tools.current_session_id.reset(sid_token)
        tools.current_organization_id.reset(org_token)
    # A gateway answer itself is never a negative, flag or not.
    assert target_health.outcome_during_outage(BASE, status=502) == "target_unavailable"


def test_disabled_flag_is_inert(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_TARGET_HEALTH", False)
    assert target_health.observe(BASE, status=503) is None
    assert target_health.outcome_during_outage(BASE) == ""
    assert target_health.planner_block(1, "s") == ""


def test_bounded_monitors_and_hosts(monkeypatch):
    monkeypatch.setattr(target_health, "MAX_MONITORS", 3)
    for i in range(6):
        target_health.monitor(1, f"s{i}")
    assert len(target_health._MONITORS) == 3
    monkeypatch.setattr(target_health, "MAX_HOSTS", 4)
    health = TargetHealth(1, "s")
    for i in range(10):
        health.observe(f"https://h{i}.test/", status=200)
    assert len(health.hosts) <= 4


def test_purge_forgets_the_session():
    from app.services.agent.session_purge import PurgeContext

    target_health.monitor(1, "gone")
    target_health._purge_hook(PurgeContext(organization_id=1, session_id="gone"))
    assert target_health.monitor(1, "gone", create=False) is None


@pytest.mark.asyncio
async def test_http_exchange_records_transport_failures_and_pauses(monkeypatch):
    """The agent's own exchange feeds the monitor and refuses a down host."""
    from app.services.agent import tools
    from app.services.agent.tools import ASMToolsManager

    from app.services.agent.assessment_scope import register_scope

    manager = ASMToolsManager()
    org_token = tools.current_organization_id.set(9)
    sid_token = tools.current_session_id.set("sess-x")
    register_scope(manager, BASE)
    health = target_health.monitor(9, "sess-x")
    health.observe(BASE + "/", status=200)
    try:
        def boom(request):
            raise httpx.ConnectError("refused", request=request)

        real = httpx.AsyncClient
        monkeypatch.setattr(tools.httpx, "AsyncClient",
                            lambda **kw: real(**{**{k: v for k, v in kw.items()
                                                    if k in ("cookies", "follow_redirects",
                                                             "timeout", "event_hooks")},
                                                 "transport": httpx.MockTransport(boom)}))
        from app.services.agent import assessment_proxy_bootstrap

        async def ready(_url):
            return None

        monkeypatch.setattr(assessment_proxy_bootstrap, "ensure_assessment_proxy_ready", ready)
        for i in range(5):
            with pytest.raises(httpx.ConnectError):
                await manager._http_exchange("GET", f"{BASE}/p{i}")
        assert health.state(BASE) == "suspect"

        async def dead(_manager, _url):
            return False

        monkeypatch.setattr(target_health, "liveness_probe", dead)
        with pytest.raises(TargetUnavailable):
            await manager._http_exchange("GET", f"{BASE}/next")
    finally:
        tools.current_session_id.reset(sid_token)
        tools.current_organization_id.reset(org_token)


def test_tested_clean_from_gateway_error_is_inconclusive():
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    store = evidence_store(manager)
    eid = store.record("http_exchange", {
        "request": {"method": "GET", "url": BASE + "/search?q=1", "headers": {}, "body": ""},
        "response": {"status": 503, "headers": {}, "body": "Service Unavailable"}},
        target=BASE + "/search?q=1")
    out = json.loads(asyncio.run(manager.record_surface_coverage(
        path="/search", status="tested_clean", test_type="sqli", evidence_id=eid,
        parameter="query:q", host="app.test")))
    assert out.get("outcome") == "target_unavailable", out
    assert out["row"]["status"] == "inconclusive"


@pytest.mark.asyncio
async def test_hunt_task_during_outage_records_no_negative():
    from app.services.agent.hunt_engine import HuntEngine, Intent

    engine = HuntEngine(
        plan=lambda _p: None, run_worker=lambda _i: None, overview=lambda _i: "{}",
        in_scope=lambda _u: True, specialists=["sqli"], scope_label=BASE, objective="x",
        outage=lambda url, start, end: "target_unavailable")
    intent = Intent(id="T1", title="t", specialist="sqli", target=BASE + "/s", parameter="q",
                    objective="o", round=1, status="done", verdict="killed",
                    started_at=time.time() - 5, finished_at=time.time())
    engine._record_worker_facts(intent, {"facts": [
        {"summary": "q is not injectable with boolean payloads", "negative": True,
         "confidence": "observed", "evidence_ids": []}]})
    assert intent.verdict == "target_unavailable"
    fact = engine.facts[-1]
    assert not fact.negative and fact.summary.startswith("target_unavailable")
    # The route is not blocked: a new task on it is accepted without a retry reason.
    engine.intents.append(intent)
    again = engine._accept({"title": "retry", "specialist": "sqli", "target": BASE + "/s",
                            "parameter": "q", "objective": "o", "parent_ids": [fact.id]})
    assert again is not None


def test_stagnation_ignores_outage_tasks():
    from app.services.agent.hunt_engine import Intent
    from app.services.agent.stagnation import hunt_attempts

    rows = [Intent(id=f"T{i}", title="t", specialist="sqli", target=BASE, parameter="",
                   objective="", round=1, status="done", verdict="target_unavailable",
                   finished_at=i) for i in range(5)]
    assert hunt_attempts(rows, []) == []


def test_fireteam_kill_during_outage_is_retried_not_killed():
    from app.services.agent.engagement_brain import EngagementBrain, Hypothesis
    from app.services.agent.penetration_task_graph import (
        ExecutorSummary, PenetrationTaskGraph, TaskNode, apply_executor_summary,
    )
    from app.services.agent import tools

    def run(outage):
        brain = EngagementBrain(target=BASE, hypotheses=[Hypothesis(
            id="a", title="a", assumption="", test="", pass_criteria="", kill_criteria="",
            specialist="api_authz", target=BASE + "/orders")])
        graph = PenetrationTaskGraph(nodes={"a": TaskNode(id="a", title="a",
                                                          specialist="api_authz",
                                                          status="running")})
        org_token = tools.current_organization_id.set(3)
        sid_token = tools.current_session_id.set("ft")
        try:
            target_health.reset_for_tests()
            if outage:
                health = target_health.monitor(3, "ft")
                health.observe(BASE + "/", status=200)
                _fail(health, 5)
            apply_executor_summary(graph, brain, ExecutorSummary(
                specialist="api_authz", verdict="killed", evidence="denied",
                tools_run=["replay_http_request", "compare_requests"],
                started_at=time.time() - 30, finished_at=time.time(),
                hypothesis_results=[{"hypothesis_id": "a", "verdict": "killed",
                                     "evidence_ids": ["e1", "e2"], "evidence": "denied"}]))
        finally:
            tools.current_session_id.reset(sid_token)
            tools.current_organization_id.reset(org_token)
        return graph.nodes["a"], brain.hypotheses[0]

    node, hyp = run(outage=False)
    assert node.status == "killed" and hyp.status == "killed"
    node, hyp = run(outage=True)
    assert node.status != "killed" and hyp.status != "killed"
    assert node.last_failure.startswith("target_unavailable")
