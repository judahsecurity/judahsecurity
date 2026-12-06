"""Continuous worker pool: run_fireteam refills free slots from a queue."""

import asyncio
from types import SimpleNamespace

import pytest

from app.services.agent.fireteam_service import (
    SpecialistProfile,
    SpecialistReport,
    run_fireteam,
)

DURATIONS = {"slow": 0.30, "fast": 0.02}


def _profile(name):
    return SpecialistProfile(name=name, role=name, allowed_tools=[])


def _stub(monkeypatch, events):
    async def specialist(profile, mission, targets, llm, tools_manager,
                         directive=None, execution_progress=None):
        loop = asyncio.get_running_loop()
        events.append(("start", profile.name, loop.time(),
                       getattr(directive, "lease_id", "")))
        await asyncio.sleep(DURATIONS.get(profile.name, 0.03))
        events.append(("end", profile.name, loop.time(), ""))
        return SpecialistReport(specialist=profile.name, role=profile.role,
                                mission=mission, summary="done")

    monkeypatch.setattr("app.services.agent.fireteam_service._run_specialist", specialist)


def _queue(names):
    items = list(names)
    calls = []

    async def refill():
        calls.append(len(items))
        if not items:
            return None
        name = items.pop(0)
        return _profile(name), SimpleNamespace(lease_id=f"lease-{name}", hypothesis_ids=[])

    return refill, calls


async def _run(profiles, **kw):
    return await run_fireteam(
        mission="m", targets=["https://example.test"], specialists=profiles,
        llm=None, tools_manager=None, member_timeout_sec=5, **kw,
    )


@pytest.mark.asyncio
async def test_free_slot_starts_next_task_while_slow_member_runs(monkeypatch):
    events = []
    _stub(monkeypatch, events)
    refill, _ = _queue(["q1", "q2", "q3"])
    result = await _run([_profile("slow"), _profile("fast")], max_parallel=2,
                        wave_timeout_sec=5, refill=refill, refill_min_seconds=0)

    assert result.specialists_run == ["slow", "fast", "q1", "q2", "q3"]
    slow_end = next(t for kind, name, t, _ in events if kind == "end" and name == "slow")
    starts = {name: t for kind, name, t, _ in events if kind == "start"}
    # Every queued task started before the slow member finished.
    assert all(starts[n] < slow_end for n in ("q1", "q2", "q3"))
    leases = {name: lease for kind, name, _, lease in events if kind == "start"}
    assert leases["q2"] == "lease-q2"


@pytest.mark.asyncio
async def test_pool_never_exceeds_max_parallel(monkeypatch):
    events = []
    _stub(monkeypatch, events)
    refill, _ = _queue([f"q{i}" for i in range(6)])
    await _run([_profile("a"), _profile("b")], max_parallel=2,
               wave_timeout_sec=5, refill=refill, refill_min_seconds=0)
    running = peak = 0
    for kind, *_ in sorted(events, key=lambda e: (e[2], e[0] == "start")):
        running += 1 if kind == "start" else -1
        peak = max(peak, running)
    assert peak <= 2


@pytest.mark.asyncio
async def test_empty_queue_stops_asking(monkeypatch):
    events = []
    _stub(monkeypatch, events)
    refill, calls = _queue([])
    result = await _run([_profile("a"), _profile("b"), _profile("c")], max_parallel=3,
                        wave_timeout_sec=5, refill=refill, refill_min_seconds=0)
    assert len(result.reports) == 3
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_max_refills_caps_added_members(monkeypatch):
    _stub(monkeypatch, [])
    refill, _ = _queue([f"q{i}" for i in range(10)])
    result = await _run([_profile("a")], max_parallel=1, wave_timeout_sec=5,
                        refill=refill, refill_min_seconds=0, max_refills=2)
    assert result.specialists_run == ["a", "q0", "q1"]


@pytest.mark.asyncio
async def test_no_refill_when_wave_time_is_short(monkeypatch):
    _stub(monkeypatch, [])
    refill, calls = _queue(["q1"])
    result = await _run([_profile("fast")], max_parallel=1, wave_timeout_sec=5,
                        refill=refill, refill_min_seconds=60)
    assert result.specialists_run == ["fast"]
    assert calls == []


@pytest.mark.asyncio
async def test_refilled_member_cut_by_wave_deadline_gets_interrupted_receipt(monkeypatch):
    _stub(monkeypatch, [])

    async def refill():
        return _profile("slow"), SimpleNamespace(lease_id="lease-late", hypothesis_ids=["h9"])

    result = await _run([_profile("fast")], max_parallel=1, wave_timeout_sec=0.1,
                        refill=refill, refill_min_seconds=0, max_refills=1)
    late = result.reports[-1]
    assert late.specialist == "slow"
    assert late.lease_id == "lease-late"
    assert "timed out" in late.error


@pytest.mark.asyncio
async def test_without_refill_wave_is_unchanged(monkeypatch):
    events = []
    _stub(monkeypatch, events)
    result = await _run([_profile("slow"), _profile("fast")], max_parallel=2,
                        wave_timeout_sec=5)
    assert result.specialists_run == ["slow", "fast"]
    assert sum(e[0] == "start" for e in events) == 2


# --- fireteam_dispatch wiring -------------------------------------------------

import json

from app.core.config import settings
from app.services.agent.engagement_brain import (
    EngagementBrain,
    Hypothesis,
    engagement_brain_from_dict,
)
from app.services.agent.fireteam_service import FireteamResult
from app.services.agent.tools import ASMToolsManager, current_organization_id, current_session_id


@pytest.fixture
def manager():
    org = current_organization_id.set(98765)
    session = current_session_id.set("worker-pool-test")
    instance = ASMToolsManager()
    instance._assessment_scope.update({"app.test"})
    yield instance
    current_session_id.reset(session)
    current_organization_id.reset(org)


def _hyp(hid, specialist):
    return Hypothesis(id=hid, title=hid, assumption="a", test="t", pass_criteria="p",
                      kill_criteria="k", specialist=specialist)


def _prepare(manager, monkeypatch, pool_on):
    monkeypatch.setattr(settings, "AGENT_WORKER_POOL", pool_on, raising=False)
    manager._engagement_brain = EngagementBrain(
        target="https://app.test",
        hypotheses=[_hyp("h-xss", "xss"), _hyp("h-sqli", "sqli"), _hyp("h-ssrf", "ssrf")],
    ).to_dict()
    monkeypatch.setattr(manager, "_cheap_llm", lambda: object())
    monkeypatch.setattr("app.services.agent.run_snapshot.save_run_snapshot",
                        lambda *_a, **_k: None)


def _report(name, directive, mission):
    return SpecialistReport(
        specialist=name, role=name, mission=mission, summary="nothing found",
        verdict="inconclusive", hypothesis_ids=list(directive.hypothesis_ids),
        assigned_hypothesis_id=directive.hypothesis_ids[0], lease_id=directive.lease_id,
    )


@pytest.mark.asyncio
async def test_dispatch_refills_from_task_graph(manager, monkeypatch):
    _prepare(manager, monkeypatch, pool_on=True)
    seen = {}

    calls = []

    async def fake_fireteam(*, mission, specialists, directives, refill=None, **_kw):
        calls.append(refill)
        names = [getattr(s, "name", s) for s in specialists]
        reports = [_report(n, directives[n], mission) for n in names]
        if refill is None:  # the auto-prompter retry wave never refills
            return FireteamResult(mission=mission, specialists_run=names, reports=reports)
        # A running specialist writes a candidate into the live brain mid-wave.
        live = engagement_brain_from_dict(manager._engagement_brain)
        live.candidates = [{"id": "cand-live", "title": "kept"}]
        manager._engagement_brain = live.to_dict()
        while (nxt := await refill()) is not None:
            profile, directive = nxt
            checkpoint = manager._engagement_brain
            seen[profile.name] = (
                directive.lease_id,
                checkpoint["task_graph"]["nodes"][directive.hypothesis_ids[0]]["lease_id"],
                [c["id"] for c in checkpoint.get("candidates", [])],
            )
            names.append(profile.name)
            reports.append(_report(profile.name, directive, mission))
        return FireteamResult(mission=mission, specialists_run=names, reports=reports)

    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", fake_fireteam)
    result = json.loads(await manager.fireteam_dispatch(
        mission="Test inputs", targets=["https://app.test"], specialists=["xss"],
    ))

    assert calls[0] is not None and all(c is None for c in calls[1:])
    assert set(seen) == {"sqli", "ssrf"}
    for lease_id, checkpointed, candidates in seen.values():
        assert lease_id and lease_id == checkpointed
        assert candidates == ["cand-live"]
    assert set(result["specialists_run"]) == {"sqli", "ssrf", "xss"}
    nodes = manager._engagement_brain["task_graph"]["nodes"]
    assert all(not nodes[h]["lease_id"] for h in ("h-xss", "h-sqli", "h-ssrf"))


@pytest.mark.asyncio
async def test_dispatch_without_pool_passes_no_refill(manager, monkeypatch):
    _prepare(manager, monkeypatch, pool_on=False)
    got = {}

    async def fake_fireteam(*, mission, specialists, directives, refill=None, **_kw):
        got.setdefault("refill", refill)
        names = [getattr(s, "name", s) for s in specialists]
        return FireteamResult(mission=mission, specialists_run=names,
                              reports=[_report(n, directives[n], mission) for n in names])

    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", fake_fireteam)
    result = json.loads(await manager.fireteam_dispatch(
        mission="Test inputs", targets=["https://app.test"], specialists=["xss"],
    ))
    assert got["refill"] is None
    assert set(result["specialists_run"]) == {"xss"}


@pytest.mark.asyncio
async def test_finished_specialist_is_applied_live_and_its_spawn_is_claimable(
    manager, monkeypatch,
):
    _prepare(manager, monkeypatch, pool_on=True)
    events = []

    async def fake_fireteam(*, mission, specialists, directives, refill=None,
                            report_callback=None, **_kw):
        names = [getattr(s, "name", s) for s in specialists]
        reports = [_report(n, directives[n], mission) for n in names]
        if refill is None:
            return FireteamResult(mission=mission, specialists_run=names, reports=reports)
        # xss finishes first and reports a GraphQL endpoint worth a hunt card.
        first = reports[0]
        first.spawn = ["graphql"]
        await report_callback(first)
        node = manager._engagement_brain["task_graph"]["nodes"]["h-xss"]
        events.append(("xss_lease_after_finish", node["lease_id"]))
        while (nxt := await refill()) is not None:
            profile, directive = nxt
            events.append(("refill", profile.name))
            names.append(profile.name)
            reports.append(_report(profile.name, directive, mission))
        return FireteamResult(mission=mission, specialists_run=names, reports=reports)

    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", fake_fireteam)
    apply_calls = []
    from app.services.agent import penetration_task_graph as ptg
    original_apply = ptg.apply_executor_summary

    def counting_apply(graph, brain, summary):
        apply_calls.append(summary.lease_id)
        return original_apply(graph, brain, summary)

    monkeypatch.setattr(ptg, "apply_executor_summary", counting_apply)
    await manager.fireteam_dispatch(
        mission="Test inputs", targets=["https://app.test"], specialists=["xss"],
    )

    # The finished specialist's lease was closed before the wave ended ...
    assert events[0] == ("xss_lease_after_finish", "")
    # ... and the card it spawned was claimed in the same wave.
    assert ("refill", "graphql_api") in events
    # Each lease's summary is applied once, live or after the wave, never twice.
    assert len(apply_calls) == len(set(apply_calls))
