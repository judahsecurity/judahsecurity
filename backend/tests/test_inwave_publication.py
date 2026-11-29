"""In-wave verification and publication (AGENT_PUBLISH_ON_SUBMIT)."""
import asyncio
import json

import pytest

from app.core.config import settings
from app.services.agent.engagement_brain import (
    EngagementBrain,
    Hypothesis,
    engagement_brain_from_dict,
)
from app.services.agent.fireteam_service import FireteamResult, SpecialistReport
from app.services.agent.independent_verify import FindingCandidate
from app.services.agent.tester_loop import (
    _confirmed_candidate_publication_step,
    confirmed_candidate_publication_args,
)
from app.services.agent.tools import (
    ASMToolsManager,
    current_organization_id,
    current_session_id,
)


@pytest.fixture
def manager(monkeypatch):
    org = current_organization_id.set(98765)
    session = current_session_id.set("inwave-publication-test")
    instance = ASMToolsManager()
    instance._assessment_scope.update({"app.test"})
    monkeypatch.setattr(settings, "AGENT_PUBLISH_ON_SUBMIT", True)
    monkeypatch.setattr(instance, "_cheap_llm", lambda: object())
    monkeypatch.setattr("app.services.agent.run_snapshot.save_run_snapshot",
                        lambda *_args, **_kwargs: None)
    yield instance
    current_session_id.reset(session)
    current_organization_id.reset(org)


HYPOTHESIS = Hypothesis(
    id="observed-xss", title="Observed input reflection", assumption="Input reflects",
    test="Use a bounded canary", pass_criteria="Browser execution",
    kill_criteria="No execution", specialist="xss",
)


def _seed_brain(manager):
    manager._engagement_brain = EngagementBrain(
        target="https://app.test", hypotheses=[HYPOTHESIS],
    ).to_dict()


def _confirm(manager, candidate_id):
    live = engagement_brain_from_dict(manager._engagement_brain)
    for raw in live.candidates:
        if raw["id"] == candidate_id:
            raw["status"] = "confirmed"
            raw["verified_at"] = "2026-11-29T00:00:00Z"
    for hypothesis in live.hypotheses:
        hypothesis.status = "proven"
    manager._engagement_brain = live.to_dict()


def _install_publication(manager, monkeypatch):
    """Record create_finding calls; link the finding like the real tool does."""
    published = []

    def fake_args(candidate, _receipts, scope_hosts):
        if candidate.get("status") != "confirmed" or candidate.get("finding_id"):
            return None
        assert "app.test" in set(scope_hosts)
        return {"title": candidate["title"], "target": candidate["target"],
                "description": "", "severity": "high", "evidence": ""}

    async def fake_create_finding(**args):
        published.append(args)
        live = engagement_brain_from_dict(manager._engagement_brain)
        for raw in live.candidates:
            if raw["title"] == args["title"]:
                raw["finding_id"] = f"finding-{len(published)}"
        manager._engagement_brain = live.to_dict()
        return "created"

    monkeypatch.setattr(
        "app.services.agent.tester_loop.confirmed_candidate_publication_args", fake_args,
    )
    monkeypatch.setattr(manager, "create_finding", fake_create_finding)
    return published


def _report(mission, lease_id):
    return SpecialistReport(
        specialist="xss", role="XSS", mission=mission,
        summary="Candidate submitted", verdict="proven",
        hypothesis_ids=[HYPOTHESIS.id], assigned_hypothesis_id=HYPOTHESIS.id,
        lease_id=lease_id,
    )


@pytest.mark.asyncio
async def test_hunter_callback_returns_before_verifier_and_wave_publishes(manager, monkeypatch):
    _seed_brain(manager)
    published = _install_publication(manager, monkeypatch)
    verifier_calls = []

    async def no_replay(*_args, **_kwargs):
        return None

    async def fake_verify(candidates, **kwargs):
        verifier_calls.append([candidate.id for candidate in candidates])
        _confirm(manager, candidates[0].id)
        return [{"candidate_id": candidates[0].id, "status": "confirmed"}]

    async def fake_fireteam(*, mission, directives, report_callback, **_kwargs):
        live = engagement_brain_from_dict(manager._engagement_brain)
        live.candidates = [FindingCandidate(
            id="cand-xss", title="XSS candidate", target="https://app.test/q",
            hypothesis_id=HYPOTHESIS.id,
        ).to_dict()]
        manager._engagement_brain = live.to_dict()
        stale_hunter_state = live.to_dict()
        report = _report(mission, directives["xss"].lease_id)
        await report_callback(report)
        # The callback only queues verification; the hunter is not held.
        assert verifier_calls == []
        manager._engagement_brain = stale_hunter_state
        return FireteamResult(mission=mission, specialists_run=["xss"], reports=[report])

    monkeypatch.setattr("app.services.agent.independent_verify.run_scoped_replays", no_replay)
    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", fake_fireteam)
    monkeypatch.setattr("app.services.agent.independent_verify.run_independent_verifiers", fake_verify)
    result = json.loads(await manager.fireteam_dispatch(
        mission="Test observed XSS input", targets=["https://app.test"], specialists=["xss"],
    ))

    assert verifier_calls == [["cand-xss"]]
    assert result["verify_wave"] == [{"candidate_id": "cand-xss", "status": "confirmed"}]
    assert [row["title"] for row in published] == ["XSS candidate"]
    candidate = manager._engagement_brain["candidates"][0]
    assert candidate["status"] == "confirmed"
    # The stale sibling write and the verdict snapshot both keep the link.
    assert candidate["finding_id"] == "finding-1"
    assert manager._engagement_brain["task_graph"]["nodes"][HYPOTHESIS.id]["status"] == "proven"
    assert getattr(manager, "_inwave_verify", None) is None


@pytest.mark.asyncio
async def test_submitted_candidate_is_replayed_and_published_during_the_wave(manager, monkeypatch):
    _seed_brain(manager)
    published = _install_publication(manager, monkeypatch)
    verifier_calls = []
    replayed = []

    async def fake_replay(_manager, cand):
        replayed.append((cand.id, cand.revision))
        _confirm(manager, cand.id)
        return {"candidate_id": cand.id, "status": "confirmed"}

    async def fake_verify(candidates, **_kwargs):
        verifier_calls.append([candidate.id for candidate in candidates])
        return []

    async def fake_fireteam(*, mission, directives, report_callback, **_kwargs):
        submitted = json.loads(await manager.submit_finding_candidate(
            title="Reflected XSS", target="https://app.test/search",
            evidence="canary executed", severity="high", vulnerability_class="xss",
        ))["candidate"]
        for _ in range(20):
            if published:
                break
            await asyncio.sleep(0)
        # Published while the hunter is still running, before the wave ends.
        assert [row["title"] for row in published] == ["Reflected XSS"]
        assert replayed == [(submitted["id"], submitted["revision"])]
        report = _report(mission, directives["xss"].lease_id)
        await report_callback(report)
        return FireteamResult(mission=mission, specialists_run=["xss"], reports=[report])

    monkeypatch.setattr("app.services.agent.independent_verify.run_scoped_replays", fake_replay)
    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", fake_fireteam)
    monkeypatch.setattr("app.services.agent.independent_verify.run_independent_verifiers", fake_verify)
    await manager.fireteam_dispatch(
        mission="Test observed XSS input", targets=["https://app.test"], specialists=["xss"],
    )

    assert len(published) == 1
    # Already confirmed by the replay: no verifier agent is started for it.
    assert verifier_calls == []
    assert manager._engagement_brain["candidates"][0]["finding_id"] == "finding-1"


@pytest.mark.asyncio
async def test_unmatched_replay_is_not_repeated_by_the_verifier(manager, monkeypatch):
    _seed_brain(manager)
    _install_publication(manager, monkeypatch)
    skip_ids = []

    async def no_replay(_manager, _cand):
        return None

    async def fake_verify(candidates, **kwargs):
        skip_ids.append(set(kwargs.get("skip_replay_ids") or ()))
        return []

    async def fake_fireteam(*, mission, directives, report_callback, **_kwargs):
        submitted = json.loads(await manager.submit_finding_candidate(
            title="Possible IDOR", target="https://app.test/api/orders/2",
            evidence="other user's order returned", severity="high",
            vulnerability_class="authorization",
        ))["candidate"]
        report = _report(mission, directives["xss"].lease_id)
        await report_callback(report)
        fake_fireteam.key = (submitted["id"], submitted["revision"])
        return FireteamResult(mission=mission, specialists_run=["xss"], reports=[report])

    monkeypatch.setattr("app.services.agent.independent_verify.run_scoped_replays", no_replay)
    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", fake_fireteam)
    monkeypatch.setattr("app.services.agent.independent_verify.run_independent_verifiers", fake_verify)
    await manager.fireteam_dispatch(
        mission="Test", targets=["https://app.test"], specialists=["xss"],
    )

    assert skip_ids and fake_fireteam.key in skip_ids[0]


@pytest.mark.asyncio
async def test_submit_outside_a_wave_schedules_nothing(manager, monkeypatch):
    _seed_brain(manager)
    calls = []

    async def fake_replay(_manager, cand):
        calls.append(cand.id)
        return None

    monkeypatch.setattr("app.services.agent.independent_verify.run_scoped_replays", fake_replay)
    await manager.submit_finding_candidate(
        title="Reflected XSS", target="https://app.test/search",
        evidence="canary executed", severity="high", vulnerability_class="xss",
    )
    await asyncio.sleep(0)
    assert calls == []


@pytest.mark.asyncio
async def test_wave_exception_closes_inwave_state(manager, monkeypatch):
    _seed_brain(manager)

    async def failing_fireteam(**_kwargs):
        raise RuntimeError("wave crashed")

    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", failing_fireteam)
    with pytest.raises(RuntimeError):
        await manager.fireteam_dispatch(
            mission="Test", targets=["https://app.test"], specialists=["xss"],
        )
    assert getattr(manager, "_inwave_verify", None) is None
    assert getattr(manager, "_early_verdict_observer", None) is None


def _confirmed_candidate(**overrides):
    candidate = {
        "id": "cand-1", "title": "SQL injection", "target": "https://app.test/item",
        "status": "confirmed", "severity": "high", "description": "d",
        "revision": 2, "verifier_run_id": "run-1", "nonce": "n1",
        "evidence_ids": ["e1", "e2"], "verified_at": "2026-11-29T00:00:00Z",
        "evidence": "hunter", "verifier_evidence": "verifier",
    }
    candidate.update(overrides)
    return candidate


def _receipts(candidate):
    from app.services.agent.independent_verify import verify_receipt_key

    return {verify_receipt_key(candidate["title"], candidate["target"]): {
        "verdict": "confirmed", "candidate_id": candidate["id"],
        "title": candidate["title"], "target": candidate["target"],
        "revision": candidate["revision"], "run_id": candidate["verifier_run_id"],
        "nonce_observed": True, "nonce": candidate["nonce"], "evidence_ids": ["e1"],
    }}


def test_publication_args_copy_verified_fields():
    candidate = _confirmed_candidate()
    args = confirmed_candidate_publication_args(candidate, _receipts(candidate), {"app.test"})
    assert args == {
        "title": "SQL injection", "description": "d", "severity": "high",
        "target": "https://app.test/item", "evidence": "hunter\n\nverifier",
    }


@pytest.mark.parametrize("change", [
    {"finding_id": "already"},
    {"status": "pending"},
    {"severity": "low"},
    {"target": "https://other.test/item"},
])
def test_publication_args_refuse_ineligible_candidates(change):
    candidate = _confirmed_candidate()
    receipts = _receipts(candidate)
    candidate.update(change)
    assert confirmed_candidate_publication_args(candidate, receipts, {"app.test"}) is None


def test_publication_args_require_matching_receipt():
    candidate = _confirmed_candidate()
    receipts = _receipts(candidate)
    candidate["revision"] = 3
    assert confirmed_candidate_publication_args(candidate, receipts, {"app.test"}) is None


def test_main_loop_skips_candidate_published_in_wave():
    candidate = _confirmed_candidate()
    state = {"engagement_brain": {
        "candidates": [candidate], "verification_receipts": _receipts(candidate),
    }}
    step = _confirmed_candidate_publication_step(state, [], "https://app.test")
    assert step["tool_name"] == "create_finding"
    candidate["finding_id"] = "published-in-wave"
    assert _confirmed_candidate_publication_step(state, [], "https://app.test") is None


@pytest.mark.asyncio
async def test_stale_sibling_write_cannot_unlink_an_inwave_finding(manager, monkeypatch):
    _seed_brain(manager)
    published = _install_publication(manager, monkeypatch)
    verifier_calls = []

    async def fake_replay(_manager, cand):
        _confirm(manager, cand.id)
        return {"candidate_id": cand.id, "status": "confirmed"}

    async def fake_verify(candidates, **_kwargs):
        verifier_calls.append([candidate.id for candidate in candidates])
        return []

    async def fake_fireteam(*, mission, directives, report_callback, **_kwargs):
        await manager.submit_finding_candidate(
            title="Reflected XSS", target="https://app.test/search",
            evidence="canary executed", severity="high", vulnerability_class="xss",
        )
        # A sibling read the brain before the replay ran ...
        stale = dict(manager._engagement_brain)
        for _ in range(20):
            if published:
                break
            await asyncio.sleep(0)
        assert published
        # ... and writes it back after the finding was published.
        manager._engagement_brain = stale
        report = _report(mission, directives["xss"].lease_id)
        await report_callback(report)
        return FireteamResult(mission=mission, specialists_run=["xss"], reports=[report])

    monkeypatch.setattr("app.services.agent.independent_verify.run_scoped_replays", fake_replay)
    monkeypatch.setattr("app.services.agent.fireteam_service.run_fireteam", fake_fireteam)
    monkeypatch.setattr("app.services.agent.independent_verify.run_independent_verifiers", fake_verify)
    await manager.fireteam_dispatch(
        mission="Test", targets=["https://app.test"], specialists=["xss"],
    )

    candidate = manager._engagement_brain["candidates"][0]
    assert candidate["finding_id"] == "finding-1"
    assert len(published) == 1
    # The replay decided it; the stale "pending" copy starts no verifier agent.
    assert verifier_calls == []
