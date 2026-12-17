"""High and critical findings need a second, final independent verification."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.services.agent import independent_verify as iv
from app.services.agent.engagement_brain import EngagementBrain


@pytest.fixture
def recheck_on(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_PUBLISH_RECHECK", True, raising=False)
    store = SimpleNamespace(validate=lambda *a, **k: (True, ""))
    monkeypatch.setattr("app.services.agent.evidence_store.evidence_store", lambda _m: store)
    monkeypatch.setattr("app.services.agent.proof_policy.proof_kind_allowed", lambda c, k: (True, ""))
    monkeypatch.setattr("app.services.agent.proof_policy.validate_proof", lambda *a, **k: (True, ""))
    for name in dir(iv):
        if name.startswith("_verify_scoped_") and name.endswith("_candidate"):
            async def _none(*a, **k):
                return None
            monkeypatch.setattr(iv, name, _none)
    monkeypatch.setattr(
        "app.services.agent.fireteam_service.get_specialist",
        lambda name: SimpleNamespace(name=name),
    )


def _install_verifiers(monkeypatch, verdicts):
    """Each fake verifier session records the next verdict in its own run."""
    missions = []

    async def fake_run(profile, mission, targets, llm, manager):
        from app.services.agent.evidence_store import verification_run

        missions.append(mission)
        verdict = verdicts.pop(0)
        run = verification_run.get()
        if verdict:
            iv.apply_verdict(
                manager, candidate_id=run.candidate_id, verdict=verdict,
                evidence="fresh replay read another tenant's order",
                evidence_ids=[f"ev-{len(missions)}"], proof={"kind": "authorization"},
            )
        return SimpleNamespace(summary=f"session {len(missions)}", key_findings=[],
                               tool_calls=[], error=None)

    monkeypatch.setattr("app.services.agent.fireteam_service._run_specialist", fake_run)
    return missions


def _setup(severity="high"):
    brain = EngagementBrain(target="https://app.example.com")
    cand = iv.submit_candidate(
        brain, title="IDOR on orders", severity=severity,
        target="https://app.example.com/api/orders/7", evidence="peer order returned",
    )
    manager = SimpleNamespace(_engagement_brain=brain.to_dict(), _verify_receipts={})
    return cand, manager


def _run(cands, manager):
    return asyncio.run(iv.run_independent_verifiers(cands, llm=None, tools_manager=manager))


def _live(manager, cid):
    return iv._candidate(iv._brain(manager), cid)


def _receipt(manager, cand):
    return manager._verify_receipts[iv.verify_receipt_key(cand.title, cand.target)]


def test_high_candidate_gets_second_fresh_verifier(recheck_on, monkeypatch):
    missions = _install_verifiers(monkeypatch, ["confirmed", "confirmed"])
    cand, manager = _setup()
    out = _run([cand], manager)
    assert len(missions) == 2
    assert "FINAL RE-CHECK" not in missions[0]
    assert "FINAL RE-CHECK" in missions[1]
    assert out[0]["recheck"]["status"] == "confirmed"
    live = _live(manager, cand.id)
    assert live.status == "confirmed"
    assert live.recheck_run_id == live.verifier_run_id
    brain = iv._brain(manager)
    assert iv.publication_invariants(brain, live, _receipt(manager, live))[0]


def test_failed_recheck_blocks_publication(recheck_on, monkeypatch):
    _install_verifiers(monkeypatch, ["confirmed", "inconclusive"])
    cand, manager = _setup()
    out = _run([cand], manager)
    assert out[0]["status"] == "inconclusive"
    live = _live(manager, cand.id)
    assert live.status == "inconclusive"
    assert iv.verify_receipt_key(cand.title, cand.target) not in manager._verify_receipts


def test_silent_recheck_does_not_inherit_first_verdict(recheck_on, monkeypatch):
    _install_verifiers(monkeypatch, ["confirmed", None])
    cand, manager = _setup()
    _run([cand], manager)
    live = _live(manager, cand.id)
    assert live.status == "inconclusive"
    assert "Final re-check" in live.verifier_evidence


def test_medium_candidate_skips_recheck(recheck_on, monkeypatch):
    missions = _install_verifiers(monkeypatch, ["confirmed"])
    cand, manager = _setup(severity="medium")
    _run([cand], manager)
    assert len(missions) == 1
    live = _live(manager, cand.id)
    assert live.status == "confirmed" and not live.recheck_run_id
    assert iv.publication_invariants(iv._brain(manager), live, _receipt(manager, live))[0]


def test_unrechecked_high_candidate_is_blocked_then_rechecked(recheck_on, monkeypatch):
    # Confirmed before the setting existed (or the wave was cut short).
    monkeypatch.setattr(settings, "AGENT_PUBLISH_RECHECK", False, raising=False)
    missions = _install_verifiers(monkeypatch, ["confirmed"])
    cand, manager = _setup()
    _run([cand], manager)
    monkeypatch.setattr(settings, "AGENT_PUBLISH_RECHECK", True, raising=False)
    live = _live(manager, cand.id)
    ok, why = iv.publication_invariants(iv._brain(manager), live, _receipt(manager, live))
    assert not ok and "Awaiting final re-check" in why

    missions.clear()
    _install_verifiers(monkeypatch, ["confirmed"])
    _run([live], manager)
    live = _live(manager, cand.id)
    assert live.recheck_run_id == live.verifier_run_id
    assert iv.publication_invariants(iv._brain(manager), live, _receipt(manager, live))[0]


def test_recheck_off_by_default(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_PUBLISH_RECHECK", False, raising=False)
    cand = iv.FindingCandidate(id="c", title="t", severity="critical", status="confirmed")
    assert not iv.publish_recheck_required(cand)
    assert not iv.awaiting_recheck(cand)
