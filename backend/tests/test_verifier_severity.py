"""The independent verifier, not the hunter, bounds a finding's severity."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.services.agent.engagement_brain import EngagementBrain
from app.services.agent.independent_verify import (
    FindingCandidate,
    apply_verdict,
    finding_publish_allowed,
    publication_severity,
    submit_candidate,
    verified_publication_claim,
    verifier_mission,
)


@pytest.fixture
def verifier_severity(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_VERIFIER_SEVERITY", True, raising=False)


@pytest.fixture
def accept_proof(monkeypatch):
    store = SimpleNamespace(validate=lambda *a, **k: (True, ""))
    monkeypatch.setattr("app.services.agent.evidence_store.evidence_store", lambda _m: store)
    monkeypatch.setattr("app.services.agent.proof_policy.proof_kind_allowed", lambda c, k: (True, ""))
    monkeypatch.setattr("app.services.agent.proof_policy.validate_proof", lambda *a, **k: (True, ""))


def _confirm(severity="", rationale="", hunter="critical"):
    from app.services.agent.evidence_store import VerificationRun, verification_run

    brain = EngagementBrain(target="https://app.example.com")
    cand = submit_candidate(
        brain, title="Order export readable", severity=hunter,
        target="https://app.example.com/api/export", evidence="GET returned rows",
    )
    manager = SimpleNamespace(_engagement_brain=brain.to_dict(), _verify_receipts={})
    token = verification_run.set(VerificationRun("run-1", cand.id, cand.revision, cand.nonce))
    try:
        result = apply_verdict(
            manager, candidate_id=cand.id, verdict="confirmed",
            evidence="My replay read another tenant's order ids",
            evidence_ids=["ev-1"], proof={"kind": "response_match"},
            severity=severity, severity_rationale=rationale,
        )
    finally:
        verification_run.reset(token)
    return result, manager


def _candidate(**kw):
    base = dict(id="c1", title="T", target="https://x", severity="high")
    base.update(kw)
    return FindingCandidate(**base)


def test_publication_severity_takes_the_lower_claim():
    assert publication_severity(_candidate(verified_severity="medium")) == "medium"
    assert publication_severity(_candidate(verified_severity="critical")) == "high"
    assert publication_severity(_candidate()) == "high"
    assert publication_severity(_candidate(verified_severity="bogus")) == "high"


def test_mission_hides_hunter_severity_when_enabled(verifier_severity):
    mission = verifier_mission(_candidate(severity="critical", nonce="n1"))
    assert "Severity: critical" not in mission
    assert "Severity: not shown" in mission
    assert "cannot exceed the impact" in mission


def test_mission_shows_hunter_severity_by_default(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_VERIFIER_SEVERITY", False, raising=False)
    assert "Severity: critical" in verifier_mission(_candidate(severity="critical", nonce="n1"))


def test_confirmed_verdict_records_verifier_severity(accept_proof):
    result, manager = _confirm("medium", "Reads order ids only; needs a session")
    assert result.status == "confirmed"
    assert result.verified_severity == "medium"
    assert result.severity_rationale.startswith("Reads order ids")
    assert publication_severity(result) == "medium"
    stored = manager._engagement_brain["candidates"][0]
    assert stored["verified_severity"] == "medium"


def test_verifier_cannot_raise_above_hunter(accept_proof):
    result, _ = _confirm("critical", "RCE", hunter="low")
    assert result.verified_severity == "critical"
    assert publication_severity(result) == "low"


def test_resubmission_clears_verifier_severity(accept_proof):
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    result, manager = _confirm("medium", "limited")
    brain = engagement_brain_from_dict(manager._engagement_brain)
    again = submit_candidate(
        brain, title=result.title, target=result.target, severity="critical",
        evidence="new claim",
    )
    assert again.revision == result.revision + 1
    assert again.status == "pending"
    assert again.verified_severity == ""


def test_publication_rejects_hunter_severity_above_verifier(verifier_severity):
    cand = _candidate(verified_severity="medium")
    ok, why, _ = verified_publication_claim(cand, title="T", target="https://x", severity="high")
    assert not ok
    assert "severity='medium'" in why and "hunter claimed 'high'" in why
    assert verified_publication_claim(cand, title="T", target="https://x", severity="medium")[0]
    assert verified_publication_claim(cand, title="T", target="https://x", severity="low")[0]


def test_publication_exact_match_when_disabled(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_VERIFIER_SEVERITY", False, raising=False)
    cand = _candidate()
    assert not verified_publication_claim(cand, title="T", target="https://x", severity="low")[0]
    assert verified_publication_claim(cand, title="T", target="https://x", severity="high")[0]


def test_record_verdict_tool_requires_severity_for_confirmed(verifier_severity):
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager.__new__(ASMToolsManager)
    out = json.loads(asyncio.run(manager.record_verify_verdict(
        candidate_id="c1", verdict="confirmed", evidence="x",
    )))
    assert "requires severity" in out["error"]


def _manager():
    return SimpleNamespace(
        _require_independent_verify=True, _verify_receipts={},
        _finding_receipts={}, _engagement_brain={},
    )


def test_low_findings_skip_gate_by_default(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_VERIFY_LOW_FINDINGS", False, raising=False)
    ok, why = finding_publish_allowed(_manager(), title="Verbose error", target="https://x", severity="low")
    assert ok and why == "info_ok"


def test_low_findings_need_receipt_when_enabled(monkeypatch):
    monkeypatch.setattr(settings, "AGENT_VERIFY_LOW_FINDINGS", True, raising=False)
    ok, why = finding_publish_allowed(_manager(), title="Verbose error", target="https://x", severity="low")
    assert not ok and "INDEPENDENT VERIFY GATE" in why
    # Info stays ungated; version-only CVE leads pass skip=True.
    assert finding_publish_allowed(_manager(), title="Banner", target="https://x", severity="info")[0]
    assert finding_publish_allowed(
        _manager(), title="CVE lead", target="https://x", severity="low", skip=True)[0]
