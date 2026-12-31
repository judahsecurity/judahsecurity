"""David's findings in Judah: evidence, confirmation, retests, Validate."""

from datetime import datetime

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401 - registers every table
from app.core.config import settings
from app.db.database import Base
from app.models.organization import Organization
from app.models.vulnerability import Vulnerability, VulnerabilityStatus
from app.schemas.unified_results import UnifiedFinding
from app.services import finding_revalidation_service as revalidation
from app.services import ingestion_service
from app.services.agent.finding_evidence import evidence_state

QUOTE = "error in your SQL syntax"
BAD, GOOD = "https://app.example.com/item?id=1%27", "https://app.example.com/item?id=1"


@pytest.fixture
def db(monkeypatch):
    monkeypatch.setattr(settings, "DELPHI_AUTO_ENRICH_ON_INGEST", False, raising=False)
    monkeypatch.setattr(settings, "ORACLE_AUTO_ENRICH_ON_INGEST", False, raising=False)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    tables = [Base.metadata.tables[t] for t in ("organizations", "assets", "vulnerabilities")]
    Base.metadata.create_all(engine, tables=tables)
    session = sessionmaker(bind=engine)()
    session.add(Organization(id=1, name="Acme"))
    session.commit()
    yield session
    session.close()


def evidence(rid, role, url, status, body, **extra):
    return {
        "id": rid, "role": role, "identity": "anonymous", "captured_at": 1700000000,
        "indicator": QUOTE if role == "proof" else "",
        "request": {"method": "GET", "url": url, "headers": {"X-Test": "1"}, "body": ""},
        "response": {"status": status, "url": url, "headers": {}, "body": body},
        **extra,
    }


def report(confirmed=True, retest=None, **raw):
    title = "SQL injection in id"
    return UnifiedFinding.model_validate({
        "id": "david-run1-n4", "type": "vulnerability", "source": "david",
        "target": "app.example.com", "host": "app.example.com",
        "title": f"[CONFIRMED] {title}" if confirmed else title,
        "description": "everything in one text", "severity": "high",
        "tags": ["david", "sqli", "confirmed" if confirmed else "unverified"],
        "raw_data": {
            "run_id": "run1", "summary": "id reaches SQL", "reproduction": "Send a quote",
            "remediation": "Bind the value",
            "verification": {"status": "verified"} if confirmed
            else {"status": "unverified", "reason": "no control request cited"},
            "poc": {"request_raw": "GET /item?id=1%27 HTTP/1.1", "response_snippet": "500 " + QUOTE},
            "proof": {"verdict": "reproduced", "reason": "sent again"} if confirmed else None,
            "evidence": [evidence("r1", "proof", BAD, 500, f"You have an {QUOTE}"),
                         evidence("r2", "baseline", GOOD, 200, "a lamp")] if confirmed else [],
            "retest": retest,
            **raw,
        },
    })


def ingest(db, finding):
    asset = ingestion_service._find_or_create_asset(db, 1, finding)
    vuln, status, _ = ingestion_service._upsert_vulnerability(db, asset, finding)
    db.commit()
    return vuln, status


def retest(verdict, at, by="user 7"):
    return {"verdict": verdict, "reason": f"it was {verdict}", "at": at, "by": by,
            "checks": [{"role": "proof", "request": "r1", "repeat": "t1r1", "status": 200,
                        "outcome": "absent", "note": "gone"}]}


def test_a_confirmed_finding_keeps_its_evidence(db):
    vuln, status = ingest(db, report())
    assert status == "created"
    assert vuln.description == "id reaches SQL"
    assert vuln.steps_to_reproduce == "Send a quote" and vuln.remediation == "Bind the value"
    assert QUOTE in vuln.proof_of_concept
    assert vuln.detection_confidence == "exploit_confirmed"
    assert vuln.verification_level == "exploit_verified"
    bindings = evidence_state(vuln.metadata_)["bindings"]
    assert [(b["role"], b["indicator"]) for b in bindings] == [("proof", QUOTE), ("baseline", "")]
    assert all(b["replay"] for b in bindings), "the exact request is sealed for a replay"


def test_confirming_later_upgrades_the_same_finding_for_good(db):
    first, _ = ingest(db, report(confirmed=False))
    assert first.verification_level is None and not evidence_state(first.metadata_)["bindings"]
    vuln, status = ingest(db, report())
    assert status == "duplicate" and vuln.id == first.id
    assert vuln.title == "[CONFIRMED] SQL injection in id"
    assert "confirmed" in vuln.tags and "unverified" not in vuln.tags
    # A later, weaker report changes nothing; a new proof replaces the old one.
    vuln, _ = ingest(db, report(confirmed=False, summary="weaker"))
    assert vuln.title.startswith("[CONFIRMED]") and vuln.description == "id reaches SQL"
    ingest(db, report(evidence=[evidence("r9", "proof", BAD, 500, QUOTE)]))
    assert [b["snapshot"]["evidence_id"] for b in evidence_state(vuln.metadata_)["bindings"]] == ["r9"]
    assert db.query(Vulnerability).count() == 1


def test_secrets_in_evidence_are_redacted_but_the_quote_rule_still_holds(db):
    body = "owner alice@corp.example, card 4111 1111 1111 1111"
    item = evidence("r1", "proof", GOOD, 200, body, indicator="alice@corp.example")
    vuln, _ = ingest(db, report(evidence=[item]))
    binding = evidence_state(vuln.metadata_)["bindings"][0]
    stored = binding["snapshot"]["content"]["response"]["body"]
    assert "4111" not in stored and "alice@" not in stored
    assert binding["indicator"] == ""


@pytest.mark.parametrize("raw", [
    {"evidence": "nonsense"}, {"evidence": [1, {"role": "proof"}]}, {"verification": "verified"},
    {"evidence": [evidence("r1", "root", BAD, 500, "x")]}, {"poc": 3}, {"retest": {"verdict": "x"}},
])
def test_odd_reports_do_not_break_ingestion(db, raw):
    vuln, status = ingest(db, report(**raw))
    assert status == "created" and vuln.id


def test_a_retest_is_recorded_once_and_does_not_reopen(db, monkeypatch):
    vuln, _ = ingest(db, report())
    fixed = report(retest=retest("fixed", "2026-01-02T00:00:00Z"))
    _, status = ingest(db, fixed)
    assert status == "updated" and vuln.status == VulnerabilityStatus.OPEN
    ingest(db, fixed)
    assert len(vuln.metadata_["retests"]) == 1
    entry = vuln.metadata_["retests"][0]
    assert entry["verdict"] == "fixed" and entry["requested_by"] == "user 7"
    assert vuln.metadata_["retest_status"] == "fixed"

    monkeypatch.setattr(settings, "AGENT_RETEST_UPDATES_STATUS", True, raising=False)
    ingest(db, report(retest=retest("fixed", "2026-01-03T00:00:00Z")))
    assert vuln.status == VulnerabilityStatus.RESOLVED and vuln.resolved_at
    ingest(db, report(retest=retest("inconclusive", "2026-01-04T00:00:00Z")))
    assert vuln.status == VulnerabilityStatus.RESOLVED
    ingest(db, report(retest=retest("reproduced", "2026-01-05T00:00:00Z")))
    assert vuln.status == VulnerabilityStatus.OPEN and vuln.resolved_at is None
    # A person's decision stands.
    for decided in (VulnerabilityStatus.ACCEPTED, VulnerabilityStatus.FALSE_POSITIVE):
        vuln.status = decided
        for i, verdict in enumerate(("fixed", "reproduced")):
            ingest(db, report(retest=retest(verdict, f"{decided.value}-{i}")))
            assert vuln.status == decided


def test_a_retest_of_an_unknown_finding(db):
    assert ingest(db, report(retest=retest("fixed", "a")))[1] == "skipped"
    assert db.query(Vulnerability).count() == 0
    assert ingest(db, report(retest=retest("reproduced", "b")))[1] == "created"


def payload(vuln):
    return {"id": vuln.id, "asset": "app.example.com", "detected_by": vuln.detected_by,
            "source_kind": "web", "severity": "high", "title": vuln.title,
            "evidence_bindings": evidence_state(vuln.metadata_)["bindings"]}


@pytest.mark.asyncio
@pytest.mark.parametrize("bad,good,verdict,still_open", [
    ((500, QUOTE), (200, "a lamp"), "confirmed", True),
    ((200, "a lamp"), (200, "a lamp"), "confirmed", False),
    ((500, "maintenance"), (500, "maintenance"), "needs_more_evidence", None),
])
async def test_validate_replays_davids_proof(db, monkeypatch, bad, good, verdict, still_open):
    vuln, _ = ingest(db, report())
    seen = []

    def handler(request):
        seen.append((str(request.url), request.headers.get("x-test")))
        status, body = bad if "%27" in str(request.url) else good
        return httpx.Response(status, text=body)

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler)))
    out = await revalidation.revalidate_finding(payload(vuln))
    assert (out["verdict"], out["still_open"]) == (verdict, still_open)
    assert out["method"] == "recorded_proof_replay" and seen[0] == (BAD, "1")


@pytest.mark.asyncio
async def test_validate_needs_more_than_a_reachable_page(db, monkeypatch):
    """Without a proof, an answering URL says nothing about the vulnerability."""
    vuln, _ = ingest(db, report(confirmed=False))
    probes = [{"url": GOOD, "ok": True, "status": 200, "kind": "http"}]
    monkeypatch.setattr(revalidation, "_probe_endpoints", lambda _e: probes)
    monkeypatch.setattr(revalidation, "_verdict_from_probes",
                        lambda *_a, **_k: {"verdict": "confirmed", "reasoning": "It answers."})

    async def no_port(_finding):
        return None

    monkeypatch.setattr(revalidation, "revalidate_port_exposure", no_port)
    out = await revalidation.revalidate_finding(payload(vuln))
    assert out["verdict"] == "needs_more_evidence"
    # With an account's session it is a job for David, not for the button.
    items = [evidence("r1", "proof", BAD, 500, QUOTE, identity="manual-credentials")]
    vuln, _ = ingest(db, report(evidence=items))
    out = await revalidation.revalidate_finding(payload(vuln))
    assert out["verdict"] == "needs_more_evidence" and "manual-credentials" in out["evidence"]


def test_an_upload_that_is_not_text_keeps_its_evidence_but_is_not_resent(db):
    from app.services.agent.finding_retest import plan_controls, plan_replays
    from app.services.agent.replay_vault import unseal

    note = "[redacted: 812 bytes that are not kept here; retest this finding with David]"
    items = [evidence("r1", "proof", GOOD, 201, QUOTE), evidence("r2", "baseline", GOOD, 400, "no")]
    for item in items:
        item["request"].update(method="POST", body=note)
    vuln, _ = ingest(db, report(evidence=items))
    bindings = evidence_state(vuln.metadata_)["bindings"]
    assert [b["snapshot"]["content"]["request"]["body"] for b in bindings] == [note, note]
    plan, = plan_replays(bindings, allow_state_change=True, unseal=unseal)
    assert plan.faithful and "redacted" in plan.skip_reason
    assert plan_controls(bindings, unseal=unseal)[0].skip_reason
    # A page David opened in a browser is reported as a GET with such a note.
    page = "[redacted: a page opened in a browser; retest this finding with David]"
    for item in items:
        item["request"].update(method="GET", body=page)
    vuln, _ = ingest(db, report(evidence=items))
    plan, = plan_replays(evidence_state(vuln.metadata_)["bindings"], allow_state_change=False, unseal=unseal)
    assert "redacted" in plan.skip_reason
    for item in items:
        item["request"].update(method="POST", body=note)
    # A text body that only mentions the word is still sent as it was.
    items[0]["request"]["body"] = "a=[redacted: x"
    vuln, _ = ingest(db, report(evidence=items))
    plan, = plan_replays(evidence_state(vuln.metadata_)["bindings"], allow_state_change=True, unseal=unseal)
    assert not plan.skip_reason


def test_a_proof_that_may_be_a_decoys_is_kept_with_its_doubt(db):
    vuln, _ = ingest(db, report())
    assert vuln.verification_level == "exploit_verified"

    doubted = report(doubt="/.env may be a decoy")
    doubted.title = "SQL injection in id"
    doubted.tags.append("suspected-decoy")
    again, _ = ingest(db, doubted)
    assert again.id == vuln.id
    assert again.title == "SQL injection in id"
    assert again.description.startswith("This may be a decoy") and "/.env" in again.description
    assert "suspected-decoy" in again.tags
    assert (again.detection_confidence, again.verification_level) == ("unknown", None)
    assert evidence_state(again.metadata_)["bindings"], "the evidence is kept"

    clear, _ = ingest(db, report())
    assert clear.id == vuln.id and clear.title.startswith("[CONFIRMED]")
    assert "suspected-decoy" not in clear.tags and "decoy" not in clear.description
    assert clear.verification_level == "exploit_verified"
