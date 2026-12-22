"""The Validate button on a David finding: the scanner worker asks David."""

from types import SimpleNamespace

import pytest

pytest.importorskip("sqlalchemy")
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

import app.models  # noqa: E402,F401
from app.db.database import Base  # noqa: E402
from app.models.asset import Asset, AssetType  # noqa: E402
from app.models.finding_validation import FindingValidation, ValidationStatus  # noqa: E402
from app.models.organization import Organization  # noqa: E402
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus  # noqa: E402
from app.services import david_bridge  # noqa: E402

PROOF = {"method": "GET", "url": "https://app.example.com/item?id=1%27",
         "request_raw": "GET /item?id=1%27 HTTP/1.1\nhost: app.example.com\n\n",
         "quotes": ["error in your SQL syntax"], "vuln_type": "sqli"}


@pytest.fixture()
def Session(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    s = factory()
    s.add(Organization(id=1, name="Acme"))
    s.add(Asset(id=10, organization_id=1, name="app.example.com", value="app.example.com",
                asset_type=AssetType.SUBDOMAIN, in_scope=True))
    s.add(Vulnerability(id=100, title="[CONFIRMED] SQL injection in item id", severity=Severity.HIGH,
                        asset_id=10, detected_by="david", status=VulnerabilityStatus.OPEN,
                        evidence="https://app.example.com/item?id=1", metadata_={"david_proof": PROOF}))
    s.add(Vulnerability(id=101, title="Exposed admin", severity=Severity.HIGH, asset_id=10,
                        detected_by="nuclei", status=VulnerabilityStatus.OPEN, metadata_={}))
    s.add(FindingValidation(id=1, vulnerability_id=100, organization_id=1,
                            status=ValidationStatus.QUEUED, requested_by_user_id=5))
    s.add(FindingValidation(id=2, vulnerability_id=101, organization_id=1,
                            status=ValidationStatus.QUEUED, requested_by_user_id=5))
    s.commit()
    s.close()
    monkeypatch.setattr(david_bridge.settings, "DAVID_SERVICE_URL", "http://david:8790")
    monkeypatch.setattr(david_bridge.settings, "DAVID_SERVICE_TOKEN", "svc-token-0123456789-abcdef")
    monkeypatch.setattr(david_bridge.settings, "AGENT_RETEST_UPDATES_STATUS", True, raising=False)
    return factory


def _worker(factory):
    from app.workers.scanner_worker import ScannerWorker

    return SimpleNamespace(get_db_session=factory), ScannerWorker.handle_validate_finding


@pytest.mark.asyncio
async def test_validate_sends_david_findings_to_david_and_records_the_retest(Session, monkeypatch):
    calls = []

    async def fake_retest(**kwargs):
        calls.append(kwargs)
        return {
            "verdict": "confirmed", "confidence": "high", "still_open": False,
            "method": "david_retest", "reasoning": "David retest (retester): fixed — gone",
            "evidence": "r1 GET https://app.example.com/item?id=1%27 -> 200",
            "retest": {"verdict": "fixed", "reason": "gone", "by": "retester",
                       "proofs": [{"method": "GET", "url": PROOF["url"], "status": 200,
                                   "verdict": "fixed", "reason": "none of the quotes"}]},
        }

    async def no_native(*_a, **_k):
        raise AssertionError("the native validator must not run for David findings")

    monkeypatch.setattr(david_bridge, "retest", fake_retest)
    import app.services.finding_revalidation_service as native

    monkeypatch.setattr(native, "revalidate_finding", no_native)
    self, handle = _worker(Session)
    await handle(self, {"validation_id": 1, "vulnerability_id": 100})

    assert len(calls) == 1
    assert calls[0]["proof"] == PROOF, "the stored proof is passed as is"
    assert calls[0]["validation_id"] == 1
    assert "requested by user 5" in calls[0]["authorized_by"]
    db = Session()
    v = db.get(Vulnerability, 100)
    val = db.get(FindingValidation, 1)
    assert val.status == ValidationStatus.COMPLETED
    assert val.verdict.value == "confirmed"
    assert v.metadata_["retest_status"] == "fixed"
    last = v.metadata_["retests"][-1]
    assert (last["by"], last["basis"]) == ("david_retest", "retester")
    assert v.status == VulnerabilityStatus.RESOLVED, "a fixed retest closes the finding"
    assert v.metadata_["david_proof"] == PROOF


@pytest.mark.asyncio
async def test_validate_keeps_other_findings_on_the_usual_validator(Session, monkeypatch):
    async def never(**_k):
        raise AssertionError("David must not retest other tools' findings")

    async def native_verdict(finding):
        return {"verdict": "needs_more_evidence", "confidence": "low", "method": "steps_replay"}

    monkeypatch.setattr(david_bridge, "retest", never)
    import app.services.finding_revalidation_service as native

    monkeypatch.setattr(native, "revalidate_finding", native_verdict)
    self, handle = _worker(Session)
    await handle(self, {"validation_id": 2, "vulnerability_id": 101})
    assert Session().get(FindingValidation, 2).status == ValidationStatus.COMPLETED


@pytest.mark.asyncio
async def test_validate_fails_cleanly_when_david_is_unreachable(Session, monkeypatch):
    async def down(**_k):
        raise david_bridge.DavidError("David is not reachable: connection refused")

    monkeypatch.setattr(david_bridge, "retest", down)
    self, handle = _worker(Session)
    await handle(self, {"validation_id": 1, "vulnerability_id": 100})
    db = Session()
    val = db.get(FindingValidation, 1)
    assert val.status == ValidationStatus.FAILED
    assert "not reachable" in val.error
    assert db.get(Vulnerability, 100).status == VulnerabilityStatus.OPEN
