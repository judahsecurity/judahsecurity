"""P3 evidence on findings: indicator check, analyst binding edits, POE level,
stale evidence, bundles (single, batch) and the analyst routes."""

import base64
import gzip
import io
import json
import time
import zipfile
import zlib
from types import SimpleNamespace

import pytest

from app.services.agent.finding_evidence import (
    bind_evidence,
    build_bundle,
    check_indicator,
    decoded_response_body,
    edit_binding,
    evidence_digest,
    evidence_state,
    normalize_refs,
    reorder_bindings,
    snapshot_from_record,
    summary,
    unbind_evidence,
    verify_bindings,
    verify_bundle,
)
from app.services.finding_proof import (
    coverage_summary,
    derive_poe,
    mark_content_edited,
    proof_fields,
    refresh_poe,
    stale_reasons,
)


def _record(rid, *, url="https://app.test/orders/7", status=200, body="order 7 of bob",
            headers=None, created_at=1700000000.0):
    return {
        "id": rid, "kind": "http_exchange", "target": url, "identity": "anonymous",
        "created_at": created_at, "sha256": "f" * 64, "truncated": False,
        "payload": {
            "request": {"method": "GET", "url": url, "headers": {"Accept": "*/*"}, "body": ""},
            "response": {"status": status, "url": url,
                         "headers": headers or {"Content-Type": "text/plain"},
                         "body": body, "length": len(body)},
        },
    }


A, B, C = "a" * 32, "b" * 32, "c" * 32
RECORDS = {
    A: _record(A, body="<p>owner:   bob@victim.test</p>"),
    B: _record(B, url="https://app.test/orders/1", body="order 1 of alice"),
    C: _record(C, url="https://app.test/mine", body="your orders"),
}


def _bind(meta, refs, **kwargs):
    parsed, errors = normalize_refs(refs)
    assert not errors
    return bind_evidence(meta, RECORDS, parsed, **kwargs)


# --- indicator check ------------------------------------------------------

def test_indicator_found_with_whitespace_normalized():
    snap = snapshot_from_record(RECORDS[A])
    assert check_indicator(snap, "owner: bob@victim.test")["found"] is True
    assert check_indicator(snap, "carol@victim.test")["found"] is False
    assert check_indicator(snap, "")["found"] is None
    short = check_indicator(snap, "bob")
    assert short["found"] is False and "shorter" in short["reason"]


@pytest.mark.parametrize("encode,header", [
    (lambda raw: gzip.compress(raw).decode("latin-1"), "gzip"),
    (lambda raw: base64.b64encode(gzip.compress(raw)).decode(), "gzip"),
    (lambda raw: zlib.compress(raw).decode("latin-1"), "deflate"),
    (lambda raw: zlib.compress(raw)[2:-4].decode("latin-1"), "deflate"),  # bare deflate stream
    (lambda raw: raw.decode(), "gzip"),  # client already decoded, header kept
])
def test_indicator_check_decodes_compressed_bodies(encode, header):
    body = encode(b"<html>secret canary 9f2c in other tenant</html>")
    record = _record("d" * 32, body=body, headers={"Content-Encoding": header})
    snap = snapshot_from_record(record)
    text, _note = decoded_response_body(snap)
    assert "canary 9f2c" in text
    assert check_indicator(snap, "secret canary 9f2c")["found"] is True


def test_indicator_on_truncated_body_says_so():
    record = _record("e" * 32, body="x" * 10)
    record["truncated"] = True
    result = check_indicator(snapshot_from_record(record), "missing text")
    assert result["found"] is False and "truncated" in result["reason"]


def test_bind_records_indicator_found_and_strict_mode_refuses_absent_proof():
    meta, added, errors = _bind({}, [{"evidence_id": A, "role": "proof", "indicator": "not there"}])
    assert added == 1 and not errors
    binding = evidence_state(meta)["bindings"][0]
    assert binding["indicator_found"] is False
    assert summary(meta)["bindings"][0]["indicator_found"] is False

    kept = {"keep": 1}
    meta, added, errors = _bind(kept, [{"evidence_id": B, "role": "supporting"},
                                       {"evidence_id": A, "role": "proof", "indicator": "not there"}],
                                strict_indicator=True)
    assert added == 0 and errors and "force" in errors[0] and meta == kept  # all-or-nothing

    meta, added, errors = _bind({}, [{"evidence_id": A, "role": "proof", "indicator": "not there"}],
                                strict_indicator=True, force_reason="body was truncated by the proxy",
                                bound_by="analyst:x", audit=True)
    assert added == 1 and not errors
    binding = evidence_state(meta)["bindings"][0]
    assert binding["indicator_override"]["reason"].startswith("body was truncated")
    history = evidence_state(meta)["history"]
    assert history[-1]["action"] == "bind" and history[-1]["forced"] is True
    # A supporting binding with an absent indicator is not refused.
    _, added, errors = _bind({}, [{"evidence_id": B, "role": "supporting", "indicator": "zzzz"}],
                             strict_indicator=True)
    assert added == 1 and not errors


# --- unbind / edit / reorder ---------------------------------------------

def _three():
    meta, _, _ = _bind({}, [{"evidence_id": A, "role": "proof", "indicator": "bob@victim.test"},
                            {"evidence_id": B, "role": "supporting"},
                            {"evidence_id": C, "role": "baseline"}])
    return meta, [b["snapshot"]["sha256"] for b in evidence_state(meta)["bindings"]]


def test_unbind_keeps_audit_trail_and_records_references():
    meta, (sha_a, sha_b, _) = _three()
    meta["retests"] = [{"verdict": "reproduced", "at": 1.0, "evidence_ids": [A], "basis": "replay"}]
    unchanged, errors = unbind_evidence(meta, sha_a, by="analyst:x", reason="no")
    assert errors and unchanged == meta
    _, errors = unbind_evidence(meta, "0" * 64, by="analyst:x", reason="not bound here")
    assert errors
    after, errors = unbind_evidence(meta, sha_a, by="analyst:x", reason="wrong endpoint captured")
    assert not errors
    state = evidence_state(after)
    assert [b["snapshot"]["sha256"] for b in state["bindings"]] == [sha_b, state["bindings"][1]["snapshot"]["sha256"]]
    assert state["removed"][0]["snapshot"]["sha256"] == sha_a and "replay" not in state["removed"][0]
    entry = state["history"][-1]
    assert entry["action"] == "unbind" and entry["reason"] == "wrong endpoint captured"
    assert entry["referenced_by"] and "retest reproduced" in entry["referenced_by"][0]
    assert state["version"] == evidence_state(meta)["version"] + 1
    assert not verify_bindings(after)
    # The retest history itself is untouched.
    assert after["retests"] == meta["retests"]


def test_edit_binding_is_outside_the_hash_and_checks_indicator():
    meta, (sha_a, sha_b, _) = _three()
    edited, errors = edit_binding(meta, sha_b, by="analyst:x", note="alice's order, same session")
    assert not errors and evidence_state(edited)["bindings"][1]["note"].startswith("alice")
    assert not verify_bindings(edited)
    # Making a proof whose indicator is not in the body needs a reason.
    _, errors = edit_binding(meta, sha_b, by="analyst:x", role="proof", indicator="bob@victim.test")
    assert errors and "force" in errors[0]
    forced, errors = edit_binding(meta, sha_b, by="analyst:x", role="proof", indicator="bob@victim.test",
                                  force_reason="the leak is in a header, see note")
    assert not errors
    binding = evidence_state(forced)["bindings"][1]
    assert binding["role"] == "proof" and binding["indicator_found"] is False and binding["indicator_override"]
    assert evidence_state(forced)["history"][-1]["changes"]["role"] == {"from": "supporting", "to": "proof"}
    _, errors = edit_binding(meta, sha_a, by="analyst:x", role="guess")
    assert errors
    same, errors = edit_binding(meta, sha_a, by="analyst:x", note="")
    assert not errors and evidence_state(same)["version"] == evidence_state(meta)["version"]


def test_reorder_requires_a_permutation():
    meta, (sha_a, sha_b, sha_c) = _three()
    _, errors = reorder_bindings(meta, [sha_a, sha_b], by="x")
    assert errors
    _, errors = reorder_bindings(meta, [sha_a, sha_a, sha_b], by="x")
    assert errors
    after, errors = reorder_bindings(meta, [sha_c, sha_a, sha_b], by="x")
    assert not errors
    assert [b["snapshot"]["sha256"] for b in evidence_state(after)["bindings"]] == [sha_c, sha_a, sha_b]
    assert evidence_digest(after) != evidence_digest(meta)  # the digest names the order too


def test_bind_after_unbind_keeps_history():
    meta, (sha_a, _, _) = _three()
    after, _ = unbind_evidence(meta, sha_a, by="x", reason="re-bind later")
    again, added, errors = _bind(after, [A], audit=True)
    assert added == 1 and not errors
    actions = [h["action"] for h in evidence_state(again)["history"]]
    assert actions == ["unbind", "bind"]


# --- proof-of-exploit level ----------------------------------------------

def _finding(**fields):
    base = {"evidence": None, "proof_of_concept": None, "steps_to_reproduce": None,
            "template_id": None, "verification_level": None}
    base.update(fields)
    return base


def test_poe_levels_are_derived_deterministically():
    assert derive_poe(_finding(), {})["level"] == 0
    assert derive_poe(_finding(proof_of_concept="curl ..."), {})["level"] == 1
    assert derive_poe(_finding(template_id="exposed-panel"), {})["level"] == 1

    meta, _, _ = _bind({}, [{"evidence_id": B, "role": "supporting"}])
    assert derive_poe(_finding(), meta)["level"] == 2
    baseline_only, _, _ = _bind({}, [{"evidence_id": C, "role": "baseline"}])
    assert derive_poe(_finding(), baseline_only)["level"] == 1

    absent, _, _ = _bind({}, [{"evidence_id": A, "role": "proof", "indicator": "not in body"}])
    assert derive_poe(_finding(), absent)["level"] == 2
    found, _, _ = _bind({}, [{"evidence_id": A, "role": "proof", "indicator": "bob@victim.test"}])
    assert derive_poe(_finding(), found)["level"] == 3

    replayed = dict(found, retests=[{"verdict": "reproduced", "basis": "replay", "at": 2.0}])
    assert derive_poe(_finding(), replayed)["level"] == 4
    agent_claim = dict(found, retests=[{"verdict": "reproduced", "basis": "agent", "at": 2.0}])
    assert derive_poe(_finding(), agent_claim)["level"] == 3
    validate = dict(found, retests=[{"verdict": "reproduced", "by": "validate_replay", "at": 2.0}])
    assert derive_poe(_finding(), validate)["level"] == 4

    verified, _, _ = _bind({}, [{"evidence_id": B, "role": "verification"}])
    assert derive_poe(_finding(verification_level="exploit_verified"), verified)["level"] == 4
    assert derive_poe(_finding(verification_level="exploit_verified", evidence="x"), {})["level"] == 1


def test_poe_legacy_binding_without_stored_check_is_computed_on_read():
    found, _, _ = _bind({}, [{"evidence_id": A, "role": "proof", "indicator": "bob@victim.test"}])
    for binding in found["evidence"]["bindings"]:
        binding.pop("indicator_found"), binding.pop("indicator_reason")
    assert derive_poe(_finding(), found)["level"] == 3


def test_tampered_evidence_drops_poe_to_claim():
    found, _, _ = _bind({}, [{"evidence_id": A, "role": "proof", "indicator": "bob@victim.test"}])
    found["evidence"]["bindings"][0]["snapshot"]["content"]["response"]["body"] = "edited"
    poe = derive_poe(_finding(), found)
    assert poe["level"] == 1 and "hash" in poe["basis"]
    # List views trust stored checks (no re-hash), so the stored indicator result stands.
    assert derive_poe(_finding(), found, verify_hashes=False)["level"] == 3


def test_refresh_poe_stores_only_on_change():
    found, _, _ = _bind({}, [{"evidence_id": A, "role": "proof", "indicator": "bob@victim.test"}])
    meta = refresh_poe(found, _finding())
    assert meta["poe"]["level"] == 3
    stamp = meta["poe"]["computed_at"]
    time.sleep(0.01)
    assert refresh_poe(meta, _finding())["poe"]["computed_at"] == stamp


def test_stale_reasons_and_export_fields():
    meta, _, _ = _bind({}, [{"evidence_id": A, "role": "proof", "indicator": "bob@victim.test"}])
    assert stale_reasons(_finding(), meta) == []
    for binding in meta["evidence"]["bindings"]:
        binding["bound_at"] = time.time() - 3600  # captured_at is already old
    edited = mark_content_edited(meta, ["description"])
    assert "edited" in stale_reasons(_finding(), edited)[0]
    retested = dict(meta, retests=[{"verdict": "fixed", "at": time.time()}])
    assert "fixed" in stale_reasons(_finding(), retested)[0]
    meta["confidence_rationale"] = "canary echoed only for the victim's id"
    meta["counterevidence"] = ["random ids return 404", "no caching header"]
    fields = proof_fields(_finding(verification_level="exploit_verified", report_state="paid"), meta)
    assert fields["poe_level"] == 3 and fields["report_state"] == "paid"
    assert fields["evidence_digest"] == evidence_digest(meta) and len(fields["evidence_digest"]) == 64
    assert fields["counterevidence"].startswith("- random ids")
    assert proof_fields(_finding(report_state="bogus"), {})["report_state"] == "none"
    coverage = coverage_summary([{**fields, "id": 1, "title": "t", "severity": "high"},
                                 {"id": 2, "title": "u", "severity": "medium", "poe_level": 1,
                                  "evidence_stale": ["x"]}])
    assert [g["id"] for g in coverage["gaps"]] == [2] and coverage["stale"][0]["id"] == 2


# --- bundles --------------------------------------------------------------

def test_bundle_is_deterministic_and_carries_the_digest():
    meta, _ = _three()[0], None
    first = build_bundle({"id": 9, "title": "t"}, meta)
    time.sleep(1.1)
    assert build_bundle({"id": 9, "title": "t"}, meta) == first
    manifest = json.loads(zipfile.ZipFile(io.BytesIO(first)).read("manifest.json"))
    assert manifest["evidence_digest"] == evidence_digest(meta)
    assert verify_bundle(first)["ok"]


def test_batch_bundle_nests_verifiable_bundles_and_skips_tampered():
    from app.services.finding_evidence_view import batch_bundle

    good, _ = _three()
    bad, _, _ = _bind({}, [A])
    bad["evidence"]["bindings"][0]["snapshot"]["content"]["response"]["body"] = "edited"
    rows = [
        (SimpleNamespace(id=1, title="a", severity="high", status="open", verification_level=None,
                         description="", impact=None, metadata_=good, report_state=None), "app.test"),
        (SimpleNamespace(id=2, title="b", severity="high", status="open", verification_level=None,
                         description="", impact=None, metadata_=bad, report_state=None), "app.test"),
    ]
    data, manifest = batch_bundle(rows, max_bytes=10 * 1024 * 1024)
    archive = zipfile.ZipFile(io.BytesIO(data))
    top = json.loads(archive.read("manifest.json"))
    assert top == manifest and [f["finding_id"] for f in top["findings"]] == [1]
    assert top["skipped"][0]["finding_id"] == 2
    inner = archive.read(top["findings"][0]["file"])
    assert verify_bundle(inner, top["findings"][0]["sha256"])["ok"]
    _, capped = batch_bundle(rows[:1], max_bytes=10)
    assert capped["findings"] == [] and capped["skipped"][0]["reason"] == "batch size limit reached"


# --- routes ----------------------------------------------------------------

@pytest.fixture()
def api(monkeypatch, tmp_path):
    pytest.importorskip("sqlalchemy")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    import app.models  # noqa: F401
    from app.api.deps import get_current_active_user, require_analyst, require_viewer
    from app.api.routes import finding_evidence as routes
    from app.api.routes import vulnerabilities as vuln_routes
    from app.core.config import settings
    from app.db.database import Base, get_db
    from app.models.agent_conversation import AgentConversation
    from app.models.asset import Asset, AssetType
    from app.models.exposure_evidence import FindingSourceEvidence
    from app.models.organization import Organization
    from app.models.user import User
    from app.models.vulnerability import Severity, Vulnerability
    from app.services.agent.evidence_store import EvidenceStore, session_namespace

    monkeypatch.setattr(settings, "AUDIT_ENABLED", False, raising=False)
    monkeypatch.setenv("AEGIS_EVIDENCE_DIR", str(tmp_path))
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[Organization.__table__, User.__table__, Asset.__table__,
                                             Vulnerability.__table__, AgentConversation.__table__,
                                             FindingSourceEvidence.__table__])
    Session = sessionmaker(bind=engine)
    db = Session()
    db.add_all([Organization(id=1, name="Acme"), Organization(id=2, name="Other")])
    db.flush()
    mine = Asset(name="app.test", value="app.test", asset_type=AssetType.DOMAIN, organization_id=1)
    theirs = Asset(name="x.test", value="x.test", asset_type=AssetType.DOMAIN, organization_id=2)
    db.add_all([mine, theirs])
    db.flush()
    db.add_all([
        Vulnerability(id=12, title="IDOR", severity=Severity.HIGH, asset_id=mine.id, metadata_={}),
        Vulnerability(id=14, title="XSS", severity=Severity.MEDIUM, asset_id=mine.id, metadata_={}),
        Vulnerability(id=13, title="theirs", severity=Severity.HIGH, asset_id=theirs.id, metadata_={}),
        AgentConversation(session_id="s-mine", user_id=1, organization_id=1),
        AgentConversation(session_id="s-theirs", user_id=2, organization_id=2),
    ])
    db.commit()
    db.close()

    # Persist two records under the session's namespace, as a run would.
    store = EvidenceStore(namespace=session_namespace(1, "s-mine"), organization_id=1)
    proof_id = store.record("http_exchange", RECORDS[A]["payload"], target="https://app.test/orders/7")
    other_id = store.record("http_exchange", RECORDS[B]["payload"], target="https://app.test/orders/1")
    foreign = EvidenceStore(namespace=session_namespace(2, "s-theirs"), organization_id=2)
    foreign_id = foreign.record("http_exchange", RECORDS[B]["payload"], target="https://x.test/")

    user = SimpleNamespace(id=1, organization_id=1, is_superuser=False, email="ana@acme.test",
                           username="ana")

    def override_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app = FastAPI()
    app.include_router(vuln_routes.router)
    app.include_router(routes.router)
    app.dependency_overrides[get_db] = override_db
    for dep in (get_current_active_user, require_analyst, require_viewer):
        app.dependency_overrides[dep] = lambda: user
    return SimpleNamespace(client=TestClient(app), Session=Session, proof_id=proof_id,
                           other_id=other_id, foreign_id=foreign_id, user=user)


def _bind_call(api, finding=12, session="s-mine", refs=None, force=""):
    refs = refs or [{"evidence_id": api.proof_id, "role": "proof", "indicator": "bob@victim.test"}]
    return api.client.post(f"/vulnerabilities/{finding}/evidence/bindings",
                           json={"session_id": session, "refs": refs, "force_reason": force})


def test_route_binds_from_session_store_and_panel_shows_it(api):
    listed = api.client.get("/vulnerabilities/12/evidence/session-records", params={"session_id": "s-mine"})
    assert listed.status_code == 200
    assert {r["evidence_id"] for r in listed.json()["records"]} == {api.proof_id, api.other_id}

    resp = _bind_call(api)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["added"] == 1 and body["poe"]["level"] == 3 and body["intact"]
    binding = body["bindings"][0]
    assert binding["indicator_found"] is True and binding["hash_verified"]
    assert binding["bound_by"] == "analyst:ana@acme.test"
    assert binding["response"]["status"] == 200 and "bob@victim.test" in binding["response"]["body"]
    assert body["history"][0]["action"] == "bind"

    panel = api.client.get("/vulnerabilities/12/evidence").json()
    assert panel["count"] == 1 and panel["poe"]["level"] == 3 and panel["evidence_digest"]

    from app.models.vulnerability import Vulnerability
    db = api.Session()
    stored = db.get(Vulnerability, 12).metadata_
    db.close()
    assert stored["poe"]["level"] == 3


def test_route_binding_is_all_or_nothing_and_strict_about_indicators(api):
    resp = _bind_call(api, refs=[{"evidence_id": api.proof_id, "role": "proof", "indicator": "bob@victim.test"},
                                 {"evidence_id": "9" * 32, "role": "supporting"}])
    assert resp.status_code == 409
    assert api.client.get("/vulnerabilities/12/evidence").json()["count"] == 0

    resp = _bind_call(api, refs=[{"evidence_id": api.proof_id, "role": "proof", "indicator": "carol"}])
    assert resp.status_code == 409 and "force" in json.dumps(resp.json())
    resp = _bind_call(api, refs=[{"evidence_id": api.proof_id, "role": "proof", "indicator": "carol@x.test"}],
                      force="leak visible in rendered page only")
    assert resp.status_code == 200
    binding = resp.json()["bindings"][0]
    assert binding["indicator_found"] is False and binding["indicator_override"]["reason"]
    assert resp.json()["poe"]["level"] == 2


def test_route_refuses_other_tenants_sessions_and_records(api):
    # A session of another organization.
    assert _bind_call(api, session="s-theirs").status_code == 404
    # A record id that exists only in another tenant's namespace.
    resp = _bind_call(api, refs=[{"evidence_id": api.foreign_id, "role": "supporting"}])
    assert resp.status_code == 409
    # Another organization's finding.
    assert _bind_call(api, finding=13).status_code == 403
    assert api.client.get("/vulnerabilities/13/evidence/session-records",
                          params={"session_id": "s-mine"}).status_code == 403


def test_route_edit_reorder_unbind(api):
    _bind_call(api, refs=[{"evidence_id": api.proof_id, "role": "proof", "indicator": "bob@victim.test"},
                          {"evidence_id": api.other_id, "role": "supporting"}])
    panel = api.client.get("/vulnerabilities/12/evidence").json()
    sha_proof, sha_other = [b["snapshot_sha256"] for b in panel["bindings"]]

    resp = api.client.patch(f"/vulnerabilities/12/evidence/bindings/{sha_other}", json={"note": "alice"})
    assert resp.status_code == 200 and resp.json()["bindings"][1]["note"] == "alice"
    resp = api.client.put("/vulnerabilities/12/evidence/order", json={"order": [sha_other, sha_proof]})
    assert resp.status_code == 200 and resp.json()["bindings"][0]["snapshot_sha256"] == sha_other
    assert api.client.put("/vulnerabilities/12/evidence/order", json={"order": [sha_other]}).status_code == 409

    resp = api.client.post(f"/vulnerabilities/12/evidence/bindings/{sha_proof}/unbind",
                           json={"reason": "captured the wrong order"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 1 and body["removed"][0]["snapshot_sha256"] == sha_proof
    assert body["history"][0]["action"] == "unbind" and body["poe"]["level"] == 2
    assert api.client.post(f"/vulnerabilities/12/evidence/bindings/{sha_proof}/unbind",
                           json={"reason": "again please"}).status_code == 409


def test_route_report_state(api):
    resp = api.client.put("/vulnerabilities/12/report-state", json={"report_state": "submitted", "note": "H1 #1"})
    assert resp.status_code == 200 and resp.json()["report_state"] == "submitted"
    assert api.client.put("/vulnerabilities/12/report-state", json={"report_state": "won"}).status_code == 422
    assert api.client.put("/vulnerabilities/13/report-state", json={"report_state": "paid"}).status_code == 403
    panel = api.client.get("/vulnerabilities/12/evidence").json()
    assert panel["report_state"] == "submitted"
    assert panel["report_state_history"][0]["to"] == "submitted"


def test_batch_zip_is_tenant_checked_and_verifiable(api):
    _bind_call(api)
    resp = api.client.post("/vulnerabilities/evidence-bundle", json={"ids": [12, 14]})
    assert resp.status_code == 200, resp.text
    archive = zipfile.ZipFile(io.BytesIO(resp.content))
    manifest = json.loads(archive.read("manifest.json"))
    assert [f["finding_id"] for f in manifest["findings"]] == [12, 14]
    assert manifest["findings"][0]["poe_level"] == 3
    inner = archive.read(manifest["findings"][0]["file"])
    assert verify_bundle(inner, manifest["findings"][0]["sha256"])["ok"]
    assert resp.headers["X-Bundle-SHA256"]

    # Any id the caller cannot see refuses the whole request, without saying which.
    resp = api.client.post("/vulnerabilities/evidence-bundle", json={"ids": [12, 13]})
    assert resp.status_code == 404 and "13" not in resp.text
    assert api.client.post("/vulnerabilities/evidence-bundle", json={"ids": [12, 999]}).status_code == 404
    assert api.client.post("/vulnerabilities/evidence-bundle", json={"ids": []}).status_code == 422


def test_batch_zip_respects_count_and_size_caps(api, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "EVIDENCE_BATCH_MAX_FINDINGS", 1, raising=False)
    assert api.client.post("/vulnerabilities/evidence-bundle", json={"ids": [12, 14]}).status_code == 422
    monkeypatch.setattr(settings, "EVIDENCE_BATCH_MAX_FINDINGS", 10, raising=False)
    monkeypatch.setattr(settings, "EVIDENCE_BATCH_MAX_BYTES", 10, raising=False)
    resp = api.client.post("/vulnerabilities/evidence-bundle", json={"ids": [12, 14]})
    assert resp.status_code == 200 and resp.headers["X-Evidence-Skipped"] == "2"


def test_content_edit_marks_evidence_stale(api, monkeypatch):
    from app.models.vulnerability import Vulnerability
    from app.services import finding_proof

    _bind_call(api)
    # The persisted record was captured seconds ago; treat it as old.
    monkeypatch.setattr(finding_proof, "_STALE_GRACE_SECONDS", -7200)
    assert api.client.get("/vulnerabilities/12/evidence").json()["evidence_stale"] == []
    resp = api.client.put("/vulnerabilities/12", json={"assigned_to": "ana"})
    assert resp.status_code == 200, resp.text
    assert api.client.get("/vulnerabilities/12/evidence").json()["evidence_stale"] == []
    resp = api.client.put("/vulnerabilities/12", json={"description": "rewritten after the fact"})
    assert resp.status_code == 200, resp.text
    stale = api.client.get("/vulnerabilities/12/evidence").json()["evidence_stale"]
    assert any("edited" in reason for reason in stale)
    db = api.Session()
    assert db.get(Vulnerability, 12).metadata_["content_edited_fields"] == ["description"]
    db.close()


# --- agent tools -------------------------------------------------------------

@pytest.fixture()
def agent_db(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    import app.models  # noqa: F401
    from app.db.database import Base
    from app.models.asset import Asset, AssetType
    from app.models.organization import Organization
    from app.models.vulnerability import Severity, Vulnerability
    from app.services.agent import tools as tools_module

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[Organization.__table__, Asset.__table__, Vulnerability.__table__])
    Session = sessionmaker(bind=engine)
    db = Session()
    db.add(Organization(id=1, name="Acme"))
    db.flush()
    asset = Asset(name="app.test", value="app.test", asset_type=AssetType.DOMAIN, organization_id=1)
    db.add(asset)
    db.flush()
    db.add(Vulnerability(id=12, title="IDOR", severity=Severity.HIGH, asset_id=asset.id,
                         detected_by="agent", metadata_={}))
    db.commit()
    db.close()
    monkeypatch.setattr(tools_module, "SessionLocal", Session)
    monkeypatch.setattr(tools_module, "get_tenant_context", lambda: (1, 1))
    return Session


@pytest.mark.asyncio
async def test_agent_bind_records_indicator_and_poe_and_strict_flag(agent_db, monkeypatch):
    from app.core.config import settings
    from app.models.vulnerability import Vulnerability
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    proof_id = evidence_store(manager).record("http_exchange", RECORDS[A]["payload"],
                                              target="https://app.test/orders/7")
    monkeypatch.setattr(settings, "AGENT_PROOF_INDICATOR_STRICT", True, raising=False)
    refused = await manager.bind_finding_evidence(
        finding_id=12, evidence_refs=[{"evidence_id": proof_id, "role": "proof", "indicator": "carol@x.test"}])
    assert "nothing was bound" in refused
    out = json.loads(await manager.bind_finding_evidence(
        finding_id=12, evidence_refs=[{"evidence_id": proof_id, "role": "proof",
                                       "indicator": "bob@victim.test"}]))
    assert out["added"] == 1 and out["evidence"]["bindings"][0]["indicator_found"] is True
    db = agent_db()
    meta = db.get(Vulnerability, 12).metadata_
    db.close()
    assert meta["poe"]["level"] == 3
    assert meta["evidence"]["history"][0]["by"] == "agent"


def test_reasoning_text_normalizes_lists():
    from app.services.agent.tools import _reasoning_text

    assert _reasoning_text(["tried /orders/8", " "]) == "- tried /orders/8"
    assert _reasoning_text("") is None and _reasoning_text("x" * 5000).__len__() == 4000
