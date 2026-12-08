"""Evidence snapshots on findings, the offline bundle check, and retests."""

import io
import json
import zipfile

import pytest

from app.core.config import settings
from app.services.agent.finding_evidence import (
    bind_evidence,
    build_bundle,
    evidence_state,
    normalize_refs,
    snapshot_from_record,
    summary,
    verify_bindings,
    verify_bundle,
)
from app.services.agent.finding_retest import (
    ReplayPlan,
    judge_replay,
    overall_verdict,
    plan_replays,
    record_outcome,
    RetestOutcome,
    status_change,
)


def _record(rid, *, method="GET", url="https://app.test/orders/7", status=200, body="order 7 of bob",
            headers=None, identity="anonymous"):
    return {
        "id": rid, "kind": "http_exchange", "target": url, "identity": identity,
        "created_at": 1700000000.0, "sha256": "f" * 64, "truncated": False,
        "payload": {
            "request": {"method": method, "url": url, "headers": headers or {"Accept": "*/*"}, "body": ""},
            "response": {"status": status, "url": url, "headers": {"Content-Type": "text/plain"},
                         "body": body, "length": len(body)},
        },
    }


RECORDS = {
    "a" * 32: _record("a" * 32),
    "b" * 32: _record("b" * 32, url="https://app.test/orders/1", body="order 1 of alice"),
}


# --- snapshots and bindings --------------------------------------------

def test_snapshot_hash_covers_content_but_not_role():
    snap = snapshot_from_record(RECORDS["a" * 32])
    assert len(snap["sha256"]) == 64
    meta, added, errors = bind_evidence({}, RECORDS, [{"evidence_id": "a" * 32, "role": "proof",
                                                       "note": "n", "indicator": "bob"}])
    assert added == 1 and not errors and not verify_bindings(meta)
    meta["evidence"]["bindings"][0]["note"] = "edited note"
    assert not verify_bindings(meta)
    meta["evidence"]["bindings"][0]["snapshot"]["content"]["response"]["body"] = "tampered"
    assert verify_bindings(meta) and "hash mismatch" in verify_bindings(meta)[0]


def test_binding_is_all_or_nothing_and_deduped():
    refs, errors = normalize_refs([{"evidence_id": "a" * 32}, {"evidence_id": "missing"}])
    assert not errors
    meta, added, errors = bind_evidence({"keep": 1}, RECORDS, refs)
    assert added == 0 and errors and meta == {"keep": 1}
    meta, added, _ = bind_evidence({}, RECORDS, normalize_refs(["a" * 32, "b" * 32])[0])
    assert added == 2 and evidence_state(meta)["version"] == 1
    again, added, _ = bind_evidence(meta, RECORDS, normalize_refs(["a" * 32])[0])
    assert added == 0 and evidence_state(again)["version"] == 1


def test_refs_validate_roles_and_parse_json():
    refs, errors = normalize_refs(json.dumps([{"evidence_id": "x", "role": "baseline"}]))
    assert refs[0]["role"] == "baseline" and not errors
    assert normalize_refs([{"evidence_id": "x", "role": "guess"}])[1]


def test_large_bodies_are_capped_and_marked():
    big = _record("c" * 32, body="x" * (300 * 1024))
    snap = snapshot_from_record(big)
    assert snap["truncated"] and len(snap["content"]["response"]["body"]) == 256 * 1024


# --- bundle ------------------------------------------------------------

def _bundle():
    refs = [{"evidence_id": "b" * 32, "role": "baseline"},
            {"evidence_id": "a" * 32, "role": "proof", "indicator": "bob"}]
    meta, _, _ = bind_evidence({}, RECORDS, normalize_refs(refs)[0])
    return build_bundle({"id": 12, "title": "IDOR on /orders"}, meta)


def _rewrite(data, name, new_bytes):
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(out, "w") as dst:
        for info in src.infolist():
            dst.writestr(info.filename, new_bytes if info.filename == name else src.read(info.filename))
    return out.getvalue()


def test_bundle_round_trip_and_digest():
    import hashlib

    data = _bundle()
    result = verify_bundle(data)
    assert result["ok"] and result["bindings_checked"] == 2 and result["digest"] == "absent"
    assert verify_bundle(data, hashlib.sha256(data).hexdigest())["digest"] == "matched"
    bad = verify_bundle(data, "0" * 64)
    assert not bad["ok"] and bad["digest"] == "MISMATCHED"
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
    assert "evidence/01-proof/response.http" in names


def test_bundle_detects_edited_files():
    data = _bundle()
    edited = _rewrite(data, "evidence/01-proof/response.http", b"HTTP/1.1 200\r\n\r\nnothing here")
    result = verify_bundle(edited)
    assert not result["ok"] and any("response.http" in p for p in result["problems"])
    # A consistent rewrite of the snapshot still fails its own hash.
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        snap = json.loads(archive.read("evidence/01-proof/snapshot.json"))
    snap["content"]["response"]["body"] = "forged"
    forged = _rewrite(data, "evidence/01-proof/snapshot.json", json.dumps(snap).encode())
    assert not verify_bundle(forged)["ok"]
    assert not verify_bundle(b"not a zip")["ok"]


def test_cli_verifier(tmp_path, capsys):
    import importlib.util
    from pathlib import Path

    script = Path(__file__).resolve().parents[1] / "scripts" / "verify_evidence_bundle.py"
    spec = importlib.util.spec_from_file_location("verify_cli", script)
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    path = tmp_path / "b.zip"
    path.write_bytes(_bundle())
    assert cli.main([str(path)]) == 0
    assert "result: pass" in capsys.readouterr().out
    path.write_bytes(_rewrite(path.read_bytes(), "finding.json", b"{}"))
    assert cli.main([str(path)]) == 1


# --- retest logic ------------------------------------------------------

def _plan(**kw):
    base = dict(snapshot_sha256="s", method="GET", url="https://app.test/orders/7", headers={},
                body="", identity="anonymous", proof_status=200, proof_body="order 7 of bob")
    base.update(kw)
    return ReplayPlan(**base)


def test_judge_with_indicator():
    plan = _plan(indicator="of bob")
    assert judge_replay(plan, 200, "order 7 of bob").verdict == "reproduced"
    assert judge_replay(plan, 200, "not yours").verdict == "fixed"
    assert judge_replay(plan, 503, "").verdict == "inconclusive"
    assert judge_replay(plan, None, "").verdict == "inconclusive"


def test_judge_without_indicator():
    plan = _plan(baseline_status=403, baseline_body="forbidden")
    assert judge_replay(plan, 200, "order 7 of bob").verdict == "reproduced"
    assert judge_replay(plan, 403, "forbidden").verdict == "fixed"
    assert judge_replay(_plan(), 404, "gone").verdict == "fixed"
    assert judge_replay(_plan(), 200, "totally different page").verdict == "inconclusive"


def test_overall_and_status_changes():
    from app.services.agent.finding_retest import ReplayResult as R

    assert overall_verdict([R("a", "fixed", ""), R("b", "reproduced", "")]) == "reproduced"
    assert overall_verdict([R("a", "fixed", ""), R("b", "fixed", "")]) == "fixed"
    assert overall_verdict([R("a", "fixed", ""), R("b", "inconclusive", "")]) == "inconclusive"
    assert overall_verdict([]) == "inconclusive"
    assert status_change("open", "fixed") == "resolved"
    assert status_change("resolved", "reproduced") == "open"
    assert status_change("false_positive", "reproduced") is None
    meta = record_outcome({}, RetestOutcome("fixed"))
    assert meta["retest_status"] == "fixed" and len(meta["retests"]) == 1


def test_plan_skips_state_changes_and_drops_credentials():
    records = {"p" * 32: _record("p" * 32, method="POST", headers={"Cookie": "s=1", "X-Trace": "t"}),
               "g" * 32: _record("g" * 32, headers={"Authorization": "[redacted]", "X-Trace": "t"})}
    meta, _, _ = bind_evidence({}, records, normalize_refs(
        [{"evidence_id": "p" * 32, "role": "proof"}, {"evidence_id": "g" * 32, "role": "proof"}])[0])
    plans = plan_replays(evidence_state(meta)["bindings"])
    post, get = plans
    assert "allow_state_change" in post.skip_reason
    assert get.skip_reason == "" and get.headers == {"X-Trace": "t"}
    assert plan_replays(evidence_state(meta)["bindings"], allow_state_change=True)[0].skip_reason == ""


# --- end to end through the tools manager ------------------------------

@pytest.fixture()
def org_db(monkeypatch):
    pytest.importorskip("sqlalchemy")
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
    Base.metadata.create_all(engine, tables=[Organization.__table__, Asset.__table__,
                                             Vulnerability.__table__])
    Session = sessionmaker(bind=engine)
    db = Session()
    db.add_all([Organization(id=1, name="Acme"), Organization(id=2, name="Other")])
    db.flush()
    mine = Asset(name="app.test", value="app.test", asset_type=AssetType.DOMAIN, organization_id=1)
    theirs = Asset(name="x.test", value="x.test", asset_type=AssetType.DOMAIN, organization_id=2)
    db.add_all([mine, theirs])
    db.flush()
    db.add_all([
        Vulnerability(id=12, title="IDOR on /orders", severity=Severity.HIGH, asset_id=mine.id,
                      detected_by="agent", metadata_={}),
        Vulnerability(id=13, title="other org", severity=Severity.HIGH, asset_id=theirs.id,
                      detected_by="agent", metadata_={}),
    ])
    db.commit()
    db.close()
    monkeypatch.setattr(tools_module, "SessionLocal", Session)
    monkeypatch.setattr(tools_module, "get_tenant_context", lambda: (1, 1))
    return Session


@pytest.mark.asyncio
async def test_bind_retest_and_bundle_end_to_end(org_db, monkeypatch):
    from app.models.vulnerability import Vulnerability
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    store = evidence_store(manager)
    proof_id = store.record("http_exchange", RECORDS["a" * 32]["payload"], target="https://app.test/orders/7")
    out = json.loads(await manager.bind_finding_evidence(
        finding_id=12, evidence_refs=[{"evidence_id": proof_id, "role": "proof", "indicator": "of bob"}]))
    assert out["added"] == 1 and out["evidence"]["intact"]
    assert "not found" in await manager.bind_finding_evidence(
        finding_id=13, evidence_refs=[{"evidence_id": proof_id}])

    calls = []

    async def fake_exchange(method, url, **kwargs):
        calls.append((method, url, kwargs.get("identity")))
        rid = store.record("http_exchange", _record("z", body="access denied")["payload"], target=url)
        return {"response": {"status": 403}, "evidence_id": rid, "_body_text": "access denied"}

    monkeypatch.setattr(manager, "_http_exchange", fake_exchange)
    result = json.loads(await manager.retest_finding(finding_id=12))
    assert calls == [("GET", "https://app.test/orders/7", None)]
    assert result["verdict"] == "fixed" and result["status_changed"] is False

    monkeypatch.setattr(settings, "AGENT_RETEST_UPDATES_STATUS", True)
    result = json.loads(await manager.retest_finding(finding_id=12))
    assert result["status"] == "resolved" and result["status_changed"]

    db = org_db()
    vuln = db.get(Vulnerability, 12)
    meta = vuln.metadata_
    assert [b["role"] for b in meta["evidence"]["bindings"]] == ["proof", "retest", "retest"]
    assert len(meta["retests"]) == 2 and not verify_bindings(meta)
    assert summary(meta)["count"] == 3
    assert verify_bundle(build_bundle({"id": 12}, meta))["ok"]
    db.close()


@pytest.mark.asyncio
async def test_retest_without_proof_is_inconclusive(org_db):
    from app.services.agent.tools import ASMToolsManager

    out = json.loads(await ASMToolsManager().retest_finding(finding_id=12))
    assert out["verdict"] == "inconclusive" and "bind_finding_evidence" in out["reason"]
