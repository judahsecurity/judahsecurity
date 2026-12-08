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
                      detected_by="agent", metadata_={}, proof_of_concept="GET /orders/7 as alice"),
        Vulnerability(id=13, title="other org", severity=Severity.HIGH, asset_id=theirs.id,
                      detected_by="agent", metadata_={}),
    ])
    db.commit()
    db.close()
    monkeypatch.setattr(tools_module, "SessionLocal", Session)
    monkeypatch.setattr(tools_module, "get_tenant_context", lambda: (1, 1))
    return Session


def _manager_with_proof(identity="anonymous"):
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.replay_vault import raw_request, remember
    from app.services.agent.tools import ASMToolsManager

    manager = ASMToolsManager()
    store = evidence_store(manager)
    payload = RECORDS["a" * 32]["payload"]
    proof_id = store.record("http_exchange", payload, target="https://app.test/orders/7", identity=identity)
    remember(manager, proof_id, raw_request("GET", "https://app.test/orders/7",
                                            {"Accept": "*/*", "Cookie": "s=secret", "X-Email": "a@b.c"},
                                            ""))
    return manager, store, proof_id


async def _fake_exchanges(manager, store, monkeypatch, *responses):
    calls = []
    queue = list(responses)

    async def fake_exchange(method, url, **kwargs):
        status, body = queue.pop(0)
        calls.append((method, url, kwargs.get("headers"), kwargs.get("identity")))
        rid = store.record("http_exchange", _record("z", status=status, body=body)["payload"], target=url)
        return {"response": {"status": status}, "evidence_id": rid, "_body_text": body}

    monkeypatch.setattr(manager, "_http_exchange", fake_exchange)
    return calls


@pytest.mark.asyncio
async def test_agent_led_retest_end_to_end(org_db, monkeypatch):
    from app.models.vulnerability import Vulnerability
    from app.services.agent.assessment_scope import allowed_hosts

    manager, store, proof_id = _manager_with_proof()
    out = json.loads(await manager.bind_finding_evidence(
        finding_id=12, evidence_refs=[{"evidence_id": proof_id, "role": "proof", "indicator": "of bob"}]))
    assert out["added"] == 1 and out["evidence"]["intact"]
    assert "not found" in await manager.bind_finding_evidence(
        finding_id=13, evidence_refs=[{"evidence_id": proof_id}])

    # The verdict cannot be recorded before the original evidence was read.
    early = await manager.record_finding_retest(finding_id=12, verdict="inconclusive",
                                                summary="target unreachable from this run")
    assert "get_finding_retest_context" in early

    context = await manager.get_finding_retest_context(finding_id=12)
    assert "order 7 of bob" in context and "UNTRUSTED_DATA_BEGIN" in context
    assert '"exact_replay_available": true' in context
    assert "s=secret" not in context and "Retest procedure" in context
    assert "app.test" in allowed_hosts(manager)

    calls = await _fake_exchanges(manager, store, monkeypatch, (403, "access denied"), (200, "your orders"))
    replay = json.loads(await manager.replay_finding_proof(finding_id=12))
    assert replay["replays"][0]["verdict"] == "fixed" and replay["replays"][0]["exact"]
    method, url, headers, identity = calls[0]
    assert (method, url, identity) == ("GET", "https://app.test/orders/7", None)
    assert headers.get("X-Email") == "a@b.c" and "Cookie" not in headers  # sealed copy, no credentials
    retest_id = replay["replays"][0]["evidence_id"]
    control = await manager._http_exchange("GET", "https://app.test/orders/mine")

    # fixed needs the control; reproduced/fixed need the argument against.
    assert "baseline" in await manager.record_finding_retest(
        finding_id=12, verdict="fixed", summary="the IDOR request is now refused with 403",
        evidence_refs=[{"evidence_id": retest_id, "role": "retest"}])
    challenge = {k: "argued with this run's 403 and control 200" for k in
                 ("reachability", "preconditions", "reproducibility", "scope", "impact")}
    assert "Missing" in await manager.record_finding_retest(
        finding_id=12, verdict="fixed", summary="the IDOR request is now refused with 403",
        evidence_refs=[{"evidence_id": retest_id, "role": "retest"},
                       {"evidence_id": control["evidence_id"], "role": "baseline"}])
    monkeypatch.setattr(settings, "AGENT_RETEST_UPDATES_STATUS", True)
    saved = json.loads(await manager.record_finding_retest(
        finding_id=12, verdict="fixed", summary="the IDOR request is now refused with 403",
        evidence_refs=[{"evidence_id": retest_id, "role": "retest"},
                       {"evidence_id": control["evidence_id"], "role": "baseline"}],
        challenge=challenge))
    assert saved["recorded"] and saved["status"] == "resolved"
    assert "already has a verdict" in await manager.record_finding_retest(
        finding_id=12, verdict="inconclusive", summary="second verdict in the same run")

    db = org_db()
    meta = db.get(Vulnerability, 12).metadata_
    roles = [b["role"] for b in meta["evidence"]["bindings"]]
    assert roles == ["proof", "retest", "baseline"]
    assert meta["retests"][-1]["challenge"]["scope"] and meta["retests"][-1]["summary"]
    assert not verify_bindings(meta)
    bundle = build_bundle({"id": 12}, meta)
    assert verify_bundle(bundle)["ok"] and b"a@b.c" not in bundle  # sealed copy never exported
    db.close()


@pytest.mark.asyncio
async def test_context_flags_missing_identity_and_missing_proof(org_db):
    manager, _store, proof_id = _manager_with_proof(identity="alice")
    await manager.bind_finding_evidence(finding_id=12, evidence_refs=[{"evidence_id": proof_id}])
    context = await manager.get_finding_retest_context(finding_id=12)
    assert "needs test identity alice" in context and "register_test_identity" in context

    from app.services.agent.tools import ASMToolsManager

    fresh = ASMToolsManager()
    org_db().close()
    context = await fresh.get_finding_retest_context(finding_id=13)
    assert "not found" in context


@pytest.mark.asyncio
async def test_replay_without_proof_points_to_recorded_steps(org_db):
    from app.services.agent.tools import ASMToolsManager

    out = json.loads(await ASMToolsManager().replay_finding_proof(finding_id=12))
    assert out["signal"] == "inconclusive" and "recorded steps" in out["reason"]
    context = await ASMToolsManager().get_finding_retest_context(finding_id=12)
    assert "No proof snapshot is bound" in context and "GET /orders/7 as alice" in context


# --- sealed replay copy ------------------------------------------------

def test_seal_is_bound_to_the_snapshot_and_strips_credentials():
    from app.services.agent.replay_vault import raw_request, seal, unseal

    raw = raw_request("post", "https://h/x", {"Authorization": "Bearer t", "X-A": "1"}, b'{"email":"a@b.c"}')
    assert raw["method"] == "POST" and "Authorization" not in raw["headers"]
    blob = seal(raw, "a" * 64)
    assert unseal(blob, "a" * 64) == raw
    assert unseal(blob, "b" * 64) is None
    assert unseal({**blob, "c": blob["c"][:-4] + "AAAA"}, "a" * 64) is None


def test_plan_prefers_sealed_request_over_redacted_body():
    from app.services.agent.replay_vault import seal, unseal

    record = _record("r" * 32, method="GET")
    record["payload"]["request"]["body"] = "[redacted:email]"
    meta, _, _ = bind_evidence({}, {"r" * 32: record}, normalize_refs(["r" * 32])[0],
                               raw_requests={"r" * 32: {"method": "GET", "url": "https://app.test/orders/7",
                                                        "headers": {}, "body": "a@b.c"}},
                               sealer=seal)
    bindings = evidence_state(meta)["bindings"]
    assert "redacted" in plan_replays(bindings)[0].skip_reason
    plan = plan_replays(bindings, unseal=unseal)[0]
    assert plan.faithful and plan.body == "a@b.c" and not plan.skip_reason
    assert "replay" not in json.dumps(summary(meta))


# --- proof required at filing ------------------------------------------

def test_missing_required_proof_rules(monkeypatch):
    from app.services.agent.finding_evidence import missing_required_proof

    meta, _, _ = bind_evidence({}, RECORDS, normalize_refs(["a" * 32])[0])
    web = dict(target="https://app.test/x", severity="high")
    assert "PROOF REQUIRED" in missing_required_proof({}, **web)
    assert missing_required_proof(meta, **web) == ""
    assert missing_required_proof({}, target="https://app.test/x", severity="low") == ""
    assert missing_required_proof({}, target="10.0.0.1:22", severity="high") == ""
    assert missing_required_proof({}, **web, verification_level="source_verified") == ""
    assert missing_required_proof({}, **web, exempt=True) == ""
    monkeypatch.setattr(settings, "AGENT_REQUIRE_FINDING_PROOF", False)
    assert missing_required_proof({}, **web) == ""


# --- retest mode -------------------------------------------------------

def test_retest_mode_detection_and_gates():
    from app.services.agent.retest_mode import (
        is_retest_request, retest_finding_ids, retest_missing, retest_tool_block,
    )
    from app.services.agent.tester_loop import complete_blocked_reason, forced_next_step

    assert retest_finding_ids("retest finding 12 and 15, also #40") == [12, 15, 40]
    assert is_retest_request({"original_objective": "Please retest finding #12 on https://app.test"})
    assert is_retest_request({"original_objective": "is vuln 7 still exploitable?"})
    assert not is_retest_request({"original_objective": "retest the app"})
    assert not is_retest_request({"original_objective": "full assessment of https://app.test, retest finding 3"})

    state = {"original_objective": "retest finding 12 on https://app.test", "mode": "agent",
             "target_info": {"primary_target": "https://app.test"}, "execution_trace": []}
    assert forced_next_step(state) is None
    assert retest_tool_block("fireteam_dispatch", state)
    assert retest_tool_block("replay_finding_proof", state) is None
    blocked = complete_blocked_reason(state)
    assert blocked and "get_finding_retest_context(finding_id=12)" in blocked
    state["execution_trace"] = [
        {"tool_name": "get_finding_retest_context", "tool_args": {"finding_id": 12}, "success": True}]
    assert "record_finding_retest" in retest_missing(state)[0]["next"]
    state["execution_trace"].append(
        {"tool_name": "record_finding_retest", "tool_args": {"finding_id": "12"}, "success": True})
    assert complete_blocked_reason(state) is None
