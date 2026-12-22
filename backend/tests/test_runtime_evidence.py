"""Runtime agent reports → host evidence (docs/RUNTIME_AGENT.md)."""

import gzip
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db.database import Base
from app.models.asset import Asset, AssetStatus, AssetType
from app.models.organization import Organization
import app.models  # noqa: F401  (registers every table, including agent_api_keys)
from app.models.runtime_host import RuntimeHost
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.schemas.runtime import RuntimeReport
from app.services import runtime_evidence as rt

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
HOST_ID = "a" * 64


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as session:
        yield session
    engine.dispose()


@pytest.fixture
def requeued(monkeypatch):
    calls = []
    import app.services.scoring_pipeline as sp

    monkeypatch.setattr(sp, "resubmit_for_gate", lambda db, ids: calls.append(list(ids)) or 1)
    return calls


def org(db, name="acme"):
    o = Organization(name=name)
    db.add(o)
    db.flush()
    return o


def asset(db, org_id, value="web-01", ips=("10.0.0.12",)):
    a = Asset(organization_id=org_id, asset_type=AssetType.SUBDOMAIN, value=value, name=value,
              status=AssetStatus.DISCOVERED, ip_addresses=list(ips), ip_address=ips[0] if ips else None)
    db.add(a)
    db.flush()
    return a


def finding(db, asset_id, signals=("components.pillow.used", "components.pillow.executing",
                                   "components.pillow.installed")):
    v = Vulnerability(asset_id=asset_id, title="Pillow ImageMath crash", severity=Severity.MEDIUM,
                      status=VulnerabilityStatus.OPEN, cve_id="CVE-2026-137940", detected_by="wiz",
                      metadata_={"oracle": {"verification_tasks": [
                          {"id": f"t{i}", "expected_signal_path": s, "status": "open"}
                          for i, s in enumerate(signals)]}})
    db.add(v)
    db.flush()
    return v


def report(*, ended=NOW, mode="ebpf", continuous=NOW - timedelta(hours=30), lost=0, pillow_loaded=True,
           running=True, native=True, hostname="web-01", ips=("10.0.0.12",), connections=(), host_id=HOST_ID,
           falcon_aid=None, cloud_instance_id=None):
    proc = {"key": "p:1", "exe": "/usr/bin/python3.12", "running": True,
            "package": {"manager": "dpkg", "name": "python3.12", "version": "3.12.3"}}
    libs = [{"path": "/app/site-packages/PIL/_imaging.so", "process_keys": ["p:1"], "running": running,
             "last_seen": (ended - timedelta(minutes=1)).isoformat(),
             "package": {"manager": "python", "name": "Pillow", "version": "13.0.0"}}] if pillow_loaded else []
    return RuntimeReport.model_validate({
        "schema_version": 1,
        "agent": {"version": "0.1.0", "mode": mode},
        "host": {"host_id": host_id, "hostname": hostname, "ips": list(ips), "falcon_aid": falcon_aid,
                 "cloud_instance_id": cloud_instance_id},
        "window": {"started_at": (ended - timedelta(minutes=15)).isoformat(), "ended_at": ended.isoformat(),
                   "continuous_since": continuous.isoformat() if continuous and mode == "ebpf" else None,
                   "lost_events": lost},
        "packages": [
            {"manager": "python", "name": "Pillow", "version": "13.0.0", "has_native_code": native},
            {"manager": "dpkg", "name": "openssl", "version": "3.0.13", "has_native_code": True},
            {"manager": "python", "name": "requests", "version": "2.32.3", "has_native_code": False},
        ],
        "processes": [proc],
        "libraries": libs,
        "listeners": [{"protocol": "tcp", "address": "0.0.0.0", "port": 8000, "process_key": "p:1"}],
        "connections": list(connections),
    })


def signals(a):
    return {k: v["value"] for k, v in ((a.metadata_ or {}).get("verified_signals") or {}).items()}


# ── Answer rules ────────────────────────────────────────────────────────────

def _answer(state, name, **kw):
    kw = {"mode": "ebpf", "continuous_since": NOW - timedelta(hours=30), "lost_events": 0, "now": NOW, **kw}
    got = rt.answer(state, name, **kw)
    return got[0] if got else None


def test_loaded_library_is_installed_used_and_executing():
    state = rt.derive_components(report())["pillow"]
    assert (_answer(state, "installed"), _answer(state, "used"), _answer(state, "executing")) == \
        ("true", "true", "true")


def test_lossless_ebpf_for_a_day_proves_not_used():
    state = rt.derive_components(report(pillow_loaded=False))["pillow"]
    assert _answer(state, "used") == "false"
    assert _answer(state, "executing") == "false"


@pytest.mark.parametrize("kw", [
    {"mode": "proc"},
    {"lost_events": 3},
    {"continuous_since": NOW - timedelta(hours=2)},
])
def test_used_false_needs_a_full_day_of_lossless_ebpf(kw):
    state = rt.derive_components(report(pillow_loaded=False))["pillow"]
    assert _answer(state, "used", **kw) is None


def test_package_without_native_code_never_reads_as_unused():
    state = rt.derive_components(report(pillow_loaded=False))["requests"]
    assert _answer(state, "installed") == "true"
    assert _answer(state, "used") is None
    assert _answer(state, "executing") is None


def test_component_missing_from_inventory_stays_unknown():
    components = rt.derive_components(report())
    assert "libssl3" not in components
    assert _answer(components.get("libssl3"), "installed") is None


def test_used_stays_true_for_a_day_after_the_process_stops():
    first = rt.derive_components(report())
    later = rt.derive_components(report(ended=NOW + timedelta(hours=3), pillow_loaded=False), first)["pillow"]
    assert _answer(later, "used", now=NOW + timedelta(hours=3)) == "true"
    assert _answer(later, "executing", now=NOW + timedelta(hours=3)) == "false"
    assert _answer(later, "used", now=NOW + timedelta(hours=25)) == "false"


def test_attacker_reachable_is_never_derived():
    assert _answer(rt.derive_components(report())["pillow"], "attacker_reachable") is None


# ── Ingestion ───────────────────────────────────────────────────────────────

def test_report_answers_only_what_open_findings_ask(db, requeued):
    o = org(db)
    a = asset(db, o.id)
    finding(db, a.id)

    result = rt.ingest_report(db, o.id, report(), now=NOW)

    assert result["match_status"] == "matched"
    assert signals(a) == {"components.pillow.installed": "true", "components.pillow.used": "true",
                          "components.pillow.executing": "true"}
    stored = a.metadata_["verified_signals"]["components.pillow.executing"]
    assert stored["source"] == "runtime_agent"
    assert "_imaging.so" in stored["evidence"] and stored["evidence"].startswith("web-01:")
    assert requeued == [[a.id]]


def test_unchanged_answers_refresh_without_requeueing(db, requeued):
    o = org(db)
    a = asset(db, o.id)
    finding(db, a.id)
    rt.ingest_report(db, o.id, report(), now=NOW)

    result = rt.ingest_report(db, o.id, report(ended=NOW + timedelta(minutes=15)), now=NOW + timedelta(minutes=15))

    assert result["signals_changed"] == 0 and requeued == [[a.id]]
    assert a.metadata_["verified_signals"]["components.pillow.used"]["observed_at"].startswith("2026-12-22T12:15")


def test_stopped_process_flips_executing_and_requeues(db, requeued):
    o = org(db)
    a = asset(db, o.id)
    finding(db, a.id)
    rt.ingest_report(db, o.id, report(), now=NOW)

    later = NOW + timedelta(minutes=15)
    rt.ingest_report(db, o.id, report(ended=later, pillow_loaded=False), now=later)

    assert signals(a)["components.pillow.executing"] == "false"
    assert signals(a)["components.pillow.used"] == "true"
    assert requeued == [[a.id], [a.id]]


def test_older_window_is_ignored(db, requeued):
    o = org(db)
    asset(db, o.id)
    rt.ingest_report(db, o.id, report(), now=NOW)
    assert rt.ingest_report(db, o.id, report(ended=NOW - timedelta(minutes=15)), now=NOW)["accepted"] is False


def test_future_window_is_rejected(db):
    o = org(db)
    with pytest.raises(ValueError):
        rt.ingest_report(db, o.id, report(ended=NOW + timedelta(hours=1)), now=NOW)


def test_shared_ip_is_ambiguous_and_writes_nothing(db, requeued):
    o = org(db)
    a1 = asset(db, o.id, value="lb-a", ips=("10.0.0.12",))
    asset(db, o.id, value="lb-b", ips=("10.0.0.12",))
    finding(db, a1.id)

    result = rt.ingest_report(db, o.id, report(hostname="unknown-host"), now=NOW)

    assert result["match_status"] == "ambiguous" and result["signals_written"] == 0
    assert signals(a1) == {} and requeued == []


def test_cloud_instance_id_matches_wiz_resource(db, requeued):
    o = org(db)
    a = asset(db, o.id, value="i-0abc", ips=())
    a.metadata_ = {"wiz": {"provider_unique_id": "arn:aws:ec2:us-east-1:111:instance/i-0abc"}}
    db.flush()

    rt.ingest_report(db, o.id, report(hostname="ip-10-0-0-12", ips=(), cloud_instance_id="i-0abc"), now=NOW)

    host = db.query(RuntimeHost).one()
    assert (host.asset_id, host.match_basis) == (a.id, "cloud_instance_id")


def test_manual_unlink_is_not_undone_by_the_next_report(db, requeued):
    o = org(db)
    asset(db, o.id)
    rt.ingest_report(db, o.id, report(), now=NOW)
    host = db.query(RuntimeHost).one()
    host.asset_id, host.match_status = None, "manual"
    db.commit()

    later = NOW + timedelta(minutes=15)
    rt.ingest_report(db, o.id, report(ended=later), now=later)

    assert (host.asset_id, host.match_status) == (None, "manual")


def test_same_machine_in_two_organizations_stays_separate(db, requeued):
    o1, o2 = org(db, "a"), org(db, "b")
    a1 = asset(db, o1.id)
    a2 = asset(db, o2.id)
    finding(db, a1.id)
    finding(db, a2.id)

    rt.ingest_report(db, o1.id, report(), now=NOW)

    assert signals(a1) and not signals(a2)
    assert [(h.organization_id, h.asset_id) for h in db.query(RuntimeHost).all()] == [(o1.id, a1.id)]


# ── Graph edges ─────────────────────────────────────────────────────────────

def test_connections_become_edges_only_inside_the_organization(db, requeued):
    o1, o2 = org(db, "a"), org(db, "b")
    web = asset(db, o1.id)
    dbhost = asset(db, o1.id, value="db-01", ips=("10.0.0.5",))
    asset(db, o2.id, value="theirs", ips=("10.9.9.9",))
    conns = [
        {"protocol": "tcp", "remote_ip": "10.0.0.5", "remote_port": 5432, "process_key": "p:1", "count": 7},
        {"protocol": "tcp", "remote_ip": "10.9.9.9", "remote_port": 443, "process_key": "p:1", "count": 1},
        {"protocol": "tcp", "remote_ip": "203.0.113.9", "remote_port": 443, "process_key": "p:1", "count": 1},
    ]
    rt.ingest_report(db, o1.id, report(connections=conns), now=NOW)

    edges = rt.load_runtime_edges(db, o1.id)

    assert [(e["from_asset_id"], e["to_asset_id"], e["port"], e["count"]) for e in edges] == \
        [(web.id, dbhost.id, 5432, 7)]


def test_connections_are_kept_for_a_week():
    first = report(connections=[{"protocol": "tcp", "remote_ip": "10.0.0.5", "remote_port": 5432, "count": 2,
                                 "last_seen": NOW.isoformat()}])
    kept = rt.merge_connections([], first)
    assert rt.merge_connections(kept, report(ended=NOW + timedelta(days=6)))[0]["count"] == 2
    assert rt.merge_connections(kept, report(ended=NOW + timedelta(days=8))) == []


def test_runtime_edges_are_observed_lateral_hops():
    from app.services.graph_connectivity import build_connectivity_rows

    rows = build_connectivity_rows([], 1, runtime_edges=[
        {"from_asset_id": 1, "to_asset_id": 2, "port": 5432, "count": 3, "last_seen": NOW.isoformat()}])

    assert [r["props"]["hop"] for r in rows["lateral"]] == ["runtime_connection"]
    assert rows["lateral"][0]["props"]["evidence"] == "observed"


# ── Oracle sees the answers ─────────────────────────────────────────────────

def test_oracle_overlay_carries_used_and_executing():
    from app.services.oracle_enrichment_service import _apply_verified_signals

    observed = datetime.now(timezone.utc).isoformat()
    holder = SimpleNamespace(metadata_={"verified_signals": {
        "components.pillow.used": {"value": "false", "observed_at": observed, "source": "runtime_agent"},
        "components.pillow.executing": {"value": "false", "observed_at": observed, "source": "runtime_agent"},
        "components.pillow.installed": {"value": "true", "observed_at": observed, "source": "runtime_agent"},
    }})
    components, evidence = [], {}
    _apply_verified_signals(holder, {}, {}, [], components, {}, evidence, "asset-1")

    assert components == [{"name": "pillow", "evidence": [], "used": False, "executing": False, "installed": True}]
    assert evidence["components.pillow.used"][0]["source"] == "runtime_agent"


# ── API ─────────────────────────────────────────────────────────────────────

@pytest.fixture
def api(db, requeued):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.routes import runtime
    from app.db.database import get_db
    from app.services.ingestion_service import create_agent_api_key

    o = org(db)
    a = asset(db, o.id)
    finding(db, a.id)
    db.commit()
    _, runtime_key = create_agent_api_key(db, o.id, "host agent", agent_type="runtime_agent",
                                          scopes=["ingest:runtime"])
    _, vanguard_key = create_agent_api_key(db, o.id, "vanguard", agent_type="aegis_vanguard", scopes=[])
    app = FastAPI()
    app.include_router(runtime.router)
    app.dependency_overrides[get_db] = lambda: db
    return SimpleNamespace(client=TestClient(app), runtime_key=runtime_key, vanguard_key=vanguard_key, asset=a)


def _body():
    data = json.loads(report(ended=datetime.now(timezone.utc) - timedelta(minutes=1)).model_dump_json())
    return gzip.compress(json.dumps(data).encode())


def _post(api, key, body, **headers):
    return api.client.post("/runtime/reports", content=body, headers={
        "Authorization": f"Bearer {key}", "Content-Encoding": "gzip", "Content-Type": "application/json", **headers})


def test_api_accepts_gzip_report_from_runtime_key(api):
    resp = _post(api, api.runtime_key, _body())
    assert resp.status_code == 200, resp.text
    assert resp.json()["match_status"] == "matched"
    assert signals(api.asset)["components.pillow.executing"] == "true"


def test_api_refuses_other_agent_keys(api):
    # A Vanguard key with no scopes can use every ingest route; it must not write host evidence.
    assert _post(api, api.vanguard_key, _body()).status_code == 403
    assert _post(api, "tfasm_not-a-key", _body()).status_code == 401


def test_api_rejects_decompression_bombs(api):
    bomb = gzip.compress(b"{" + b" " * (65 * 1024 * 1024) + b"}")
    assert _post(api, api.runtime_key, bomb).status_code == 413


def test_api_rejects_over_cap_lists_instead_of_truncating(api):
    data = json.loads(gzip.decompress(_body()))
    data["listeners"] = [{"protocol": "tcp", "address": "0.0.0.0", "port": 1}] * 5001
    assert _post(api, api.runtime_key, gzip.compress(json.dumps(data).encode())).status_code == 422


# ── Verification planning ───────────────────────────────────────────────────

def test_component_questions_go_to_the_runtime_agent_tier(db, requeued):
    from app.services import precondition_verification as pv

    o = org(db)
    a = asset(db, o.id)
    a.in_scope = False  # passive evidence sends no traffic, so scope does not gate it
    v = finding(db, a.id, signals=("components.pillow.used", "network.waf", "components.pillow.attacker_reachable"))
    assert [t["tier"] for t in pv.plan(v, a)] == [pv.OUT_OF_SCOPE, pv.OUT_OF_SCOPE, pv.OUT_OF_SCOPE]

    current = datetime.now(timezone.utc)
    rt.ingest_report(db, o.id, report(ended=current - timedelta(minutes=1)), now=current)

    # used → runtime agent; network.waf unchanged; attacker_reachable is never answered by the agent
    assert [t["tier"] for t in pv.plan(v, a)] == [pv.RUNTIME_AGENT, pv.OUT_OF_SCOPE, pv.OUT_OF_SCOPE]


def test_silent_agent_stops_claiming_the_tier():
    from app.services import precondition_verification as pv

    stale = SimpleNamespace(metadata_={"runtime_agent": {"last_report_at": (NOW - timedelta(hours=3)).isoformat()}})
    fresh = SimpleNamespace(metadata_={"runtime_agent": {"last_report_at": (NOW - timedelta(minutes=20)).isoformat()}})
    assert pv.has_runtime_agent(fresh, now=NOW) and not pv.has_runtime_agent(stale, now=NOW)
