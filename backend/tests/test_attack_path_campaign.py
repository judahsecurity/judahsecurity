"""Campaign attack-path graph composition."""

from types import SimpleNamespace

from app.services.attack_path_campaign import (
    FindingView,
    _port,
    apply_port_states,
    path_priority,
    build_graph,
    campaigns_from_views,
    classify_env,
    group_findings,
    path_title,
    status_for_finding,
)


def _row(**kwargs) -> FindingView:
    defaults = dict(
        id=1,
        title="Finding",
        host="app.example.com",
        severity="high",
        status="open",
    )
    defaults.update(kwargs)
    return FindingView(**defaults)


def test_classify_env_qa_vs_prod():
    assert classify_env("qa.unifytwin.com") == "QA"
    assert classify_env("glms.unifytwin.com") == "Production"
    assert classify_env("api.example.com", tags=["qa"]) == "QA"


def test_status_tested_vs_undetected_vs_logged():
    demonstrated = _row(has_chain=True, template_id=None, detected_by="agent")
    assert status_for_finding(demonstrated) == "undetected"

    both = _row(has_chain=True, template_id="cve-js-secret", detected_by="agent")
    assert status_for_finding(both) == "detected"

    scanner = _row(has_chain=False, template_id="nuclei-xss", detected_by="nuclei")
    assert status_for_finding(scanner) == "logged"

    closed = _row(status="resolved", has_chain=True)
    assert status_for_finding(closed) == "prevented"


def test_group_by_session_then_host():
    a = _row(id=1, session_id="sess-1", host="qa.example.com", has_chain=True)
    b = _row(id=2, session_id="sess-1", host="prod.example.com", has_chain=True, title="HMAC bypass")
    c = _row(id=3, host="lonely.example.com", has_chain=True, title="Solo chain")
    groups = group_findings([a, b, c])
    assert any(len(g) == 2 and {r.host for r in g} == {"qa.example.com", "prod.example.com"} for g in groups)
    assert any(len(g) == 1 and g[0].id == 3 for g in groups)


def test_graph_branches_qa_and_prod_and_maps_mitre():
    qa = _row(
        id=10,
        title="Hardcoded HMAC Signing Secret in JS Bundle",
        host="qa.unifytwin.com",
        env="QA",
        has_chain=True,
        session_id="rockwell",
        cwe_id="CWE-321",
        chain_steps=[{"tool": "execute_curl", "summary": "Fetched JS bundle"}],
        impact="Hardcoded HMAC secret in the QA FactoryTalk bundle.",
    )
    prod = _row(
        id=11,
        title="Hardcoded HMAC Key and ICS Credentials in JS Bundle",
        host="glms.unifytwin.com",
        env="Production",
        has_chain=True,
        session_id="rockwell",
        cwe_id="CWE-798",
        chain_steps=[{"tool": "execute_curl", "summary": "Fetched production JS"}],
        oracle_title="Hardcoded Secrets to ICS Integrity Bypass",
        oracle_scenario="Hardcoded cryptographic secrets in publicly accessible JavaScript bundles nullify request integrity controls.",
    )
    brute = _row(
        id=12,
        title="Missing Brute-Force Protection on Login",
        host="glms.unifytwin.com",
        env="Production",
        session_id="rockwell",
        has_chain=False,
        template_id="brute-login",
        severity="medium",
    )
    campaigns = campaigns_from_views([qa, prod, brute])
    assert len(campaigns) == 1
    path = campaigns[0]
    assert "Hardcoded Secrets" in path["title"]
    kinds = {n["kind"] for n in path["nodes"]}
    assert kinds >= {"attacker", "technique", "host", "vulnerability"}
    hosts = [n for n in path["nodes"] if n["kind"] == "host"]
    assert {h["title"] for h in hosts} == {"qa.unifytwin.com", "glms.unifytwin.com"}
    mitre_ids = {n["mitre_id"] for n in path["nodes"] if n["mitre_id"]}
    assert "T1592.004" in mitre_ids
    titles = [n["title"] for n in path["nodes"] if n["kind"] == "vulnerability"]
    assert any("Brute-Force" in t for t in titles)

    nodes, edges, _ = build_graph([qa, prod, brute])
    by_id = {n["id"]: n for n in nodes}
    # Both hosts hang off recon; brute-force is a convergence sink.
    host_ids = [n["id"] for n in nodes if n["kind"] == "host"]
    recon = next(n["id"] for n in nodes if n["kind"] == "technique" and n["mitre_id"] == "T1592.004")
    assert all(any(e["source"] == recon and e["target"] == hid for e in edges) for hid in host_ids)
    brute_id = next(n["id"] for n in nodes if "Brute-Force" in n["title"])
    assert by_id[brute_id]["status"] == "logged"


def test_path_title_falls_back_to_from_to():
    a = _row(id=1, title="Open JS bundle", has_chain=True, session_id="s")
    b = _row(id=2, title="ICS integrity bypass", has_chain=True, session_id="s", severity="critical")
    assert path_title([a, b]) == "Open JS bundle to ICS integrity bypass"


def test_verified_flag_requires_runtime_proof_or_confirmation():
    chained = _row(id=1, has_chain=True, chain_steps=[{"tool": "curl"}])
    assert campaigns_from_views([chained])[0]["verified"] is False
    assert campaigns_from_views([chained])[0]["demonstrated"] is True

    verified = _row(id=2, verification_level="exploit_verified")
    assert campaigns_from_views([verified])[0]["verified"] is True

    confirmed = _row(id=3, validation_verdict="confirmed")
    assert campaigns_from_views([confirmed])[0]["verified"] is True

    false_positive = _row(id=4, verification_level="exploit_verified", validation_verdict="false_positive")
    assert campaigns_from_views([false_positive])[0]["verified"] is False


def test_priority_puts_proof_and_impact_first():
    from app.services.attack_path_campaign import path_priority

    verified_rce = path_priority([_row(id=1, title="Command injection in ping", severity="critical",
                                       verification_level="exploit_verified", exposed=True)])
    assert verified_rce["tier"] == "fix_now"
    assert verified_rce["reasons"][:2] == ["Exploit verified", "Reaches code execution"]
    assert "Internet-exposed" in verified_rce["reasons"]

    kev_unvalidated = path_priority([_row(id=2, title="Remote code execution in VPN portal", severity="critical",
                                          exposed=True, known_exploited=True)])
    assert kev_unvalidated["tier"] == "fix_now"
    assert "Known exploited in the wild" in kev_unvalidated["reasons"]

    scary_guess = path_priority([_row(id=3, title="Outdated jQuery version", severity="medium")])
    assert scary_guess["tier"] == "monitor"
    assert verified_rce["score"] > kev_unvalidated["score"] > scary_guess["score"]


def test_resolved_paths_drop_to_monitor():
    from app.services.attack_path_campaign import path_priority

    p = path_priority([_row(id=4, title="Command injection", severity="critical", status="resolved",
                            verification_level="exploit_verified", exposed=True)])
    assert p["tier"] == "monitor" and p["reasons"][0] == "All findings resolved"


def test_false_positive_verdict_is_not_verified():
    from app.services.attack_path_campaign import path_priority

    p = path_priority([_row(id=5, title="SQL injection", verification_level="exploit_verified",
                            validation_verdict="false_positive")])
    assert "Exploit verified" not in p["reasons"]


def test_exposed_leaked_secret_is_high_not_monitor():
    from app.services.attack_path_campaign import path_priority

    p = path_priority([_row(id=6, title="Public S3 bucket exposes JS bundle with secrets", severity="high", exposed=True)])
    assert p["tier"] == "high"
    assert p["reasons"] == ["Captures credentials", "Internet-exposed"]


def _proven_rce(**kwargs):
    base = dict(
        id=50,
        title="Remote code execution in admin service",
        has_chain=True,
        verification_level="exploit_verified",
        severity="critical",
        exposed=True,
        port=8056,
    )
    base.update(kwargs)
    return _row(**base)


def test_port_parsed_from_metadata_or_port_scanner_title():
    assert _port({"port": "9200"}) == 9200
    assert _port({}, "[Port 6379/tcp] Redis exposed") == 6379
    assert _port({}, "Redis exposed") is None
    assert _port({"port": 70000}) is None


def test_apply_port_states_prefers_nmap_verification():
    row = _row(id=1, asset_id=7, port=9200)
    rec = SimpleNamespace(asset_id=7, port=9200, protocol="tcp", state="open",
                          verified=True, verified_state="filtered", verified_at=None, last_seen=None)
    apply_port_states([row], [rec])
    assert row.port_state == "filtered" and row.port_verified

    unsure = _row(id=2, asset_id=7, port=9200)
    rec2 = SimpleNamespace(asset_id=7, port=9200, protocol="tcp", state="open|filtered",
                           verified=False, verified_state=None, verified_at=None, last_seen=None)
    apply_port_states([unsure], [rec2])
    assert unsure.port_state == ""


def test_filtered_port_drops_out_of_fix_now_but_stays_visible():
    open_ = path_priority([_proven_rce(port_state="open", port_verified=True)])
    assert open_["tier"] == "fix_now"
    assert "Port 8056 confirmed open from the internet" in open_["reasons"]

    filtered = path_priority([_proven_rce(port_state="filtered", port_verified=True)])
    assert filtered["tier"] == "high"
    assert filtered["reasons"][0] == "Port filtered from the internet"
    assert "Internet-exposed" not in filtered["reasons"]


def test_closed_port_drops_to_monitor():
    closed = path_priority([_proven_rce(port_state="closed")])
    assert closed["tier"] == "monitor"
    assert closed["reasons"][0].startswith("Port closed")


def test_one_reachable_finding_keeps_the_path_hot():
    rows = [_proven_rce(port_state="filtered"), _proven_rce(id=51, port=None)]
    assert path_priority(rows)["tier"] == "fix_now"


def test_graph_nodes_carry_port_state():
    nodes, _, _ = build_graph([_proven_rce(port_state="filtered")])
    vuln = next(n for n in nodes if n["kind"] == "vulnerability")
    assert vuln["port"] == 8056 and vuln["port_state"] == "filtered"


def test_workspace_reads_live_port_state_from_inventory():
    import pytest

    pytest.importorskip("sqlalchemy")
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    import app.models  # noqa: F401
    from app.db.database import Base
    from app.models.asset import Asset, AssetType
    from app.models.organization import Organization
    from app.models.port_service import PortService, PortState
    from app.models.vulnerability import Severity, Vulnerability
    from app.services.attack_path_campaign import build_workspace

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, Asset.__table__, Vulnerability.__table__, PortService.__table__,
    ])
    db = sessionmaker(bind=engine)()
    org = Organization(name="Acme")
    db.add(org)
    db.flush()
    asset = Asset(name="search.acme.com", value="search.acme.com", asset_type=AssetType.SUBDOMAIN,
                  organization_id=org.id, in_scope=True)
    db.add(asset)
    db.flush()
    db.add(Vulnerability(title="Exposed Elasticsearch", severity=Severity.CRITICAL, asset_id=asset.id,
                         detected_by="nuclei", metadata_={"port": 9200}))
    db.add(PortService(asset_id=asset.id, port=9200, state=PortState.FILTERED))
    db.commit()

    ws = build_workspace(db, org.id)
    vuln = next(n for p in ws["paths"] for n in p["nodes"] if n["kind"] == "vulnerability")
    assert vuln["port_state"] == "filtered"
    assert ws["remediation"]["paths_contained"] == 1
    assert ws["remediation"]["existing_controls"][0]["title"] == "Port 9200 filtered on search.acme.com"
