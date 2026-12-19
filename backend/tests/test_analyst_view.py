"""Analyst finding view: verdict sentence, attack path certainty, checklist
and break points (phase 5)."""

from types import SimpleNamespace

import pytest

from app.services.analyst_view import attack_path, break_points, build_view, checklist

GRAPH_PATH = {
    "assets": ["Internet", "8.8.4.4", "10.0.0.5", "i-0abc"],
    "relationships": [
        {"hop": "exposure", "evidence": "observed", "port": 443, "source_system": "naabu"},
        {"hop": "load_balancer", "evidence": "reported", "source_system": "f5"},
        {"hop": "host", "evidence": "inferred", "source_system": "dns"},
    ],
}


def _eval(pid, desc, status, signal, blocker=True, value=None):
    return {"precondition": {"id": pid, "description": desc, "severity": "blocker" if blocker else "contributing",
                             "verification_signal": signal},
            "status": status, "reason": f"{signal} is {value}", "signal_value": value,
            "evidence": [{"source": "vanguard_readonly", "observed_at": "2026-12-18T00:00:00Z"}]}


def _vuln(evals=(), final=None, delphi_signals=(), tasks=(), recommendation="Upgrade express-fileupload to 1.5.1"):
    meta = {
        "oracle": {"preconditions_evaluated": list(evals), "recommendation_text": recommendation},
        "final_priority": final if final is not None else {
            "level": "critical", "due_at": "2026-12-25T00:00:00", "impact_tier": 1, "impact_assumed": False,
            "impact_reason": "Business application (Payments) tier 1 (ServiceNow)", "impact_app": "Payments"},
    }
    if delphi_signals:
        meta["delphi"] = {"priority": "critical", "priority_signals": list(delphi_signals)}
    if tasks:
        meta["verification"] = {"tasks": list(tasks)}
    return SimpleNamespace(cve_id="CVE-2026-1234", title="RCE", metadata_=meta)


EVALS = [
    _eval("fu-enabled", "express-fileupload is enabled", "satisfied", "components.fileupload.enabled", value="true"),
    _eval("perm", "Node permission model is off", "unknown", "runtime_flags.node"),
    _eval("banner", "Server banner shows node", "satisfied", "tech_stack.node", blocker=False, value="18.1"),
]


def test_verdict_for_an_exploitable_reachable_kev_finding():
    view = build_view(_vuln(EVALS, delphi_signals=["cisa_kev"]), graph_path=GRAPH_PATH)
    assert view["verdict"] == (
        "Critical, fix by Dec 25, 2026. Known exploited (KEV); reachable from the internet in 3 hops "
        "(part of the path is inferred); on Payments (business tier 1). "
        "1 of 2 required conditions hold; 1 not yet verified."
    )



def test_attack_path_shows_public_address_for_one_hop_provider_exposure():
    direct_path = {
        "assets": ["Internet", "7fd00560-47c6-49cb-9457-ad0d8497bcfe"],
        "relationships": [{"hop": "exposure", "evidence": "reported", "source_system": "wiz"}],
    }
    asset = SimpleNamespace(
        value="7fd00560-47c6-49cb-9457-ad0d8497bcfe",
        live_url=None,
        ip_addresses=["10.0.0.4", "40.114.123.190"],
        ip_address=None,
    )
    view = build_view(_vuln(), graph_path=direct_path, asset=asset)
    assert view["attack_path"]["external_address"] == "40.114.123.190"
    assert view["attack_path"]["steps"][0]["to"] == asset.value

    asset.ip_addresses = ["10.0.0.4"]
    view = build_view(_vuln(), graph_path=direct_path, asset=asset)
    assert view["attack_path"]["external_address"] is None

    asset.live_url = "https://example.com/login"
    view = build_view(_vuln(), graph_path=direct_path, asset=asset)
    assert view["attack_path"]["external_address"] == "https://example.com/login"


def test_attack_path_uses_first_public_ip_node_on_multi_hop_path():
    view = build_view(_vuln(), graph_path=GRAPH_PATH)
    assert view["attack_path"]["external_address"] == "8.8.4.4"


def test_verdict_when_a_required_condition_does_not_hold():
    evals = [_eval("fu-enabled", "express-fileupload is enabled", "unsatisfied", "components.fileupload.enabled")]
    view = build_view(_vuln(evals), graph_path=GRAPH_PATH)
    assert view["verdict"].startswith("Not exploitable as described: \u201cexpress-fileupload is enabled\u201d does not hold")
    assert view["attack_path"]["blocked"] is True
    assert view["attack_path"]["steps"][-2]["certainty"] == "blocked"  # exploit step, before impact


def test_verdict_without_graph_or_business_app_or_score():
    final = {"level": None, "impact_tier": 3, "impact_assumed": True,
             "impact_reason": "No business application linked: assumed tier 3 (CMDB gap)"}
    view = build_view(_vuln([], final=final), graph_path=None, graph_note="Attack graph unavailable")
    assert view["verdict"] == ("Not scored yet. No internet path in the graph; "
                               "no business application linked, impact assumed medium.")
    assert view["attack_path"]["note"] == "Attack graph unavailable"


def test_path_certainty_per_step_and_proof():
    checks = checklist(_vuln(EVALS))
    path = attack_path(GRAPH_PATH, checks, _vuln(EVALS), None, {"label": "Payments", "assumed": False})
    assert [(s["kind"], s["certainty"]) for s in path["steps"]] == [
        ("hop", "observed"), ("hop", "observed"), ("hop", "unknown"),
        ("condition", "unknown"), ("condition", "observed"),  # unverified conditions first
        ("exploit", "unknown"), ("impact", "observed"),
    ]
    assert path["steps"][0]["detail"] == "port 443 · naabu"

    confirmed = SimpleNamespace(verdict=SimpleNamespace(value="confirmed"))
    proven = attack_path(GRAPH_PATH, checks, _vuln(EVALS), confirmed, None)
    assert proven["proven"] is True and proven["steps"][-1]["certainty"] == "proven"


def test_checklist_orders_required_first_and_joins_verification():
    tasks = [{"precondition_id": "perm", "tier": "needs_host_evidence", "tier_reason": "host", "status": "pending"}]
    items = checklist(_vuln(EVALS, tasks=tasks))
    assert [(i["id"], i["required"], i["status"]) for i in items] == [
        ("perm", True, "unknown"), ("fu-enabled", True, "holds"), ("banner", False, "holds")]
    assert items[0]["verification"]["tier"] == "needs_host_evidence"
    assert items[1]["observed_value"] == "true" and items[1]["evidence_source"] == "vanguard_readonly"


def test_break_points_cheapest_first():
    options = break_points(checklist(_vuln(EVALS)), GRAPH_PATH, _vuln(EVALS))
    assert [(o["effort"], o["action"]) for o in options] == [
        ("config", "Disable or remove fileupload where it is not needed"),
        ("config", "Change the runtime flag so this condition no longer holds"),
        ("network", "Close or restrict port 443 at 8.8.4.4 from the internet"),
        ("patch", "Upgrade express-fileupload to 1.5.1"),
    ]
    assert options[0]["certain"] is True and options[1]["certain"] is False  # unknown condition: maybe moot


# ── Endpoint ────────────────────────────────────────────────────────────────

@pytest.fixture()
def client(monkeypatch):
    pytest.importorskip("sqlalchemy")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    import app.models  # noqa: F401
    from app.api import deps
    from app.api.routes import vulnerabilities
    from app.db.database import Base, get_db
    from app.models.asset import Asset, AssetType
    from app.models.organization import Organization
    from app.models.user import User, UserRole
    from app.models.vulnerability import Severity, Vulnerability
    from app.services import graph_service

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    s = Session()
    s.add(Organization(id=1, name="Acme"))
    s.add(Asset(id=10, organization_id=1, name="vm", value="i-0abc", asset_type=AssetType.CLOUD_RESOURCE))
    s.add(Vulnerability(id=100, title="RCE", severity=Severity.CRITICAL, asset_id=10, cve_id="CVE-2026-1234",
                        metadata_=_vuln(EVALS).metadata_))
    s.commit()
    s.close()

    calls = []

    class FakeGraph:
        def __init__(self, up):
            self.up = up

        def connect(self):
            return self.up

        def get_attack_paths(self, org_id, target_asset_id=None, limit=20):
            calls.append((org_id, target_asset_id, limit))
            return [GRAPH_PATH]

    state = {"up": True}
    monkeypatch.setattr(graph_service, "get_graph_service", lambda: FakeGraph(state["up"]))
    api = FastAPI()
    api.include_router(vulnerabilities.router)

    def db_override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    user = User(id=1, email="a@acme.com", username="a", hashed_password="x", organization_id=1,
                is_superuser=False, role=UserRole.ANALYST)
    api.dependency_overrides[get_db] = db_override
    api.dependency_overrides[deps.get_current_active_user] = lambda: user
    c = TestClient(api)
    c.calls, c.state = calls, state
    return c


def test_endpoint_uses_the_target_assets_path_and_survives_a_graph_outage(client):
    view = client.get("/vulnerabilities/100/analyst-view").json()
    assert client.calls == [(1, 10, 1)]
    assert view["attack_path"]["from_graph"] is True
    assert view["verdict"].startswith("Critical, fix by Dec 25, 2026.")
    assert [b["effort"] for b in view["break_points"]][-1] == "patch"

    client.state["up"] = False
    down = client.get("/vulnerabilities/100/analyst-view").json()
    assert down["attack_path"]["note"] == "Attack graph unavailable"
    assert "No internet path in the graph" in down["verdict"]
    assert client.get("/vulnerabilities/999/analyst-view").status_code == 404


def test_break_points_skip_conditions_that_are_already_broken_or_optional():
    evals = [
        _eval("auth", "Login is not required", "unsatisfied", "auth.required"),  # already broken
        _eval("cmp", "Debug component installed", "satisfied", "components.debug.enabled", blocker=False),
    ]
    options = break_points(checklist(_vuln(evals)), None, _vuln(evals))
    assert [o["effort"] for o in options] == ["patch"]
