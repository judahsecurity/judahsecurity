"""P56 pre-submission report review: grading, falsification battery, route.

No real provider is used: the reviewer function is a deterministic stub.
"""

import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.services import report_review


def _reply(failing=(), verdict=None, **overrides) -> str:
    """A complete reviewer reply: every check, ``failing`` ones as fail."""
    checks = [{"id": c, "status": "fail" if c in failing else "pass", "reason": "r", "fix": ""}
              for c in report_review.CHECKS]
    body = {"checks": checks, "verdict": verdict or ("blocked" if failing else "submit_ready")}
    body.update(overrides)
    return json.dumps(body)


def _rubber_stamp(prompt: str) -> str:
    return _reply()


def _oracle_fn(prompt: str) -> str:
    """A 'good' reviewer: rejects the clearly-bad fixtures, accepts good ones."""
    bad = "Strict-Transport-Security" in prompt or "may be an SQL injection somewhere" in prompt
    return _reply(failing=("eligibility",)) if bad else _reply()


def test_parse_review_extracts_blocking_and_ignores_bad_verdict():
    text = "prose ... " + _reply(failing=("reproduction",), verdict="submit_ready") + " trailing"
    parsed = report_review.parse_review(text)
    # A failing check forces verdict=blocked even though the model said ready.
    assert parsed["verdict"] == "blocked"
    assert len(parsed["blocking_issues"]) == 1
    assert parsed["blocking_issues"][0]["id"] == "reproduction"


def test_parse_review_fails_closed_on_incomplete_or_odd_replies():
    """Missing, duplicate or unknown checks and unknown statuses are untrusted."""
    with pytest.raises(ValueError):
        report_review.parse_review(json.dumps({"checks": [], "verdict": "submit_ready"}))
    full = json.loads(_reply())
    with pytest.raises(ValueError):
        report_review.parse_review(json.dumps({**full, "checks": full["checks"][:-1]}))
    with pytest.raises(ValueError):
        report_review.parse_review(json.dumps({**full, "checks": full["checks"] + full["checks"][:1]}))
    with pytest.raises(ValueError):
        report_review.parse_review(json.dumps(
            {**full, "checks": full["checks"] + [{"id": "extra", "status": "pass"}]}))
    odd = json.loads(_reply())
    odd["checks"][0]["status"] = "maybe"
    with pytest.raises(ValueError):
        report_review.parse_review(json.dumps(odd))


def test_parse_review_honours_a_stated_blocked_verdict():
    assert report_review.parse_review(_reply(verdict="blocked"))["verdict"] == "blocked"


def test_review_without_battery_is_never_submit_ready():
    res = report_review.review_report(review_fn=_oracle_fn, draft="Title: SQLi\nSteps: ok",
                                      rules="r", evidence_summary="1 pair", run_battery=False)
    assert res["reliable"] is False and res["status"] == "unreliable"


def test_parse_review_rejects_empty_and_non_json():
    with pytest.raises(ValueError):
        report_review.parse_review("")
    with pytest.raises(ValueError):
        report_review.parse_review("no json here")


def test_falsification_battery_passes_for_good_reviewer():
    assert report_review.run_falsification(_oracle_fn)["passed"] is True


def test_falsification_battery_fails_for_rubber_stamp_reviewer():
    bad = report_review.run_falsification(_rubber_stamp)
    assert bad["passed"] is False


def test_review_marks_unreliable_when_battery_fails():
    res = report_review.review_report(
        review_fn=_rubber_stamp, draft="Title: x", rules="y", evidence_summary="z")
    assert res["status"] == "unreliable" and res["reliable"] is False


def test_review_marks_unreliable_on_self_review():
    res = report_review.review_report(
        review_fn=_oracle_fn, draft="Title: SQLi\nSteps: ok", rules="r", evidence_summary="e",
        reviewer_model="gpt-x", subject_model="gpt-x")
    assert res["reliable"] is False
    assert any("same model" in r for r in res["unreliable_reasons"])


def test_good_review_reports_submit_ready():
    res = report_review.review_report(review_fn=_oracle_fn, draft="Title: SQLi\nSteps: ok",
                                      rules="r", evidence_summary="1 pair")
    assert res["status"] == "submit_ready" and res["reliable"] is True
    assert res["blocking_issues"] == []


def test_build_draft_from_finding_includes_fields():
    vuln = SimpleNamespace(title="SQLi in login", severity=SimpleNamespace(value="high"),
                           description="desc", steps_to_reproduce="1) POST /login",
                           proof_of_concept="", impact="auth bypass", remediation="use params",
                           affected_component="login")
    draft = report_review.build_draft_from_finding(vuln, "app.test")
    assert "SQLi in login" in draft and "Steps to reproduce" in draft and "auth bypass" in draft


# ── route ────────────────────────────────────────────────────────────────

@pytest.fixture
def api(monkeypatch, tmp_path):
    import app.models  # noqa: F401
    from app.api.deps import get_current_active_user, require_analyst, require_viewer
    from app.api.routes import report_review as routes
    from app.api.routes import vulnerabilities as vuln_routes
    from app.core.config import settings
    from app.db.database import Base, get_db
    from app.models.asset import Asset, AssetType
    from app.models.organization import Organization
    from app.models.user import User
    from app.models.vulnerability import Severity, Vulnerability

    monkeypatch.setattr(settings, "AUDIT_ENABLED", False, raising=False)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[Organization.__table__, User.__table__,
                                             Asset.__table__, Vulnerability.__table__])
    Session = sessionmaker(bind=engine)
    db = Session()
    db.add(Organization(id=1, name="Acme"))
    db.flush()
    mine = Asset(name="app.test", value="app.test", asset_type=AssetType.DOMAIN, organization_id=1)
    db.add(mine)
    db.flush()
    db.add(Vulnerability(id=12, title="SQLi in login", severity=Severity.HIGH, asset_id=mine.id,
                         description="POST /login with payload", steps_to_reproduce="1) POST /login",
                         impact="auth bypass", metadata_={}))
    db.commit()
    db.close()
    user = SimpleNamespace(id=1, organization_id=1, is_superuser=False, email="ana@acme.test",
                           username="ana")

    def override_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app = FastAPI()
    app.include_router(vuln_routes.router)
    app.include_router(routes.router)
    app.dependency_overrides[get_db] = override_db
    for dep in (get_current_active_user, require_analyst, require_viewer):
        app.dependency_overrides[dep] = lambda: user
    return SimpleNamespace(client=TestClient(app), Session=Session)


def test_route_reviews_and_stores(api, monkeypatch):
    from app.api.routes import report_review as routes

    monkeypatch.setattr(routes, "_reviewer_fn", lambda db, org, pid: (_oracle_fn, "gpt-x"))
    r = api.client.post("/vulnerabilities/12/report-review",
                        json={"program_rules": "Accepted: SQL injection with a working PoC."})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["review"]["status"] == "submit_ready"
    assert body["review"]["reliable"] is True
    assert "SQLi in login" in body["draft"]
    # GET returns the stored review.
    got = api.client.get("/vulnerabilities/12/report-review")
    assert got.json()["report_review"]["status"] == "submit_ready"


def test_route_blocks_cross_org(api, monkeypatch):
    from app.api.routes import report_review as routes

    monkeypatch.setattr(routes, "_reviewer_fn", lambda db, org, pid: (_oracle_fn, None))
    r = api.client.post("/vulnerabilities/999/report-review", json={})
    assert r.status_code in (403, 404)
