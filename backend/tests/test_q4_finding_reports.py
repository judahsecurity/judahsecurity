"""q4: reporter drafts tied to evidence, accepted drafts in deliverables, run counts."""

import csv
import io
import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_current_active_user, get_db
from app.models.asset import Asset, AssetType
from app.models.organization import Organization  # noqa: F401 - FK metadata
from app.models.project_settings import ProjectSettings
from app.models.user import User, UserRole  # noqa: F401 - FK metadata
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.services import findings_export, report_drafts
from app.services.agent import reporter_agent, run_report, run_report_html

ORG, OTHER = 7, 8


class FakeLLM:
    def __init__(self, replies):
        self.replies = list(replies)

    async def ainvoke(self, messages):
        return SimpleNamespace(content=self.replies.pop(0))


# ------------------------------------------------------------- pure helpers


def test_truncate_closes_an_open_code_fence():
    text = "## PoC\n\n```http\nGET /a HTTP/1.1\n" + "X-Long: " + "a" * 500 + "\n```\n\nAfter"
    out = report_drafts.truncate_markdown(text, 60)
    assert report_drafts.open_fence(out) is None
    assert out.endswith(report_drafts.TRUNCATED_NOTE)
    assert "```\n\n" + report_drafts.TRUNCATED_NOTE in out
    # Tilde fences and longer backtick fences are closed with the same marker.
    out = report_drafts.truncate_markdown("~~~~\n" + "b\n" * 200, 40)
    assert "\n~~~~\n" in out and report_drafts.open_fence(out) is None
    # Short text is unchanged; a closed fence is left alone.
    assert report_drafts.truncate_markdown("```\nx\n```", 100) == "```\nx\n```"


def test_open_fence_rules():
    assert report_drafts.open_fence("```\ncode") == "```"
    assert report_drafts.open_fence("```\ncode\n```") is None
    assert report_drafts.open_fence("````\n```\n") == "````"  # a shorter run does not close
    assert report_drafts.open_fence("~~~\n```\n") == "~~~"  # another character does not close
    assert report_drafts.open_fence("``` a`b\ntext") is None  # not a fence (backtick in info)


def test_embed_markdown_neutralises_html_links_and_headings():
    md = ("# Title\n<img src=x onerror=alert(1)>\n[click](javascript:alert(1)) "
          "[ok](https://example.test)\n[ref]: data:text/html,x\n```\n<b>kept in code</b>\n```")
    out = report_drafts.embed_markdown(md, heading_floor=4)
    assert "<img" not in out and "&lt;img" in out
    assert "javascript:" not in out and "blocked-javascript-" in out
    assert "data:text" not in out
    assert "(https://example.test)" in out
    assert out.startswith("#### Title")
    assert "<b>kept in code</b>" in out  # code is shown as written
    # An unclosed fence in the source is closed so the host document survives.
    assert report_drafts.open_fence(report_drafts.embed_markdown("```\nopen")) is None


def _vuln(**kw):
    base = dict(metadata_={}, evidence="HTTP/1.1 200", proof_of_concept="curl x",
                steps_to_reproduce="1. go")
    base.update(kw)
    return SimpleNamespace(**base)


def test_draft_view_marks_draft_stale_when_evidence_changes():
    vuln = _vuln()
    digest = report_drafts.draft_evidence_digest(vuln)
    vuln.metadata_ = {"report_draft": {"status": "accepted", "markdown": "# R", "evidence_digest": digest}}
    view = report_drafts.draft_view(vuln)
    assert view["stale"] is False and view["evidence_digest_current"] == digest
    vuln.evidence = "HTTP/1.1 500"
    assert report_drafts.draft_view(vuln)["stale"] is True
    assert report_drafts.accepted_draft(vuln)["stale"] is True
    # Bound evidence counts too.
    vuln2 = _vuln(metadata_={})
    before = report_drafts.draft_evidence_digest(vuln2)
    vuln2.metadata_ = {"evidence": {"version": 1, "bindings": [
        {"snapshot": {"sha256": "ab" * 32}, "role": "proof"}]}}
    assert report_drafts.draft_evidence_digest(vuln2) != before
    # A draft stored before digests existed is "unknown", not stale.
    legacy = _vuln(metadata_={"report_draft": {"status": "draft", "markdown": "x"}})
    assert report_drafts.draft_view(legacy)["stale"] is None
    # Only accepted drafts are used by deliverables.
    assert report_drafts.accepted_draft(legacy) is None
    assert report_drafts.draft_view(_vuln()) is None


def test_reporter_prompt_has_the_report_sections_and_rules():
    prompt = reporter_agent.SYSTEM_PROMPT
    for section in ("Measured impact", "Proof of concept", "Root cause", "Duplicate check",
                    "Expected vs observed", "temporary mitigation", "lasting fix"):
        assert section.lower() in prompt.lower(), section
    assert "new" in prompt and "live tests" in prompt
    assert "verification level" in prompt and "confidence" in prompt and "severity" in prompt


# ------------------------------------------------------------- DB + routes


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (ProjectSettings, Asset, Vulnerability):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add_all([Asset(id=1, name="app.test", value="app.test", asset_type=AssetType.DOMAIN,
                          organization_id=ORG),
                    Asset(id=2, name="x.test", value="x.test", asset_type=AssetType.DOMAIN,
                          organization_id=OTHER)])
        db.flush()
        db.add(Vulnerability(id=12, title="SQLi in login", severity=Severity.HIGH, asset_id=1,
                             evidence="HTTP/1.1 500 syntax error", metadata_={}))
        db.add(Vulnerability(id=13, title="Other org", severity=Severity.LOW, asset_id=2, metadata_={}))
        db.commit()
    import app.db.database as database

    monkeypatch.setattr(database, "SessionLocal", factory)
    audits = []
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda action, **k: audits.append((action, k)))
    import app.api.routes.vulnerabilities as vuln_routes

    monkeypatch.setattr(vuln_routes, "check_org_access", lambda db, user, asset_id: (
        db.query(Asset).filter(Asset.id == asset_id, Asset.organization_id == user.organization_id).first()
        is not None))
    analyst = SimpleNamespace(id=2, email="analyst@example.test", organization_id=ORG, is_superuser=False,
                              role=UserRole.ANALYST, is_active=True, must_change_password=False)
    app = FastAPI()
    from app.api.routes import agent_reporter

    app.include_router(agent_reporter.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[get_current_active_user] = lambda: analyst
    yield SimpleNamespace(client=TestClient(app), factory=factory, audits=audits)


@pytest.mark.asyncio
async def test_reporter_stores_evidence_digest_and_closes_fences(env):
    report = "# R\n\n```http\n" + "A" * (reporter_agent.MAX_DRAFT_CHARS + 50)
    draft = await reporter_agent.draft_for_finding(12, ORG, llm=FakeLLM([json.dumps({"report": report})]))
    assert draft["evidence_digest"]
    assert len(draft["markdown"]) <= reporter_agent.MAX_DRAFT_CHARS
    assert report_drafts.open_fence(draft["markdown"]) is None
    with env.factory() as db:
        vuln = db.get(Vulnerability, 12)
        assert report_drafts.draft_view(vuln)["stale"] is False


def test_draft_routes_show_staleness_and_acknowledge(env):
    client = env.client
    assert client.put("/vulnerabilities/12/report-draft", json={"markdown": "# Report\n\nBody"}).status_code == 200
    body = client.get("/vulnerabilities/12/report-draft").json()["report_draft"]
    assert body["stale"] is False and body["evidence_digest"] == body["evidence_digest_current"]
    with env.factory() as db:
        db.get(Vulnerability, 12).evidence = "HTTP/1.1 200 fixed"
        db.commit()
    body = client.get("/vulnerabilities/12/report-draft").json()["report_draft"]
    assert body["stale"] is True
    # Accepting does not clear staleness; an explicit acknowledgement does.
    body = client.put("/vulnerabilities/12/report-draft", json={"status": "accepted"}).json()["report_draft"]
    assert body["status"] == "accepted" and body["stale"] is True
    body = client.put("/vulnerabilities/12/report-draft",
                      json={"acknowledge_evidence": True}).json()["report_draft"]
    assert body["stale"] is False and body["evidence_acknowledged_by"] == "analyst@example.test"
    assert any(a == "finding.report_draft.review" and k["detail"]["acknowledged_evidence"]
               for a, k in env.audits)
    # Empty markdown is refused; another org's finding is not reachable.
    assert client.put("/vulnerabilities/12/report-draft", json={"markdown": "  "}).status_code == 422
    assert client.get("/vulnerabilities/13/report-draft").status_code == 403


def test_findings_export_carries_accepted_report(env):
    with env.factory() as db:
        vuln = db.get(Vulnerability, 12)
        digest = report_drafts.draft_evidence_digest(vuln)
        vuln.metadata_ = {"report_draft": {"status": "accepted", "markdown": "-cmd|' /C calc'!A0\n```\nx",
                                           "evidence_digest": digest}}
        db.commit()
        db.refresh(vuln)
        row = findings_export.finding_row(vuln)
    assert row["report_draft_status"] == "accepted" and row["report_draft_stale"] is False
    assert row["accepted_report"].startswith("-cmd")
    out = "".join(findings_export.stream_csv(lambda ids: [vuln], [12]))
    parsed = list(csv.DictReader(io.StringIO(out)))[0]
    assert parsed["accepted_report"].startswith("'-cmd")  # spreadsheet formula injection
    assert parsed["report_draft_status"] == "accepted"


def test_findings_export_closes_fence_when_report_is_cut(monkeypatch):
    monkeypatch.setattr(findings_export, "MAX_REPORT_CHARS", 40)
    vuln = _vuln(id=1, title="t", severity=Severity.LOW, oracle_opes_category=None,
                 status=VulnerabilityStatus.OPEN, asset_id=1, template_id=None, cve_id=None, cwe_id=None,
                 cvss_score=None, detected_by=None, first_detected=None, created_at=None,
                 last_detected=None, sev_level=None, sev_status=None, description=None)
    vuln.metadata_ = {"report_draft": {"status": "accepted", "markdown": "```\n" + "y\n" * 100}}
    row = findings_export.finding_row(vuln)
    assert report_drafts.open_fence(row["accepted_report"]) is None


def _proof(**kw):
    base = {"id": 5, "title": "IDOR <b>", "severity": "high", "status": "open", "asset": "app.test",
            "affected_component": None, "verification_level": "exploit_verified", "poe_level": 3,
            "confirmed": True, "validation": None, "proof_packet": None,
            "evidence": {"count": 0, "intact": True, "roles": [], "indicators_found": 0,
                         "indicators_missing": 0},
            "created_here": True, "retests": [], "steps_to_reproduce": None, "proof_of_concept": None,
            "impact": None, "accepted_report": None}
    base.update(kw)
    return base


def _outcome():
    return {"session_id": "s1", "title": "t", "status": "completed", "runs": 1,
            "findings": {"total": 3, "confirmed": 1,
                         "by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0,
                                         "unrated": 1},
                         "invalid": 1, "by_verification": {"exploit_verified": 1, "none": 1}},
            "usage": {}, "tool_calls": {}}


def test_run_report_includes_accepted_report_and_counts():
    accepted = {"markdown": "# Write-up\n<script>x</script>\n[a](javascript:alert(1))",
                "stale": True, "reviewed_by": "ana"}
    frontier = {"total": 0, "tested": 0, "untested": [], "waived": []}
    md = run_report.render(_outcome(), [_proof(accepted_report=accepted)], frontier, None)
    assert "**Accepted report** (reviewed by ana)" in md
    assert "Out of date" in md
    assert "<script>" not in md and "javascript:" not in md
    assert "#### Write-up" in md
    assert "unrated 1" in md and "1 triaged invalid (not counted)" in md
    assert "By verification level: exploit\\_verified 1, none 1" in md
    html = run_report_html.render_html(_outcome(), [_proof(accepted_report=accepted)], frontier, None)
    assert "Accepted report" in html and "&lt;script&gt;" in html and "<script>" not in html
    assert "Out of date" in html and "unrated 1" in html and "exploit_verified 1" in html


# ------------------------------------------------------------- run outcome counts


def test_run_outcome_leaves_invalid_findings_out_of_severity_counts(monkeypatch):
    from app.services.agent import run_outcome

    rows = [
        SimpleNamespace(id=1, title="a", severity=Severity.CRITICAL, status=VulnerabilityStatus.FALSE_POSITIVE,
                        verification_level=None, metadata_={"session_id": "s1"}),
        SimpleNamespace(id=2, title="b", severity=Severity.HIGH, status=VulnerabilityStatus.OPEN,
                        verification_level="exploit_verified", metadata_={"session_id": "s1"}),
        SimpleNamespace(id=3, title="c", severity="weird", status=VulnerabilityStatus.OPEN,
                        verification_level=None, metadata_={"session_id": "s1"}),
        SimpleNamespace(id=4, title="d", severity=Severity.HIGH, status=VulnerabilityStatus.OPEN,
                        verification_level=None, metadata_={"session_id": "s1", "duplicate_of": 2}),
    ]
    monkeypatch.setattr(run_outcome, "session_findings", lambda db, org, sid: rows)
    monkeypatch.setattr(run_outcome, "_usage", lambda *a: {"cost_usd": 0.0})
    monkeypatch.setattr(run_outcome, "_skill_misses", lambda *a: None)

    class Q:
        def __init__(self, *a):
            pass

        def filter(self, *a, **k):
            return self

        def order_by(self, *a):
            return self

        def first(self):
            return None

        def all(self):
            return []

    db = SimpleNamespace(query=lambda *a: Q())
    out = run_outcome.build_outcome(db, ORG, "s1")
    f = out["findings"]
    assert f["by_severity"]["critical"] == 0 and f["by_severity"]["high"] == 1
    assert f["by_severity"]["unrated"] == 1 and f["by_severity"]["info"] == 0
    assert f["invalid"] == 2 and f["total"] == 4
    assert f["by_verification"] == {"exploit_verified": 1, "none": 1}
