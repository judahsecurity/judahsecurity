"""q4: accepted drafts in the findings report (HTML/PDF template, Word), safe links,
report download headers, and finding-route fixes found on the way."""

from io import BytesIO
from types import SimpleNamespace

import pytest
from docx import Document
from fastapi import FastAPI
from fastapi.testclient import TestClient
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_current_active_user, get_db, require_analyst
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.user import User, UserRole  # noqa: F401 - FK metadata
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.services import report_drafts
from app.services.report_service import TEMPLATE_DIR, ReportService, safe_references


def _finding(**kw):
    base = dict(
        id=1, asset_id=10, title="Stored XSS", description="d", severity=Severity.HIGH,
        status=SimpleNamespace(value="open"), cvss_score=None, cvss_vector=None, cve_id=None,
        cwe_id=None, references=["https://owasp.org/x", "javascript:alert(document.domain)",
                                 {"url": "data:text/html,<b>x</b>", "title": "data link"},
                                 {"url": "https://cwe.mitre.org/79", "title": "CWE-79"}],
        detected_by="agent", evidence="e", proof_of_concept=None, remediation=None,
        first_detected=None, last_detected=None, is_manual=False, impact=None,
        affected_component=None, steps_to_reproduce=None, tags=[], metadata_={})
    base.update(kw)
    return SimpleNamespace(**base)


class _Q:
    def __init__(self, rows):
        self.rows = rows

    def filter(self, *_a):
        return self

    def all(self):
        return list(self.rows)


class _Db:
    def __init__(self, findings, assets):
        self.findings, self.assets = findings, assets

    def query(self, model):
        return _Q(self.assets if model is Asset else self.findings)


def _asset():
    return SimpleNamespace(id=10, value="app.example.com", name="app.example.com",
                           asset_type=SimpleNamespace(value="domain"), ip_address=None, city=None,
                           country=None, risk_score=1, first_seen=None, last_seen=None)


def _service(findings):
    service = ReportService.__new__(ReportService)
    service.db = _Db(findings, [_asset()])
    service.jinja_env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)),
                                    autoescape=select_autoescape(["html", "xml"]))
    return service


def _with_accepted(finding, markdown, *, stale=False):
    digest = report_drafts.draft_evidence_digest(finding)
    finding.metadata_ = {"report_draft": {"status": "accepted", "markdown": markdown,
                                          "reviewed_by": "ana@example.test",
                                          "evidence_digest": "0" * 64 if stale else digest}}
    return finding


def test_safe_references_only_link_http_urls():
    refs = safe_references(_finding().references)
    assert refs[0] == {"title": "https://owasp.org/x", "url": "https://owasp.org/x"}
    assert refs[1] == {"title": "javascript:alert(document.domain)", "url": None}
    assert refs[2] == {"title": "data link", "url": None}
    assert refs[3]["url"] == "https://cwe.mitre.org/79"
    assert safe_references(None) == [] and safe_references("x") == []


def test_html_report_has_no_script_links_and_shows_accepted_report_as_text():
    finding = _with_accepted(_finding(), "## Report\n<img src=x onerror=alert(1)>", stale=True)
    html = _service([finding]).generate_findings_report_html([1])
    assert 'href="javascript' not in html and 'href="data:' not in html
    assert 'href="https://owasp.org/x"' in html
    assert "javascript:alert(document.domain)" in html  # still listed, as text
    assert "Accepted Report" in html and "ana@example.test" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html and "<img src=x" not in html
    assert "Out of date" in html


def test_docx_report_carries_accepted_report():
    finding = _with_accepted(_finding(), "## Report\nBody text")
    data = _service([finding]).generate_findings_report_docx([1])
    text = "\n".join(p.text for p in Document(BytesIO(data)).paragraphs)
    assert "Accepted report" in text and "Body text" in text and "Out of date" not in text
    assert "https://cwe.mitre.org/79" in text and "data link" in text
    stale = _with_accepted(_finding(), "## Report\nBody text", stale=True)
    text = "\n".join(p.text for p in Document(BytesIO(
        _service([stale]).generate_findings_report_docx([1]))).paragraphs)
    assert "Out of date" in text


def test_report_without_accepted_draft_has_no_section():
    finding = _finding(metadata_={"report_draft": {"status": "draft", "markdown": "# not yet"}})
    html = _service([finding]).generate_findings_report_html([1])
    assert "Accepted Report" not in html and "not yet" not in html


# ------------------------------------------------------------- routes

ORG, OTHER = 7, 8


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in (Organization, Asset, Vulnerability):
        model.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add_all([Asset(id=1, name="a", value='a"b\r\nX-Evil: 1例.test', asset_type=AssetType.DOMAIN,
                          organization_id=ORG),
                    Asset(id=2, name="x", value="x.test", asset_type=AssetType.DOMAIN, organization_id=OTHER)])
        db.flush()
        db.add(Vulnerability(id=12, title="t", severity=Severity.HIGH, asset_id=1, metadata_={}))
        db.add(Vulnerability(id=13, title="u", severity=Severity.LOW, asset_id=1, metadata_={}))
        db.commit()
    user = SimpleNamespace(id=2, email="a@example.test", username="a", organization_id=ORG,
                           is_superuser=False, role=UserRole.ANALYST, is_active=True,
                           must_change_password=False, full_name=None)
    from app.api.routes import reports, vulnerabilities

    app = FastAPI()
    app.include_router(reports.router)
    app.include_router(vulnerabilities.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[get_current_active_user] = lambda: user
    app.dependency_overrides[require_analyst] = lambda: user
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda *a, **k: None)
    yield SimpleNamespace(client=TestClient(app), factory=factory, user=user)


def test_report_download_headers_are_safe(env, monkeypatch):
    from app.services import report_service

    monkeypatch.setattr(report_service.ReportService, "generate_asset_report_html",
                        lambda self, **k: "<html>ok</html>")
    monkeypatch.setattr(report_service.ReportService, "generate_asset_report_docx",
                        lambda self, **k: b"PK")
    resp = env.client.get("/reports/assets/1/report?format=html")
    assert resp.status_code == 200
    disposition = resp.headers["content-disposition"]
    assert '"' not in disposition.split('filename="', 1)[1][:-1]
    assert "\r" not in disposition and "\n" not in disposition and "X-Evil:" not in str(resp.headers.keys())
    assert "default-src 'none'" in resp.headers["content-security-policy"]
    assert "sandbox" in resp.headers["content-security-policy"]
    resp = env.client.get("/reports/assets/1/report?format=docx")
    assert resp.status_code == 200
    assert 'filename="findings_report_a_b_X-Evil_1_.test.docx"' in resp.headers["content-disposition"]


def test_duplicates_route_refuses_another_organization(env, monkeypatch):
    import app.services.finding_deduplication_service as dedup

    seen = {}

    class FakeDedup:
        def deduplicate_findings_for_organization(self, organization_id, dry_run):
            seen["org"] = organization_id
            return {"groups": []}

    monkeypatch.setattr(dedup, "get_deduplication_service", lambda db: FakeDedup())
    resp = env.client.get(f"/vulnerabilities/duplicates?organization_id={OTHER}&dry_run=false")
    assert resp.status_code == 403 and "org" not in seen
    assert env.client.get("/vulnerabilities/duplicates").status_code == 200 and seen["org"] == ORG


def test_bulk_update_validates_before_changing_anything(env, monkeypatch):
    import app.api.routes.vulnerabilities as routes

    monkeypatch.setattr(routes, "check_org_access", lambda db, user, asset_id: True)
    resp = env.client.post("/vulnerabilities/bulk-update",
                           json={"vulnerability_ids": [12, 13], "status": "pwned", "assigned_to": "x"})
    assert resp.status_code == 422
    resp = env.client.post("/vulnerabilities/bulk-update",
                           json={"vulnerability_ids": [12], "remediation_deadline": "tomorrow"})
    assert resp.status_code == 422
    with env.factory() as db:
        assert db.get(Vulnerability, 12).assigned_to is None
        assert db.get(Vulnerability, 12).status == VulnerabilityStatus.OPEN
