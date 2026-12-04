"""Evidence files: capture import, login-form analysis, web-secret rules."""

import pytest

pytest.importorskip("sqlalchemy")
pytest.importorskip("bs4")

from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.db.database import Base  # noqa: E402
import app.models  # noqa: E402,F401
from app.models.asset import Asset, AssetType  # noqa: E402
from app.models.organization import Organization  # noqa: E402
from app.models.screenshot import Screenshot  # noqa: E402
from app.models.sitemap_entry import KIND_API, KIND_EXTERNAL, SitemapEntry, SitemapEvidence  # noqa: E402
from app.models.vulnerability import Vulnerability  # noqa: E402
from app.services.login_page_analysis import analyze_page_html  # noqa: E402
from app.services.sitemap_evidence_service import (  # noqa: E402
    entry_detail,
    import_capture,
    normalize_capture,
)

SITE_KEY = "6LeTESTsAAAAAMD7vl9ZvoLvWeZQEI29vG984W-u"
FAKE_AWS = "AKIAABCDEFGHIJKLMNOP"

LOGIN_HTML = """<html><head><title>Partner Portal</title></head><body>
<form class="form-horizontal" action="/login" method="post">
  <input type="hidden" name="authenticity_token" value="tok-value-should-not-be-kept">
  <input class="form-control" placeholder="Enter Email" type="email" name="session[email]" id="session_email">
  <input class="form-control" placeholder="Enter Password" type="password" name="session[password]">
  <a href="/password_resets/new">forgot password?</a>
  <input type="submit" name="commit" value="Log In">
</form>
<iframe src="https://www.recaptcha.net/recaptcha/api/fallback?k=%s" name="ReCAPTCHA"></iframe>
<script src="/assets/app.js"></script>
</body></html>""" % SITE_KEY

REGISTER_HTML = """<html><head><title>Video Training</title></head><body>
<h1>Video Training</h1>
<form action="/videotraining/users" method="post">
  <label for="fn">Firstname</label><input id="fn" name="user[first_name]" placeholder="Enter First Name">
  <label for="em">Email</label><input id="em" type="email" name="user[email]">
  <label for="em2">Email confirmation</label><input id="em2" type="email" name="user[email_confirmation]">
  <label for="pw">Password</label><input id="pw" type="password" name="user[password]">
  <label for="pw2">Password confirmation</label><input id="pw2" type="password" name="user[password_confirmation]">
  <button type="submit">Create Account</button>
</form></body></html>"""


def _capture():
    return {"requests": [
        {
            "requested_url": "https://partners.example.com/login",
            "resolved_url": "https://partners.example.com/login",
            "method": "GET", "headers": None, "body": "",
            "was_intercepted": "false", "was_modified": "false", "notes": "",
            "last_seen": "2026-11-23T08:11:56Z",
            "response": {
                "status_code": "200",
                "headers": {"content-type": ["text/html; charset=utf-8"],
                            "set-cookie": ["_session=abc123; HttpOnly"]},
                "body": LOGIN_HTML,
            },
        },
        {
            "requested_url": "https://partners.example.com",
            "resolved_url": "https://partners.example.com/login",
            "method": "GET", "headers": {"Cookie": "_session=abc123"}, "body": "",
            "response": {"status_code": 302, "headers": {"location": ["/login"]}, "body": ""},
        },
        {
            "requested_url": "https://partners.example.com/assets/app.js",
            "resolved_url": "https://partners.example.com/assets/app.js",
            "method": "GET", "headers": {}, "body": "",
            "response": {"status_code": 200,
                         "headers": {"content-type": ["application/javascript"]},
                         "body": 'var cfg={region:"us-east-1",key:"%s"};' % FAKE_AWS},
        },
        {
            "requested_url": "https://partners.example.com/api/session/check",
            "resolved_url": "https://partners.example.com/api/session/check",
            "method": "POST", "headers": {}, "body": "{}",
            "response": {"status_code": 200,
                         "headers": {"content-type": ["application/json"]},
                         "body": '{"ok":true}'},
        },
        {
            "requested_url": "https://www.google-analytics.com/g/collect?v=2&tid=G-X",
            "resolved_url": "https://www.google-analytics.com/g/collect?v=2&tid=G-X",
            "method": "POST", "headers": {}, "body": "",
            "response": {"status_code": 204, "headers": {}, "body": ""},
        },
        {
            "requested_url": "blob:https://partners.example.com/44660f05",
            "resolved_url": "blob:https://partners.example.com/44660f05",
            "method": "GET", "headers": {}, "body": "", "response": {},
        },
    ]}


@pytest.fixture()
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, Asset.__table__, Screenshot.__table__,
        SitemapEntry.__table__, SitemapEvidence.__table__, Vulnerability.__table__,
    ])
    session = sessionmaker(bind=engine)()
    session.add(Organization(id=1, name="Acme"))
    session.add(Asset(id=10, organization_id=1, name="partners.example.com",
                      value="partners.example.com", asset_type=AssetType.SUBDOMAIN))
    session.commit()
    yield session
    session.close()


def test_login_form_is_classified_with_fields_and_captcha():
    out = analyze_page_html(LOGIN_HTML, "https://partners.example.com/login")
    assert out["page_type"] == "login" and out["has_login"]
    form = out["forms"][0]
    assert form["method"] == "POST"
    assert form["action"] == "https://partners.example.com/login"
    assert form["has_csrf_token"] is True
    roles = [f["role"] for f in form["fields"]]
    assert roles == ["email", "password"]
    assert "tok-value-should-not-be-kept" not in str(out)
    assert out["captcha"] == {"provider": "reCAPTCHA", "site_key": SITE_KEY}


def test_registration_form_is_not_called_login():
    out = analyze_page_html(REGISTER_HTML, "https://www.example.com/videotraining/register")
    assert out["page_type"] == "registration"
    labels = [f["label"] for f in out["forms"][0]["fields"]]
    assert "Password confirmation" in labels


def test_search_form_is_ignored():
    html = '<form action="/search"><input name="q" placeholder="Search"><button>Go</button></form>'
    out = analyze_page_html(html, "https://www.example.com/")
    assert out["forms"] == [] and out["has_login"] is False


def test_normalize_coerces_string_types_and_redacts_credentials():
    reqs = normalize_capture(_capture())
    first, hop = reqs[0], reqs[1]
    assert first["response"]["status_code"] == 200
    assert first["was_intercepted"] is False
    assert "abc123" not in str(first["response"]["headers"]["set-cookie"])
    assert "abc123" not in str(hop["headers"]["cookie"])


def test_import_builds_sitemap_evidence_and_findings(db):
    result = import_capture(db, 1, _capture())
    db.commit()
    assert result["asset_id"] == 10 and result["entry_id"]
    assert result["login_page"]["page_type"] == "login"
    assert result["login_page"]["captcha"] == "reCAPTCHA"
    assert result["secrets"] == 2

    entry = db.get(SitemapEntry, result["entry_id"])
    assert entry.path == "/login" and entry.has_login and entry.has_secrets

    api = db.query(SitemapEntry).filter(SitemapEntry.kind == KIND_API).all()
    # The page's own calls, first- and third-party, are its REST surface.
    assert sorted((e.host, e.method, e.path) for e in api) == [
        ("partners.example.com", "POST", "/api/session/check"),
        ("www.google-analytics.com", "POST", "/g/collect?v=EXPR&tid=EXPR"),
    ]
    assert not any(
        e.kind == KIND_EXTERNAL and "google-analytics" in e.url
        for e in db.query(SitemapEntry).all()
    )

    ev = db.query(SitemapEvidence).one()
    stored = str(ev.payload)
    assert FAKE_AWS not in stored          # real secrets are redacted
    assert SITE_KEY in stored              # public site keys are kept as served
    assert ev.request_count == 6

    vulns = {v.matcher_name: v for v in db.query(Vulnerability).all()}
    assert vulns["judah.recaptcha.1"].severity.value == "info"
    assert vulns["judah.aws_access_key.1"].severity.value == "high"
    assert FAKE_AWS not in str(vulns["judah.aws_access_key.1"].metadata_)


def test_reimport_dedupes(db):
    import_capture(db, 1, _capture())
    db.commit()
    again = import_capture(db, 1, _capture())
    db.commit()
    assert again["duplicate"] is True
    assert db.query(SitemapEvidence).count() == 1
    assert db.query(Vulnerability).count() == 2


def test_entry_detail_returns_login_secrets_and_evidence(db):
    result = import_capture(db, 1, _capture())
    db.commit()
    asset = db.get(Asset, 10)
    detail = entry_detail(db, asset, db.get(SitemapEntry, result["entry_id"]))
    assert detail["login"]["forms"][0]["purpose"] == "login"
    assert len(detail["evidence"]) == 1
    rules = {s["rule_id"] for s in detail["secrets"]}
    assert "judah.recaptcha.1" in rules
    recaptcha = next(s for s in detail["secrets"] if s["rule_id"] == "judah.recaptcha.1")
    assert SITE_KEY in recaptcha["snippet"]
    assert any(r["from"] == "https://partners.example.com" for r in detail["redirects"])


def test_every_login_page_in_a_multi_page_capture_is_flagged(db):
    cap = _capture()
    cap["requests"].insert(1, {
        "requested_url": "https://partners.example.com/videotraining/register",
        "resolved_url": "https://partners.example.com/videotraining/register",
        "method": "GET", "headers": {}, "body": "",
        "response": {"status_code": 200, "headers": {"content-type": ["text/html"]},
                     "body": REGISTER_HTML},
    })
    result = import_capture(db, 1, cap)
    db.commit()
    assert result["login_pages"] == 2
    reg = db.query(SitemapEntry).filter(SitemapEntry.path == "/videotraining/register").one()
    assert reg.has_login and reg.extra["login_page"]["page_type"] == "registration"
    detail = entry_detail(db, db.get(Asset, 10), reg)
    assert detail["login"]["page_type"] == "registration"
    assert detail["evidence"][0]["id"] == result["evidence_id"]


def test_unknown_host_is_rejected(db):
    cap = _capture()
    cap["requests"][0]["requested_url"] = "https://nothere.test/"
    with pytest.raises(LookupError):
        import_capture(db, 1, cap)
