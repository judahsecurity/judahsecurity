"""GitHub public-mention monitor: query building, grouping, review-queue upserts."""

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db.database import Base
import app.models  # noqa: F401 - register every mapped table for FK resolution
from app.models.asset import Asset, AssetType
from app.models.organization import Organization
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.services import github_mention_service as gms

AWS_KEY = "AKIAQWERTYUIOPASDFGH"  # matches aws_access_key, no placeholder words


@pytest.fixture
def factory():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    f = sessionmaker(bind=engine)
    db = f()
    db.add(Organization(id=1, name="Rockwell"))
    db.add(Asset(
        name="rockwellautomation.com", value="rockwellautomation.com",
        root_domain="rockwellautomation.com", asset_type=AssetType.DOMAIN,
        organization_id=1,
    ))
    db.commit()
    db.close()
    return f


def _item(repo, path, owner=None, fork=False):
    owner = owner or repo.split("/")[0]
    return {
        "path": path,
        "html_url": f"https://github.com/{repo}/blob/main/{path}",
        "url": f"https://api.github.com/repos/{repo}/contents/{path}?ref=abc",
        "repository": {
            "full_name": repo, "html_url": f"https://github.com/{repo}",
            "fork": fork, "owner": {"login": owner},
        },
    }


def _service(factory, search_items, files=None, monkeypatch=None):
    files = {} if files is None else files
    seen_queries = []

    def handler(request: httpx.Request):
        if request.url.path == "/search/code":
            q = request.url.params["q"]
            seen_queries.append(q)
            items = search_items(q)
            return httpx.Response(200, json={
                "total_count": len(items), "incomplete_results": False, "items": items,
            })
        content = files.get(request.url.path)
        if content is None:
            return httpx.Response(404)
        return httpx.Response(200, text=content)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    svc = gms.GitHubMentionService(
        token="t", client=client, sleep=lambda s: None, session_factory=factory,
    )
    return svc, seen_queries


def test_build_queries_quotes_dedupes_and_excludes():
    qs = gms.build_queries(
        ["rockwellautomation.com", '"Rockwell Automation"', "ROCKWELLAUTOMATION.COM"],
        exclude_owners=["RockwellAutomation"], include_dorks=False,
    )
    assert [q["q"] for q in qs] == [
        '"rockwellautomation.com" -org:RockwellAutomation -user:RockwellAutomation',
        '"Rockwell Automation" -org:RockwellAutomation -user:RockwellAutomation',
    ]
    with_dorks = gms.build_queries(["x.com"])
    assert len(with_dorks) == 1 + len(gms.CREDENTIAL_DORKS)
    assert '"x.com" filename:.env' in [q["q"] for q in with_dorks]


def test_run_defaults_to_org_domains_and_creates_one_review_finding_per_repo(factory):
    def items(q):
        q = q.split(" -org:")[0]
        if q == '"rockwellautomation.com"':
            return [
                _item("contractor/plc-tools", "README.md"),
                _item("contractor/plc-tools", "src/config.py"),
                _item("RockwellAutomation/official", "README.md"),
                _item("someone/samples", "doc.md"),
            ]
        if q == '"rockwellautomation.com" secret':
            return [_item("contractor/plc-tools", "src/config.py")]
        return []

    files = {"/repos/contractor/plc-tools/contents/src/config.py": f'KEY = "{AWS_KEY}"\n'}
    svc, queries = _service(factory, items, files)

    result = svc.run(organization_id=1, exclude_owners=["RockwellAutomation"])

    assert result["terms"] == ["rockwellautomation.com"]
    assert queries[0].startswith('"rockwellautomation.com"')
    assert result["repositories"] == ["contractor/plc-tools", "someone/samples"]
    assert result["findings"] == {"created": 2, "updated": 0, "reopened": 0}

    db = factory()
    vulns = {v.metadata_["repository"]: v for v in db.query(Vulnerability).all()}
    plc = vulns["contractor/plc-tools"]
    assert plc.detected_by == "github_mention_monitor"
    assert plc.status == VulnerabilityStatus.OPEN
    assert plc.severity == Severity.CRITICAL  # aws_access_key pattern
    assert plc.metadata_["files"] == ["README.md", "src/config.py"]
    assert plc.metadata_["dorks"] == ["secret"]
    assert AWS_KEY not in plc.description  # redacted
    assert vulns["someone/samples"].severity == Severity.INFO
    db.close()


def test_analyst_false_positive_is_kept_unless_new_secret_appears(factory):
    state = {"files": {}}

    def items(q):
        return [_item("someone/samples", "doc.md")] if q == '"Allen-Bradley"' else []

    svc, _ = _service(factory, items, state["files"])
    svc.run(organization_id=1, terms=["Allen-Bradley"], include_dorks=False)

    db = factory()
    v = db.query(Vulnerability).one()
    v.status = VulnerabilityStatus.FALSE_POSITIVE
    db.commit()
    db.close()

    # Re-run with nothing new: verdict sticks, no duplicate finding.
    result = svc.run(organization_id=1, terms=["Allen-Bradley"], include_dorks=False)
    assert result["findings"] == {"created": 0, "updated": 1, "reopened": 0}
    db = factory()
    assert db.query(Vulnerability).count() == 1
    assert db.query(Vulnerability).one().status == VulnerabilityStatus.FALSE_POSITIVE
    db.close()

    # A credential shows up in the same file: reopen for review.
    state["files"]["/repos/someone/samples/contents/doc.md"] = f"aws {AWS_KEY}"
    result = svc.run(organization_id=1, terms=["Allen-Bradley"], include_dorks=False)
    assert result["findings"]["reopened"] == 1
    db = factory()
    v = db.query(Vulnerability).one()
    assert v.status == VulnerabilityStatus.OPEN
    assert v.severity == Severity.CRITICAL
    db.close()


def test_pagination_stops_at_limit_and_paces_every_search(factory):
    pages = []

    def handler(request):
        if request.url.path == "/search/code":
            page = int(request.url.params["page"])
            pages.append(page)
            items = [_item(f"o{page}/r{i}", "a.md") for i in range(100)]
            return httpx.Response(200, json={
                "total_count": 5000, "incomplete_results": False, "items": items,
            })
        return httpx.Response(404)

    sleeps = []
    svc = gms.GitHubMentionService(
        token="t", client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=sleeps.append, session_factory=factory,
    )
    out = svc.search(["x.com"], include_dorks=False, max_results_per_query=250)
    assert pages == [1, 2, 3]
    assert len(out["repos"]) == 300
    assert any("only the first 1,000" in w for w in out["warnings"])
    assert len(sleeps) >= 2  # paced between consecutive searches


def test_no_terms_and_no_domains_returns_error():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    svc = gms.GitHubMentionService(token="t", sleep=lambda s: None, session_factory=sessionmaker(bind=engine))
    assert "error" in svc.run(organization_id=99)
