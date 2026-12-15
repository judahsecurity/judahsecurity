"""g2: per-run Markdown report (GET /agent/sessions/{id}/report)."""

import pytest

from app.models.agent_engine_memory import AgentCoverageWaiver, AgentFact, AgentGraphNode
from app.models.agent_run_asset import AgentRunAsset
from app.models.vulnerability import Severity, Vulnerability
from app.services.agent import run_report
from tests.test_run_objects import _client, env  # noqa: F401  (fixture)


@pytest.fixture
def report_env(env):  # noqa: F811
    engine = env.factory.kw["bind"]
    for model in (AgentGraphNode, AgentFact, AgentCoverageWaiver, AgentRunAsset):
        model.__table__.create(engine, checkfirst=True)
    from app.services.agent import run_snapshot

    with env.factory() as db:
        db.add(AgentGraphNode(organization_id=7, session_id="sess-a", ref="finding:10", kind="finding",
                              title="IDOR", payload={"target": "https://app.example.com/api"}))
        db.add(AgentGraphNode(organization_id=7, session_id="sess-a", ref="hyp:2", kind="intent",
                              status="open", title="staging", payload={"target": "staging.example.com"}))
        db.add(Vulnerability(id=20, asset_id=1, title="XSS <script>alert(1)</script> | pipe",
                             severity=Severity.MEDIUM, detected_by="agent",
                             steps_to_reproduce="1. open\n```\nbreak out\n```\n# not a heading",
                             metadata_={"session_id": "sess-a", "poe": {"level": 2},
                                        "proof_packet": {"complete": False, "missing": ["browser execution"]}}))
        db.commit()
    snap = run_snapshot.load_run_snapshot(7, "sess-a")
    snap["engagement_brain"]["coverage_cells"] = [
        {"method": "GET", "path": "/api/orders", "parameter": "id", "test_type": "idor", "status": "finding"},
        {"method": "POST", "path": "/api/cart", "parameter": "qty", "test_type": "injection",
         "status": "untested", "reason": "not reached"},
    ]
    run_snapshot.save_run_snapshot(7, "sess-a", snap)
    return env


def test_report_has_outcome_findings_proof_and_gaps(report_env, monkeypatch):
    client = _client(report_env, monkeypatch)
    r = client.get("/agent/sessions/sess-a/report")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert "attachment" not in r.headers.get("content-disposition", "")
    md = r.text
    assert md.startswith("# Run report: Assess app")
    assert "## Outcome" in md and "Findings filed: 3 (1 confirmed)" in md
    # Findings with proof fields.
    assert "### #10 IDOR on orders" in md and "Verification level: exploit\\_verified" in md
    assert "proof-of-exploit level: 4" in md
    assert "Proof packet: incomplete (missing: browser execution)" in md
    assert "Proof packet: not recorded" in md
    # Untrusted text is escaped / fenced and cannot break out.
    assert "<script>" not in md and "\\<script\\>" in md
    assert "````text\n1. open\n```\nbreak out\n```\n# not a heading\n````" in md
    # Coverage frontier and gaps.
    assert "In-scope assets: 2; tested 1; waived 0; untested 1" in md
    assert "#3 staging.example.com" in md
    assert "Coverage cells: 2; open 1" in md and "/api/cart" in md
    assert "Scanner hit" not in md  # not this run's finding
    actions = [a for a, _ in report_env.audits]
    assert "agent.run.report" in actions


def test_report_download_and_org_scope(report_env, monkeypatch):
    client = _client(report_env, monkeypatch)
    r = client.get("/agent/sessions/sess-a/report", params={"download": 1})
    assert r.status_code == 200
    assert r.headers["content-disposition"] == 'attachment; filename="run-report-sess-a.md"'
    # Another org's run: not found, and nothing of it is rendered.
    assert client.get("/agent/sessions/sess-o/report").status_code == 404


def test_report_fails_loudly_when_proof_data_cannot_be_read(report_env, monkeypatch):
    from app.services.agent import finding_evidence

    def broken(meta):
        raise ValueError("corrupt evidence")

    monkeypatch.setattr(finding_evidence, "summary", broken)
    client = _client(report_env, monkeypatch)
    r = client.get("/agent/sessions/sess-a/report")
    assert r.status_code == 503
    assert "finding proof data could not be read" in r.json()["detail"]
    assert "#10" not in r.text
    failed = [k for a, k in report_env.audits if a == "agent.run.report"]
    assert failed and failed[-1]["outcome"] == "failed"


def test_report_fails_when_frontier_cannot_be_read(report_env, monkeypatch):
    from app.services.agent import asset_frontier

    monkeypatch.setattr(asset_frontier, "frontier", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db")))
    client = _client(report_env, monkeypatch)
    r = client.get("/agent/sessions/sess-a/report")
    assert r.status_code == 503 and "coverage frontier" in r.json()["detail"]


def test_inline_and_block_helpers():
    assert run_report.inline("a|b*c\nd") == "a\\|b\\*c d"
    assert run_report.block("x ```` y").startswith("`````text")
    assert run_report.block("z" * 10, limit=4).endswith("… (truncated)\n```")

