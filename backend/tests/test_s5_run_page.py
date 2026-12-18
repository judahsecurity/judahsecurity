"""s5: per-run findings table, saved analyzer results, run report as DOCX."""

import io
import zipfile

import pytest

from app.models.agent_analyzer_result import AgentAnalyzerResult
from app.models.asset import Asset, AssetType
from app.models.user import UserRole
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from tests.test_n3_ui_reports import XSS_STEPS, XSS_TITLE, _client, n3_env, traffic  # noqa: F401
from tests.test_run_objects import env  # noqa: F401  (fixture)


@pytest.fixture
def run_env(n3_env):  # noqa: F811
    from app.services.report_drafts import draft_evidence_digest

    engine = n3_env.factory.kw["bind"]
    AgentAnalyzerResult.__table__.create(engine, checkfirst=True)
    with n3_env.factory() as db:
        accepted = Vulnerability(
            id=21, asset_id=1, title="IDOR on /api/orders", severity=Severity.CRITICAL,
            status=VulnerabilityStatus.OPEN, detected_by="agent", verification_level="exploit_verified",
            evidence="orders evidence",
            metadata_={"session_id": "sess-a", "poe": {"level": 3}})
        db.add(accepted)
        db.flush()
        accepted.metadata_ = {**accepted.metadata_, "report_draft": {
            "status": "accepted", "markdown": "# Draft\n<script>x()</script> [a](javascript:alert(1))",
            "reviewed_by": "lead@x.test", "evidence_digest": draft_evidence_digest(accepted)}}
        stale = Vulnerability(
            id=22, asset_id=1, title="Stale draft", severity=Severity.LOW, detected_by="agent",
            metadata_={"retests": [{"session_id": "sess-a", "verdict": "still_vulnerable"}],
                       "report_draft": {"status": "draft", "markdown": "x",
                                        "evidence_digest": "0" * 64}})
        # Substring of another session id: not this run's finding.
        other_run = Vulnerability(id=23, asset_id=1, title="Other run", severity=Severity.HIGH,
                                  detected_by="agent", metadata_={"session_id": "sess-ab"})
        db.add(Asset(id=9, organization_id=8, name="o2", value="o2.example.net",
                     asset_type=AssetType.SUBDOMAIN, in_scope=True, root_domain="example.net"))
        other_org = Vulnerability(id=24, asset_id=9, title="Other org", severity=Severity.HIGH,
                                  detected_by="agent", metadata_={"session_id": "sess-a"})
        db.add_all([stale, other_run, other_org])
        db.commit()
    return n3_env


# ---------------------------------------------------------------- findings table


def test_run_findings_table(run_env, monkeypatch):
    r = _client(run_env, monkeypatch).get("/agent/sessions/sess-a/findings")
    assert r.status_code == 200, r.text
    body = r.json()
    rows = {f["id"]: f for f in body["findings"]}
    # Only this run's findings, of this org; "sess-ab" no longer matches "sess-a".
    assert set(rows) == {10, 11, 20, 21, 22}
    assert [f["id"] for f in body["findings"]][0] == 21  # critical first
    assert rows[21]["report_draft"]["state"] == "accepted" and rows[21]["report_draft"]["stale"] is False
    assert rows[21]["confirmed"] is True and rows[21]["verification_level"] == "exploit_verified"
    assert rows[22]["report_draft"] == {"state": "draft", "stale": True, "reviewed_by": None,
                                        "reviewed_at": None}
    assert rows[22]["created_here"] is False and rows[22]["retested_here"] is True
    assert rows[20]["report_draft"]["state"] == "none"
    assert rows[20]["title"] == XSS_TITLE  # raw: the UI renders text, never HTML


def test_run_findings_scope_and_auth(run_env, monkeypatch):
    assert _client(run_env, monkeypatch, org=8).get("/agent/sessions/sess-a/findings").status_code == 404
    assert _client(run_env, monkeypatch, authenticated=False).get(
        "/agent/sessions/sess-a/findings").status_code == 401


def test_session_findings_is_not_a_substring_match(run_env):
    from app.services.agent.run_outcome import mentions_session, session_findings

    with run_env.factory() as db:
        ids = {v.id for v in session_findings(db, 7, "sess-a")}
        assert ids == {10, 11, 20, 21, 22}
        assert {v.id for v in session_findings(db, 7, "sess-ab")} == {23}
    assert mentions_session({"a": [{"b": "x"}, "sess-a"]}, "sess-a")
    assert not mentions_session({"note": "see sess-a"}, "sess-a")


# ---------------------------------------------------------------- saved analyzer results


@pytest.fixture
def saved_env(traffic, run_env):  # noqa: F811
    return traffic


def test_save_list_get_delete_analyzer_result(saved_env, monkeypatch):
    env_ = saved_env.env
    analyst = _client(env_, monkeypatch, role=UserRole.ANALYST)
    r = analyst.post("/agent/sessions/sess-a/analyzer-results",
                     json={"analyzer": "traffic_surface", "host": "app.example.com",
                           "title": "Routes <b>v1</b>"})
    assert r.status_code == 200, r.text
    saved = r.json()
    assert saved["result"]["ok"] is True and saved["result"]["route_count"] >= 3
    assert saved["params"] == {"host": "app.example.com"} and saved["created_by"] == "v@x.test"
    assert saved["summary"].startswith("traffic_surface app.example.com")
    ids = saved_env.ids
    r = analyst.post("/agent/sessions/sess-a/analyzer-results",
                     json={"analyzer": "blind_diff", "baseline_ids": [ids["b1"], ids["b2"]],
                           "probe_ids": [ids["p1"]], "canary": "zq81k<x>"})
    assert r.status_code == 200, r.text
    assert r.json()["params"]["probe_ids"] == [ids["p1"]]

    viewer = _client(env_, monkeypatch)
    listed = viewer.get("/agent/sessions/sess-a/analyzer-results").json()["results"]
    assert [x["analyzer"] for x in listed] == ["blind_diff", "traffic_surface"]
    assert "result" not in listed[0]
    one = viewer.get(f"/agent/sessions/sess-a/analyzer-results/{saved['id']}").json()
    assert one["result"]["ok"] is True
    # Viewers cannot save or delete; another org cannot see.
    assert viewer.post("/agent/sessions/sess-a/analyzer-results",
                       json={"analyzer": "traffic_surface", "host": "a"}).status_code == 403
    assert viewer.delete(f"/agent/sessions/sess-a/analyzer-results/{saved['id']}").status_code == 403
    # Another run of the same org does not reach this run's result.
    assert analyst.get(f"/agent/sessions/sess-b/analyzer-results/{saved['id']}").status_code == 404
    other = _client(env_, monkeypatch, role=UserRole.ANALYST, org=8)
    assert other.get(f"/agent/sessions/sess-a/analyzer-results/{saved['id']}").status_code == 404
    assert other.delete(f"/agent/sessions/sess-a/analyzer-results/{saved['id']}").status_code == 404
    analyst = _client(env_, monkeypatch, role=UserRole.ANALYST)
    r = analyst.delete(f"/agent/sessions/sess-a/analyzer-results/{saved['id']}")
    assert r.status_code == 200
    assert analyst.get(f"/agent/sessions/sess-a/analyzer-results/{saved['id']}").status_code == 404
    audits = [a for a, _ in env_.audits]
    assert audits.count("agent.analyzer_result.save") == 2
    assert "agent.analyzer_result.delete" in audits


def test_save_analyzer_result_validation(saved_env, monkeypatch):
    analyst = _client(saved_env.env, monkeypatch, role=UserRole.ANALYST)
    assert analyst.post("/agent/sessions/sess-a/analyzer-results",
                        json={"analyzer": "nope", "host": "a"}).status_code == 422
    assert analyst.post("/agent/sessions/sess-a/analyzer-results",
                        json={"analyzer": "traffic_surface"}).status_code == 422
    assert analyst.post("/agent/sessions/sess-a/analyzer-results",
                        json={"analyzer": "blind_diff", "probe_ids": ["../x"]}).status_code == 422
    # The client cannot supply the stored result.
    r = analyst.post("/agent/sessions/sess-a/analyzer-results",
                     json={"analyzer": "traffic_surface", "host": "app.example.com",
                           "result": {"forged": True}})
    assert r.status_code == 200 and "forged" not in r.json()["result"]


def test_save_without_traffic_is_refused(run_env, monkeypatch):
    monkeypatch.delenv("AEGIS_EVIDENCE_DIR", raising=False)
    analyst = _client(run_env, monkeypatch, role=UserRole.ANALYST)
    r = analyst.post("/agent/sessions/sess-a/analyzer-results",
                     json={"analyzer": "traffic_surface", "host": "app.example.com"})
    assert r.status_code == 409


def test_attach_analyzer_result_to_a_run_finding(saved_env, monkeypatch):
    env_ = saved_env.env
    analyst = _client(env_, monkeypatch, role=UserRole.ANALYST)
    saved = analyst.post("/agent/sessions/sess-a/analyzer-results",
                         json={"analyzer": "object_flow", "host": "app.example.com"}).json()
    url = f"/agent/sessions/sess-a/analyzer-results/{saved['id']}/attach"
    r = analyst.post(url, json={"finding_id": 21, "note": "ids flow between users"})
    assert r.status_code == 200, r.text
    note = r.json()["evidence_note"]
    assert note["source"] == "traffic_analyzer" and note["result_id"] == saved["id"]
    assert note["attached_by"] == "v@x.test" and note["note"] == "ids flow between users"
    with env_.factory() as db:
        vuln = db.get(Vulnerability, 21)
        assert vuln.metadata_["evidence_notes"][0]["analyzer"] == "object_flow"
        # The accepted draft is not made stale by a note.
        from app.services.report_drafts import draft_view

        assert draft_view(vuln)["stale"] is False
    assert analyst.post(url, json={"finding_id": 21}).status_code == 409  # once
    # Not this run's finding, another org's finding, unknown finding: 404 and audited.
    for fid in (23, 24, 999):
        assert analyst.post(url, json={"finding_id": fid}).status_code == 404
    refused = [kw for a, kw in env_.audits if a == "agent.analyzer_result.attach_refused"]
    assert len(refused) == 3
    assert [a for a, _ in env_.audits].count("agent.analyzer_result.attach") == 1
    viewer = _client(env_, monkeypatch)
    assert viewer.post(url, json={"finding_id": 22}).status_code == 403


# ---------------------------------------------------------------- DOCX report


def _docx_text(blob: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        return z.read("word/document.xml").decode("utf-8")


def test_run_report_docx(run_env, monkeypatch):
    client = _client(run_env, monkeypatch)
    r = client.get("/agent/sessions/sess-a/report", params={"format": "docx"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    assert r.headers["content-disposition"] == 'attachment; filename="run-report-sess-a.docx"'
    assert r.headers["x-content-type-options"] == "nosniff"
    xml = _docx_text(r.content)
    # Text is escaped by the XML writer and never becomes structure.
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in xml
    assert "<script" not in xml
    assert "w:hyperlink" not in xml and "w:fldSimple" not in xml and "w:instrText" not in xml
    assert "Run report:" in xml and "Findings" in xml and "Coverage" in xml and "Gaps" in xml
    # The accepted draft is included as plain text, the plain draft is not.
    assert "Accepted report (reviewed by lead@x.test)" in xml
    assert "[a](javascript:alert(1))" in xml
    assert "Stale draft" in xml and xml.count("Accepted report") == 1
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        rels = z.read("word/_rels/document.xml.rels").decode()
    assert "TargetMode=\"External\"" not in rels
    audits = [kw for a, kw in run_env.audits if a == "agent.run.report"]
    assert audits[-1]["detail"]["format"] == "docx"


def test_run_report_docx_marks_out_of_date_accepted_draft(run_env, monkeypatch):
    with run_env.factory() as db:
        vuln = db.get(Vulnerability, 21)
        vuln.evidence = "evidence changed after the draft"
        db.commit()
    r = _client(run_env, monkeypatch).get("/agent/sessions/sess-a/report", params={"format": "docx"})
    assert "Out of date: the finding" in _docx_text(r.content)


def test_run_report_docx_scope_and_controls():
    from app.services.agent.run_report_docx import block, text

    assert text("a\x00b\x1b c\n d") == "ab c d"
    assert len(text("x" * 500, 300)) == 300
    assert block("a\x07\r\nb") == "a\nb"
    assert block("y" * 50, 10).endswith("(truncated)")


def test_run_report_docx_org_scope(run_env, monkeypatch):
    assert _client(run_env, monkeypatch, org=8).get(
        "/agent/sessions/sess-a/report", params={"format": "docx"}).status_code == 404


def test_run_report_docx_unavailable(run_env, monkeypatch):
    from app.services.agent import run_report_docx

    def missing(*a, **k):
        raise run_report_docx.DocxUnavailable("DOCX export needs python-docx on the server")

    monkeypatch.setattr(run_report_docx, "render_data", missing)
    r = _client(run_env, monkeypatch).get("/agent/sessions/sess-a/report", params={"format": "docx"})
    assert r.status_code == 503 and "python-docx" in r.json()["detail"]
    assert [kw for a, kw in run_env.audits if a == "agent.run.report"][-1]["outcome"] == "failed"


def test_platform_session_findings_not_lost_behind_newer_findings(run_env):
    """The orchestrator chat's per-run finding list used to scan only the
    org's newest 500 agent findings, so an older run's findings vanished."""
    from app.services import platform_queries

    with run_env.factory() as db:
        db.add_all([Vulnerability(id=1000 + i, asset_id=1, title=f"n{i}", severity=Severity.LOW,
                                  detected_by="agent", metadata_={"session_id": "sess-new"})
                    for i in range(6)])
        db.commit()
        pairs = platform_queries._session_findings(db, 7, "sess-a", limit=3)
        assert pairs and all(v.metadata_["session_id"] == "sess-a" for v, _ in pairs)
        assert {v.id for v, _ in platform_queries._session_findings(db, 7, "sess-ab")} == {23}
