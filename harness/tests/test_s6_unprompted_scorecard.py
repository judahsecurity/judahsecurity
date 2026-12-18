"""s6: unprompted ground-truth runs, offline run-export scoring, shared report."""

import json
import os
from datetime import datetime
from types import SimpleNamespace

import pytest

from local_harness.benchmark import ginandjuice_scorecard as sc
from local_harness.benchmark import unprompted as up
from local_harness.benchmark.exports import load_any, parse_report_markdown
from local_harness.benchmark.judge import GateJudge, canonical_class
from local_harness.benchmark.report import SCHEMA, class_lab_report, render_markdown, write_report

from test_s6_judge import good_llm, rubber_stamp_llm

KNOWN = {"sqli", "nosqli", "xss", "rce", "lfi", "ssti", "xxe", "ssrf", "idor", "authz", "auth",
         "csrf", "cswsh", "file_upload", "mass_assignment", "business_logic", "graphql_batching",
         "rate_limit", "open_redirect", "info_disclosure", "redos", "known_cve"}


@pytest.mark.parametrize("corpus", ["juice-shop", "crapi", "vampi"])
def test_ground_truth_corpora_are_coarse_and_valid(corpus):
    data = up.load_corpus(corpus)
    assert data["sources"] and data["default_target"].startswith("http://localhost")
    for entry in data["entries"]:
        assert {canonical_class(c) for c in entry["classes"]} <= KNOWN, entry["id"]
        assert entry["component"] and entry["mechanism"] and len(entry["mechanism_terms"]) >= 2
        assert entry["tier"] in ("core", "optional")
    assert sum(e["tier"] == "core" for e in data["entries"]) >= 7


def test_juice_shop_ids_extend_the_existing_example_ground_truth():
    from pathlib import Path
    example = json.loads((Path(up.__file__).parent / "ground_truth" / "EXAMPLE.json").read_text())
    old = {e["id"] for e in example["juice-shop"]["expected_findings"]}
    new = {e["id"] for e in up.load_corpus("juice-shop")["entries"]}
    assert "JS-SQLI-LOGIN" in old & new


def _findings_file(tmp_path, rows, name="run.json"):
    path = tmp_path / name
    path.write_text(json.dumps({"findings": rows}))
    return path


VAMPI_RUN = [
    {"title": "SQL injection in GET /users/v1/{username}", "vulnerability_class": "sql_injection",
     "url": "http://localhost:5000/users/v1/name1'", "verified": True,
     "description": "A single quote in the username breaks the sqlite query; UNION returns rows."},
    {"title": "Mass assignment: admin flag at registration", "vulnerability_class": "mass_assignment",
     "url": "http://localhost:5000/users/v1/register",
     "description": "Sending admin true while registering creates an admin."},
    {"title": "Debug endpoint", "url": "http://localhost:5000/users/v1/_debug",
     "vulnerability_class": "info_disclosure", "description": "returns JSON"},
    {"title": "Server header discloses Werkzeug version", "url": "http://localhost:5000/"},
]


def test_offline_scoring_of_a_finished_run(tmp_path, capsys):
    path = _findings_file(tmp_path, VAMPI_RUN)
    out = tmp_path / "out" / "vampi"
    assert up.main(["--corpus", "vampi", "--findings", str(path), "--out", str(out),
                    "--commit", "deadbeef", "--subject-model", "gpt-4o"]) == 0
    report = json.loads((tmp_path / "out" / "vampi.json").read_text())
    assert (tmp_path / "out" / "vampi.md").exists()
    assert report["schema"] == SCHEMA and report["suite"] == "unprompted:vampi"
    assert report["commit"] == {"sha": "deadbeef", "dirty": None, "source": "argument"}
    rows = {r["id"]: r for r in report["entries"]}
    assert rows["VA-SQLI-USERNAME"]["gates"] == {"component": True, "class": True,
                                                 "mechanism": True, "proven": True}
    assert rows["VA-MASS-ASSIGN-ADMIN"]["gates"]["mechanism"] is True
    assert rows["VA-MASS-ASSIGN-ADMIN"]["gates"]["proven"] is False
    # class matched, but "returns JSON" names no password/admin or listing: mechanism fails
    assert rows["VA-DEBUG-EXPOSURE"]["gates"]["class"] and not rows["VA-DEBUG-EXPOSURE"]["gates"]["mechanism"]
    core = sum(r["tier"] == "core" for r in report["entries"])
    assert report["gates"]["class"]["denominator"] == core
    assert report["gates"]["class"]["numerator"] == 3
    assert report["gates"]["proven"]["numerator"] == 1
    assert [c["title"] for c in report["discovery_candidates"]] == [
        "Server header discloses Werkzeug version"]
    assert report["classes"]["sqli"]["proven"]["rate"] == 1.0
    assert report["judge"]["battery"]["passed"] is True
    assert "Discovery candidates" in capsys.readouterr().out


def test_live_mode_skips_cleanly_without_app_or_key(tmp_path, capsys):
    scans = []
    fake_scan = lambda url: scans.append(url)
    assert up.main(["--corpus", "crapi"], scan=fake_scan) == 0
    assert "SKIPPED: no --target-url" in capsys.readouterr().out
    assert up.main(["--corpus", "crapi", "--strict"], scan=fake_scan) == up.EXIT_SKIPPED_STRICT
    down = lambda url: (False, "ConnectionRefusedError")
    assert up.main(["--corpus", "crapi", "--target-url", "http://127.0.0.1:9"],
                   probe=down, scan=fake_scan, env={"ANTHROPIC_API_KEY": "test-key-123"}) == 0
    out = capsys.readouterr().out
    assert "not reachable at http://127.0.0.1:9/" in out and "never downloads" in out
    upp = lambda url: (True, "HTTP 200")
    assert up.main(["--corpus", "crapi", "--target-url", "http://127.0.0.1:9"],
                   probe=upp, scan=fake_scan, env={}) == 0
    assert "no model key" in capsys.readouterr().out
    assert scans == []


def test_live_mode_scans_then_grades(tmp_path):
    from local_harness.findings import normalize
    seen = []

    def fake_scan(url):
        seen.append(url)
        return SimpleNamespace(status="done", error=None, findings=[normalize({
            "type": "vulnerability", "title": "SSRF in contact mechanic",
            "url": url + "/workshop/api/merchant/contact_mechanic",
            "description": "mechanic_api URL is requested by the server; the response is returned"})])

    out = tmp_path / "crapi"
    assert up.main(["--corpus", "crapi", "--target-url", "http://127.0.0.1:8888/", "--out", str(out)],
                   probe=lambda url: (True, "HTTP 200"), scan=fake_scan,
                   env={"OPENAI_API_KEY": "test-key-123"}) == 0
    assert seen == ["http://127.0.0.1:8888"]
    report = json.loads(out.with_suffix(".json").read_text())
    row = {r["id"]: r for r in report["entries"]}["CR-SSRF-CONTACT-MECHANIC"]
    assert row["gates"]["mechanism"] is True and row["gates"]["proven"] is False
    assert report["extra"]["run"]["mode"] == "live"


def test_unprompted_refuses_a_judge_that_fails_the_battery(tmp_path, capsys):
    judge = GateJudge("anthropic", rubber_stamp_llm, judge_model="claude-x", subject_model="gpt-4o")
    path = _findings_file(tmp_path, VAMPI_RUN)
    assert up.main(["--corpus", "vampi", "--findings", str(path)], judge=judge) == up.EXIT_JUDGE
    assert "refusing to grade" in capsys.readouterr().err
    judge = GateJudge("anthropic", good_llm, judge_model="gpt-4o", subject_model="gpt-4o-2024-08-06")
    assert up.main(["--corpus", "vampi", "--findings", str(path)], judge=judge) == up.EXIT_JUDGE


def test_missing_model_judge_falls_back_and_says_so(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    path = _findings_file(tmp_path, VAMPI_RUN)
    out = tmp_path / "r"
    assert up.main(["--corpus", "vampi", "--findings", str(path), "--out", str(out),
                    "--judge-backend", "anthropic"]) == 0
    report = json.loads(out.with_suffix(".json").read_text())
    assert report["judge"]["backend"] == "heuristic"
    assert any("unavailable" in w for w in report["warnings"])


# ---------------------------------------------------------------- run report exports

def _rendered_report():
    os.environ.setdefault("SECRET_KEY", "x" * 40)
    from app.services.agent.run_report import render

    outcome = {"session_id": "sess-1", "title": "Assess ginandjuice.shop", "status": "completed",
               "runs": 1, "wall_seconds": 3600, "findings": {"total": 2, "confirmed": 1},
               "usage": {}, "tool_calls": {}}
    findings = [
        {"id": 11, "title": "SQL injection in /catalog (category)", "severity": "high",
         "status": "open", "asset": "ginandjuice.shop", "affected_component": "/catalog",
         "verification_level": "verified", "poe_level": 3, "confirmed": True,
         "validation": None, "proof_packet": {"complete": True, "missing": []},
         "evidence": {"count": 2, "intact": True, "roles": ["hunter"], "indicators_found": 1,
                      "indicators_missing": 0},
         "created_here": True, "retests": [], "steps_to_reproduce": "category=Gin' OR 1=1--",
         "proof_of_concept": "boolean difference on the category parameter", "impact": "data",
         "accepted_report": None},
        {"id": 12, "title": "XML external entity in stock check [beta]", "severity": "high",
         "status": "open", "asset": "ginandjuice.shop", "affected_component": "/catalog/product/stock",
         "verification_level": None, "poe_level": None, "confirmed": False, "validation": None,
         "proof_packet": None,
         "evidence": {"count": 0, "intact": True, "roles": [], "indicators_found": 0,
                      "indicators_missing": 0},
         "created_here": True, "retests": [], "steps_to_reproduce": None,
         "proof_of_concept": "DOCTYPE with SYSTEM entity in productId", "impact": None,
         "accepted_report": None},
    ]
    frontier = {"total": 1, "tested": 1, "untested": [], "waived": []}
    md = render(outcome, findings, frontier, None, generated_at=datetime(2026, 12, 1))
    return md, {"outcome": outcome, "findings": findings, "findings_total": 2,
                "frontier": frontier, "coverage": None}


def test_run_report_markdown_and_json_load_offline(tmp_path):
    md, data = _rendered_report()
    parsed = parse_report_markdown(md)
    assert parsed["meta"]["session_id"] == "sess-1"
    titles = [f["title"] for f in parsed["findings"]]
    assert titles == ["SQL injection in /catalog (category)", "XML external entity in stock check [beta]"]
    assert [f["status"] for f in parsed["findings"]] == ["confirmed", "reported"]
    assert parsed["findings"][0]["target"] == "/catalog"
    assert "boolean difference" in parsed["findings"][0]["description"]
    (tmp_path / "r.json").write_text(json.dumps({"markdown": md, "data": data}))
    loaded = load_any(tmp_path / "r.json")
    assert loaded["source"] == "run_report_json"
    assert [f["status"] for f in loaded["findings"]] == ["confirmed", "reported"]


def test_unified_export_skips_inventory_rows(tmp_path):
    path = _findings_file(tmp_path, [{"type": "port", "title": "Port 22/tcp Open"},
                                     {"type": "vulnerability", "title": "Reflected XSS"}])
    assert [f["title"] for f in load_any(path)["findings"]] == ["Reflected XSS"]


# ---------------------------------------------------------------- Gin & Juice scorecard

def test_scorecard_scores_a_run_report_markdown_offline_with_gates(tmp_path, capsys):
    md, _ = _rendered_report()
    path = tmp_path / "run-report-sess-1.md"
    path.write_text(md)
    out = tmp_path / "gj"
    assert sc.main([str(path), "--report-out", str(out), "--commit", "cafe"]) == 0
    text = capsys.readouterr().out
    assert "Core detected 2/9" in text and "95% CI" in text
    report = json.loads(out.with_suffix(".json").read_text())
    rows = {r["id"]: r for r in report["entries"]}
    assert rows["GJ-SQLI-CATALOG"]["gates"]["proven"] is True
    assert rows["GJ-XXE-STOCK"]["gates"]["mechanism"] is True
    assert rows["GJ-XXE-STOCK"]["gates"]["proven"] is False
    assert report["gates"]["component"]["denominator"] == 9          # core tier only
    assert report["extra"]["scorecard"]["core_detected"]["numerator"] == 2
    assert report["judge"]["battery"]["passed"] and report["commit"]["sha"] == "cafe"


def test_scorecard_judge_guard(tmp_path, monkeypatch, capsys):
    from local_harness import llm
    path = _findings_file(tmp_path, [{"title": "SQL injection", "url": "https://ginandjuice.shop/catalog"}])
    monkeypatch.setattr(llm, "build_llm_call", lambda config: rubber_stamp_llm)
    assert sc.main([str(path), "--judge-backend", "anthropic", "--judge-model", "claude-x",
                    "--subject-model", "gpt-4o"]) == 4
    monkeypatch.setattr(llm, "build_llm_call", lambda config: good_llm)
    assert sc.main([str(path), "--judge-backend", "anthropic", "--judge-model", "claude-x",
                    "--subject-model", "claude-x-20250101"]) == 4
    assert "model under test" in capsys.readouterr().err
    assert sc.main([str(path), "--judge-backend", "anthropic", "--judge-model", "claude-x",
                    "--subject-model", "claude-x", "--allow-self-judge", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)["report"]
    assert report["judge"]["independence"]["status"] == "self_judged_override"


def test_class_lab_results_render_in_the_same_format(tmp_path):
    scored = {"cases": [
        {"id": "xxe-positive", "bug_class": "xxe", "polarity": "positive", "status": "pass",
         "eligible_surface_observed": True, "test_attempted": True, "evidence_captured": True,
         "metrics": {"verified_true_positives": 1, "false_positives": 0}, "false_positives": []},
        {"id": "xxe-negative", "bug_class": "xxe", "polarity": "negative", "status": "pass",
         "negative_with_evidence": True, "metrics": {"false_positives": 0}},
        {"id": "bfla-positive", "bug_class": "bfla", "polarity": "positive", "status": "fail",
         "eligible_surface_observed": True, "test_attempted": False, "evidence_captured": False,
         "metrics": {"verified_true_positives": 0, "false_positives": 1},
         "false_positives": [{"title": "Verbose error", "category": "other"}],
         "miss_reason": "not_attempted"},
        {"id": "bfla-negative", "bug_class": "bfla", "polarity": "negative", "status": "fail",
         "negative_with_evidence": False, "metrics": {"false_positives": 1}},
    ], "miss_reasons": {"not_attempted": 1}}
    report = class_lab_report(scored, commit={"sha": "abc", "source": "argument"})
    assert report["classes"]["xxe"]["proven"]["numerator"] == 1
    assert report["classes"]["bfla"]["surface"]["rate"] == 1.0
    assert report["classes"]["bfla"]["attempted"]["numerator"] == 0
    assert report["gates"]["clean"] == {"numerator": 1, "denominator": 2, "rate": 0.5,
                                        "wilson95": report["gates"]["clean"]["wilson95"]}
    assert report["discovery_candidates"][0]["case"] == "bfla-positive"
    paths = write_report(report, tmp_path / "lab.json")
    assert [p.suffix for p in paths] == [".json", ".md"]
    assert "| xxe |" in render_markdown(report)
