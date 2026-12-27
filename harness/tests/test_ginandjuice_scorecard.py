"""Gin & Juice Shop scorecard: buckets, likely causes, generic findings, comparison."""

import json

from local_harness.benchmark import ginandjuice_scorecard as sc


def _prowl_export(tmp_path, candidates, **extra):
    data = {
        "schema": "prowl-run-export/1", "session_id": "s1",
        "run": {"status": "timeout", "reason": "Request ceiling reached", "duration_s": 1800},
        "candidates": candidates,
        "coverage": {"by_test_type": {"sqli": 4, "xss": 6},
                     "tested_test_types": ["sqli", "xss"]},
        "tools": {"runs": {"execute_deep_crawl": 1, "probe_observed_input_batch": 2}},
    }
    data.update(extra)
    path = tmp_path / "prowl_run.json"
    path.write_text(json.dumps(data))
    return path


CANDIDATES = [
    {"id": "c1", "title": "SQLI proof on GET /catalog (category)", "vulnerability_class": "sql_injection",
     "target": "https://ginandjuice.shop/catalog?category=Gin", "status": "confirmed"},
    {"id": "c2", "title": "Reflected XSS in search", "vulnerability_class": "xss",
     "target": "https://ginandjuice.shop/blog?search=x", "status": "inconclusive"},
    {"id": "c3", "title": "AngularJS template injection", "vulnerability_class": "client_template_injection",
     "target": "https://ginandjuice.shop/blog", "status": "refuted"},
    {"id": "c4", "title": "Git repository metadata exposed: /.git/config", "vulnerability_class": "exposure",
     "target": "https://ginandjuice.shop/.git/config", "status": "confirmed"},
    {"id": "c5", "title": "Guessed SSTI", "vulnerability_class": "ssti",
     "target": "https://ginandjuice.shop/x", "status": "refuted"},
]


def _rows(card):
    return {row["id"]: row for row in card["rows"]}


def test_ground_truth_is_valid_and_uses_real_prowl_classes():
    import os

    os.environ.setdefault("SECRET_KEY", "x" * 40)
    from app.services.agent.proof_policy import PROOFS_BY_CLASS

    truth = sc.load_ground_truth()
    ids = [item["id"] for item in truth["expected_findings"]]
    assert len(ids) == len(set(ids))
    for item in truth["expected_findings"]:
        assert item["tier"] in ("core", "hygiene") and item["confidence"] in ("high", "medium", "low")
        assert set(item["classes"]) <= set(PROOFS_BY_CLASS), item["id"]
        assert item["classes"] or item["keywords"], item["id"]


def test_prowl_run_buckets_and_extras(tmp_path):
    card = sc.score_run(sc.load_run(_prowl_export(tmp_path, CANDIDATES)), sc.load_ground_truth())
    rows = _rows(card)
    assert rows["GJ-SQLI-CATALOG"]["bucket"] == "verified"
    assert rows["GJ-XSS-REFLECTED"]["bucket"] == "unverified"
    assert rows["GJ-CSTI"]["bucket"] == "refuted"
    assert rows["GJ-XXE-STOCK"]["bucket"] == "missed"
    assert card["core_detected"] == 2 and card["core"]["verified"] == 1
    # The exposure is real but not in the ground truth; the SSTI was a caught false positive.
    assert card["extras"]["confirmed"] == ["Git repository metadata exposed: /.git/config"]
    assert card["extras"]["refuted"] == ["Guessed SSTI"]


def test_misses_name_a_likely_cause(tmp_path):
    card = sc.score_run(sc.load_run(_prowl_export(tmp_path, CANDIDATES)), sc.load_ground_truth())
    xxe = _rows(card)["GJ-XXE-STOCK"]["likely_cause"]
    assert "no coverage cell was planned" in xxe
    assert "needs post_xml" in xxe and "needs oast" in xxe
    assert "request ceiling reached" in xxe
    assert "verifier refuted" in _rows(card)["GJ-CSTI"]["likely_cause"]


def test_class_beats_keywords_and_endpoint_breaks_ties(tmp_path):
    candidates = [{"id": "a", "title": "Open redirect via returnUrl", "vulnerability_class": "",
                   "target": "https://ginandjuice.shop/x", "status": "pending"}]
    card = sc.score_run(sc.load_run(_prowl_export(tmp_path, candidates)), sc.load_ground_truth())
    assert _rows(card)["GJ-DOM-OPEN-REDIRECT"]["bucket"] == "unverified"


def test_generic_findings_list_scores_as_unverified_unless_marked(tmp_path):
    path = tmp_path / "antifox.json"
    path.write_text(json.dumps({"findings": [
        {"title": "SQL Injection in category parameter", "url": "https://ginandjuice.shop/catalog"},
        {"title": "XXE in stock check", "verified": True},
        {"title": "Strict-Transport-Security header missing (HSTS)"},
    ]}))
    card = sc.score_run(sc.load_run(path), sc.load_ground_truth())
    rows = _rows(card)
    assert rows["GJ-SQLI-CATALOG"]["bucket"] == "unverified"
    assert rows["GJ-XXE-STOCK"]["bucket"] == "verified"
    assert rows["GJ-HSTS"]["bucket"] == "unverified" and card["hygiene_detected"] == 1
    assert "likely_cause" not in rows["GJ-CSTI"]  # no run record to explain a generic miss


def test_cli_prints_scorecards_and_comparison(tmp_path, capsys):
    prowl = _prowl_export(tmp_path, CANDIDATES)
    other = tmp_path / "antifox.json"
    other.write_text(json.dumps([{"title": "XXE in stock check"}]))
    assert sc.main([str(prowl), "--compare", str(other)]) == 0
    out = capsys.readouterr().out
    assert "Core issues: 2/9 detected (1 verified, 0 reproduced, 1 unverified)" in out
    assert "GJ-XXE-STOCK" in out and "core detected" in out
    assert sc.main([str(prowl), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["run"]["core_detected"] == 2


def test_an_empty_session_warns_instead_of_listing_misses(tmp_path):
    path = tmp_path / "empty.json"
    path.write_text(json.dumps({"schema": "prowl-run-export/1", "snapshot_found": False,
                                "run": {"status": "cancelled", "reason": "Stopped by operator",
                                        "runs": 1}, "candidates": [], "coverage": {"cells": 0}}))
    card = sc.score_run(sc.load_run(path), sc.load_ground_truth())
    assert "saved no assessment state" in card["warning"]
    assert "WARNING:" in sc.format_scorecard(card)


def test_issue_types_without_a_check_say_so(tmp_path):
    truth = sc.load_ground_truth()
    truth = {**truth, "expected_findings": [*truth["expected_findings"], {
        "id": "GJ-UNCHECKED", "title": "Something Prowl cannot test", "tier": "hygiene",
        "classes": [], "keywords": "nothing-matches-this", "endpoint_hint": "", "needs": []}]}
    card = sc.score_run(sc.load_run(_prowl_export(tmp_path, CANDIDATES)), truth)
    assert _rows(card)["GJ-UNCHECKED"]["likely_cause"] == "Prowl has no check for this issue type yet"
    # The hygiene issues have checks now (hygiene_checks.py).
    assert _rows(card)["GJ-HSTS"]["likely_cause"] != "Prowl has no check for this issue type yet"
    assert card["warning"] == ""


def test_cost_and_gates_are_scored_and_compared(tmp_path):
    export = _prowl_export(
        tmp_path, CANDIDATES,
        cost={"spend_usd": 6.0, "confirmed": 2, "usd_per_confirmed": 3.0,
              "seconds_to_first_confirmed": 540.0, "requests_used": 420,
              "requests_refused": 3},
        gates={"events": {"killed_variant_refused": 3, "proof_indicator_refused": 1},
               "passive_leads": {"killed": 2, "proven": 1}, "blindspots_open": 4,
               "tool_gaps": {"xss:sandbox_browser": 3}},
    )
    card = sc.score_run(sc.load_run(export), sc.load_ground_truth())
    # One core issue is proven (GJ-SQLI-CATALOG verified): $6 / 1.
    assert card["cost"]["usd_per_core_proven"] == 6.0
    text = sc.format_scorecard(card)
    assert "$6.00 spent; $6.00 per proven core issue" in text
    assert "first confirmed after 9.0 min" in text
    assert "Requests: 420 sent to the target (3 refused by the ceiling); 420.00 per proven" in text
    assert "killed_variant_refused=3" in text and "proof_indicator_refused=1" in text
    assert "Passive leads by outcome: killed=2, proven=1" in text
    assert "untested identities/methods: 4" in text
    assert "Tools asked for but missing: xss:sandbox_browser=3" in text
    bare = tmp_path / "bare"
    bare.mkdir()
    other = sc.score_run(sc.load_run(_prowl_export(bare, CANDIDATES[:1])), sc.load_ground_truth())
    assert other["cost"]["usd_per_core_proven"] is None
    assert "Cost:" not in sc.format_scorecard(other)
    table = sc.format_comparison(card, other)
    assert "gate killed_variant_refused" in table and "usd per proven issue" in table
    assert "requests per proven issue" in table


def test_david_findings_are_read_as_they_are(tmp_path):
    rows = [{"title": "SQL injection in category", "vuln_type": "sqli", "severity": "high",
             "url": "https://ginandjuice.shop/catalog?category=x",
             "verification": {"status": "verified"}},
            {"title": "XXE in the stock check", "vuln_type": "xxe", "severity": "high", "url": None,
             "verification": {"status": "unverified", "reason": "no control request"}}]
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(rows))
    card = sc.score_run(sc.load_run(path), sc.load_ground_truth())
    buckets = {r["id"]: r["bucket"] for r in card["rows"]}
    assert buckets["GJ-SQLI-CATALOG"] == "verified" and buckets["GJ-XXE-STOCK"] == "unverified"
