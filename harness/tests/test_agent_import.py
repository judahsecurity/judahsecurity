"""David and ARTEX findings are converted into the Gin & Juice scorecard input
and scored by the same judge, so the three agents compare like for like."""

import json

from local_harness.benchmark import agent_import as ai
from local_harness.benchmark import ginandjuice_scorecard as sc


def _david_reported():
    """Two David UnifiedFinding lines: a confirmed SSRF and an unverified SQLi."""
    return [
        {
            "id": "david-r1-5",
            "type": "vulnerability",
            "title": "[CONFIRMED] Server-side request forgery in stock check",
            "severity": "high",
            "confidence": "confirmed",
            "host": "ginandjuice.shop",
            "url": "https://ginandjuice.shop/catalog/product/stock",
            "risk_reason": "ssrf",
            "tags": ["david", "ssrf", "confirmed", "evidence-verified"],
            "raw_data": {
                "poc": {"vuln_type": "ssrf", "endpoint": "https://ginandjuice.shop/catalog/product/stock",
                        "confirmed": True, "response_snippet": "INTERNAL ok"},
                "verification": {"status": "verified"},
            },
        },
        {
            "id": "david-r1-9",
            "type": "vulnerability",
            "title": "Possible SQL injection in catalog category",
            "severity": "high",
            "confidence": "medium",
            "host": "ginandjuice.shop",
            "url": "https://ginandjuice.shop/catalog?category=x",
            "risk_reason": "sqli",
            "tags": ["david", "sqli", "unverified"],
            "raw_data": {
                "poc": {"vuln_type": "sqli", "endpoint": "https://ginandjuice.shop/catalog?category=x",
                        "confirmed": False},
                "verification": {"status": "unverified", "reason": "no control request"},
            },
        },
    ]


def _artex_findings():
    """ARTEX API records: a confirmed SQLi, a false-positive XSS, an extra."""
    return [
        {"finding_id": "a1", "vulnclass": "sqli", "name": "SQL injection in catalog filter",
         "severity": "high", "status": "confirmed",
         "assets": [{"type": "url", "label": "GET https://ginandjuice.shop/catalog"}]},
        {"finding_id": "a2", "vulnclass": "deserialization", "name": "Java deserialization",
         "severity": "medium", "status": "false_positive",
         "assets": [{"type": "url", "label": "GET https://ginandjuice.shop/search"}]},
        {"finding_id": "a3", "vulnclass": "info-disclosure", "name": "Server banner",
         "severity": "low", "status": "confirmed", "assets": []},
    ]


def test_class_normalization_maps_to_scorecard_vocabulary():
    assert ai.normalize_class("SQLi") == "sql_injection"
    assert ai.normalize_class("server-side-request-forgery") == "ssrf"
    assert ai.normalize_class("dom-open-redirect") == "dom_open_redirect"
    assert ai.normalize_class("prototype pollution") == "client_prototype_pollution"
    # An unknown class keeps its own slug rather than being dropped.
    assert ai.normalize_class("business_logic") == "business_logic"
    assert ai.normalize_class("") == ""


def test_david_rows_carry_class_and_verification():
    rows = ai.david_rows(_david_reported())
    ssrf, sqli = rows
    assert ssrf["vulnerability_class"] == "ssrf" and ssrf["verified"] is True
    assert ssrf["title"] == "Server-side request forgery in stock check"  # prefix stripped
    assert sqli["vulnerability_class"] == "sql_injection" and sqli["verified"] is False
    assert sqli["status"] == "unverified"


def test_artex_rows_map_status_and_locator():
    rows = ai.artex_rows(_artex_findings())
    assert rows[0]["vulnerability_class"] == "sql_injection" and rows[0]["verified"] is True
    assert rows[0]["target"] == "https://ginandjuice.shop/catalog"  # method stripped
    assert rows[1]["status"] == "refuted" and rows[1]["verified"] is False
    assert rows[1]["vulnerability_class"] == "deserialization"


def test_scorecard_scores_each_agent(tmp_path):
    david = ai.build_export("david", ai.david_rows(_david_reported()),
                            duration_sec=900.0, cost_usd=3.5, requests_used=120)
    artex = ai.build_export("artex", ai.artex_rows(_artex_findings()),
                            duration_sec=1500.0, cost_usd=4.2)
    dpath, apath = tmp_path / "david.json", tmp_path / "artex.json"
    dpath.write_text(json.dumps(david))
    apath.write_text(json.dumps(artex))
    truth = sc.load_ground_truth()

    dcard = sc.score_run(sc.load_run(dpath), truth)
    acard = sc.score_run(sc.load_run(apath), truth)
    buckets = {r["id"]: r["bucket"] for r in dcard["rows"]}
    # David: SSRF confirmed, SQLi found but unverified.
    assert buckets["GJ-EXTERNAL-INTERACTION"] == "verified"
    assert buckets["GJ-SQLI-CATALOG"] == "unverified"
    assert dcard["core"]["verified"] == 1

    abuckets = {r["id"]: r["bucket"] for r in acard["rows"]}
    # ARTEX: SQLi confirmed; the false-positive XSS is a refuted extra, not a
    # match (search endpoint, and refuted); the banner is an extra.
    assert abuckets["GJ-SQLI-CATALOG"] == "verified"
    assert acard["core"]["verified"] == 1
    assert len(acard["extras"]["refuted"]) == 1  # false positive caught

    # The comparison shows wall time and spend for both, from the exports.
    comparison = sc.format_comparison(dcard, acard)
    assert "wall time (s)" in comparison
    assert "900.00" in comparison and "1500.00" in comparison
    assert "spend usd" in comparison


def test_david_run_metrics_read_from_report(tmp_path):
    (tmp_path / "report.md").write_text(
        "## Model usage\n\n| Model | Calls |\n|---|---|\n"
        "Total: $2.75. Profiles: main.\n\n"
        "## Traffic per host\n\n| Host | Requests | Throttled |\n|---|---|---|\n"
        "| ginandjuice.shop | 180 | 2 |\n| cdn.example | 20 | 0 |\n\n## Intents\n",
        encoding="utf-8",
    )
    (tmp_path / "reported.jsonl").write_text(
        "\n".join(json.dumps(f) for f in _david_reported()) + "\n", encoding="utf-8"
    )
    rows, metrics = ai.load_agent("david", tmp_path)
    assert len(rows) == 2
    assert metrics["spend_usd"] == 2.75
    assert metrics["requests_used"] == 200
