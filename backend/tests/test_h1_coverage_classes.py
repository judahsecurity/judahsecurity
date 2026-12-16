"""h1: canonical coverage risk classes across seeding, writes and reads."""

import pytest

from app.services.agent import coverage_cells as cc
from app.services.agent.coverage_classes import (
    BUILTIN_CLASSES, RECORD_COVERAGE_CLASS_HINT, alias_table, canonical_test_type,
    canonical_test_types, fold,
)
from app.services.agent.engagement_brain import (
    EngagementBrain, record_surface_coverage,
)


@pytest.mark.parametrize("label,expected", [
    ("SQL Injection", ["sqli"]),
    ("sql_injection", ["sqli"]),
    ("  sql-INJECTION ", ["sqli"]),
    ("Broken Access Control (IDOR/BOLA)", ["authz"]),
    ("Cross-Site Scripting", ["xss"]),
    ("Server-Side Request Forgery (SSRF)", ["ssrf"]),
    ("Mass Assignment / SSRF / Business Logic", ["business_logic", "ssrf"]),
    ("IDOR, SSRF and XSS", ["authz", "ssrf", "xss"]),
    ("Stored_XSS", ["stored_xss"]),
    ("authorization", ["authorization"]),
])
def test_reviewed_aliases(label, expected):
    assert canonical_test_types(label) == expected


@pytest.mark.parametrize("label", [
    "Authentication / Session Management",          # a part is unknown
    "Security Misconfiguration / Information Disclosure",
    "sqlinjection",                                 # no fuzzy matching
    "SQL Injection attempts",
    "weird thing",
])
def test_unknown_labels_pass_through(label):
    assert canonical_test_types(label) == [label.strip().lower()]
    assert canonical_test_type(label) == label.strip().lower()


def test_builtins_map_to_themselves_and_table_targets_are_builtin():
    for cls in BUILTIN_CLASSES:
        assert canonical_test_types(cls) == [cls]
    for key, targets in alias_table().items():
        assert key == fold(key)
        assert targets and all(t in BUILTIN_CLASSES for t in targets), key
        assert key not in {fold(c) for c in BUILTIN_CLASSES}


def test_empty_label():
    assert canonical_test_types("") == [] and canonical_test_type(None) == ""


def test_cell_ids_and_seeding_dedupe_aliases():
    a = cc.coverage_cell_id(method="GET", path="/q", parameter="id", test_type="SQL Injection")
    b = cc.coverage_cell_id(method="GET", path="/q", parameter="id", test_type="sqli")
    assert a == b
    brain = EngagementBrain(target="https://t.test")
    brain.coverage_cells = [
        {"method": "GET", "path": "/q", "parameter": "id", "test_type": "sqli",
         "status": "untested"},
        {"method": "GET", "path": "/q", "parameter": "id", "test_type": "SQL Injection",
         "status": "tested_clean"},
    ]
    cells = cc.migrate_coverage_cells(brain)
    sqli = [c for c in cells if c["path"] == "/q"]
    assert len(sqli) == 1 and sqli[0]["test_type"] == "sqli"


def test_migration_expands_compound_cells():
    brain = EngagementBrain(target="https://t.test")
    brain.coverage_cells = [{"method": "POST", "path": "/u", "parameter": "role",
                             "test_type": "Mass Assignment / SSRF", "status": "untested"}]
    cells = cc.migrate_coverage_cells(brain)
    assert sorted(c["test_type"] for c in cells if c["path"] == "/u") == ["business_logic", "ssrf"]
    ssrf = next(c for c in cells if c["test_type"] == "ssrf")
    assert ssrf["specialist"] == "ssrf"


def test_write_maps_single_alias_onto_existing_cell():
    brain = EngagementBrain(target="https://t.test")
    first = cc.record_coverage_cell(brain, method="GET", path="/q", parameter="id",
                                    test_type="sqli", status="untested")
    again = cc.record_coverage_cell(brain, method="GET", path="/q", parameter="id",
                                    test_type="SQL Injection", status="inconclusive",
                                    reason="needs proof")
    assert again["id"] == first["id"] and again["test_type"] == "sqli"
    assert len([c for c in brain.coverage_cells if c["path"] == "/q"]) == 1


def test_compound_write_records_one_cell_per_class():
    brain = EngagementBrain(target="https://t.test")
    out = cc.record_coverage_cell(brain, method="POST", path="/u", parameter="role",
                                  test_type="Mass Assignment / SSRF / Business Logic",
                                  status="inconclusive", reason="r")
    classes = sorted(c["test_type"] for c in brain.coverage_cells if c["path"] == "/u")
    assert classes == ["business_logic", "ssrf"]
    assert len(out["expanded_cell_ids"]) == 2 and out["test_type"] == "business_logic"


def test_compound_write_is_atomic_under_the_cap(monkeypatch):
    brain = EngagementBrain(target="https://t.test")
    cc.record_coverage_cell(brain, method="GET", path="/a", test_type="xss", status="untested")
    monkeypatch.setattr(cc, "MAX_COVERAGE_CELLS", len(cc.migrate_coverage_cells(brain)) + 1)
    before = [dict(c) for c in brain.coverage_cells]
    with pytest.raises(ValueError, match="coverage ledger full"):
        cc.record_coverage_cell(brain, method="POST", path="/u", test_type="IDOR / SSRF",
                                status="untested")
    assert [c["id"] for c in brain.coverage_cells] == [c["id"] for c in before]
    # A compound whose classes already exist needs no new rows and still writes.
    cc.record_coverage_cell(brain, method="POST", path="/v", test_type="ssrf", status="untested")
    with pytest.raises(ValueError):
        cc.record_coverage_cell(brain, method="POST", path="/w", test_type="sqli",
                                status="untested")


def test_surface_coverage_writer_canonicalises_checks():
    brain = EngagementBrain(target="https://t.test")
    rec = record_surface_coverage(brain, method="GET", path="/q", status="inconclusive",
                                  reason="x", test_type="Cross Site Scripting", parameter="q",
                                  identity="anonymous")
    assert rec["checks"][0]["test_type"] == "xss"
    assert rec["coverage_cell"]["test_type"] == "xss"


def test_traffic_matching_reads_canonical_classes():
    from app.services.agent.coverage_from_traffic import _class

    assert _class("SQL Injection") == _class("sqli") == _class("sql_injection") == "sqli"
    assert _class("Cross-Site Scripting") == "xss"
    assert _class("cmdi") == "command_injection"


def test_record_coverage_docs_name_canonical_classes():
    from app.services.agent import prompts

    docs = prompts.all_tool_docs()["record_surface_coverage"]
    assert RECORD_COVERAGE_CLASS_HINT in docs
    for cls in ("sqli", "authz", "ssrf", "business_logic"):
        assert cls in RECORD_COVERAGE_CLASS_HINT
