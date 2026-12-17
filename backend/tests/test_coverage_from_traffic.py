"""Coverage cells close from recorded traffic, not from model bookkeeping."""

from app.services.agent.coverage_from_traffic import settle_cells
from app.services.agent.evidence_store import EvidenceStore

T = "https://shop.test"


def _send(store, query):
    return store.record("http_exchange", {
        "request": {"method": "GET", "url": f"{T}/catalog?{query}"},
        "response": {"status": 200, "body": "ok"}}, target=f"{T}/catalog")


def _cell(test_type="sqli", **extra):
    return {"id": "cell1", "host": "shop.test", "path": "/catalog", "method": "GET",
            "parameter": "query:category", "test_type": test_type, "status": "untested", **extra}


def test_three_distinct_attack_values_close_the_cell():
    store = EvidenceStore()
    ids = [_send(store, q) for q in ("category=Gin%27", "category=Gin%27%20OR%201%3D1--",
                                     "category=Gin%27%20AND%20SLEEP(5)--")]
    brain = {"coverage_cells": [_cell()], "candidates": []}
    assert settle_cells(brain, store) == 1
    cell = brain["coverage_cells"][0]
    assert cell["status"] == "tested_clean" and cell["settled_by"] == "traffic"
    assert set(cell["evidence_ids"]) == set(ids) and "3 distinct sqli" in cell["reason"]


def test_too_few_or_wrong_class_payloads_leave_it_open():
    store = EvidenceStore()
    _send(store, "category=Gin%27")
    _send(store, "category=%3Cscript%3E")  # XSS payloads do not test SQLi
    _send(store, "category=Juice")
    _send(store, "search=a%27%20OR%201%3D1--")  # another parameter
    brain = {"coverage_cells": [_cell()], "candidates": []}
    assert settle_cells(brain, store) == 0
    assert brain["coverage_cells"][0]["status"] == "untested"


def test_candidates_signals_and_leases_are_left_alone():
    store = EvidenceStore()
    for q in ("category=%27", "category=%27%20OR%201%3D1--", "category=1%20UNION%20SELECT%201"):
        _send(store, q)
    brain = {"coverage_cells": [_cell(), _cell(first_pass_outcome="proof_signal"),
                                _cell(status="leased")],
             "candidates": [{"target": f"{T}/catalog", "parameter": "category",
                             "vulnerability_class": "sql_injection", "status": "pending"}]}
    assert settle_cells(brain, store) == 0
    assert [c["status"] for c in brain["coverage_cells"]] == ["untested", "untested", "leased"]
