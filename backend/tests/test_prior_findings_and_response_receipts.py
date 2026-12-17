"""Known findings are not re-proved or re-published; CRLF leads get their receipt.

From the 500-request ginandjuice.shop run: a fresh session re-confirmed and
re-published catalog?category SQLi (#462478 duplicating #433764), and a CRLF
lead stayed inconclusive because it had no hunter response-probe receipt.
"""

import asyncio
import json
from types import SimpleNamespace

import pytest

from app.services.agent import evidence_store as evidence_module
from app.services.agent import prior_findings
from app.services.agent.hunt_engine import confirmed_inputs
from app.services.agent.tools import ASMToolsManager

ORIGIN = "https://ginandjuice.shop"
META = {"verification": {"target": f"{ORIGIN}/catalog?category=Gin", "verdict": "confirmed"},
        "trace": {"parameter": "query:category", "test_type": "sqli"}}


def test_finding_inputs_from_verified_target_and_trace():
    rows = prior_findings.finding_inputs(433764, "SQLi proof on GET /catalog (category)", META)
    assert rows == [{"finding_id": 433764, "origin": ORIGIN, "path": "/catalog",
                     "parameter": "category", "class": "sql_injection",
                     "title": "SQLi proof on GET /catalog (category)"}]
    # The class comes from the trace when recorded, else from the title.
    meta = {**META, "trace": {"vulnerability_class": "crlf"}}
    rows = prior_findings.finding_inputs(1, "Header injection", meta)
    assert rows[0]["class"] == "crlf" and rows[0]["parameter"] == "category"
    assert prior_findings.finding_inputs(2, "x", {}) == []


def _manager(cells, monkeypatch, prior):
    monkeypatch.setattr(prior_findings, "load_prior_findings",
                        lambda org, origin: [r for r in prior if r["origin"] == origin])
    return SimpleNamespace(_engagement_brain={"coverage_cells": cells, "recon_observations": []})


def test_known_inputs_are_closed_for_the_first_pass_and_the_hunt(monkeypatch):
    prior = prior_findings.finding_inputs(433764, "SQL injection in category", META)
    cells = [
        {"id": "sqli-cat", "host": "ginandjuice.shop", "path": "/catalog",
         "parameter": "query:category", "specialist": "sqli", "test_type": "sqli"},
        {"id": "xss-cat", "host": "ginandjuice.shop", "path": "/catalog",
         "parameter": "query:category", "specialist": "xss", "test_type": "xss"},
        {"id": "sqli-other", "host": "ginandjuice.shop", "path": "/blog/",
         "parameter": "query:search", "specialist": "sqli", "test_type": "sqli"},
    ]
    manager = _manager(cells, monkeypatch, prior)
    rows = prior_findings.ensure_prior_findings(manager, f"{ORIGIN}/")
    assert [r["finding_id"] for r in rows] == [433764]
    by_id = {c["id"]: c for c in cells}
    assert by_id["sqli-cat"]["finding_id"] == 433764 and by_id["sqli-cat"]["prior_finding"]
    assert by_id["sqli-cat"]["status"] == "finding"
    assert "finding_id" not in by_id["xss-cat"] and "finding_id" not in by_id["sqli-other"]
    # The hunt's guard sees it too.
    assert {"path": "/catalog", "parameter": "category", "class": "sql_injection"} in \
        confirmed_inputs(manager._engagement_brain)
    # Loaded once per origin; a restart keeps the brain marker, so no second lookup.
    monkeypatch.setattr(prior_findings, "load_prior_findings",
                        lambda *a: (_ for _ in ()).throw(AssertionError("looked up twice")))
    prior_findings.ensure_prior_findings(manager, ORIGIN)


def test_first_pass_skips_a_known_input(monkeypatch):
    from app.services.agent.observed_input_batch import pending_first_pass_cells

    cell = {"id": "c", "host": "ginandjuice.shop", "path": "/catalog", "method": "GET",
            "parameter": "query:category", "specialist": "sqli", "test_type": "sqli",
            "source": "parameter_inventory", "status": "untested",
            "identity": "anonymous", "observation_source": "page_url"}
    brain = {"coverage_cells": [cell]}
    assert len(pending_first_pass_cells(brain, target=ORIGIN)) == 1
    rows = prior_findings.finding_inputs(433764, "SQL injection in category", META)
    assert prior_findings.mark_known_cells(brain, rows, ORIGIN) == 1
    assert cell["status"] == "finding"
    assert pending_first_pass_cells(brain, target=ORIGIN) == []
    # A leased cell is left to finish.
    leased = dict(cell, id="l", status="leased")
    leased.pop("finding_id", None)
    prior_findings.mark_known_cells({"coverage_cells": [leased]}, rows, ORIGIN)
    assert leased["status"] == "leased" and leased["finding_id"] == 433764


class FakeVuln:
    def __init__(self):
        self.id, self.metadata_ = 433764, {"verification": META["verification"]}
        self.last_validated_at = self.last_validation_verdict = None


class FakeDB:
    def __init__(self, vuln):
        self.vuln, self.commits = vuln, 0

    def query(self, _model):
        db = self

        class Q:
            def filter(self, *_):
                return self

            def first(self):
                return db.vuln
        return Q()

    def commit(self):
        self.commits += 1


def test_a_reconfirmed_finding_updates_the_existing_one(monkeypatch):
    from app.services.agent import tools as tools_module

    prior = prior_findings.finding_inputs(433764, "SQL injection in category", META)
    monkeypatch.setattr(prior_findings, "load_prior_findings", lambda org, origin: prior)
    monkeypatch.setattr(tools_module, "get_tenant_context", lambda: (7, 12))
    db = FakeDB(FakeVuln())
    out = ASMToolsManager._reconfirm_existing_finding(
        SimpleNamespace(), db, "SQLi proof on GET /catalog (category)",
        {"parameter": "query:category", "vulnerability_class": "sql_injection",
         "candidate_id": "c2", "evidence_ids": ["e1"]},
        {"target": f"{ORIGIN}/catalog?category=Gin"})
    data = json.loads(out)
    assert data["duplicate_of"] == 433764 and "Not published again" in data["output"]
    assert db.vuln.last_validation_verdict == "reconfirmed" and db.commits == 1
    assert db.vuln.metadata_["reconfirmations"][0]["candidate_id"] == "c2"
    # A different input is a new finding.
    other = ASMToolsManager._reconfirm_existing_finding(
        SimpleNamespace(), FakeDB(FakeVuln()), "SQLi on search",
        {"parameter": "query:search", "vulnerability_class": "sql_injection"},
        {"target": f"{ORIGIN}/blog/?search=x"})
    assert other is None


def test_crlf_candidate_gets_a_hunter_response_receipt(monkeypatch):
    store = SimpleNamespace(records={})
    monkeypatch.setattr(evidence_module, "evidence_store", lambda _m: store)
    cell = {"id": "crlf-lang", "source": "parameter_inventory", "test_type": "crlf",
            "method": "GET", "path": "/catalog", "parameter": "query:lang"}
    probed = []

    async def fake_probe(cell_arg, cell_id, parameter):
        probed.append(parameter)
        store.records["ev-crlf"] = {"kind": "scoped_response_probe",
                                    "target": f"{ORIGIN}/catalog",
                                    "payload": {"proof_confirmed": True}}
        return {"success": True, "evidence_id": "ev-crlf", "proof_confirmed": True,
                "probe_result": {}}

    manager = SimpleNamespace(_engagement_brain={"coverage_cells": [cell]},
                              _response_probe_on_cell=fake_probe)
    target, ids, note, cell_id = asyncio.run(ASMToolsManager._attach_structured_response_receipt(
        manager, "crlf", f"{ORIGIN}/catalog?lang=en", "CRLF via lang", ["ev-manual"]))
    assert probed == ["lang"] and cell_id == "crlf-lang"
    assert target == f"{ORIGIN}/catalog" and ids == ["ev-manual", "ev-crlf"]
    assert "held its canary" in note

    # Already carrying a confirming receipt: left alone.
    assert asyncio.run(ASMToolsManager._attach_structured_response_receipt(
        manager, "crlf", f"{ORIGIN}/catalog?lang=en", "CRLF", ["ev-crlf"])) is None
