"""CRLF and NoSQL inputs get their scripted probe in the observed-input batch.

One ginandjuice.shop run tested 0 of 13 CRLF and 0 of 14 NoSQL checks: the
batch only scheduled SQLi and XSS, and the harness's own cache-buster
(aegis-cb) was counted as an input.
"""
import asyncio
import time

from app.services.agent.coverage_cells import seed_parameter_coverage_cells
from app.services.agent.engagement_brain import EngagementBrain, engagement_brain_from_dict
from app.services.agent.observed_input_batch import (
    pending_extra_class_cells,
    run_extra_class_pass,
)
from app.services.agent.parameter_inventory import collect_parameter_inventory, is_harness_parameter


def _row(path, name, *, method="GET", location="query"):
    return {"method": method, "host": "app.test", "path": path, "name": name,
            "location": location, "identity": "anonymous", "source": "observed_form",
            "artifact_id": "", "testable": True}


def _brain(*rows):
    brain = EngagementBrain(target="https://app.test")
    seed_parameter_coverage_cells(
        brain, collect_parameter_inventory({"target": "https://app.test",
                                            "parameter_inventory": list(rows)}))
    return brain


def test_harness_cache_busters_are_not_inputs():
    assert is_harness_parameter("aegis-cb") and is_harness_parameter("prowlcb")
    assert not is_harness_parameter("category")
    brain = _brain(_row("/", "aegis-cb"))
    assert not [c for c in brain.coverage_cells if "aegis-cb" in str(c.get("parameter"))]


def test_pending_extra_cells_cover_crlf_and_nosql_on_get_queries():
    brain = _brain(_row("/catalog", "category"), _row("/blog", "search"))
    pending = pending_extra_class_cells(brain, target="https://app.test")
    expected = {(c["test_type"], c["parameter"]) for c in brain.coverage_cells
                if c["test_type"] in {"crlf", "nosql"}}
    assert {(c["test_type"], c["parameter"]) for c in pending} == expected
    # Seeding adds NoSQL only for some names; search gets both classes.
    assert {("crlf", "query:search"), ("nosql", "query:search"),
            ("crlf", "query:category")} <= expected


def test_unapproved_form_posts_are_left_out():
    brain = _brain(_row("/login", "username", method="POST", location="body_form"))
    assert pending_extra_class_cells(brain, target="https://app.test") == []


class _Manager:
    def __init__(self, brain, fail=False):
        self._engagement_brain = brain.to_dict()
        self.calls = []
        self.fail = fail

    async def _probe(self, coverage_cell_id, coverage_lease_id):
        self.calls.append(coverage_cell_id)
        brain = engagement_brain_from_dict(self._engagement_brain)
        cell = next(c for c in brain.coverage_cells if c["id"] == coverage_cell_id)
        assert cell["status"] == "leased" and cell["lease_id"] == coverage_lease_id
        if self.fail:
            return {"success": False, "error": "scope_mismatch"}
        return {"success": True, "evidence_id": "e1", "proof_confirmed": False}

    scoped_response_probe_assigned = _probe
    scoped_injection_probe_assigned = _probe


def test_pass_probes_each_cell_once():
    manager = _Manager(_brain(_row("/blog", "search")))
    out = asyncio.run(run_extra_class_pass(
        manager, target="https://app.test", max_checks=10, deadline=time.monotonic() + 60))
    assert len(manager.calls) == 2
    assert {r["test_type"] for r in out["results"]} == {"crlf", "nosql"}
    assert all(r["outcome"] == "tested" for r in out["results"])
    again = asyncio.run(run_extra_class_pass(
        manager, target="https://app.test", max_checks=10, deadline=time.monotonic() + 60))
    assert again["results"] == [] and len(manager.calls) == 2


def test_failed_probe_releases_lease_and_does_not_loop():
    manager = _Manager(_brain(_row("/blog", "search")), fail=True)
    out = asyncio.run(run_extra_class_pass(
        manager, target="https://app.test", max_checks=10, deadline=time.monotonic() + 60))
    assert len(manager.calls) == 2
    assert all(r["outcome"] == "unattempted" for r in out["results"])
    brain = engagement_brain_from_dict(manager._engagement_brain)
    assert all(c.get("status") != "leased" for c in brain.coverage_cells)


def test_max_checks_is_respected():
    manager = _Manager(_brain(_row("/catalog", "category"), _row("/blog", "search")))
    out = asyncio.run(run_extra_class_pass(
        manager, target="https://app.test", max_checks=1, deadline=time.monotonic() + 60))
    assert len(out["results"]) == 1


def test_manager_without_probe_tools_is_skipped_not_crashed():
    class Bare:
        pass

    manager = Bare()
    manager._engagement_brain = _brain(_row("/blog", "search")).to_dict()
    out = asyncio.run(run_extra_class_pass(
        manager, target="https://app.test", max_checks=10, deadline=time.monotonic() + 60))
    assert out["results"] == []
    brain = engagement_brain_from_dict(manager._engagement_brain)
    assert all(c.get("status") != "leased" for c in brain.coverage_cells)
