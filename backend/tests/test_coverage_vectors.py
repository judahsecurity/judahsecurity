"""E62: coverage cell entry vector (web | android_static | device)."""

import hashlib
import json

from app.services.agent.coverage_cells import (
    claim_coverage_cell_leases,
    coverage_cell_id,
    coverage_vector_summary,
    migrate_coverage_cells,
    record_coverage_cell,
    seed_android_coverage_cells,
)
from app.services.agent.engagement_brain import (
    coverage_progress,
    engagement_brain_from_dict,
)
from app.services.android.surface import extract_surface
from tests.android_apk_builder import sample_apk


def _legacy_id(*dims):
    return "cov-" + hashlib.sha256(json.dumps(dims).encode()).hexdigest()[:24]


def test_web_ids_are_unchanged_and_other_vectors_extend_the_key():
    legacy = _legacy_id("GET", "a.test", "/x", "", "anonymous", "", "q", "xss")
    kw = dict(method="GET", host="a.test", path="/x", identity="anonymous", parameter="q",
              test_type="xss")
    assert coverage_cell_id(**kw) == legacy
    assert coverage_cell_id(**kw, vector="web") == legacy
    assert coverage_cell_id(**kw, vector="bogus") == legacy
    static = coverage_cell_id(**kw, vector="android_static")
    device = coverage_cell_id(**kw, vector="device")
    assert len({legacy, static, device}) == 3


def test_legacy_cells_migrate_to_web_and_keep_their_ids():
    brain = engagement_brain_from_dict({})
    record_coverage_cell(brain, method="GET", path="/a", host="h.test", status="untested",
                         test_type="xss", parameter="q", identity="anonymous")
    cell = brain.coverage_cells[0]
    old_id = cell["id"]
    for key in ("vector", "requires_device"):
        cell.pop(key)
    migrate_coverage_cells(brain)
    assert brain.coverage_cells[0]["id"] == old_id
    assert brain.coverage_cells[0]["vector"] == "web"
    assert brain.coverage_cells[0]["requires_device"] is False


def _android_brain():
    brain = engagement_brain_from_dict({})
    seed_android_coverage_cells(brain, extract_surface(sample_apk()))
    return brain


def test_seeded_vectors_survive_migration_and_round_trip():
    brain = _android_brain()
    before = {c["id"]: (c["vector"], c["requires_device"]) for c in brain.coverage_cells}
    brain = engagement_brain_from_dict(brain.to_dict())
    migrate_coverage_cells(brain)
    after = {c["id"]: (c["vector"], c["requires_device"]) for c in brain.coverage_cells}
    assert before == after
    assert {v for v, _ in after.values()} == {"android_static", "device"}


def test_device_cells_do_not_block_static_completion():
    brain = _android_brain()
    progress = coverage_progress(brain)
    assert progress["device_open_cell_count"] > 0
    assert progress["static_open_cell_count"] > 0
    assert progress["ready_to_complete_coverage"] is False
    assert set(progress["coverage_by_vector"]) == {"android_static", "device"}
    for cell in brain.coverage_cells:
        if cell["vector"] == "android_static":
            record_coverage_cell(brain, method=cell["method"], path=cell["path"], status="skipped",
                                 reason="reviewed", coverage_cell_id_value=cell["id"])
    progress = coverage_progress(brain)
    assert progress["static_open_cell_count"] == 0
    assert progress["device_open_cell_count"] > 0
    assert progress["ready_to_complete_coverage"] is True
    assert "device-only open=" in progress["summary"]
    # Closing a cell by id kept its vector.
    assert all(c["vector"] in ("android_static", "device") for c in brain.coverage_cells)


def test_web_specialists_never_lease_android_or_device_cells():
    brain = _android_brain()
    specialists = {c["specialist"] for c in brain.coverage_cells}
    assert specialists == {"mobile_static", "mobile_device"}
    leases = claim_coverage_cell_leases(
        brain, ["app_mapper", "mobile_static", "mobile_device", "xss", "auth_logic"])
    assert leases == {}


def test_vector_summary_counts():
    cells = [
        {"vector": "web", "status": "untested"},
        {"status": "tested_clean"},
        {"vector": "android_static", "status": "untested"},
        {"vector": "device", "status": "untested", "requires_device": True},
        {"vector": "device", "status": "skipped", "requires_device": True},
    ]
    out = coverage_vector_summary(cells)
    assert out["by_vector"] == {"web": {"total": 2, "open": 1},
                                "android_static": {"total": 1, "open": 1},
                                "device": {"total": 2, "open": 1}}
    assert (out["static_open"], out["device_open"]) == (2, 1)
