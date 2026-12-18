"""q1: Android coverage seeding reports dropped cells and keeps coverage open.

Before q1 cells past MAX_ANDROID_CELLS (per APK) or MAX_COVERAGE_CELLS (per
run) were dropped silently: the tool output gave no count and nothing kept
completion open, so coverage could be declared on a subset of the app.
"""

from app.services.agent import coverage_cells
from app.services.agent.coverage_cells import CELL_TERMINAL, seed_android_coverage_cells
from app.services.agent.engagement_brain import engagement_brain_from_dict


def _surface(secrets):
    return {"app": {"package": "com.example.big"},
            "secrets": [{"kind": "api_key", "fingerprint": f"f{i:05d}", "redacted": "x***",
                         "sources": ["classes.dex"]} for i in range(secrets)]}


def _brain():
    return engagement_brain_from_dict({"target": "https://shop.example.test"})


def test_cells_past_the_per_apk_cap_are_counted_and_keep_coverage_open():
    brain = _brain()
    report = {}
    added = seed_android_coverage_cells(brain, _surface(coverage_cells.MAX_ANDROID_CELLS + 50),
                                        report=report)
    assert report["dropped"] > 0
    # every wanted cell was either seeded or counted (the marker is extra)
    assert report["added"] - 1 + report["dropped"] == report["wanted"]
    marker = [c for c in added if c["test_type"] == "coverage_incomplete"]
    assert len(marker) == 1
    assert marker[0]["seed_dropped"] == report["dropped"]
    assert marker[0]["status"] not in CELL_TERMINAL
    assert str(report["dropped"]) in marker[0]["reason"]


def test_marker_survives_the_per_run_cap_and_is_reopened(monkeypatch):
    monkeypatch.setattr(coverage_cells, "MAX_COVERAGE_CELLS", 40)
    brain = _brain()
    report = {}
    added = seed_android_coverage_cells(brain, _surface(100), report=report)
    assert report["dropped"] > 0
    marker = next(c for c in added if c["test_type"] == "coverage_incomplete")
    assert marker in brain.coverage_cells
    marker["status"] = "tested_clean"
    seed_android_coverage_cells(brain, _surface(100), report=report)
    again = next(c for c in brain.coverage_cells if c["id"] == marker["id"])
    assert again["status"] not in CELL_TERMINAL


def test_no_marker_without_drops():
    brain = _brain()
    report = {}
    added = seed_android_coverage_cells(brain, _surface(3), report=report)
    assert report["dropped"] == 0
    assert not [c for c in added if c["test_type"] == "coverage_incomplete"]


def test_depth_omissions_share_the_marker():
    from app.services.agent.coverage_cells import note_android_seed_drops

    brain = _brain()
    marker = note_android_seed_drops(brain, "com.example.big", 7, 300)
    assert marker is not None and marker["seed_dropped"] == 7
    assert marker["status"] not in CELL_TERMINAL
    assert note_android_seed_drops(brain, "com.example.big", 9, 300) is None  # updated, not added
    assert [c["seed_dropped"] for c in brain.coverage_cells
            if c["test_type"] == "coverage_incomplete"] == [9]
    assert note_android_seed_drops(brain, "com.example.big", 0, 300) is None
