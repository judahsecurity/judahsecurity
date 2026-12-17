"""Restart snapshots preserve task state without persisting credentials."""

import json
import stat

from app.services.agent import run_snapshot


def test_snapshot_is_atomic_redacted_and_restart_safe(tmp_path, monkeypatch):
    monkeypatch.setattr(run_snapshot, "_DIR", tmp_path / "sessions")
    state = {
        "engagement_brain": {
            "task_graph": {
                "nodes": {
                    "h1": {
                        "id": "h1",
                        "status": "running",
                        "lease_id": "lease-1",
                        "lease_deadline": 123.0,
                    }
                }
            },
            "coverage_cells": [
                {
                    "id": "cell-1",
                    "status": "leased",
                    "lease_id": "coverage-lease",
                    "lease_owner": "api_authz",
                    "lease_deadline": 9999999999.0,
                    "task_lease_id": "lease-1",
                }
            ],
            "candidates": [
                {"id": "candidate-1", "status": "pending"},
                {
                    "id": "candidate-without-receipt",
                    "status": "confirmed",
                    "revision": 1,
                    "nonce": "nonce-missing",
                    "verifier_run_id": "verify-missing",
                    "verified_at": "2026-09-23T00:00:00+00:00",
                },
            ],
            "proof_escalations": [
                {
                    "id": "proof-1",
                    "status": "verifying",
                    "candidate_id": "candidate-1",
                }
            ],
            "verification_receipts": {
                "iv:test": {"candidate_id": "confirmed-1", "run_id": "verify-1"}
            },
            "credentials": [
                {"username": "owner", "secret": "owner-secret", "secret_type": "password"}
            ],
            "notes": [],
        },
        "capability_map": {
            "target": "https://app.test",
            "headers": {"Authorization": "Bearer live-token"},
        },
        "auth_session": {"cookies": {"sessionid": "live-cookie"}},
        "current_phase": "attack",
    }

    run_snapshot.save_run_snapshot(42, "assessment", state)
    restored = run_snapshot.load_run_snapshot(42, "assessment")
    path = run_snapshot._path(42, "assessment")
    raw = path.read_text()

    assert restored["schema_version"] == 3
    task = restored["engagement_brain"]["task_graph"]["nodes"]["h1"]
    assert task["status"] == "blocked"
    assert task["recovery_required"] is True
    assert task["lease_id"] == ""
    cell = restored["engagement_brain"]["coverage_cells"][0]
    assert cell["status"] == "inconclusive"
    assert cell["lease_id"] == ""
    assert restored["engagement_brain"]["proof_escalations"][0]["status"] == "pending"
    assert restored["engagement_brain"]["verification_receipts"]["iv:test"]["run_id"] == "verify-1"
    recovered_candidate = next(
        row
        for row in restored["engagement_brain"]["candidates"]
        if row["id"] == "candidate-without-receipt"
    )
    assert recovered_candidate["status"] == "pending"
    assert recovered_candidate["verifier_run_id"] == ""
    assert restored["engagement_brain"]["credentials"] == []
    assert restored["reauthentication_required"] is True
    assert "auth_session" not in restored
    assert "owner-secret" not in raw
    assert "live-token" not in raw
    assert "live-cookie" not in raw
    assert json.loads(raw)["capability_map"]["headers"]["Authorization"] == "[redacted]"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert not list(path.parent.glob("*.tmp"))


def test_oversized_snapshot_retains_last_valid_checkpoint(tmp_path, monkeypatch):
    monkeypatch.setattr(run_snapshot, "_DIR", tmp_path / "sessions")
    good = {"engagement_brain": {"task_graph": {"nodes": {"h1": {"status": "ready"}}}}}
    run_snapshot.save_run_snapshot(42, "assessment", good)
    before = run_snapshot._path(42, "assessment").read_bytes()

    huge = {
        "engagement_brain": {
            "task_graph": {"nodes": {}}, "notes": ["x" * (run_snapshot._MAX_SNAPSHOT_BYTES + 1)],
        }
    }
    run_snapshot.save_run_snapshot(42, "assessment", huge)

    assert run_snapshot._path(42, "assessment").read_bytes() == before


def test_legacy_snapshot_credentials_do_not_regain_authority(tmp_path, monkeypatch):
    monkeypatch.setattr(run_snapshot, "_DIR", tmp_path / "sessions")
    run_snapshot._DIR.mkdir()
    path = run_snapshot._path(42, "legacy")
    path.write_text(
        json.dumps(
            {
                "engagement_brain": {
                    "credentials": [
                        {"username": "owner", "secret": "old-secret"}
                    ]
                },
                "auth_session": {"cookies": {"sessionid": "old-cookie"}},
            }
        )
    )

    restored = run_snapshot.load_run_snapshot(42, "legacy")
    assert restored["engagement_brain"]["credentials"] == []
    assert "auth_session" not in restored
    assert restored["reauthentication_required"] is True


def test_snapshot_keeps_a_brain_past_three_thousand_cells_without_mutating_state(monkeypatch, tmp_path):
    monkeypatch.setattr(run_snapshot, "_DIR", tmp_path / "sessions")
    cells = [{
        "id": f"cov-{i:06d}", "surface_key": f"GET app.test /p/{i}", "method": "GET",
        "path": f"/p/{i}", "host": "app.test", "identity": "anonymous", "parameter": "q",
        "test_type": "xss", "status": "untested", "specialist": "xss", "reason": "x" * 300,
    } for i in range(4000)]
    brain = {"coverage_cells": cells, "credentials": [{"name": "a"}], "notes": []}
    state = {"engagement_brain": brain}
    run_snapshot.save_run_snapshot(7, "sess-big", state)
    saved = run_snapshot.load_run_snapshot(7, "sess-big")
    assert len(saved["engagement_brain"]["coverage_cells"]) == 4000
    assert saved["engagement_brain"]["credentials"] == []
    assert state["engagement_brain"]["credentials"] == [{"name": "a"}]
    assert state["engagement_brain"]["notes"] == []
class _FakeDb:
    rows = {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, _model, key):
        return self.rows.get(key)

    def add(self, row):
        self.rows[row.session_id] = row

    def commit(self):
        pass


def test_interactive_session_snapshot_is_saved_to_the_database(tmp_path, monkeypatch):
    """Not only sched- sessions: a file under the container home is lost on
    rebuild, which left every Prowl scorecard with no snapshot."""
    import app.db.database as database

    _FakeDb.rows = {}
    monkeypatch.setattr(database, "SessionLocal", _FakeDb)
    monkeypatch.setattr(run_snapshot, "_DIR", tmp_path / "sessions")
    session = "234d02b3-0abf-4c1c-8b25-78b5e87ac25c"
    run_snapshot.save_run_snapshot(7, session, {"engagement_brain": {"coverage_cells": [{"id": "c1"}]}})
    assert session in _FakeDb.rows
    # The file copy is gone (container rebuilt); the database copy still loads.
    for path in (tmp_path / "sessions").glob("*.json"):
        path.unlink()
    loaded = run_snapshot.load_run_snapshot(7, session)
    assert loaded["engagement_brain"]["coverage_cells"][0]["id"] == "c1"
    assert run_snapshot.load_run_snapshot(8, session) == {}  # other organisations never see it
