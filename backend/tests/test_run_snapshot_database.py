"""Interactive run snapshots in Postgres when AGENT_CHECKPOINTER=postgres."""

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.db import database as db_module
from app.models.agent_autonomy_work import AgentRunSnapshot
from app.services.agent import run_snapshot

ORG = 4242
SESSION = "3f1c2b8e-interactive-session"


@pytest.fixture
def store(monkeypatch, tmp_path):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    AgentRunSnapshot.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(db_module, "SessionLocal", factory)
    monkeypatch.setattr(run_snapshot, "_DIR", tmp_path)
    return factory


def _state(lease_id=""):
    node = {"id": "h1", "title": "h1", "specialist": "xss", "status": "running" if lease_id else "ready",
            "lease_id": lease_id, "lease_owner": "xss" if lease_id else "",
            "lease_started_at": 100.0 if lease_id else 0.0,
            "lease_deadline": 200.0 if lease_id else 0.0}
    return {
        "engagement_brain": {"target": "https://app.test", "task_graph": {"nodes": {"h1": node}}},
        "capability_map": {"target": "https://app.test"},
        "current_phase": "exploitation",
    }


def _rows(factory, sid=SESSION):
    with factory() as db:
        return db.get(AgentRunSnapshot, sid)


def test_postgres_checkpointer_stores_interactive_snapshot_in_database(store, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "AGENT_CHECKPOINTER", "postgres", raising=False)
    run_snapshot.save_run_snapshot(ORG, SESSION, _state())
    row = _rows(store)
    assert row is not None and row.organization_id == ORG
    # A different container has no local file; the database copy is enough.
    for path in tmp_path.iterdir():
        path.unlink()
    loaded = run_snapshot.load_run_snapshot(ORG, SESSION)
    assert loaded["capability_map"]["target"] == "https://app.test"


def test_memory_checkpointer_still_saves_interactive_snapshot_to_database(store, monkeypatch, tmp_path):
    # The file copy does not survive a container rebuild, so every session is
    # saved to the database whatever the checkpointer.
    monkeypatch.setattr(settings, "AGENT_CHECKPOINTER", "memory", raising=False)
    run_snapshot.save_run_snapshot(ORG, SESSION, _state())
    assert _rows(store).organization_id == ORG
    for path in tmp_path.iterdir():
        path.unlink()
    assert run_snapshot.load_run_snapshot(ORG, SESSION)["current_phase"] == "exploitation"


def test_mid_wave_lease_from_database_is_quarantined_on_resume(store, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "AGENT_CHECKPOINTER", "postgres", raising=False)
    run_snapshot.save_run_snapshot(ORG, SESSION, _state(lease_id="lease-1"))
    for path in tmp_path.iterdir():
        path.unlink()
    node = run_snapshot.load_run_snapshot(ORG, SESSION)["engagement_brain"]["task_graph"]["nodes"]["h1"]
    assert node["status"] == "blocked"
    assert node["recovery_required"] is True


def test_other_organization_cannot_read_or_overwrite(store, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CHECKPOINTER", "postgres", raising=False)
    run_snapshot.save_run_snapshot(ORG, SESSION, _state())
    run_snapshot.save_run_snapshot(ORG + 1, SESSION, {**_state(), "current_phase": "x"})
    assert _rows(store).organization_id == ORG
    assert _rows(store).payload["current_phase"] == "exploitation"


def test_overlong_session_id_stays_on_disk(store, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_CHECKPOINTER", "postgres", raising=False)
    sid = "s" * 65
    run_snapshot.save_run_snapshot(ORG, sid, _state())
    assert _rows(store, sid) is None
    assert run_snapshot.load_run_snapshot(ORG, sid)["current_phase"] == "exploitation"
