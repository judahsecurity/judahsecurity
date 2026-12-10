"""Agent API key scopes are checked strictly: a key can only do what it lists."""

from types import SimpleNamespace

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api.routes import ingestion
from app.schemas.ingestion import AgentAPIKeyCreate


def _client(scopes):
    app = FastAPI()

    @app.get("/findings")
    def findings(key=Depends(ingestion.require_scope("ingest:findings"))):
        return {"ok": True}

    app.dependency_overrides[ingestion.get_agent_key] = lambda: SimpleNamespace(scopes=scopes)
    return TestClient(app)


@pytest.mark.parametrize("scopes,status", [
    (["ingest:findings"], 200),
    (["ingest:findings", "ingest:heartbeat"], 200),
    (["ingest:heartbeat"], 403),
    (["pipeline:scan"], 403),
    ([], 403),    # used to pass every check
    (None, 403),  # used to pass every check
])
def test_require_scope_is_strict(scopes, status):
    assert _client(scopes).get("/findings").status_code == status


def test_create_rejects_unknown_and_empty_scopes():
    with pytest.raises(ValidationError):
        AgentAPIKeyCreate(name="ci", scopes=["ingest:findings", "admin:*"])
    with pytest.raises(ValidationError):
        AgentAPIKeyCreate(name="ci", scopes=[])
    key = AgentAPIKeyCreate(name="ci", scopes=["pipeline:scan", "pipeline:scan"])
    assert key.scopes == ["pipeline:scan"]
    assert AgentAPIKeyCreate(name="vanguard").scopes == ["ingest:findings", "ingest:heartbeat"]
