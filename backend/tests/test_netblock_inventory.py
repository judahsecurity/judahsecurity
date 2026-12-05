"""Exercise inventory-only CIDR entry with the real role and organization checks."""
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_current_active_user
from app.api.routes.netblocks import router
from app.db.database import get_db
from app.models.netblock import Netblock
from app.models.organization import Organization
from app.models.user import UserRole


@pytest.fixture
def inventory_api():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Organization.__table__.create(engine)
    Netblock.__table__.create(engine)
    sessions = sessionmaker(bind=engine)
    with sessions() as db:
        db.add_all([Organization(id=1, name="Other"), Organization(id=42, name="Inventory QA")])
        db.commit()
    app = FastAPI()
    app.include_router(router)
    user = SimpleNamespace(role=UserRole.ANALYST, organization_id=42, is_superuser=False)

    def test_db():
        with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = test_db
    app.dependency_overrides[get_current_active_user] = lambda: user
    with TestClient(app) as client:
        yield client, user
    engine.dispose()


def test_analyst_adds_inventory_cidr_without_scope_or_ownership(inventory_api):
    client, _ = inventory_api
    payload = {"organization_id": 42, "cidr": "192.0.2.0/24"}
    response = client.post("/netblocks/inventory", json=payload)
    assert response.status_code == 201, response.text
    record = response.json()
    assert record["organization_id"] == 42 and record["cidr_notation"] == "192.0.2.0/24"
    assert record["in_scope"] is False and record["is_owned"] is False
    assert record["scan_count"] == 0 and record["last_scanned"] is None
    assert client.get("/netblocks/").json()[0]["id"] == record["id"]
    assert client.get("/netblocks/summary").json()["total_netblocks"] == 1
    assert client.post("/netblocks/inventory", json=payload).status_code == 409
    assert client.post("/netblocks/inventory", json={**payload, "cidr": "192.0.2.2/24"}).status_code == 422


def test_cidr_inventory_rejects_cross_org_and_viewer(inventory_api):
    client, user = inventory_api
    assert client.post("/netblocks/inventory", json={"organization_id": 1, "cidr": "192.0.2.0/24"}).status_code == 403
    assert client.get("/netblocks/", params={"organization_id": 1}).status_code == 403
    assert client.get("/netblocks/summary", params={"organization_id": 1}).status_code == 403
    user.role = UserRole.VIEWER
    assert client.post("/netblocks/inventory", json={"organization_id": 42, "cidr": "192.0.2.0/24"}).status_code == 403
