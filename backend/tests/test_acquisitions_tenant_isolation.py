"""Tenant isolation for the M&A / acquisitions router.

A non-superuser in org A must never list, read, modify, delete or act on
org B's acquisitions, and must not be able to create or import records into
org B by passing its id. Superusers keep cross-organization access.
"""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401 - register model relationships and foreign keys
from app.api.deps import get_current_active_user
from app.api.routes import acquisitions as acquisitions_routes
from app.db.database import Base, get_db
from app.models.acquisition import Acquisition
from app.models.api_config import APIConfig
from app.models.organization import Organization
from app.models.user import User, UserRole


@pytest.fixture()
def env():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    db = Session()

    org_a = Organization(name="Org A", is_active=True)
    org_b = Organization(name="Org B", is_active=True)
    db.add_all([org_a, org_b])
    db.flush()

    user_a = User(
        email="a@example.com", username="analyst_a", hashed_password="unused",
        role=UserRole.ANALYST, organization_id=org_a.id, is_active=True,
    )
    admin = User(
        email="root@example.com", username="root", hashed_password="unused",
        role=UserRole.ADMIN, organization_id=org_a.id, is_active=True, is_superuser=True,
    )
    acq_a = Acquisition(
        organization_id=org_a.id, target_name="A Target",
        target_domain="a-target.example", target_domains=["a-target.example"],
    )
    acq_b = Acquisition(
        organization_id=org_b.id, target_name="B Secret Target",
        target_domain="b-secret.example", target_domains=["b-secret.example"],
    )
    acq_b2 = Acquisition(organization_id=org_b.id, target_name="B Second Target")
    db.add_all([user_a, admin, acq_a, acq_b, acq_b2])
    db.commit()

    state = {"user": user_a}
    app = FastAPI()
    app.include_router(acquisitions_routes.router)

    def _db():
        yield db

    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[get_current_active_user] = lambda: state["user"]

    ids = {
        "org_a": org_a.id, "org_b": org_b.id,
        "acq_a": acq_a.id, "acq_b": acq_b.id, "acq_b2": acq_b2.id,
    }
    try:
        yield TestClient(app), db, ids, state, admin
    finally:
        db.close()
        Base.metadata.drop_all(engine)


def test_list_only_returns_own_org(env):
    client, _db, ids, _state, _admin = env

    for params in ({}, {"organization_id": ids["org_b"]}):
        resp = client.get("/acquisitions/", params=params)
        assert resp.status_code == 200
        returned = {a["id"] for a in resp.json()}
        assert returned == {ids["acq_a"]}, params


def test_summary_only_counts_own_org(env):
    client, _db, ids, _state, _admin = env

    for params in ({}, {"organization_id": ids["org_b"]}):
        resp = client.get("/acquisitions/summary", params=params)
        assert resp.status_code == 200
        assert resp.json()["total_acquisitions"] == 1, params


def test_by_id_routes_hide_other_org(env):
    client, db, ids, _state, _admin = env
    b = ids["acq_b"]

    assert client.get(f"/acquisitions/{b}").status_code == 404
    assert client.get(f"/acquisitions/{b}/assets").status_code == 404
    assert client.put(f"/acquisitions/{b}", json={"target_name": "pwned"}).status_code == 404
    assert client.post(
        f"/acquisitions/{b}/add-domain", params={"domain": "evil.example"}
    ).status_code == 404
    assert client.post(f"/acquisitions/{b}/discover-domains").status_code == 404
    assert client.delete(f"/acquisitions/{b}").status_code == 404

    db.expire_all()
    acq_b = db.get(Acquisition, b)
    assert acq_b is not None
    assert acq_b.target_name == "B Secret Target"
    assert acq_b.target_domains == ["b-secret.example"]


def test_own_org_routes_still_work(env):
    client, db, ids, _state, _admin = env
    a = ids["acq_a"]

    assert client.get(f"/acquisitions/{a}").json()["target_name"] == "A Target"
    assert client.get(f"/acquisitions/{a}/assets").status_code == 200
    resp = client.put(f"/acquisitions/{a}", json={"target_name": "A Renamed"})
    assert resp.status_code == 200 and resp.json()["target_name"] == "A Renamed"
    resp = client.post(f"/acquisitions/{a}/add-domain", params={"domain": "a2.example"})
    assert resp.status_code == 200 and "a2.example" in resp.json()["domains"]
    # Reaches the API-key check (no Whoxy key configured) rather than 404.
    assert client.post(f"/acquisitions/{a}/discover-domains").status_code == 400
    assert client.delete(f"/acquisitions/{a}").status_code == 204
    db.expire_all()
    assert db.get(Acquisition, a) is None


def test_create_always_uses_callers_org(env):
    client, db, ids, _state, _admin = env

    resp = client.post(
        "/acquisitions/",
        json={"organization_id": ids["org_b"], "target_name": "Planted"},
    )
    assert resp.status_code == 201
    assert resp.json()["organization_id"] == ids["org_a"]

    resp = client.post("/acquisitions/", json={"target_name": "No Org Given"})
    assert resp.status_code == 201
    assert resp.json()["organization_id"] == ids["org_a"]

    assert db.query(Acquisition).filter(
        Acquisition.organization_id == ids["org_b"]
    ).count() == 2


def test_import_from_tracxn_uses_callers_org(env, monkeypatch):
    client, db, ids, _state, _admin = env
    db.add_all([
        APIConfig(organization_id=ids["org_a"], service_name="tracxn", api_key_encrypted="x"),
        APIConfig(organization_id=ids["org_b"], service_name="tracxn", api_key_encrypted="x"),
    ])
    db.commit()

    monkeypatch.setattr(
        APIConfig, "get_api_key", lambda self: f"key-org-{self.organization_id}"
    )
    used_keys = []

    async def fake_fetch(org_name, api_key, limit):
        used_keys.append(api_key)
        return {"acquisitions": [{"target_name": "Imported Co", "tracxn_id": "t-1"}]}

    import app.services.tracxn_service as tracxn_service
    monkeypatch.setattr(tracxn_service, "fetch_acquisitions_for_org", fake_fetch)

    resp = client.post(
        "/acquisitions/import-from-tracxn",
        params={"organization_id": ids["org_b"], "organization_name": "Acme"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["imported"] == 1
    # Org B's stored API key must not be used, and nothing lands in org B.
    assert used_keys == [f"key-org-{ids['org_a']}"]
    imported = db.query(Acquisition).filter(Acquisition.target_name == "Imported Co").one()
    assert imported.organization_id == ids["org_a"]


def test_superuser_keeps_cross_org_access(env):
    client, _db, ids, state, admin = env
    state["user"] = admin

    all_ids = {a["id"] for a in client.get("/acquisitions/").json()}
    assert all_ids == {ids["acq_a"], ids["acq_b"], ids["acq_b2"]}
    only_b = {a["id"] for a in client.get(
        "/acquisitions/", params={"organization_id": ids["org_b"]}
    ).json()}
    assert only_b == {ids["acq_b"], ids["acq_b2"]}
    assert client.get(
        "/acquisitions/summary", params={"organization_id": ids["org_b"]}
    ).json()["total_acquisitions"] == 2
    assert client.get(f"/acquisitions/{ids['acq_b']}").status_code == 200
    resp = client.post(
        "/acquisitions/",
        json={"organization_id": ids["org_b"], "target_name": "Admin Created"},
    )
    assert resp.status_code == 201 and resp.json()["organization_id"] == ids["org_b"]
