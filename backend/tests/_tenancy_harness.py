"""Two-organization harness for route-level tenancy tests (s1-tenancy-auth).

Builds an in-memory sqlite database with every model, two organizations with
one admin each plus a superuser, and a FastAPI app that mounts the routers
under test behind real JWT auth (``get_db`` is overridden, nothing else).
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401 - register every model
from app.core.security import create_access_token
from app.db.database import Base, get_db
from app.models.organization import Organization
from app.models.user import User, UserRole


@dataclass
class Tenants:
    db: object
    org_a: Organization
    org_b: Organization
    user_a: User
    user_b: User
    superuser: User
    client: TestClient

    def h(self, user: User) -> dict:
        return auth_headers(user)


def auth_headers(user: User) -> dict:
    claims = {"sub": user.username}
    version = getattr(user, "token_version", None)
    if version is not None:
        claims["tv"] = version
    return {"Authorization": f"Bearer {create_access_token(claims)}"}


def make_session():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, expire_on_commit=False)


def build(*routers, prefix: str = "/api/v1", role: UserRole = UserRole.ADMIN) -> Tenants:
    engine, factory = make_session()
    db = factory()
    org_a = Organization(name="Org A", is_active=True)
    org_b = Organization(name="Org B", is_active=True)
    db.add_all([org_a, org_b])
    db.flush()
    user_a = User(email="a@example.com", username="alice", hashed_password="x",
                  role=role, organization_id=org_a.id, is_active=True)
    user_b = User(email="b@example.com", username="bob", hashed_password="x",
                  role=role, organization_id=org_b.id, is_active=True)
    root = User(email="root@example.com", username="root", hashed_password="x",
                role=UserRole.ADMIN, organization_id=None, is_active=True, is_superuser=True)
    db.add_all([user_a, user_b, root])
    db.commit()

    api = FastAPI()
    for router in routers:
        api.include_router(router, prefix=prefix)

    def _get_db():
        session = factory()
        try:
            yield session
        finally:
            session.close()

    api.dependency_overrides[get_db] = _get_db
    client = TestClient(api, raise_server_exceptions=True)
    return Tenants(db=db, org_a=org_a, org_b=org_b, user_a=user_a, user_b=user_b,
                   superuser=root, client=client)
