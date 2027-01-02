"""Deactivated users and users due a forced password change are refused on every route."""

import importlib
import importlib.util
import pkgutil
import sys
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.api.routes as routes_package
import app.models  # noqa: F401 - register model relationships and foreign keys
from app.api import deps
from app.api.routes import agent
from app.core.security import create_access_token
from app.db.database import Base, get_db
from app.models.organization import Organization
from app.models.user import User

MODULES = sorted(module.name for module in pkgutil.iter_modules(routes_package.__path__))

LOCKED_OUT = [
    pytest.param({"is_active": False}, "Inactive user", id="deactivated"),
    pytest.param({"must_change_password": True}, "password_change_required", id="password-reset"),
]

# What a user with a pending password change must still reach.
PASSWORD_CHANGE_ROUTES = {"/auth/me", "/auth/change-password", "/auth/logout"}


@pytest.fixture(autouse=True)
def github_library(monkeypatch):
    """The lightweight test environment has no PyGithub, which github_secrets imports."""
    if importlib.util.find_spec("github") is None:
        monkeypatch.setitem(sys.modules, "github", MagicMock())


def dependency_calls(dependant):
    for child in dependant.dependencies:
        yield child.call
        yield from dependency_calls(child)


def signed_in_routes(module_name):
    router = getattr(importlib.import_module(f"app.api.routes.{module_name}"), "router", None)
    for route in getattr(router, "routes", []):
        if isinstance(route, APIRoute):
            calls = set(dependency_calls(route.dependant))
            if deps.get_current_user in calls:
                yield route, calls


@pytest.mark.parametrize("module_name", MODULES)
def test_signed_in_routes_require_an_active_account(module_name):
    ungated = [
        f"{sorted(route.methods)} {route.path}"
        for route, calls in signed_in_routes(module_name)
        if deps.get_current_active_user not in calls and not (
            route.path in PASSWORD_CHANGE_ROUTES and deps.get_current_user_active_only in calls
        )
    ]
    assert ungated == []


def test_the_route_scan_sees_signed_in_routes():
    assert sum(1 for name in MODULES for _ in signed_in_routes(name)) > 100


@pytest.fixture()
def factory():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine)
    engine.dispose()


def add_user(factory, **account):
    with factory() as db:
        db.add(Organization(id=1, name="Acme"))
        db.flush()
        db.add(User(
            email="a@example.com", username="a", hashed_password="x", organization_id=1,
            is_superuser=False, **{"is_active": True, **account},
        ))
        db.commit()
    return create_access_token({"sub": "a"})


@pytest.mark.parametrize("account, detail", LOCKED_OUT)
def test_locked_out_token_is_refused(factory, account, detail):
    def db_override():
        with factory() as db:
            yield db

    token = add_user(factory, **account)
    app = FastAPI()
    app.include_router(agent.router)
    app.dependency_overrides[get_db] = db_override

    response = TestClient(app).get(
        f"{agent.router.prefix}/proof-classes", headers={"Authorization": f"Bearer {token}"}
    )

    assert (response.status_code, response.json()["detail"]) == (403, detail)


@pytest.mark.parametrize("account, allowed", [
    pytest.param({}, True, id="active"),
    pytest.param({"is_active": False}, False, id="deactivated"),
    pytest.param({"must_change_password": True}, False, id="password-reset"),
])
def test_agent_websocket_token_check(factory, monkeypatch, account, allowed):
    monkeypatch.setattr(agent, "SessionLocal", factory)

    user, org_id = agent._authenticate_ws_token(add_user(factory, **account))

    assert (user is not None, org_id) == ((True, 1) if allowed else (False, None))
