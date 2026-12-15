"""s1-tenancy-auth item 6: inactive users and the forced password change gate
apply to every authenticated route, including those that depend on
``get_current_user`` directly."""

import pytest

from _tenancy_harness import build
from app.api.routes import auth, labels, screenshots
from app.core.config import settings
from app.core.security import get_password_hash


@pytest.fixture()
def t(monkeypatch):
    monkeypatch.setattr(settings, "AUDIT_ENABLED", False)
    t = build(auth.router, labels.router, screenshots.router)
    t.user_a.hashed_password = get_password_hash("Old-password-1")
    t.db.commit()
    return t


def test_inactive_user_refused_on_get_current_user_routes(t):
    c, h = t.client, t.h(t.user_a)
    assert c.get("/api/v1/labels/", headers=h).status_code == 200  # labels depend on get_current_user
    t.user_a.is_active = False
    t.db.commit()
    assert c.get("/api/v1/labels/", headers=h).status_code == 403
    assert c.get("/api/v1/auth/me", headers=h).status_code == 403
    assert c.post("/api/v1/auth/change-password", headers=h,
                  json={"current_password": "Old-password-1", "new_password": "New-password-2"}).status_code == 403


def test_must_change_password_gate(t):
    c, h = t.client, t.h(t.user_a)
    t.user_a.must_change_password = True
    t.db.commit()
    r = c.get("/api/v1/labels/", headers=h)
    assert r.status_code == 403 and r.json()["detail"] == "password_change_required"
    # query-string token path (screenshots image) is gated the same way
    assert c.get("/api/v1/screenshots/image/1", params={"token": h["Authorization"][7:]}).status_code == 401

    # the routes needed to get out of the gate still work
    me = c.get("/api/v1/auth/me", headers=h)
    assert me.status_code == 200 and me.json()["must_change_password"] is True
    r = c.post("/api/v1/auth/change-password", headers=h,
               json={"current_password": "Old-password-1", "new_password": "New-password-2"})
    assert r.status_code == 200 and r.json()["must_change_password"] is False
    # the old token is revoked (s1 item 7); the response carries a fresh session
    assert c.get("/api/v1/labels/", headers=h).status_code == 401
    new_h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert c.get("/api/v1/labels/", headers=new_h).status_code == 200
    assert c.get("/api/v1/auth/me", headers=new_h).json()["must_change_password"] is False


def test_logout_reachable_while_gated(t):
    t.user_a.must_change_password = True
    t.db.commit()
    assert t.client.post("/api/v1/auth/logout", headers=t.h(t.user_a)).status_code == 200


def test_refresh_token_is_not_an_access_token(t):
    from app.core.security import create_refresh_token

    tok = create_refresh_token({"sub": t.user_a.username})
    assert t.client.get("/api/v1/labels/", headers={"Authorization": f"Bearer {tok}"}).status_code == 401
    assert t.client.get("/api/v1/screenshots/image/1", params={"token": tok}).status_code == 401
