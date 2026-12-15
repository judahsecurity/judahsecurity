"""s1-tenancy-auth item 7: token_version and per-session revocation."""

import pytest

from _tenancy_harness import build
from app.api.routes import auth, labels, users
from app.core.config import settings
from app.core.security import create_access_token, create_refresh_token, decode_token, get_password_hash

PW = "Old-password-1"


@pytest.fixture()
def t(monkeypatch):
    from app.core.rate_limit import limiter

    monkeypatch.setattr(settings, "AUDIT_ENABLED", False)
    monkeypatch.setattr(limiter, "enabled", False)
    t = build(auth.router, labels.router, users.router)
    t.user_a.hashed_password = get_password_hash(PW)
    t.db.commit()
    return t


def _login(t, username="alice", password=PW):
    r = t.client.post("/api/v1/auth/login", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"], r.json()["refresh_token"]


def _ok(t, access):
    return t.client.get("/api/v1/labels/", headers={"Authorization": f"Bearer {access}"}).status_code


def _refresh(t, refresh):
    return t.client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})


def test_tokens_carry_version_session_and_jti(t):
    access, refresh = _login(t)
    a, r = decode_token(access), decode_token(refresh)
    assert a["tv"] == 0 and a["sid"] == r["sid"] and a["jti"] != r["jti"]
    rr = _refresh(t, refresh)
    assert rr.status_code == 200
    assert decode_token(rr.json()["access_token"])["sid"] == a["sid"]  # same login session


def test_password_change_revokes_old_access_and_refresh(t):
    access, refresh = _login(t)
    other_access, other_refresh = _login(t)  # a second device
    r = t.client.post("/api/v1/auth/change-password", headers={"Authorization": f"Bearer {access}"},
                      json={"current_password": PW, "new_password": "New-password-2"})
    assert r.status_code == 200
    for tok in (access, other_access):
        assert _ok(t, tok) == 401
    for tok in (refresh, other_refresh):
        assert _refresh(t, tok).status_code == 401
    assert _ok(t, r.json()["access_token"]) == 200
    assert _refresh(t, r.json()["refresh_token"]).status_code == 200


def test_logout_all_revokes_every_device(t):
    access, refresh = _login(t)
    other_access, other_refresh = _login(t)
    r = t.client.post("/api/v1/auth/logout-all", headers={"Authorization": f"Bearer {access}"})
    assert r.status_code == 200 and r.json()["scope"] == "all"
    for tok in (access, other_access):
        assert _ok(t, tok) == 401
    for tok in (refresh, other_refresh):
        assert _refresh(t, tok).status_code == 401
    new_access, _ = _login(t)
    assert _ok(t, new_access) == 200


def test_logout_revokes_only_this_session(t):
    access, refresh = _login(t)
    other_access, other_refresh = _login(t)
    r = t.client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {access}"},
                      json={"refresh_token": refresh})
    assert r.status_code == 200 and r.json()["scope"] == "session"
    assert _ok(t, access) == 401
    assert _refresh(t, refresh).status_code == 401
    assert _ok(t, other_access) == 200
    assert _refresh(t, other_refresh).status_code == 200


def test_logout_without_body_still_ends_the_refresh_token(t):
    access, refresh = _login(t)
    assert t.client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {access}"}).status_code == 200
    assert _refresh(t, refresh).status_code == 401


def test_legacy_tokens_work_until_first_revocation_then_logout_logs_out_everywhere(t):
    legacy_access = create_access_token({"sub": "alice"})
    legacy_refresh = create_refresh_token({"sub": "alice"})
    assert _ok(t, legacy_access) == 200 and _refresh(t, legacy_refresh).status_code == 200
    r = t.client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {legacy_access}"})
    assert r.json()["scope"] == "all"
    assert _ok(t, legacy_access) == 401 and _refresh(t, legacy_refresh).status_code == 401


def test_admin_reset_and_deactivation_revoke(t):
    admin = {"Authorization": f"Bearer {_login(t, 'alice')[0]}"}
    t.user_b.organization_id = t.org_a.id  # bob is a member of org A for this test
    t.user_b.hashed_password = get_password_hash(PW)
    t.db.commit()
    bob_access, bob_refresh = _login(t, "bob")
    assert t.client.put(f"/api/v1/users/{t.user_b.id}", headers=admin,
                        json={"password": "Reset-password-3"}).status_code == 200
    assert _ok(t, bob_access) == 401 and _refresh(t, bob_refresh).status_code == 401

    bob_access, bob_refresh = _login(t, "bob", "Reset-password-3")
    assert t.client.post(f"/api/v1/users/{t.user_b.id}/force-password-reset", headers=admin).status_code == 200
    assert _ok(t, bob_access) == 401 and _refresh(t, bob_refresh).status_code == 401

    bob_access, bob_refresh = _login(t, "bob", "Reset-password-3")
    root = {"Authorization": f"Bearer {create_access_token({'sub': 'root'})}"}
    assert t.client.put(f"/api/v1/users/{t.user_b.id}", headers=root,
                        json={"is_active": False}).status_code == 200
    assert _ok(t, bob_access) == 401 and _refresh(t, bob_refresh).status_code == 401


def test_previous_signing_key_still_accepted_during_rotation(t, monkeypatch):
    """The key ring keeps working with the new claims."""
    access, refresh = _login(t)
    old_key = settings.SECRET_KEY
    monkeypatch.setattr(settings, "SECRET_KEY", "z" * 64)
    monkeypatch.setattr(settings, "SECRET_KEY_PREVIOUS", old_key, raising=False)
    monkeypatch.setattr(settings, "SECRET_KEY_PREVIOUS_ACCEPT_TOKENS", False, raising=False)
    assert _ok(t, access) == 401  # rotation after a leak: old sessions end
    monkeypatch.setattr(settings, "SECRET_KEY_PREVIOUS_ACCEPT_TOKENS", True, raising=False)
    assert _ok(t, access) == 200
    r = _refresh(t, refresh)
    assert r.status_code == 200
    assert _ok(t, r.json()["access_token"]) == 200  # re-signed with the new key
