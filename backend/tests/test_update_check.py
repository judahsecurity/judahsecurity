"""Opt-in release check: off makes no request, 24h cache, version compare, admin route."""

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import settings
from app.services import update_check


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    update_check.reset()
    monkeypatch.setattr(settings, "APP_VERSION", "1.4.0")
    yield
    update_check.reset()


def test_off_by_default_makes_no_request(monkeypatch):
    assert settings.UPDATE_CHECK_ENABLED is False

    def boom(url):
        raise AssertionError("no request may be made when the check is off")

    out = update_check.status(fetch=boom)
    assert out["enabled"] is False and out["update_available"] is False


def test_cached_for_24h_including_failures(monkeypatch):
    monkeypatch.setattr(settings, "UPDATE_CHECK_ENABLED", True)
    calls = []

    def fetch(url):
        calls.append(url)
        return "v1.10.0", "https://github.com/x/y/releases/tag/v1.10.0"

    first = update_check.status(now=1000.0, fetch=fetch)
    assert first["update_available"] is True and first["latest"] == "v1.10.0"
    update_check.status(now=1000.0 + 3600, fetch=fetch)
    assert len(calls) == 1
    update_check.status(now=1000.0 + 24 * 3600, fetch=fetch)
    assert len(calls) == 2 and calls[0] == settings.UPDATE_CHECK_URL

    update_check.reset()

    def failing(url):
        calls.append("fail")
        raise RuntimeError("offline")

    out = update_check.status(now=5000.0, fetch=failing)
    assert out["error"].startswith("RuntimeError") and out["update_available"] is False
    update_check.status(now=5000.0 + 60, fetch=failing)
    assert calls.count("fail") == 1


@pytest.mark.parametrize("latest,current,newer", [
    ("v1.10.0", "1.9.9", True), ("1.4.0", "1.4.0", False), ("v1.4", "1.4.0", False),
    ("v2.0.0-rc1", "1.9", True), ("nightly", "1.0", False), ("1.3.9", "1.4.0", False),
])
def test_version_compare(latest, current, newer):
    assert update_check.is_newer(latest, current) is newer


def test_fetch_sends_no_identifiers(monkeypatch):
    seen = {}

    class Resp:
        status_code = 200

        def json(self):
            return {"tag_name": "v9.0.0", "html_url": "javascript:alert(1)"}

    def fake_get(url, **kwargs):
        seen.update(url=url, **kwargs)
        return Resp()

    import httpx

    monkeypatch.setattr(httpx, "get", fake_get)
    tag, link = update_check._fetch("https://api.github.com/repos/o/r/releases/latest")
    assert tag == "v9.0.0" and link == ""  # non-https link dropped
    assert set(seen["headers"]) == {"User-Agent", "Accept"}
    assert "cookies" not in seen and seen["follow_redirects"] is False
    with pytest.raises(ValueError):
        update_check._fetch("http://example.com/latest")


def test_route_requires_admin(monkeypatch):
    from app.api.deps import require_admin
    from app.api.routes import system_updates

    app = FastAPI()
    app.include_router(system_updates.router)
    app.dependency_overrides[require_admin] = lambda: SimpleNamespace(id=1, is_superuser=False)
    body = TestClient(app).get("/system/update-check").json()
    assert body["enabled"] is False and body["current"] == "1.4.0"
    assert any(d.call is require_admin for r in system_updates.router.routes
               for d in r.dependant.dependencies)
