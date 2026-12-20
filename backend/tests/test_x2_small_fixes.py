"""x2 small fixes: probe title hygiene (G10) and the admin log tail (G11)."""

import json
import logging
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.models.asset import Asset, clean_probe_text
from app.services import log_view


# -- G10: probe titles ---------------------------------------------------------

def test_clean_probe_text_strips_nul_and_controls():
    assert clean_probe_text("Admin\x00 Panel\x07\r\n  v2\ud800") == "Admin Panel v2"
    assert clean_probe_text(None) is None
    assert len(clean_probe_text("a" * 900)) == 500


def test_asset_validator_cleans_title_on_assignment():
    asset = Asset()
    asset.http_title = "Login\x00\x1b[31m page"
    asset.live_url = "https://x.example/\x00"
    assert "\x00" not in asset.http_title and "\x1b" not in asset.http_title
    assert asset.live_url == "https://x.example/"


@pytest.mark.asyncio
async def test_probe_title_with_nul_is_cleaned(monkeypatch):
    import httpx

    from app.services import http_probe_service, target_scope

    def respond(request):
        return httpx.Response(200, headers={"content-type": "text/html", "server": "nginx\x00x"},
                              text="<html><title>Hi\x00 there\x01</title></html>")

    real = httpx.AsyncClient

    def client(*args, **kwargs):
        return real(transport=httpx.MockTransport(respond),
                    timeout=kwargs.get("timeout"), follow_redirects=True)

    monkeypatch.setattr(http_probe_service.httpx, "AsyncClient", client)
    monkeypatch.setattr(target_scope, "require_platform_scope", lambda *_a, **_k: None)
    monkeypatch.setattr(target_scope, "platform_check", lambda *_a, **_k: None)
    monkeypatch.setattr(target_scope, "platform_client_kwargs", lambda **_k: {})

    def no_dns(_host):
        raise http_probe_service.socket.gaierror("offline")

    monkeypatch.setattr(http_probe_service.socket, "gethostbyname", no_dns)
    result = await http_probe_service._probe_single_host("x.example")
    assert result["is_alive"] is True
    assert result["title"] == "Hi there"
    assert result["server"] == "nginxx"


# -- G11: log tail ---------------------------------------------------------------

@pytest.fixture
def ring():
    h = log_view.RingBufferHandler(capacity=2000, level=logging.DEBUG,
                                   masker=log_view.Masker(literals=[]))
    log = logging.getLogger("x2logs")
    log.setLevel(logging.DEBUG)
    log.propagate = False
    log.addHandler(h)
    yield h, log
    log.removeHandler(h)


def test_query_with_cursor_returns_oldest_page_and_next_cursor(ring):
    h, log = ring
    for n in range(1200):
        log.info("line %d", n)
    first = h.query(since_seq=0, limit=500, oldest_first=True)
    assert first["items"][0]["message"] == "line 0" and first["more"] is True
    assert first["next_seq"] == first["items"][-1]["seq"]
    seen = [i["message"] for i in first["items"]]
    cursor = first["next_seq"]
    while True:
        page = h.query(since_seq=cursor, limit=500)
        seen += [i["message"] for i in page["items"]]
        cursor = page["next_seq"]
        if not page["more"]:
            break
    assert seen == [f"line {n}" for n in range(1200)]
    assert cursor == h.seq
    # Without a cursor the newest page is still returned (initial view).
    assert h.query(limit=2)["items"][-1]["message"] == "line 1199"


def test_query_skips_filtered_records_and_counts_evicted(ring):
    h, log = ring
    small = log_view.RingBufferHandler(capacity=100, level=logging.DEBUG,
                                       masker=log_view.Masker(literals=[]))
    log.addHandler(small)
    try:
        for n in range(150):
            (log.error if n % 50 == 0 else log.info)("msg %d", n)
    finally:
        log.removeHandler(small)
    page = small.query(since_seq=10, min_level="error", limit=500)
    assert [i["message"] for i in page["items"]] == ["msg 50", "msg 100"]
    assert page["missed"] == small.records[0]["seq"] - 11
    assert page["next_seq"] == small.seq and page["more"] is False


def _client(monkeypatch, h, allowed):
    from app.api.deps import get_current_superuser
    from app.api.routes import admin_logs

    monkeypatch.setattr(log_view, "_handler", h)
    monkeypatch.setattr(admin_logs, "STREAM_MAX_SECONDS", 0.6)
    monkeypatch.setattr(admin_logs, "STREAM_POLL_SECONDS", 0.05)
    app = FastAPI()
    app.include_router(admin_logs.router)
    user = SimpleNamespace(id=1, organization_id=None, is_superuser=True)
    app.dependency_overrides[get_current_superuser] = lambda: user
    app.dependency_overrides[admin_logs.stream_access_check] = lambda: (lambda: allowed())
    return TestClient(app)


def _events(text):
    out = []
    for block in text.split("\n\n"):
        lines = dict(line.split(": ", 1) for line in block.splitlines()
                     if ": " in line and not line.startswith(":"))
        if lines.get("event"):
            out.append((lines["event"], json.loads(lines.get("data") or "{}")))
    return out


def test_stream_catches_up_a_burst_larger_than_one_page(monkeypatch, ring):
    h, log = ring
    log.info("before")
    start = h.seq
    for n in range(1300):
        log.info("burst %d", n)
    client = _client(monkeypatch, h, lambda: True)
    with client.stream("GET", "/admin/logs/stream", params={"since_seq": start}) as resp:
        text = "".join(resp.iter_text())
    messages = [i["message"] for kind, data in _events(text) if kind == "logs"
                for i in data["items"]]
    assert messages == [f"burst {n}" for n in range(1300)]


def test_stream_ends_when_superuser_access_is_lost(monkeypatch, ring):
    from app.api.routes import admin_logs

    h, log = ring
    monkeypatch.setattr(admin_logs, "STREAM_RECHECK_SECONDS", 0.0)
    state = {"calls": 0}

    def allowed():
        state["calls"] += 1
        return state["calls"] < 2

    client = _client(monkeypatch, h, allowed)
    with client.stream("GET", "/admin/logs/stream") as resp:
        text = "".join(resp.iter_text())
    kinds = [kind for kind, _ in _events(text)]
    assert kinds[-1] == "end" and state["calls"] == 2


def test_recheck_fails_closed_for_demoted_or_unknown_user(monkeypatch):
    from app.api.routes import admin_logs
    from app.db import database

    class FakeDB:
        def __init__(self, user):
            self.user = user

        def get(self, _model, _id):
            return self.user

        def close(self):
            pass

    holder = {"user": SimpleNamespace(id=1, is_active=True, is_superuser=True)}
    monkeypatch.setattr(database, "SessionLocal", lambda: FakeDB(holder["user"]))
    assert admin_logs._recheck_superuser(1, None) is True
    holder["user"] = SimpleNamespace(id=1, is_active=True, is_superuser=False)
    assert admin_logs._recheck_superuser(1, None) is False
    holder["user"] = SimpleNamespace(id=1, is_active=False, is_superuser=True)
    assert admin_logs._recheck_superuser(1, None) is False
    holder["user"] = None
    assert admin_logs._recheck_superuser(1, None) is False
    # An invalid bearer token fails closed.
    assert admin_logs._recheck_superuser(1, "not-a-token") is False


@pytest.mark.asyncio
async def test_probe_batch_updates_existing_headers_and_stores_clean_title(monkeypatch):
    """Bug fix: an in-place change to Asset.http_headers (plain JSON) was never saved."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    import app.models  # noqa: F401
    from app.db.database import Base
    from app.models.asset import AssetType
    from app.models.organization import Organization
    from app.services import http_probe_service, target_scope

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[Organization.__table__, Asset.__table__])
    maker = sessionmaker(bind=engine)
    db = maker()
    db.add(Organization(id=1, name="Acme"))
    db.add(Asset(name="x.example", value="x.example", asset_type=AssetType.DOMAIN,
                 organization_id=1, http_headers={"server": "old", "x-other": "1"}))
    db.commit()

    async def batch(hosts):
        return [{"host": "x.example", "is_alive": True, "status_code": 200,
                 "title": "Bad\x00Title", "final_url": "https://x.example/", "server": "new"}]

    monkeypatch.setattr(http_probe_service, "_probe_hosts_batch", batch)
    monkeypatch.setattr(target_scope, "require_platform_scope", lambda *_a, **_k: None)
    monkeypatch.setattr(http_probe_service, "BATCH_DELAY", 0)
    await http_probe_service._probe_hosts_async(db, organization_id=1, hosts=["x.example"])
    db.close()
    fresh = maker()
    asset = fresh.query(Asset).one()
    assert asset.http_headers == {"server": "new", "x-other": "1"}
    assert asset.http_title == "BadTitle"
    fresh.close()
