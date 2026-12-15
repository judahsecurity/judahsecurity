"""Backend log view: masking, filters, persistence, superuser-only API, SSE."""

import logging
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.backend_log import BackendLogRecord
from app.services import log_view


@pytest.fixture
def handler():
    h = log_view.RingBufferHandler(capacity=100, level=logging.DEBUG,
                                   masker=log_view.Masker(literals=["super-secret-setting-value"]))
    parent = logging.getLogger("p13b")
    parent.setLevel(logging.DEBUG)
    parent.addHandler(h)
    yield h, logging.getLogger("p13b.test")
    parent.removeHandler(h)


def test_masks_secrets_before_storing(handler):
    h, log = handler
    log.info("auth Authorization: Bearer abc.def.ghi and token=tok123 for %s",
             "postgresql://asm:pw0rd@db:5432/asm")
    log.warning("setting leaked super-secret-setting-value; api_key='k-999'")
    try:
        raise RuntimeError("password=hunter2 in traceback")
    except RuntimeError:
        log.exception("boom")
    text = repr(list(h.records))
    for secret in ("abc.def.ghi", "tok123", "pw0rd", "super-secret-setting-value", "k-999", "hunter2"):
        assert secret not in text, secret
    assert "postgresql://asm:[redacted]@db" in text
    assert h.records[-1]["exc"].startswith("Traceback")


def test_query_filters_and_seq(handler):
    h, log = handler
    logging.getLogger("p13b.test.child").info("child info")
    log.debug("debug line")
    log.error("error line needle")
    logging.getLogger("p13b.other").warning("elsewhere")
    assert [i["message"] for i in h.query(min_level="error")["items"]] == ["error line needle"]
    assert [i["message"] for i in h.query(logger="p13b.test")["items"]] == [
        "child info", "debug line", "error line needle"]
    assert [i["message"] for i in h.query(q="NEEDLE")["items"]] == ["error line needle"]
    page = h.query(limit=2)
    assert [i["seq"] for i in page["items"]] == [3, 4] and page["latest_seq"] == 4
    assert h.query(since_seq=4)["items"] == []
    assert "p13b.other" in h.loggers()


def test_ring_is_bounded():
    h = log_view.RingBufferHandler(capacity=100, level=logging.INFO, masker=log_view.Masker([]))
    rec = logging.LogRecord("x", logging.INFO, __file__, 1, "m%s", (1,), None)
    for _ in range(250):
        h.emit(rec)
    assert len(h.records) == 100 and h.seq == 250


def test_persist_sink_writes_masked_and_prunes():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    BackendLogRecord.__table__.create(engine)
    maker = sessionmaker(bind=engine)
    sink = log_view.PersistSink(logging.WARNING, 7, db_factory=maker)
    sink.start = lambda: None  # flush by hand
    h = log_view.RingBufferHandler(capacity=100, level=logging.INFO, masker=log_view.Masker([]), sink=sink)
    log = logging.getLogger("p13b.persist")
    log.setLevel(logging.INFO)
    log.addHandler(h)
    try:
        log.info("info is not persisted")
        log.error("db error secret=abc123")
    finally:
        log.removeHandler(h)
    assert sink.flush() == 1
    with maker() as db:
        db.add(BackendLogRecord(created_at=datetime.utcnow() - timedelta(days=30), level="ERROR",
                                levelno=40, logger="old", message="old"))
        db.commit()
    assert sink.prune() == 1
    with maker() as db:
        result = log_view.query_db(db, min_level="warning")
    assert [i["message"] for i in result["items"]] == ["db error secret=[redacted]"]


def _app(monkeypatch, h, user):
    from app.api.deps import get_current_superuser
    from app.api.routes import admin_logs

    monkeypatch.setattr(log_view, "_handler", h)
    app = FastAPI()
    app.include_router(admin_logs.router)

    def superuser():
        if not user.is_superuser:
            raise HTTPException(status_code=403, detail="Not enough privileges")
        return user

    app.dependency_overrides[get_current_superuser] = superuser
    return TestClient(app)


def test_api_is_superuser_only(monkeypatch, handler):
    h, log = handler
    log.error("visible to superusers")
    org_admin = SimpleNamespace(id=2, organization_id=1, is_superuser=False)
    client = _app(monkeypatch, h, org_admin)
    assert client.get("/admin/logs").status_code == 403
    assert client.get("/admin/logs/stream").status_code == 403
    client = _app(monkeypatch, h, SimpleNamespace(id=1, organization_id=None, is_superuser=True))
    body = client.get("/admin/logs", params={"level": "ERROR"}).json()
    assert [i["message"] for i in body["items"]] == ["visible to superusers"]
    assert client.get("/admin/logs", params={"level": "loud"}).status_code == 422
    assert client.get("/admin/logs", params={"source": "db"}).status_code == 404  # persist off
    meta = client.get("/admin/logs/meta").json()
    assert meta["enabled"] is True and meta["persist"] is False


def test_stream_sends_new_records(monkeypatch, handler):
    from app.api.routes import admin_logs

    h, log = handler
    log.info("before")
    monkeypatch.setattr(admin_logs, "STREAM_MAX_SECONDS", 0.3)
    monkeypatch.setattr(admin_logs, "STREAM_POLL_SECONDS", 0.05)
    client = _app(monkeypatch, h, SimpleNamespace(id=1, organization_id=None, is_superuser=True))
    log.info("after")
    with client.stream("GET", "/admin/logs/stream", params={"since_seq": 1}) as resp:
        text = "".join(resp.iter_text())
    assert "event: ready" in text and "event: logs" in text
    assert '"after"' in text and '"before"' not in text


def test_disabled_view_returns_404(monkeypatch):
    client = _app(monkeypatch, None, SimpleNamespace(id=1, organization_id=None, is_superuser=True))
    assert client.get("/admin/logs").status_code == 404


def _stream_text(monkeypatch, h, **kwargs):
    from app.api.routes import admin_logs

    monkeypatch.setattr(admin_logs, "STREAM_MAX_SECONDS", 0.3)
    monkeypatch.setattr(admin_logs, "STREAM_POLL_SECONDS", 0.05)
    client = _app(monkeypatch, h, SimpleNamespace(id=1, organization_id=None, is_superuser=True))
    with client.stream("GET", "/admin/logs/stream", **kwargs) as resp:
        return "".join(resp.iter_text())


def test_stream_resumes_from_last_event_id(monkeypatch, handler):
    h, log = handler
    log.info("first")
    log.info("second")
    first_seq = h.query()["items"][0]["seq"]
    text = _stream_text(monkeypatch, h, headers={"Last-Event-ID": str(first_seq)})
    assert '"second"' in text and '"first"' not in text
    assert f"id: {first_seq + 1}" in text
    assert '"reset": false' in text


def test_stream_replays_buffer_after_backend_restart(monkeypatch, handler):
    h, log = handler
    log.info("after restart")
    # A cursor from before a restart is ahead of the new buffer.
    text = _stream_text(monkeypatch, h, headers={"Last-Event-ID": str(h.seq + 500)})
    assert '"reset": true' in text and '"after restart"' in text
