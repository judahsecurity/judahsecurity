"""Notification channels: filter matching, SSRF guard, templates, delivery retry, API."""

from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.api.deps import get_db, require_admin, require_analyst
from app.api.routes import notification_channels as routes
from app.core.config import settings
from app.db.database import Base
from app.models.chat_bridge import ChatBridgeConfig
from app.models.notification_channel import NotificationChannel, NotificationDelivery
from app.models.organization import Organization
from app.models.project_settings import ProjectSettings
from app.models.user import UserRole
from app.services import net_guard
from app.services import notification_service as ns
from app.services.net_guard import UnsafeURL, check_url
from app.services.secret_box import decrypt_json, encrypt_json


def public_resolver(host, port):
    return ["93.184.216.34"]


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    monkeypatch.setattr(net_guard, "_default_resolver", public_resolver)
    monkeypatch.setattr(settings, "NOTIFICATION_CHANNELS_ENABLED", True)
    monkeypatch.setattr(settings, "NOTIFY_ALLOW_PRIVATE_TARGETS", False)
    import app.services.platform_audit as platform_audit

    monkeypatch.setattr(platform_audit, "record", lambda *a, **k: None)


@pytest.fixture
def factory(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine, tables=[
        Organization.__table__, ProjectSettings.__table__, NotificationChannel.__table__,
        NotificationDelivery.__table__, ChatBridgeConfig.__table__])
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add_all([Organization(id=7, name="Acme"), Organization(id=8, name="Other")])
        db.commit()
    monkeypatch.setattr(ns, "_session", factory)
    return factory


def channel(**kw):
    base = dict(enabled=True, event_kinds=["finding.created", "run.failed"], min_severity="high")
    base.update(kw)
    return SimpleNamespace(**base)


# -- matching ---------------------------------------------------------------

def test_kind_and_severity_filters():
    ch = channel()
    assert ns.matches(ch, "finding.created", "critical")
    assert ns.matches(ch, "finding.created", "high")
    assert not ns.matches(ch, "finding.created", "medium")
    assert not ns.matches(ch, "run.finished", None)  # kind not selected
    # Run events carry no severity: the minimum does not apply.
    assert ns.matches(ch, "run.failed", None)
    assert not ns.matches(channel(enabled=False), "finding.created", "critical")


def test_retest_verdict_uses_severity_and_org_switches():
    ch = channel(event_kinds=["retest.verdict"], min_severity="medium")
    assert ns.matches(ch, "retest.verdict", "medium")
    assert not ns.matches(ch, "retest.verdict", "low")
    assert ns.org_switch_on({"notify_retests": True}, "retest.verdict")
    assert not ns.org_switch_on({"notify_approvals": False}, "approval.pending")
    assert not ns.org_switch_on({"notify_run_finished": False}, "run.failed")


def test_filter_validation():
    assert ns.validate_filters("HIGH", ["run.failed", "run.failed"]) == ("high", ["run.failed"])
    with pytest.raises(ns.ConfigError):
        ns.validate_filters("urgent", ["run.failed"])
    with pytest.raises(ns.ConfigError):
        ns.validate_filters("high", ["scan.done"])
    with pytest.raises(ns.ConfigError):
        ns.validate_filters("high", [])


# -- SSRF guard and config validation -----------------------------------------

@pytest.mark.parametrize("url", [
    "http://127.0.0.1/hook", "http://169.254.169.254/latest/meta-data", "http://10.0.0.5/x",
    "http://[::1]/x", "http://localhost:8080/", "http://metadata.google.internal/",
    "ftp://example.com/", "https://user:pw@example.com/", "http://[::ffff:127.0.0.1]/",
])
def test_ssrf_guard_refuses_internal_targets(url):
    with pytest.raises(UnsafeURL):
        check_url(url, resolver=public_resolver)


def test_ssrf_guard_checks_resolved_addresses():
    with pytest.raises(UnsafeURL):
        check_url("https://rebind.example.com/", resolver=lambda h, p: ["93.184.216.34", "192.168.1.4"])
    assert check_url("https://hooks.example.com/x", resolver=public_resolver)
    # Private ranges may be allowed for self-hosted receivers; metadata never.
    assert check_url("http://10.0.0.5/x", allow_private=True)
    with pytest.raises(UnsafeURL):
        check_url("http://169.254.169.254/", allow_private=True)


def test_webhook_config_validation():
    cfg = ns.validate_config("webhook", {"url": "https://hooks.example.com/x", "method": "put",
                                         "headers": {"X-Token": "abc"},
                                         "template": '{"t": "{{title}}", "e": {{event}}}'})
    assert cfg["method"] == "PUT" and cfg["headers"] == {"X-Token": "abc"}
    with pytest.raises(ns.ConfigError):
        ns.validate_config("webhook", {"url": "http://127.0.0.1:9000/"})
    with pytest.raises(ns.ConfigError):
        ns.validate_config("webhook", {"url": "https://hooks.example.com/", "headers": {"Host": "x"}})
    with pytest.raises(ns.ConfigError):
        ns.validate_config("webhook", {"url": "https://hooks.example.com/", "template": "{not json"})
    with pytest.raises(ns.ConfigError):
        ns.validate_config("slack", {"webhook_url": "http://hooks.example.com/"})  # https only
    with pytest.raises(ns.ConfigError):
        ns.validate_config("email", {"to": "not-an-address"})
    assert ns.validate_config("telegram", {"chat_id": "-100123"})["chat_id"] == "-100123"


def test_template_escapes_values():
    event = ns.make_event("finding.created", title='SQLi in "login"\n', text="x", severity="high")
    body = ns.render_template('{"title": "{{title}}", "sev": "{{severity}}", "raw": {{event}}}', event)
    assert body["title"] == 'SQLi in "login"\n'
    assert body["raw"]["kind"] == "finding.created"
    with pytest.raises(ns.ConfigError):
        ns.render_template('{"x": "{{password}}"}', event)


def test_webhook_send_uses_method_headers_and_no_redirects(monkeypatch):
    calls = []

    def fake_send(method, url, *, json_body, headers=None, timeout=10.0, pinner=None):
        calls.append((method, url, json_body, headers))
        return SimpleNamespace(status_code=204)

    monkeypatch.setattr(ns, "_http_send", fake_send)
    cfg = {"url": "https://hooks.example.com/x", "method": "PATCH", "headers": {"X-Key": "k"},
           "template": '{"msg": "{{text}}"}'}
    ns.send("webhook", cfg, ns.make_event("run.failed", title="t", text="Run failed"))
    assert calls == [("PATCH", "https://hooks.example.com/x", {"msg": "Run failed"}, {"X-Key": "k"})]
    monkeypatch.setattr(ns, "_http_send", lambda *a, **k: SimpleNamespace(status_code=302))
    with pytest.raises(ns.DeliveryError) as err:
        ns.send("webhook", cfg, ns.sample_event())
    assert err.value.permanent


# -- emission and delivery ----------------------------------------------------

def add_channel(factory, org=7, kinds=("finding.created",), severity="high", enabled=True):
    with factory() as db:
        row = NotificationChannel(organization_id=org, type="slack", name="sec", enabled=enabled,
                                  min_severity=severity, event_kinds=list(kinds),
                                  config_encrypted=encrypt_json({"webhook_url": "https://hooks.example.com/a"}))
        db.add(row)
        db.commit()
        return row.id


def deliveries(factory):
    with factory() as db:
        return db.query(NotificationDelivery).order_by(NotificationDelivery.id).all()


def test_emit_creates_rows_for_matching_channels_only(factory):
    add_channel(factory)
    add_channel(factory, kinds=("run.failed",))
    add_channel(factory, org=8)
    event = ns.make_event("finding.created", title="XSS", severity="critical", text="x")
    assert ns.emit(7, "finding.created", event, background=False) == 1
    low = ns.make_event("finding.created", title="info", severity="low", text="x")
    assert ns.emit(7, "finding.created", low, background=False) == 0
    rows = deliveries(factory)
    assert len(rows) == 1 and rows[0].status == "pending" and rows[0].organization_id == 7


def test_org_switch_off_suppresses_channels(factory):
    add_channel(factory)
    with factory() as db:
        ProjectSettings.set_config(db, 7, "notifications", {"notify_findings": False})
        db.commit()
    event = ns.make_event("finding.created", title="XSS", severity="critical", text="x")
    assert ns.emit(7, "finding.created", event, background=False) == 0


def test_delivery_retries_with_backoff_then_succeeds(factory):
    add_channel(factory)
    ns.emit(7, "finding.created", ns.make_event("finding.created", title="t", severity="high", text="x"),
            background=False)
    attempts = []

    def flaky(channel_type, config, event, **kw):
        attempts.append(config["webhook_url"])
        if len(attempts) < 3:
            raise ns.DeliveryError("HTTP 503")

    t0 = datetime.utcnow().replace(microsecond=0) + timedelta(seconds=1)
    assert ns.process_due(now=t0, sender=flaky, session_factory=factory) == 1
    row = deliveries(factory)[0]
    assert (row.status, row.attempts, row.last_error) == ("pending", 1, "HTTP 503")
    assert row.next_attempt_at == t0 + timedelta(seconds=30)
    # Not due yet.
    assert ns.process_due(now=t0 + timedelta(seconds=10), sender=flaky, session_factory=factory) == 0
    ns.process_due(now=t0 + timedelta(seconds=31), sender=flaky, session_factory=factory)
    row = deliveries(factory)[0]
    assert row.attempts == 2 and row.next_attempt_at == t0 + timedelta(seconds=31 + 60)
    ns.process_due(now=t0 + timedelta(seconds=200), sender=flaky, session_factory=factory)
    row = deliveries(factory)[0]
    assert (row.status, row.attempts, row.last_error) == ("sent", 3, "")
    assert attempts == ["https://hooks.example.com/a"] * 3


def test_delivery_gives_up_after_max_attempts_and_on_permanent_errors(factory):
    add_channel(factory)
    ev = ns.make_event("finding.created", title="t", severity="high", text="x")
    ns.emit(7, "finding.created", ev, background=False)

    def down(*a, **k):
        raise ns.DeliveryError("HTTP 500")

    now = datetime.utcnow() + timedelta(seconds=1)
    for _ in range(ns.MAX_ATTEMPTS):
        ns.process_due(now=now, sender=down, session_factory=factory)
        now += timedelta(hours=2)
    row = deliveries(factory)[0]
    assert row.status == "failed" and row.attempts == ns.MAX_ATTEMPTS
    assert ns.process_due(now=now, sender=down, session_factory=factory) == 0

    ns.emit(7, "finding.created", ev, background=False)

    def refused(*a, **k):
        raise ns.DeliveryError("HTTP 404", permanent=True)

    ns.process_due(now=now, sender=refused, session_factory=factory)
    row = deliveries(factory)[1]
    assert row.status == "failed" and row.attempts == 1


def test_crashed_claim_is_picked_up_again(factory):
    add_channel(factory)
    ns.emit(7, "finding.created", ns.make_event("finding.created", title="t", severity="high", text="x"),
            background=False)
    now = datetime.utcnow() + timedelta(seconds=1)
    with factory() as db:
        ns._claim(db, now, 10)  # claimed, then the process died
    assert ns.process_due(now=now + timedelta(seconds=60), sender=lambda *a, **k: None,
                          session_factory=factory) == 0
    assert ns.process_due(now=now + timedelta(seconds=ns.CLAIM_LEASE_SECONDS + 1),
                          sender=lambda *a, **k: None, session_factory=factory) == 1
    assert deliveries(factory)[0].status == "sent"


def test_disabled_channel_fails_pending_delivery(factory):
    cid = add_channel(factory)
    ns.emit(7, "finding.created", ns.make_event("finding.created", title="t", severity="high", text="x"),
            background=False)
    with factory() as db:
        db.get(NotificationChannel, cid).enabled = False
        db.commit()
    ns.process_due(now=datetime.utcnow() + timedelta(seconds=1), sender=lambda *a, **k: None,
                   session_factory=factory)
    assert deliveries(factory)[0].status == "failed"


# -- API --------------------------------------------------------------------

@pytest.fixture
def client(factory):
    user = SimpleNamespace(id=1, email="admin@example.test", username="admin", organization_id=7,
                           is_superuser=False, role=UserRole.ADMIN)
    app = FastAPI()
    app.include_router(routes.router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_admin] = lambda: user
    app.dependency_overrides[require_analyst] = lambda: user
    return TestClient(app)


def test_channel_crud_masks_and_keeps_secrets(client, factory, monkeypatch):
    body = {"type": "slack", "name": "SecOps", "config": {"webhook_url": "https://hooks.example.com/T0/B0/secretpart"},
            "min_severity": "medium", "event_kinds": ["finding.created", "approval.pending"]}
    created = client.post("/notifications/channels", json=body)
    assert created.status_code == 201, created.text
    out = created.json()
    assert "secretpart" not in out["config"]["webhook_url"] and out["config"]["webhook_url"].startswith("****")
    body["config"] = out["config"]  # masked value sent back unchanged
    body["name"] = "SecOps 2"
    updated = client.put(f"/notifications/channels/{out['id']}", json=body)
    assert updated.status_code == 200, updated.text
    with factory() as db:
        stored = decrypt_json(db.get(NotificationChannel, out["id"]).config_encrypted)
    assert stored["webhook_url"] == "https://hooks.example.com/T0/B0/secretpart"
    bad = client.post("/notifications/channels", json={**body, "type": "webhook",
                                                       "config": {"url": "http://169.254.169.254/"}})
    assert bad.status_code == 422 and "refused" in bad.json()["detail"]
    assert client.delete(f"/notifications/channels/{out['id']}").status_code == 204
    assert client.get("/notifications/channels").json() == []


def test_test_endpoint_records_delivery_and_retry(client, factory, monkeypatch):
    created = client.post("/notifications/channels", json={
        "type": "discord", "name": "d", "config": {"webhook_url": "https://discord.example.com/api/webhooks/1/x"},
        "event_kinds": ["run.failed"]}).json()
    monkeypatch.setattr(ns, "_http_send", lambda *a, **k: SimpleNamespace(status_code=500))
    result = client.post(f"/notifications/channels/{created['id']}/test").json()
    assert result["ok"] is False and result["error"] == "HTTP 500"
    monkeypatch.setattr(ns, "_http_send", lambda *a, **k: SimpleNamespace(status_code=204))
    assert client.post(f"/notifications/channels/{created['id']}/test").json()["ok"] is True
    log = client.get("/notifications/deliveries").json()
    assert [d["status"] for d in log] == ["sent", "failed"] and log[0]["channel_name"] == "d"
    # Test deliveries are not retried; failed event deliveries are.
    assert client.post(f"/notifications/deliveries/{log[1]['id']}/retry").status_code == 409
    with factory() as db:
        db.add(NotificationDelivery(organization_id=7, channel_id=created["id"], event_kind="run.failed",
                                    payload={}, status="failed", attempts=5, max_attempts=5))
        db.commit()
    failed = client.get("/notifications/deliveries", params={"status": "failed"}).json()
    event_row = [d for d in failed if d["event_kind"] == "run.failed"][0]
    retried = client.post(f"/notifications/deliveries/{event_row['id']}/retry").json()
    assert retried["status"] == "pending" and retried["max_attempts"] == 10


def test_other_org_channels_are_invisible(client, factory):
    other = add_channel(factory, org=8)
    assert client.get("/notifications/channels").json() == []
    assert client.post(f"/notifications/channels/{other}/test").status_code == 404


def test_chat_bridge_settings_mask_token(client, factory):
    token = "123456789:" + "A" * 35
    out = client.put("/notifications/chat-bridge", json={
        "enabled": True, "bot_token": token, "allowed_chat_ids": ["-1001", "42", "42"],
        "allowed_user_ids": ["42"]}).json()
    assert out["bot_token"].startswith("****") and token not in str(out)
    assert out["allowed_chat_ids"] == ["-1001", "42"]
    again = client.put("/notifications/chat-bridge", json={"bot_token": out["bot_token"], "share_text": True}).json()
    assert again["uses_platform_token"] is False and again["share_text"] is True
    assert client.put("/notifications/chat-bridge", json={"allowed_chat_ids": ["@chan"]}).status_code == 422


def test_chat_bridge_chat_belongs_to_one_org_per_bot(client, factory, monkeypatch):
    from app.core.config import settings
    from app.services.secret_box import encrypt_text

    token = "123456789:" + "B" * 35
    with factory() as db:
        db.add(ChatBridgeConfig(organization_id=8, kind="telegram", enabled=True,
                                token_encrypted=encrypt_text(token), allowed_chat_ids=["-1001"],
                                allowed_user_ids=[]))
        db.commit()
    # Same bot (also after a token rotation: same bot id) and same chat: refused.
    clash = client.put("/notifications/chat-bridge", json={
        "bot_token": "123456789:" + "C" * 35, "allowed_chat_ids": ["-1001"]})
    assert clash.status_code == 409 and "-1001" in clash.json()["detail"]
    with factory() as db:
        assert db.query(ChatBridgeConfig).filter(ChatBridgeConfig.organization_id == 7).first() is None
    # Platform token shared by both orgs is the same bot too.
    monkeypatch.setattr(settings, "TELEGRAM_BOT_TOKEN", token, raising=False)
    assert client.put("/notifications/chat-bridge",
                      json={"allowed_chat_ids": ["-1001"]}).status_code == 409
    # Another chat, or the same chat on a different bot, is fine.
    assert client.put("/notifications/chat-bridge", json={"allowed_chat_ids": ["-2002"]}).status_code == 200
    ok = client.put("/notifications/chat-bridge", json={"bot_token": "987654321:" + "D" * 35,
                                                       "allowed_chat_ids": ["-1001"]})
    assert ok.status_code == 200
