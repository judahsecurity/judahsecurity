"""Slack, email and signed-webhook channels, plus David's notification events."""

import asyncio
import hashlib
import hmac
import json
from types import SimpleNamespace

import httpx
import pytest

from app.services import chat_notifier
from app.services.chat_notifier import (
    EmailNotifier, NotifierError, SlackNotifier, WebhookNotifier, dispatch, encrypt_secret,
    notify_needs_input, public_config, webhook_url_refusal,
)

HOOK = "https://hooks.slack.com/services/T000/B000/abcdefghijkl"


def test_slack_posts_text_and_refuses_other_hosts():
    seen = []

    def handler(request):
        seen.append((str(request.url), json.loads(request.content)))
        return httpx.Response(200, text="ok")

    SlackNotifier(HOOK, client=httpx.Client(transport=httpx.MockTransport(handler))).send("hello")
    assert seen == [(HOOK, {"text": "hello"})]
    with pytest.raises(NotifierError):
        SlackNotifier("https://evil.test/services/x").send("hello")


def test_email_uses_smtp_env(monkeypatch):
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent["host"], sent["port"] = host, port

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self):
            sent["tls"] = True

        def login(self, user, password):
            sent["login"] = user

        def send_message(self, msg):
            sent["to"], sent["subject"] = msg["To"], msg["Subject"]

    import smtplib

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setenv("SMTP_HOST", "smtp.example.com")
    monkeypatch.setenv("SMTP_USER", "bot@example.com")
    EmailNotifier(["a@example.com", "b@example.com"]).send("[Judah] hi", "body")
    assert sent == {"host": "smtp.example.com", "port": 587, "tls": True, "login": "bot@example.com",
                    "to": "a@example.com, b@example.com", "subject": "[Judah] hi"}
    monkeypatch.delenv("SMTP_HOST")
    with pytest.raises(NotifierError):
        EmailNotifier(["a@example.com"]).send("s", "t")


def test_webhook_is_signed_and_does_not_follow_redirects():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(204)

    secret = "k" * 32
    WebhookNotifier("https://hooks.example.com/j", secret,
                    transport=httpx.MockTransport(handler)).send("findings", "text", {"severity": "high"})
    req = seen[0]
    body = req.content
    assert json.loads(body)["event"] == "findings" and json.loads(body)["data"] == {"severity": "high"}
    want = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert req.headers["X-Judah-Signature"] == want and req.headers["X-Judah-Event"] == "findings"

    redirect = httpx.MockTransport(lambda r: httpx.Response(302, headers={"Location": "http://127.0.0.1/"}))
    with pytest.raises(NotifierError, match="HTTP 302"):
        WebhookNotifier("https://hooks.example.com/j", transport=redirect).send("x", "y", {})


def test_webhook_url_refusal(monkeypatch):
    import socket

    assert webhook_url_refusal("http://example.com/x") == "the webhook URL must be https"
    assert "credentials" in webhook_url_refusal("https://u:p@example.com/x")
    assert webhook_url_refusal("https://127.0.0.1/x")
    assert webhook_url_refusal("https://[::1]/x")
    assert webhook_url_refusal("https://169.254.169.254/x")
    answers = {"internal.example.com": "10.0.0.5", "meta.example.com": "169.254.169.254",
               "hooks.example.com": "93.184.216.34"}
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda host, port, *a, **k: [(2, 1, 6, "", (answers[host], port))])
    assert "non-public" in webhook_url_refusal("https://internal.example.com/x")
    assert "metadata" in webhook_url_refusal("https://meta.example.com/x")
    assert webhook_url_refusal("https://hooks.example.com/x") == ""


def test_webhook_connection_is_pinned_to_a_public_address(monkeypatch):
    """A name that resolves privately at send time (DNS rebinding) is refused on connect."""
    from app.services.agent import egress_guard

    async def fake_resolve(host, port):
        return ["10.0.0.9"]

    monkeypatch.setattr(egress_guard, "resolve", fake_resolve)
    monkeypatch.setattr(chat_notifier, "webhook_url_refusal", lambda url: "")
    with pytest.raises(NotifierError, match="transport error"):
        WebhookNotifier("https://rebind.example.com/x").send("x", "y", {})


def test_dispatch_routes_to_enabled_channels_with_encrypted_secrets(monkeypatch):
    monkeypatch.setattr(chat_notifier, "default_notifier", lambda: None)
    sent = []
    monkeypatch.setattr(SlackNotifier, "send", lambda self, text: sent.append(("slack", self._url, text)))
    monkeypatch.setattr(WebhookNotifier, "send",
                        lambda self, event, text, data: sent.append(("webhook", self._url, data)))
    cfg = {"slack_enabled": True, "slack_webhook_encrypted": encrypt_secret(HOOK),
           "webhook_enabled": True, "webhook_url_encrypted": encrypt_secret("https://h.example.com/w"),
           "email_enabled": True, "email_addresses": ["a@example.com"], "notify_findings": True}
    out = dispatch(7, "findings", "msg", background=False, config=cfg, data={"k": 1})
    assert out == {"slack": "sent", "webhook": "sent"}  # email skipped: no SMTP_HOST
    assert ("slack", HOOK, "msg") in sent
    assert ("webhook", "https://h.example.com/w", {"organization_id": 7, "k": 1}) in sent
    assert dispatch(7, "findings", "msg", background=False,
                    config={**cfg, "notify_findings": False}) is None
    monkeypatch.setattr(chat_notifier, "allowed_channels", lambda: ["telegram"])
    assert dispatch(7, "findings", "msg", background=False, config=cfg) is None


def test_public_config_hides_secrets():
    cfg = {"slack_webhook_encrypted": "x", "webhook_url_encrypted": "", "webhook_secret_encrypted": "y",
           "slack_enabled": True}
    out = public_config(cfg)
    assert out == {"slack_enabled": True, "slack_configured": True, "webhook_configured": False,
                   "webhook_secret_configured": True}


def test_needs_input_message_and_opt_out():
    calls = []
    cfg = {"notify_needs_input": True}
    chans = [("slack", lambda: calls.append("slack"))]
    text = chat_notifier.needs_input_message(agent="David", objective="https://app.example.com",
                                             kind="browser", detail="Solve the CAPTCHA")
    assert "needs you in its live browser" in text and "Solve the CAPTCHA" in text
    assert notify_needs_input(1, objective="o", kind="question", detail="d", background=False,
                              config=cfg, channels=chans) == {"slack": "sent"}
    assert notify_needs_input(1, objective="o", kind="question", background=False,
                              config={"notify_needs_input": False}, channels=chans) is None


def test_david_notify_hooks(monkeypatch):
    from app.services.agent.david import graph_store as gs
    from app.services.agent.david import notify

    run = SimpleNamespace(id="r1", organization_id=9, objective="https://app.example.com", session_id="s")
    monkeypatch.setattr(gs, "get_run", lambda db, run_id: run if run_id == "r1" else None)
    monkeypatch.setattr(chat_notifier, "any_channel_possible", lambda: True)
    got = []
    monkeypatch.setattr(chat_notifier, "notify_needs_input", lambda org, **kw: got.append(("input", org, kw)))
    monkeypatch.setattr(chat_notifier, "notify_finding", lambda org, **kw: got.append(("finding", org, kw)))

    notify.needs_input(None, "r1", kind="question", detail="Which  account\nshould I use?")
    notify.needs_input(None, "missing", kind="question")
    notify.verified_finding(None, "r1", node_id="n1", title="SQLi", severity="high", target="https://a/x")
    assert got[0] == ("input", 9, {"objective": "https://app.example.com", "kind": "question",
                                   "detail": "Which account should I use?", "agent": "David"})
    assert got[1][0] == "finding" and got[1][2]["proof"] == "verified against recorded traffic"
    assert len(got) == 2

    def boom(*a, **k):
        raise RuntimeError("down")

    monkeypatch.setattr(gs, "get_run", boom)
    notify.needs_input(None, "r1", kind="approval")  # swallowed, never breaks a run


def test_david_approval_request_notifies(monkeypatch):
    from app.services.agent.david import approvals, notify

    monkeypatch.setattr(approvals, "requested", lambda db, intent_id, msg: "r1")
    got = []
    monkeypatch.setattr(notify, "needs_input", lambda db, run_id, **kw: got.append((run_id, kw)))

    class DB:
        def close(self):
            pass

        def rollback(self):
            pass

    forwarded = []

    async def forward(msg):
        forwarded.append(msg)

    cb = approvals.make_callback(forward, DB)
    asyncio.run(cb({"type": "pending_confirmation", "tool_name": "execute_sqlmap", "token": "t"}))
    assert got == [("r1", {"kind": "approval", "detail": "Tool: execute_sqlmap"})]
    assert forwarded and forwarded[0]["agent"] == "david"
