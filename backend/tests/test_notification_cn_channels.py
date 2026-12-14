"""P58 DingTalk / Feishu / WeCom notification channels: signing, config,
dispatch, business-error handling. No real webhook is ever called."""

import base64
import hashlib
import hmac

import pytest

from app.services import notification_service as ns


# ── signing schemes ────────────────────────────────────────────────────────

def test_dingtalk_signed_url_matches_official_rule():
    url = ns._dingtalk_signed_url("https://oapi.dingtalk.com/robot/send?access_token=tok",
                                  "mysecret", now=1700000000.0)
    assert "timestamp=1700000000000" in url
    ts = "1700000000000"
    expect = hmac.new(b"mysecret", f"{ts}\nmysecret".encode(), hashlib.sha256).digest()
    import urllib.parse
    assert f"sign={urllib.parse.quote_plus(base64.b64encode(expect).decode())}" in url


def test_dingtalk_no_secret_leaves_url_unchanged():
    hook = "https://oapi.dingtalk.com/robot/send?access_token=tok"
    assert ns._dingtalk_signed_url(hook, "") == hook


def test_feishu_sign_is_mirror_of_dingtalk():
    # key = timestamp\nsecret, empty message — different from DingTalk.
    got = ns._feishu_sign("1700000000", "sec")
    expect = base64.b64encode(
        hmac.new(b"1700000000\nsec", b"", hashlib.sha256).digest()).decode()
    assert got == expect


# ── config validation ──────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _no_dns(monkeypatch):
    # The SSRF check needs DNS; in tests we only exercise the shape, so stub it.
    monkeypatch.setattr(ns, "_check", lambda url, allow_private, require_https: None)


def test_validate_config_dingtalk_feishu_wecom():
    dt = ns.validate_config("dingtalk", {"webhook": "https://oapi.dingtalk.com/x", "secret": "s"})
    assert dt == {"webhook": "https://oapi.dingtalk.com/x", "secret": "s"}
    fs = ns.validate_config("feishu", {"webhook": "https://open.feishu.cn/x"})
    assert fs["secret"] == ""
    wc = ns.validate_config("wecom", {"webhook": "https://qyapi.weixin.qq.com/x"})
    assert wc == {"webhook": "https://qyapi.weixin.qq.com/x"}


def test_validate_config_requires_webhook():
    for kind in ("dingtalk", "feishu", "wecom"):
        with pytest.raises(ns.ConfigError):
            ns.validate_config(kind, {})


def test_channels_and_secret_fields_registered():
    for kind in ("dingtalk", "feishu", "wecom"):
        assert kind in ns.CHANNEL_TYPES
        assert kind in ns.SECRET_FIELDS
    assert "webhook" in ns.SECRET_FIELDS["dingtalk"]
    assert "secret" in ns.SECRET_FIELDS["feishu"]


# ── dispatch + business errors ───────────────────────────────────────────────

def test_send_dingtalk_success_and_business_error(monkeypatch):
    sent = {}

    def fake(method, url, body, *, require_https=True):
        sent["url"], sent["body"] = url, body
        return {"errcode": 0, "errmsg": "ok"}

    monkeypatch.setattr(ns, "_post_json_body", fake)
    ns.send("dingtalk", {"webhook": "https://oapi.dingtalk.com/x", "secret": "s"},
            {"title": "Finding", "text": "A critical finding"})
    assert sent["body"]["msgtype"] == "markdown"
    assert "timestamp=" in sent["url"]  # signed

    monkeypatch.setattr(ns, "_post_json_body",
                        lambda *a, **k: {"errcode": 310000, "errmsg": "keyword"})
    with pytest.raises(ns.DeliveryError) as exc:
        ns.send("dingtalk", {"webhook": "https://oapi.dingtalk.com/x"}, {"text": "x"})
    assert exc.value.permanent is True


def test_send_feishu_signs_only_with_secret(monkeypatch):
    bodies = []
    monkeypatch.setattr(ns, "_post_json_body",
                        lambda m, u, b, **k: bodies.append(b) or {"code": 0})
    ns.send("feishu", {"webhook": "https://open.feishu.cn/x", "secret": "s"}, {"text": "hi"})
    ns.send("feishu", {"webhook": "https://open.feishu.cn/x", "secret": ""}, {"text": "hi"})
    assert "sign" in bodies[0] and "timestamp" in bodies[0]
    assert "sign" not in bodies[1]


def test_send_wecom_rate_limit_is_retryable(monkeypatch):
    monkeypatch.setattr(ns, "_post_json_body",
                        lambda *a, **k: {"errcode": 45009, "errmsg": "rate"})
    with pytest.raises(ns.DeliveryError) as exc:
        ns.send("wecom", {"webhook": "https://qyapi.weixin.qq.com/x"}, {"text": "x"})
    assert exc.value.permanent is False

    monkeypatch.setattr(ns, "_post_json_body",
                        lambda *a, **k: {"errcode": 93000, "errmsg": "bad key"})
    with pytest.raises(ns.DeliveryError) as exc2:
        ns.send("wecom", {"webhook": "https://qyapi.weixin.qq.com/x"}, {"text": "x"})
    assert exc2.value.permanent is True


def test_wecom_body_truncated_to_byte_limit(monkeypatch):
    captured = {}
    monkeypatch.setattr(ns, "_post_json_body",
                        lambda m, u, b, **k: captured.update(b) or {"errcode": 0})
    ns.send("wecom", {"webhook": "https://qyapi.weixin.qq.com/x"},
            {"text": "x" * 10000})
    assert len(captured["markdown"]["content"].encode("utf-8")) <= ns.WECOM_MARKDOWN_LIMIT
