"""Notifications: run finished, new agent finding, an agent waiting on a person.

Channels: Telegram, Slack (incoming webhook), email (SMTP) and a signed
generic webhook. Notifications only: nothing here accepts commands. Each
organization configures its own destinations in the ``notifications``
project-settings module, so one tenant's events never reach another
tenant's chat. The Telegram bot token is a platform secret
(``TELEGRAM_BOT_TOKEN``); Slack and webhook URLs and the webhook signing
secret are per-org secrets, stored encrypted and never returned to the
browser or logged. ``NOTIFICATION_CHANNELS`` lists the channels a
deployment allows.

The generic webhook is posted only to an https URL whose host resolves to
public addresses, connected at the checked address (no redirects), and is
signed: ``X-Judah-Signature: sha256=<HMAC-SHA256(secret, body)>``.

Messages carry a summary (title, severity, asset, status, link), never
evidence, payloads or credentials: chat providers store messages unencrypted.
Delivery runs on a small background pool so a slow or failing chat API never
delays an agent run or a finding write.
"""

from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Iterable, List, Optional, Protocol, Tuple

import httpx

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
RUN_STATUS_TEXT = {
    "completed": "finished",
    "partial": "finished with partial coverage",
    "paused": "is waiting for your input",
    "needs_attention": "stopped and needs your attention",
    "interrupted": "was interrupted",
    "cancelled": "was stopped",
    "timeout": "hit its time limit",
    "error": "failed",
}
MAX_MESSAGE_CHARS = 3500  # Telegram limit is 4096
_TOKEN_IN_TEXT = re.compile(r"bot\d+:[A-Za-z0-9_-]+")
_CHAT_ID = re.compile(r"^-?\d{1,20}$|^@[A-Za-z0-9_]{5,32}$")

_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="chat-notify")


class Notifier(Protocol):
    name: str

    def send(self, chat_id: str, text: str) -> None: ...


class NotifierError(RuntimeError):
    pass


class TelegramNotifier:
    name = "telegram"

    def __init__(self, token: str, *, api_base: str = "https://api.telegram.org",
                 timeout: float = 10.0, client: Optional[httpx.Client] = None):
        self._token = token
        self._api_base = api_base.rstrip("/")
        self._timeout = timeout
        self._client = client

    def send(self, chat_id: str, text: str) -> None:
        url = f"{self._api_base}/bot{self._token}/sendMessage"
        payload = {"chat_id": chat_id, "text": text[:MAX_MESSAGE_CHARS],
                   "disable_web_page_preview": True}
        try:
            if self._client is not None:
                response = self._client.post(url, json=payload, timeout=self._timeout)
            else:
                response = httpx.post(url, json=payload, timeout=self._timeout)
        except httpx.HTTPError as exc:
            # httpx messages can include the URL, which contains the token.
            raise NotifierError(f"telegram transport error: {type(exc).__name__}") from None
        if response.status_code != 200:
            try:
                description = str(response.json().get("description") or "")
            except ValueError:
                description = ""
            raise NotifierError(redact(f"telegram HTTP {response.status_code}: {description}"[:300]))


def redact(text: str) -> str:
    return _TOKEN_IN_TEXT.sub("bot[redacted]", str(text or ""))


def valid_chat_ids(raw: Any) -> List[str]:
    """Numeric chat IDs (groups are negative) or @channel usernames."""
    if isinstance(raw, str):
        raw = [part for part in re.split(r"[\s,]+", raw) if part]
    ids = []
    for item in raw or []:
        value = str(item).strip()
        if _CHAT_ID.match(value) and value not in ids:
            ids.append(value)
    return ids[:10]


CHANNELS = ("telegram", "slack", "email", "webhook")
SLACK_WEBHOOK = re.compile(r"^https://hooks\.slack\.com/services/[A-Za-z0-9_/-]{10,200}$")
_EMAIL = re.compile(r"^[^@\s,;<>]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")
SECRET_KEYS = ("slack_webhook_encrypted", "webhook_url_encrypted", "webhook_secret_encrypted")


def allowed_channels() -> List[str]:
    from app.core.config import settings

    raw = str(getattr(settings, "NOTIFICATION_CHANNELS", ",".join(CHANNELS)) or "")
    return [c for c in (x.strip().lower() for x in raw.split(",")) if c in CHANNELS]


def encrypt_secret(value: str) -> str:
    from app.models.api_config import get_cipher

    return get_cipher().encrypt(value.encode()).decode()


def decrypt_secret(value: str) -> str:
    from app.models.api_config import get_cipher

    try:
        return get_cipher().decrypt(str(value or "").encode()).decode()
    except Exception:
        return ""


def valid_emails(raw: Any) -> List[str]:
    if isinstance(raw, str):
        raw = [part for part in re.split(r"[\s,;]+", raw) if part]
    out: List[str] = []
    for item in raw or []:
        value = str(item).strip()
        if _EMAIL.match(value) and value.lower() not in [o.lower() for o in out]:
            out.append(value)
    return out[:10]


def public_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """The module config as the browser may see it: secrets replaced by flags."""
    out = {k: v for k, v in (cfg or {}).items() if k not in SECRET_KEYS}
    out["slack_configured"] = bool(cfg.get("slack_webhook_encrypted"))
    out["webhook_configured"] = bool(cfg.get("webhook_url_encrypted"))
    out["webhook_secret_configured"] = bool(cfg.get("webhook_secret_encrypted"))
    return out


class SlackNotifier:
    name = "slack"

    def __init__(self, webhook_url: str, *, timeout: float = 10.0, client: Optional[httpx.Client] = None):
        self._url = webhook_url
        self._timeout = timeout
        self._client = client

    def send(self, text: str) -> None:
        if not SLACK_WEBHOOK.match(self._url):
            raise NotifierError("slack webhook URL is not a hooks.slack.com URL")
        payload = {"text": text[:MAX_MESSAGE_CHARS]}
        try:
            post = self._client.post if self._client is not None else httpx.post
            response = post(self._url, json=payload, timeout=self._timeout)
        except httpx.HTTPError as exc:
            raise NotifierError(f"slack transport error: {type(exc).__name__}") from None
        if response.status_code != 200:
            raise NotifierError(f"slack HTTP {response.status_code}")


class EmailNotifier:
    name = "email"

    def __init__(self, addresses: List[str]):
        self.addresses = addresses

    def send(self, subject: str, text: str) -> None:
        import os
        import smtplib
        from email.message import EmailMessage

        host = (os.environ.get("SMTP_HOST") or "").strip()
        if not host:
            raise NotifierError("SMTP_HOST is not configured")
        user = os.environ.get("SMTP_USER") or ""
        msg = EmailMessage()
        msg["Subject"] = subject[:180]
        msg["From"] = os.environ.get("SMTP_FROM") or user or "notifications@localhost"
        msg["To"] = ", ".join(self.addresses)
        msg.set_content(text[:12000])
        try:
            with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT") or 587), timeout=20) as smtp:
                smtp.starttls()
                if user:
                    smtp.login(user, os.environ.get("SMTP_PASSWORD") or "")
                smtp.send_message(msg)
        except Exception as exc:
            raise NotifierError(f"email delivery failed: {type(exc).__name__}") from None


def webhook_url_refusal(url: str) -> str:
    """Why a webhook URL may not be used ('' if it may). Checks DNS now."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(url)
    except ValueError:
        return "not a URL"
    if parts.scheme != "https" or not parts.hostname:
        return "the webhook URL must be https"
    if parts.username or parts.password:
        return "credentials in the URL are not allowed; use the signing secret"
    import ipaddress
    import socket

    from app.services.agent.egress_guard import address_refusal

    try:
        literal = ipaddress.ip_address(parts.hostname.strip("[]"))
    except ValueError:
        literal = None
    if literal is not None:
        # The egress check trusts IP literals (scope decides them); a webhook has no scope.
        return "" if literal.is_global else "the webhook URL must not point at a non-public address"
    try:
        addrs = sorted({str(i[4][0]) for i in socket.getaddrinfo(parts.hostname, parts.port or 443)})
    except OSError:
        addrs = []
    return address_refusal(parts.hostname, addrs, set())


class WebhookNotifier:
    name = "webhook"

    def __init__(self, url: str, secret: str = "", *, timeout: float = 10.0,
                 transport: Optional[Any] = None):
        self._url = url
        self._secret = secret
        self._timeout = timeout
        self._transport = transport

    def body(self, event: str, text: str, data: Dict[str, Any]) -> bytes:
        import json
        from datetime import datetime, timezone

        return json.dumps({"event": event, "text": text[:MAX_MESSAGE_CHARS], "data": data,
                           "sent_at": datetime.now(timezone.utc).isoformat()},
                          default=str).encode()

    def signature(self, body: bytes) -> str:
        import hashlib
        import hmac

        return "sha256=" + hmac.new(self._secret.encode(), body, hashlib.sha256).hexdigest()

    def send(self, event: str, text: str, data: Dict[str, Any]) -> None:
        import asyncio

        body = self.body(event, text, data)
        headers = {"Content-Type": "application/json", "X-Judah-Event": event[:40],
                   "User-Agent": "JudahNotifications/1.0"}
        if self._secret:
            headers["X-Judah-Signature"] = self.signature(body)

        async def post() -> int:
            from app.services.agent.egress_guard import guard_transport

            transport = self._transport or guard_transport(httpx.AsyncHTTPTransport(trust_env=False), always=True)
            async with httpx.AsyncClient(transport=transport, follow_redirects=False, trust_env=False) as client:
                response = await client.post(self._url, content=body, headers=headers, timeout=self._timeout)
                return response.status_code

        if self._transport is None:
            why = webhook_url_refusal(self._url)
            if why:
                raise NotifierError(f"webhook refused: {why}")
        try:
            code = asyncio.run(post())
        except NotifierError:
            raise
        except Exception as exc:
            raise NotifierError(f"webhook transport error: {type(exc).__name__}") from None
        if not 200 <= code < 300:
            raise NotifierError(f"webhook HTTP {code}")


def default_notifier() -> Optional[Notifier]:
    from app.core.config import settings

    if "telegram" not in allowed_channels():
        return None
    token = (getattr(settings, "TELEGRAM_BOT_TOKEN", "") or "").strip()
    return TelegramNotifier(token) if token else None


def any_channel_possible() -> bool:
    """Whether any channel could deliver on this deployment (before reading org config)."""
    import os

    allowed = allowed_channels()
    return bool(("telegram" in allowed and default_notifier() is not None)
                or "slack" in allowed or "webhook" in allowed
                or ("email" in allowed and (os.environ.get("SMTP_HOST") or "").strip()))


def org_config(organization_id: Optional[int]) -> Dict[str, Any]:
    if not organization_id:
        return {}
    from app.db.database import SessionLocal
    from app.models.project_settings import MODULE_NOTIFICATIONS, ProjectSettings

    with SessionLocal() as db:
        return ProjectSettings.get_config(db, int(organization_id), MODULE_NOTIFICATIONS)


def _app_link(path: str) -> str:
    from app.core.config import settings

    base = (getattr(settings, "PUBLIC_APP_URL", "") or "").strip().rstrip("/")
    return f"\n{base}{path}" if base else ""


Delivery = Callable[[], None]


def _deliver(notifier: Notifier, chat_ids: Iterable[str], text: str,
             others: Optional[List[Tuple[str, Delivery]]] = None) -> Dict[str, str]:
    results = {}
    for chat_id in chat_ids:
        try:
            notifier.send(chat_id, text)
            results[chat_id] = "sent"
        except Exception as exc:  # one bad chat must not stop the others
            results[chat_id] = redact(str(exc))[:300]
            logger.warning("Chat notification to %s failed: %s", chat_id, results[chat_id])
    for name, send in others or []:
        try:
            send()
            results[name] = "sent"
        except Exception as exc:
            results[name] = redact(str(exc))[:300]
            logger.warning("%s notification failed: %s", name, results[name])
    return results


def _subject(event: str, text: str) -> str:
    first = (text or "").splitlines()[0] if text else ""
    return f"[Judah] {first}"[:180] if first else f"[Judah] {event}"


def _other_channels(cfg: Dict[str, Any], event: str, text: str,
                    data: Dict[str, Any]) -> List[Tuple[str, Delivery]]:
    import os

    allowed = allowed_channels()
    out: List[Tuple[str, Delivery]] = []
    if "slack" in allowed and cfg.get("slack_enabled") and cfg.get("slack_webhook_encrypted"):
        slack_url = decrypt_secret(cfg["slack_webhook_encrypted"])
        if slack_url:
            out.append(("slack", lambda: SlackNotifier(slack_url).send(text)))
    emails = valid_emails(cfg.get("email_addresses"))
    if "email" in allowed and cfg.get("email_enabled") and emails and (os.environ.get("SMTP_HOST") or "").strip():
        out.append(("email", lambda: EmailNotifier(emails).send(_subject(event, text), text)))
    if "webhook" in allowed and cfg.get("webhook_enabled") and cfg.get("webhook_url_encrypted"):
        hook_url = decrypt_secret(cfg["webhook_url_encrypted"])
        secret = decrypt_secret(cfg.get("webhook_secret_encrypted") or "")
        if hook_url:
            out.append(("webhook", lambda: WebhookNotifier(hook_url, secret).send(event, text, data)))
    return out


def dispatch(organization_id: Optional[int], event: str, text: str, *,
             notifier: Optional[Notifier] = None, background: bool = True,
             config: Optional[Dict[str, Any]] = None, data: Optional[Dict[str, Any]] = None,
             channels: Optional[List[Tuple[str, Delivery]]] = None) -> Optional[Any]:
    """Send ``text`` to every channel the org enabled for ``event``.

    ``notifier`` overrides the Telegram sender and ``channels`` the other
    channels (tests). Never raises: problems are logged, not surfaced.
    """
    try:
        notifier = notifier or default_notifier()
        if notifier is None and channels is None and not any_channel_possible():
            return None
        cfg = config if config is not None else org_config(organization_id)
        if not cfg.get(f"notify_{event}", True):
            return None
        chat_ids = valid_chat_ids(cfg.get("telegram_chat_ids")) if (
            notifier is not None and cfg.get("telegram_enabled")) else []
        others = channels if channels is not None else _other_channels(
            cfg, event, text, {"organization_id": organization_id, **(data or {})})
        if not chat_ids and not others:
            return None
        sender: Notifier = notifier if notifier is not None else _NoTelegram()
        if background:
            return _pool.submit(_deliver, sender, chat_ids, text, others)
        return _deliver(sender, chat_ids, text, others)
    except Exception:
        logger.exception("Chat notification dispatch failed")
        return None


class _NoTelegram:
    name = "none"

    def send(self, chat_id: str, text: str) -> None:
        raise NotifierError("telegram is not configured")


def finding_message(*, finding_id: Any, title: str, severity: str, asset: str,
                    verified: bool, proof: str = "") -> str:
    sev = (severity or "info").lower()
    proof = proof or ("independently verified" if verified else "published by the agent")
    return (f"{SEVERITY_ICON.get(sev, '⚪')} New {sev.upper()} finding ({proof})\n"
            f"{(title or 'Untitled')[:300]}\n"
            f"Asset: {(asset or '-')[:200]}"
            + _app_link("/findings"))


def notify_finding(organization_id: Optional[int], *, finding_id: Any, title: str,
                   severity: str, asset: str, verified: bool, proof: str = "",
                   **kwargs) -> Optional[Any]:
    if kwargs.get("notifier") is None and kwargs.get("channels") is None and not any_channel_possible():
        return None
    cfg = kwargs.pop("config", None)
    try:
        cfg = cfg if cfg is not None else org_config(organization_id)
    except Exception:
        logger.exception("Chat notification config unavailable")
        return None
    minimum = str(cfg.get("min_severity") or "high").lower()
    if SEVERITY_RANK.get((severity or "info").lower(), 0) < SEVERITY_RANK.get(minimum, 3):
        return None
    text = finding_message(finding_id=finding_id, title=title, severity=severity,
                           asset=asset, verified=verified, proof=proof)
    return dispatch(organization_id, "findings", text, config=cfg,
                    data={"finding_id": finding_id, "severity": (severity or "info").lower(),
                          "title": (title or "")[:300], "asset": (asset or "")[:200],
                          "verified": bool(verified)}, **kwargs)


def run_message(*, objective: str, status: str, reason: str, session_id: str,
                mode: str = "") -> str:
    what = RUN_STATUS_TEXT.get(status, status)
    target = (objective or "the assessment")[:200]
    agent = "David" if (mode or "").lower() == "david" else "Prowl"
    text = f"{agent} run on {target} {what}."
    if reason and status not in {"completed"}:
        text += f"\nReason: {reason[:300]}"
    return text + _app_link("/agent")


def notify_run_finished(organization_id: Optional[int], *, objective: str, status: str,
                        reason: str, session_id: str, mode: str = "", **kwargs) -> Optional[Any]:
    if status == "running":
        return None
    text = run_message(objective=objective, status=status, reason=reason,
                       session_id=session_id, mode=mode)
    return dispatch(organization_id, "run_finished", text,
                    data={"status": status, "objective": (objective or "")[:200], "mode": mode}, **kwargs)


NEEDS_INPUT_TEXT = {
    "question": "has a question for you",
    "browser": "needs you in its live browser",
    "approval": "is waiting for your approval",
}


def needs_input_message(*, agent: str, objective: str, kind: str, detail: str) -> str:
    target = (objective or "the assessment")[:200]
    text = f"⏸ {agent} run on {target} {NEEDS_INPUT_TEXT.get(kind, 'needs you')}."
    if detail:
        text += f"\n{detail[:300]}"
    return text + _app_link("/agent")


def notify_needs_input(organization_id: Optional[int], *, objective: str, kind: str,
                       detail: str = "", agent: str = "David", **kwargs) -> Optional[Any]:
    """An agent is paused until a person acts (a question, a takeover, an approval)."""
    text = needs_input_message(agent=agent, objective=objective, kind=kind, detail=detail)
    return dispatch(organization_id, "needs_input", text,
                    data={"kind": kind, "objective": (objective or "")[:200]}, **kwargs)
