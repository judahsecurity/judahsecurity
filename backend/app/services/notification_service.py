"""Notification channels: event emission, filter matching, delivery with retry.

Events
------
``finding.created``, ``run.finished``, ``run.failed``, ``approval.pending``,
``retest.verdict`` and ``finding.status_changed`` are emitted where they
happen (agent finding write, run ledger close, confirmation gate, retest
verdict, finding status edits). ``emit`` never raises and by
default runs on a small background pool, so a slow database or a broken
channel never delays an agent run.

Each emitted event is matched against the organization's enabled channels
(event kind list, and minimum severity for events that carry one: findings and
retest verdicts) and the organization-wide switches in the ``notifications``
settings module. Channels may also carry scope filters (runs, assets, asset
groups, vulnerability class include/exclude). Every match becomes one
``notification_deliveries`` row: ``pending`` to send now, or ``held`` when the
channel is in digest mode (hourly / daily) or its rate limit (N per window) is
used up. Held rows are folded into one ``digest`` delivery when due.

Delivery
--------
``process_due`` claims due rows (pending, or ``sending`` rows whose claim
lapsed after a crash), sends them and records the outcome. A transport error
or a 5xx/429 answer is retried with exponential backoff (30s, 1m, 2m, 4m...,
at most one hour apart) up to ``max_attempts``; a permanent error (unsafe URL,
4xx, bad configuration) fails at once. ``delivery_loop`` runs ``process_due``
every few seconds in the API process and is woken early by ``emit``.

Messages carry summaries (title, severity, asset, status, link), never
evidence, payloads or credentials.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import re
import smtplib
import ssl
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from email.message import EmailMessage
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx

from app.services.net_guard import UnsafeURL, allow_private_targets, check_url, pinner_for

logger = logging.getLogger(__name__)

CHANNEL_TYPES = ("slack", "teams", "discord", "webhook", "email", "telegram",
                 "dingtalk", "feishu", "wecom")
EVENT_KINDS = ("finding.created", "run.finished", "run.failed", "approval.pending", "retest.verdict",
               "scope.request", "finding.status_changed")
SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
SEVERITY_FILTERED_KINDS = {"finding.created", "retest.verdict", "finding.status_changed"}
# Events about one finding: asset, asset-group (label) and vulnerability-class
# filters apply to these only; the run filter applies to every event that
# belongs to a run (findings through their originating session).
FINDING_KINDS = {"finding.created", "retest.verdict", "finding.status_changed"}
DIGEST_MODES = ("off", "hourly", "daily")
FILTER_LIST_LIMIT = 100
DIGEST_ITEM_LIMIT = 50
# Organization-wide switches (notifications settings module) per event kind.
ORG_SWITCH = {
    "finding.created": "notify_findings",
    "run.finished": "notify_run_finished",
    "run.failed": "notify_run_finished",
    "approval.pending": "notify_approvals",
    "scope.request": "notify_approvals",
    "retest.verdict": "notify_retests",
    "finding.status_changed": "notify_findings",
}
SECRET_FIELDS = {
    "slack": ("webhook_url",),
    "teams": ("webhook_url",),
    "discord": ("webhook_url",),
    "webhook": ("url", "headers"),
    "email": ("smtp_password",),
    "telegram": ("bot_token",),
    # The webhook URL carries the bot's access token, so it is itself a secret;
    # the signing secret (DingTalk / Feishu) is masked too.
    "dingtalk": ("webhook", "secret"),
    "feishu": ("webhook", "secret"),
    "wecom": ("webhook",),
}
# Chinese group-bot markdown caps (bytes). WeCom rejects anything over 4096.
WECOM_MARKDOWN_LIMIT = 4096
DINGTALK_MARKDOWN_LIMIT = 20000
WEBHOOK_METHODS = ("POST", "PUT", "PATCH")
MAX_TEXT = 3500
MAX_ATTEMPTS = 5
BACKOFF_BASE_SECONDS = 30
BACKOFF_MAX_SECONDS = 3600
CLAIM_LEASE_SECONDS = 600
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection"}
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
_PLACEHOLDER = re.compile(r"\{\{\s*([a-z_]+)\s*\}\}")
TEMPLATE_FIELDS = ("kind", "title", "severity", "text", "url", "organization_id", "occurred_at", "event")

_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="notify-emit")
_wake_lock = threading.Lock()
_wake: Optional[Tuple[asyncio.AbstractEventLoop, asyncio.Event]] = None


class DeliveryError(RuntimeError):
    """Sending failed; ``permanent`` errors are not retried."""

    def __init__(self, message: str, *, permanent: bool = False):
        super().__init__(message)
        self.permanent = permanent


class ConfigError(ValueError):
    pass


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


# ---------------------------------------------------------------------------
# Configuration validation
# ---------------------------------------------------------------------------


def validate_config(channel_type: str, config: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a channel config; raise ``ConfigError`` with a readable reason."""
    if channel_type not in CHANNEL_TYPES:
        raise ConfigError(f"type must be one of {', '.join(CHANNEL_TYPES)}")
    config = dict(config or {})
    allow_private = allow_private_targets()
    if channel_type in ("slack", "teams", "discord"):
        url = str(config.get("webhook_url") or "").strip()
        if not url:
            raise ConfigError("webhook_url is required")
        _check(url, allow_private, require_https=True)
        return {"webhook_url": url}
    if channel_type == "webhook":
        url = str(config.get("url") or "").strip()
        if not url:
            raise ConfigError("url is required")
        _check(url, allow_private, require_https=False)
        method = str(config.get("method") or "POST").upper()
        if method not in WEBHOOK_METHODS:
            raise ConfigError(f"method must be one of {', '.join(WEBHOOK_METHODS)}")
        headers = config.get("headers") or {}
        if not isinstance(headers, dict) or len(headers) > 20:
            raise ConfigError("headers must be an object with at most 20 entries")
        clean_headers = {}
        for name, value in headers.items():
            name = str(name).strip()
            if not _HEADER_NAME.match(name) or name.lower() in _FORBIDDEN_HEADERS:
                raise ConfigError(f"header name not allowed: {name[:64]}")
            value = str(value)
            if "\n" in value or "\r" in value or len(value) > 2000:
                raise ConfigError(f"header value not allowed for {name}")
            clean_headers[name] = value
        template = str(config.get("template") or "")
        if len(template) > 8000:
            raise ConfigError("template is too long (8000 characters at most)")
        if template:
            render_template(template, sample_event())  # raises ConfigError
        return {"url": url, "method": method, "headers": clean_headers, "template": template}
    if channel_type == "email":
        raw = config.get("to") or []
        if isinstance(raw, str):
            raw = [part for part in re.split(r"[\s,;]+", raw) if part]
        to = []
        for item in raw:
            item = str(item).strip()
            if not _EMAIL.match(item):
                raise ConfigError(f"not an e-mail address: {item[:80]}")
            if item not in to:
                to.append(item)
        if not to or len(to) > 20:
            raise ConfigError("to needs 1 to 20 addresses")
        port = int(config.get("smtp_port") or 587)
        if not 0 < port < 65536:
            raise ConfigError("smtp_port is out of range")
        sender = str(config.get("from_address") or "").strip()
        if sender and not _EMAIL.match(sender):
            raise ConfigError("from_address is not an e-mail address")
        return {
            "to": to,
            "smtp_host": str(config.get("smtp_host") or "").strip(),
            "smtp_port": port,
            "smtp_username": str(config.get("smtp_username") or "").strip(),
            "smtp_password": str(config.get("smtp_password") or ""),
            "from_address": sender,
            "starttls": bool(config.get("starttls", True)),
        }
    if channel_type in ("dingtalk", "feishu"):
        # DingTalk and Feishu custom bots: the full webhook URL (it carries an
        # access_token) plus an optional HMAC signing secret.
        url = str(config.get("webhook") or "").strip()
        if not url:
            raise ConfigError("webhook is required")
        _check(url, allow_private, require_https=True)
        secret = str(config.get("secret") or "").strip()
        if len(secret) > 256:
            raise ConfigError("secret is too long")
        return {"webhook": url, "secret": secret}
    if channel_type == "wecom":
        # WeCom (WeChat Work) group bot: only the keyed webhook URL; no signing.
        url = str(config.get("webhook") or "").strip()
        if not url:
            raise ConfigError("webhook is required")
        _check(url, allow_private, require_https=True)
        return {"webhook": url}
    # telegram
    from app.services.chat_notifier import valid_chat_ids

    chat_ids = valid_chat_ids([config.get("chat_id")])
    if not chat_ids:
        raise ConfigError("chat_id must be a numeric chat ID or an @channel name")
    return {"chat_id": chat_ids[0], "bot_token": str(config.get("bot_token") or "").strip()}


def _check(url: str, allow_private: bool, *, require_https: bool) -> None:
    try:
        check_url(url, allow_private=allow_private, require_https=require_https)
    except UnsafeURL as exc:
        raise ConfigError(f"URL refused: {exc}") from None


def validate_filters(min_severity: str, event_kinds: List[str]) -> Tuple[str, List[str]]:
    sev = str(min_severity or "info").lower()
    if sev not in SEVERITY_RANK:
        raise ConfigError(f"min_severity must be one of {', '.join(SEVERITIES)}")
    kinds = []
    for kind in event_kinds or []:
        kind = str(kind)
        if kind not in EVENT_KINDS:
            raise ConfigError(f"unknown event kind: {kind[:40]}")
        if kind not in kinds:
            kinds.append(kind)
    if not kinds:
        raise ConfigError("choose at least one event kind")
    return sev, kinds


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


def _str_list(raw: Any, name: str, *, pattern: Optional["re.Pattern[str]"] = None,
              max_len: int = 64) -> List[str]:
    if raw in (None, ""):
        return []
    if isinstance(raw, str):
        raw = [part for part in re.split(r"[\s,;]+", raw) if part]
    if not isinstance(raw, (list, tuple)):
        raise ConfigError(f"{name} must be a list")
    out: List[str] = []
    for item in raw:
        value = str(item).strip()
        if not value:
            continue
        if len(value) > max_len or (pattern is not None and not pattern.fullmatch(value)):
            raise ConfigError(f"{name}: invalid entry {value[:40]!r}")
        if value not in out:
            out.append(value)
    if len(out) > FILTER_LIST_LIMIT:
        raise ConfigError(f"{name} accepts at most {FILTER_LIST_LIMIT} entries")
    return out


def _int_list(raw: Any, name: str) -> List[int]:
    return [int(v) for v in _str_list(raw, name, pattern=re.compile(r"\d{1,10}"))]


_SESSION_REF = re.compile(r"[A-Za-z0-9_.:-]{4,64}")
_CLASS_TERM = re.compile(r"[A-Za-z0-9 _./:+#-]{1,64}")


def validate_channel_filters(raw: Any) -> Dict[str, Any]:
    """Normalize a channel's scope filters. Empty lists mean "no restriction".

    ``session_ids``: runs (session id or a unique prefix of at least 4 chars);
    ``asset_ids`` / ``label_ids``: assets and asset groups (labels);
    ``vuln_include`` / ``vuln_exclude``: CWE ids (``CWE-79`` or ``79``) or
    category words, matched case-insensitively against the finding's CWE,
    category, type and tags. Exclusion wins over inclusion.
    """
    raw = raw or {}
    if not isinstance(raw, dict):
        raise ConfigError("filters must be an object")
    unknown = set(raw) - {"session_ids", "asset_ids", "label_ids", "vuln_include", "vuln_exclude"}
    if unknown:
        raise ConfigError(f"unknown filter: {sorted(unknown)[0][:40]}")
    return {
        "session_ids": _str_list(raw.get("session_ids"), "session_ids", pattern=_SESSION_REF),
        "asset_ids": _int_list(raw.get("asset_ids"), "asset_ids"),
        "label_ids": _int_list(raw.get("label_ids"), "label_ids"),
        "vuln_include": [t.lower() for t in _str_list(raw.get("vuln_include"), "vuln_include",
                                                       pattern=_CLASS_TERM)],
        "vuln_exclude": [t.lower() for t in _str_list(raw.get("vuln_exclude"), "vuln_exclude",
                                                       pattern=_CLASS_TERM)],
    }


def validate_delivery_policy(rate_limit_count: Any, rate_limit_window_seconds: Any,
                             digest_mode: Any) -> Tuple[int, int, str]:
    try:
        count = int(rate_limit_count or 0)
        window = int(rate_limit_window_seconds or 3600)
    except (TypeError, ValueError):
        raise ConfigError("rate limit values must be integers") from None
    if not 0 <= count <= 1000:
        raise ConfigError("rate_limit_count must be between 0 (off) and 1000")
    if not 60 <= window <= 86400:
        raise ConfigError("rate_limit_window_seconds must be between 60 and 86400")
    mode = str(digest_mode or "off").lower()
    if mode not in DIGEST_MODES:
        raise ConfigError(f"digest_mode must be one of {', '.join(DIGEST_MODES)}")
    return count, window, mode


def _cwe_terms(term: str) -> List[str]:
    term = term.strip().lower()
    if re.fullmatch(r"\d{1,6}", term):
        return [f"cwe-{term}"]
    return [term]


def _class_hit(terms: List[str], haystack: str, cwe: str) -> bool:
    for raw in terms:
        for term in _cwe_terms(raw):
            if term.startswith("cwe-"):
                if cwe and cwe == term:
                    return True
            elif term and term in haystack:
                return True
    return False


def filters_match(filters: Any, kind: str, context: Optional[Dict[str, Any]]) -> bool:
    """Scope filters of one channel against an event's context."""
    if not isinstance(filters, dict) or not any(filters.get(k) for k in (
            "session_ids", "asset_ids", "label_ids", "vuln_include", "vuln_exclude")):
        return True
    ctx = context or {}
    sessions = filters.get("session_ids") or []
    if sessions:
        sid = str(ctx.get("session_id") or "")
        if not sid or not any(sid == ref or (len(ref) >= 4 and sid.startswith(ref))
                              for ref in sessions):
            return False
    if kind not in FINDING_KINDS:
        return True
    assets = set(filters.get("asset_ids") or [])
    if assets and not assets & set(ctx.get("asset_ids") or []):
        return False
    labels = set(filters.get("label_ids") or [])
    if labels and not labels & set(ctx.get("label_ids") or []):
        return False
    haystack = str(ctx.get("vuln_class") or "").lower()
    cwe = str(ctx.get("cwe") or "").lower()
    if filters.get("vuln_exclude") and _class_hit(filters["vuln_exclude"], haystack, cwe):
        return False
    if filters.get("vuln_include") and not _class_hit(filters["vuln_include"], haystack, cwe):
        return False
    return True


def _normal_cwe(value: Any) -> str:
    match = re.search(r"(\d{1,6})", str(value or ""))
    return f"cwe-{match.group(1)}" if match else ""


def event_context(db: Any, organization_id: int, kind: str, event: Dict[str, Any]) -> Dict[str, Any]:
    """Run, asset, asset groups and vulnerability class of an event (org-scoped)."""
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    ctx: Dict[str, Any] = {"session_id": str(data.get("session_id") or "") or None,
                           "asset_ids": [], "label_ids": [], "vuln_class": "", "cwe": ""}
    if kind not in FINDING_KINDS or data.get("finding_id") in (None, ""):
        if data.get("asset_id") not in (None, ""):
            try:
                ctx["asset_ids"] = [int(data["asset_id"])]
            except (TypeError, ValueError):
                pass
        return ctx
    try:
        fid = int(data.get("finding_id"))
    except (TypeError, ValueError):
        return ctx
    from app.models.asset import Asset
    from app.models.label import asset_labels
    from app.models.vulnerability import Vulnerability

    vuln = (db.query(Vulnerability).join(Asset, Asset.id == Vulnerability.asset_id)
            .filter(Asset.organization_id == organization_id, Vulnerability.id == fid).first())
    if vuln is None:
        return ctx
    meta = vuln.metadata_ if isinstance(vuln.metadata_, dict) else {}
    if not ctx["session_id"]:
        ctx["session_id"] = str(meta.get("session_id") or "") or None
    ctx["asset_ids"] = [int(vuln.asset_id)]
    ctx["label_ids"] = [int(r[0]) for r in db.query(asset_labels.c.label_id)
                        .filter(asset_labels.c.asset_id == vuln.asset_id).all()]
    cwe = _normal_cwe(getattr(vuln, "cwe_id", ""))
    parts = [cwe, str(getattr(vuln, "oracle_opes_category", "") or ""),
             str(meta.get("category") or ""), str(meta.get("vuln_class") or ""),
             str(meta.get("vuln_type") or ""), str(getattr(vuln, "title", "") or "")]
    tags = getattr(vuln, "tags", None)
    if isinstance(tags, list):
        parts += [str(t) for t in tags[:20]]
    ctx["cwe"] = cwe
    ctx["vuln_class"] = " ".join(p for p in parts if p).lower()
    return ctx


def matches(channel: Any, kind: str, severity: Optional[str],
            context: Optional[Dict[str, Any]] = None) -> bool:
    """Does an event of ``kind`` (and ``severity``) pass this channel's filters?

    ``context`` (from :func:`event_context`) feeds the scope filters; without
    it only kind and severity are checked."""
    if not getattr(channel, "enabled", False):
        return False
    if kind not in (getattr(channel, "event_kinds", None) or []):
        return False
    if kind in SEVERITY_FILTERED_KINDS:
        minimum = SEVERITY_RANK.get(str(getattr(channel, "min_severity", "") or "info").lower(), 0)
        if SEVERITY_RANK.get(str(severity or "info").lower(), 0) < minimum:
            return False
    if context is not None and not filters_match(getattr(channel, "filters", None), kind, context):
        return False
    return True


def _has_filters(channel: Any) -> bool:
    filters = getattr(channel, "filters", None)
    return isinstance(filters, dict) and any(filters.get(k) for k in (
        "session_ids", "asset_ids", "label_ids", "vuln_include", "vuln_exclude"))


def _next_boundary(now: datetime, mode: str) -> datetime:
    if mode == "daily":
        return now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    return now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)


def delivery_slot(db: Any, channel: Any, now: datetime) -> Tuple[str, datetime]:
    """``("pending", now)`` to send now, or ``("held", due)`` to fold the event
    into a digest sent at ``due`` (digest mode, or the channel's rate limit is
    used up for the current window)."""
    from app.models.notification_channel import NotificationDelivery

    mode = str(getattr(channel, "digest_mode", "") or "off")
    if mode in ("hourly", "daily"):
        return "held", _next_boundary(now, mode)
    limit = int(getattr(channel, "rate_limit_count", 0) or 0)
    if limit <= 0:
        return "pending", now
    window = int(getattr(channel, "rate_limit_window_seconds", 0) or 3600)
    held = (db.query(NotificationDelivery.next_attempt_at)
            .filter(NotificationDelivery.channel_id == channel.id,
                    NotificationDelivery.status == "held")
            .order_by(NotificationDelivery.next_attempt_at).first())
    if held and held[0] is not None:
        return "held", held[0]
    recent = (db.query(NotificationDelivery.id)
              .filter(NotificationDelivery.channel_id == channel.id,
                      NotificationDelivery.created_at >= now - timedelta(seconds=window),
                      NotificationDelivery.event_kind != "test",
                      ~NotificationDelivery.status.in_(("held", "digested"))).count())
    if recent >= limit:
        return "held", now + timedelta(seconds=window)
    return "pending", now


def org_switch_on(org_config: Dict[str, Any], kind: str) -> bool:
    key = ORG_SWITCH.get(kind)
    return True if key is None else bool(org_config.get(key, True))


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------


def _link(path: str) -> str:
    from app.core.config import settings

    base = (getattr(settings, "PUBLIC_APP_URL", "") or "").strip().rstrip("/")
    return f"{base}{path}" if base else ""


def make_event(kind: str, *, title: str, text: str, severity: str = "", path: str = "",
               data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    url = _link(path) if path else ""
    return {
        "kind": kind,
        "title": str(title or "")[:300],
        "severity": str(severity or "").lower(),
        "text": (str(text or "") + (f"\n{url}" if url else ""))[:MAX_TEXT],
        "url": url,
        "occurred_at": datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
        "data": data or {},
    }


def sample_event() -> Dict[str, Any]:
    return make_event("finding.created", title="Test notification", severity="high",
                      text="Prowl notifications are connected for this channel.",
                      data={"test": True})


def emit(organization_id: Optional[int], kind: str, event: Dict[str, Any], *,
         background: bool = True) -> Any:
    """Queue deliveries of ``event`` to every matching channel. Never raises."""
    # Event triggers (run_triggers.py) see every event, channels or not.
    try:
        from app.services.agent.run_triggers import on_event

        on_event(organization_id, kind, event)
    except Exception:
        logger.debug("run trigger hook skipped", exc_info=True)
    if not organization_id or kind not in EVENT_KINDS:
        return None
    from app.core.config import settings

    if not getattr(settings, "NOTIFICATION_CHANNELS_ENABLED", True):
        return None
    if background:
        try:
            return _pool.submit(_emit_now, int(organization_id), kind, event)
        except RuntimeError:  # interpreter shutting down
            return None
    return _emit_now(int(organization_id), kind, event)


def _emit_now(organization_id: int, kind: str, event: Dict[str, Any]) -> int:
    from app.models.notification_channel import NotificationChannel, NotificationDelivery
    from app.models.project_settings import MODULE_NOTIFICATIONS, ProjectSettings

    try:
        with _session() as db:
            org_cfg = ProjectSettings.get_config(db, organization_id, MODULE_NOTIFICATIONS)
            if not org_switch_on(org_cfg, kind):
                return 0
            channels = db.query(NotificationChannel).filter(
                NotificationChannel.organization_id == organization_id,
                NotificationChannel.enabled.is_(True),
            ).all()
            count = 0
            now = datetime.utcnow()
            context: Optional[Dict[str, Any]] = None
            if any(_has_filters(c) for c in channels):
                try:
                    context = event_context(db, organization_id, kind, event)
                except Exception:
                    logger.debug("notification event context failed", exc_info=True)
                    context = {}
            immediate = 0
            for channel in channels:
                if not matches(channel, kind, event.get("severity"),
                               context if _has_filters(channel) else None):
                    continue
                status, due = delivery_slot(db, channel, now)
                db.add(NotificationDelivery(
                    organization_id=organization_id, channel_id=channel.id, event_kind=kind,
                    payload=event, status=status, attempts=0, max_attempts=MAX_ATTEMPTS,
                    next_attempt_at=due, created_at=now,
                ))
                db.flush()  # the next channel's rate-limit count sees this row
                count += 1
                immediate += status == "pending"
            if count:
                db.commit()
                if immediate:
                    wake_worker()
            return count
    except Exception:
        logger.exception("Notification emit failed for %s", kind)
        return 0


# ---------------------------------------------------------------------------
# Rendering and senders
# ---------------------------------------------------------------------------


def render_template(template: str, event: Dict[str, Any]) -> Any:
    """Fill ``{{field}}`` placeholders and parse the result as JSON.

    String fields are inserted JSON-escaped (write ``"{{title}}"`` in the
    template); ``{{event}}`` is the whole event as a JSON object.
    """
    def value(match: "re.Match[str]") -> str:
        field = match.group(1)
        if field not in TEMPLATE_FIELDS:
            raise ConfigError(f"unknown template field: {field}")
        if field == "event":
            return json.dumps(event, default=str)
        return json.dumps(str(event.get(field, "") if field != "organization_id"
                              else event.get("organization_id", "")))[1:-1]

    try:
        filled = _PLACEHOLDER.sub(value, template)
        return json.loads(filled)
    except ConfigError:
        raise
    except ValueError as exc:
        raise ConfigError(f"template is not valid JSON once filled: {exc}") from None


def _http_send(method: str, url: str, *, json_body: Any, headers: Optional[Dict[str, str]] = None,
               timeout: float = 10.0, pinner: Any = None) -> httpx.Response:
    """One HTTP request with redirects disabled. Replaced in tests.

    With ``pinner`` (``net_guard.pinner_for``) the connection goes to the
    addresses the SSRF check judged (no second DNS lookup)."""
    if pinner is not None:
        from app.services.pinned_transport import pinned_client

        client = pinned_client(pinner, timeout=timeout, follow_redirects=False)
    else:
        client = httpx.Client(timeout=timeout, follow_redirects=False)
    with client:
        return client.request(method, url, json=json_body, headers=headers or {})


def _post_json(method: str, url: str, body: Any, headers: Optional[Dict[str, str]] = None,
               *, require_https: bool = True) -> None:
    try:
        pinner = pinner_for(url, allow_private=allow_private_targets(), require_https=require_https)
    except UnsafeURL as exc:
        raise DeliveryError(f"URL refused: {exc}", permanent=True) from None
    try:
        response = _http_send(method, url, json_body=body, headers=headers, pinner=pinner)
    except httpx.HTTPError as exc:
        # httpx messages can include the URL, which may carry a token.
        raise DeliveryError(f"transport error: {type(exc).__name__}") from None
    status = response.status_code
    if 200 <= status < 300:
        return
    if 300 <= status < 400:
        raise DeliveryError(f"HTTP {status}: redirects are not followed", permanent=True)
    retryable = status >= 500 or status in (408, 429)
    raise DeliveryError(f"HTTP {status}", permanent=not retryable)


def _post_json_body(method: str, url: str, body: Any, *, require_https: bool = True) -> Any:
    """Like ``_post_json`` but returns the parsed JSON response body.

    DingTalk / Feishu / WeCom hide business errors inside an HTTP 200, so the
    caller must inspect the body; a non-2xx status still raises as usual."""
    try:
        pinner = pinner_for(url, allow_private=allow_private_targets(), require_https=require_https)
    except UnsafeURL as exc:
        raise DeliveryError(f"URL refused: {exc}", permanent=True) from None
    try:
        response = _http_send(method, url, json_body=body, pinner=pinner)
    except httpx.HTTPError as exc:
        raise DeliveryError(f"transport error: {type(exc).__name__}") from None
    status = response.status_code
    if 300 <= status < 400:
        raise DeliveryError(f"HTTP {status}: redirects are not followed", permanent=True)
    if status >= 400:
        retryable = status >= 500 or status in (408, 429)
        raise DeliveryError(f"HTTP {status}", permanent=not retryable)
    try:
        return response.json()
    except ValueError:
        raise DeliveryError("response was not JSON", permanent=True) from None


def _dingtalk_signed_url(hook: str, secret: str, now: Optional[float] = None) -> str:
    """Append DingTalk's ``timestamp`` and ``sign`` query parameters.

    Rule: string = ``<ms-timestamp>\\n<secret>``, HMAC-SHA256 keyed with the
    secret, base64 then URL-encoded. An empty secret returns the hook unchanged
    (bots with signing disabled)."""
    if not secret:
        return hook
    ts = str(int((now if now is not None else time.time()) * 1000))
    mac = hmac.new(secret.encode("utf-8"), f"{ts}\n{secret}".encode("utf-8"), hashlib.sha256)
    sign = urllib.parse.quote_plus(base64.b64encode(mac.digest()).decode("ascii"))
    sep = "&" if "?" in hook else "?"
    return f"{hook}{sep}timestamp={ts}&sign={sign}"


def _feishu_sign(timestamp: str, secret: str) -> str:
    """Feishu's signing is the mirror image of DingTalk's: the key is
    ``<timestamp>\\n<secret>`` and the message is empty."""
    mac = hmac.new(f"{timestamp}\n{secret}".encode("utf-8"), b"", hashlib.sha256)
    return base64.b64encode(mac.digest()).decode("ascii")


def _truncate_bytes(text: str, limit: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text
    return encoded[:limit].decode("utf-8", "ignore")


def _send_dingtalk(config: Dict[str, Any], text: str) -> None:
    url = _dingtalk_signed_url(config.get("webhook", ""), str(config.get("secret") or ""))
    body = {"msgtype": "markdown",
            "markdown": {"title": "Prowl notification",
                         "text": _truncate_bytes(text, DINGTALK_MARKDOWN_LIMIT)}}
    res = _post_json_body("POST", url, body)
    code = (res or {}).get("errcode", 0)
    if code:
        # 310000 keyword mismatch, 301000 bad signature: config errors, no retry.
        raise DeliveryError(f"DingTalk error {code}: {(res or {}).get('errmsg')}"[:200],
                            permanent=True)


def _send_feishu(config: Dict[str, Any], text: str) -> None:
    body: Dict[str, Any] = {"msg_type": "text", "content": {"text": text[:MAX_TEXT]}}
    secret = str(config.get("secret") or "")
    if secret:
        ts = str(int(time.time()))
        body["timestamp"] = ts
        body["sign"] = _feishu_sign(ts, secret)
    res = _post_json_body("POST", config.get("webhook", ""), body)
    code = (res or {}).get("code", (res or {}).get("StatusCode", 0))
    if code:
        raise DeliveryError(f"Feishu error {code}: {(res or {}).get('msg')}"[:200], permanent=True)


def _send_wecom(config: Dict[str, Any], text: str) -> None:
    body = {"msgtype": "markdown",
            "markdown": {"content": _truncate_bytes(text, WECOM_MARKDOWN_LIMIT)}}
    res = _post_json_body("POST", config.get("webhook", ""), body)
    code = (res or {}).get("errcode", 0)
    if code:
        # 45009 is a rolling rate-limit window: retryable. 93000 bad key: not.
        raise DeliveryError(f"WeCom error {code}: {(res or {}).get('errmsg')}"[:200],
                            permanent=code != 45009)


def _send_email(config: Dict[str, Any], event: Dict[str, Any]) -> None:
    from app.core.config import settings

    host = config.get("smtp_host") or getattr(settings, "NOTIFY_SMTP_HOST", "")
    if not host:
        raise DeliveryError("no SMTP host configured", permanent=True)
    port = int(config.get("smtp_port") or getattr(settings, "NOTIFY_SMTP_PORT", 587) or 587)
    username = config.get("smtp_username") or getattr(settings, "NOTIFY_SMTP_USERNAME", "")
    password = config.get("smtp_password") or getattr(settings, "NOTIFY_SMTP_PASSWORD", "")
    sender = config.get("from_address") or getattr(settings, "NOTIFY_SMTP_FROM", "") or username
    if not sender:
        raise DeliveryError("no sender address configured", permanent=True)
    try:
        # SMTP relays are often internal: private ranges are fine, metadata is not.
        literal = f"[{host}]" if ":" in str(host) else host
        pinner = pinner_for(f"http://{literal}:{port}", allow_private=True)
    except UnsafeURL as exc:
        raise DeliveryError(f"SMTP host refused: {exc}", permanent=True) from None
    msg = EmailMessage()
    msg["Subject"] = f"[Prowl] {event.get('title') or event.get('kind')}"[:200]
    msg["From"] = sender
    msg["To"] = ", ".join(config.get("to") or [])
    msg.set_content(str(event.get("text") or ""))
    try:
        from app.services.pinned_transport import pinned_smtp

        # The socket goes to the address checked above; TLS verifies ``host``.
        server = pinned_smtp(pinner, host, port, implicit_tls=port == 465,
                             ssl_context=ssl.create_default_context() if port == 465 else None)
        with server:
            if port != 465 and config.get("starttls", True):
                server.starttls(context=ssl.create_default_context())
            if username and password:
                server.login(username, password)
            server.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        raise DeliveryError("SMTP authentication failed", permanent=True) from None
    except (smtplib.SMTPException, OSError) as exc:
        raise DeliveryError(f"SMTP error: {type(exc).__name__}") from None


def _telegram_token(organization_id: Optional[int], config: Dict[str, Any]) -> str:
    if config.get("bot_token"):
        return str(config["bot_token"])
    try:
        from app.services.chat_bridge import effective_token

        return effective_token(organization_id)
    except Exception:
        from app.core.config import settings

        return (getattr(settings, "TELEGRAM_BOT_TOKEN", "") or "").strip()


def send(channel_type: str, config: Dict[str, Any], event: Dict[str, Any], *,
         organization_id: Optional[int] = None) -> None:
    """Send one event to one channel. Raises ``DeliveryError``."""
    text = str(event.get("text") or event.get("title") or "")
    if channel_type == "slack":
        _post_json("POST", config.get("webhook_url", ""), {"text": text})
    elif channel_type == "teams":
        _post_json("POST", config.get("webhook_url", ""), {
            "@type": "MessageCard", "@context": "https://schema.org/extensions",
            "summary": str(event.get("title") or "Prowl")[:150], "text": text.replace("\n", "  \n"),
        })
    elif channel_type == "discord":
        _post_json("POST", config.get("webhook_url", ""), {"content": text[:1900]})
    elif channel_type == "webhook":
        template = config.get("template") or ""
        try:
            body = render_template(template, event) if template else event
        except ConfigError as exc:
            raise DeliveryError(str(exc), permanent=True) from None
        _post_json(config.get("method") or "POST", config.get("url", ""), body,
                   headers=config.get("headers") or {}, require_https=False)
    elif channel_type == "dingtalk":
        _send_dingtalk(config, text)
    elif channel_type == "feishu":
        _send_feishu(config, text)
    elif channel_type == "wecom":
        _send_wecom(config, text)
    elif channel_type == "email":
        _send_email(config, event)
    elif channel_type == "telegram":
        from app.services.chat_notifier import NotifierError, TelegramNotifier, redact

        token = _telegram_token(organization_id, config)
        if not token:
            raise DeliveryError("no Telegram bot token configured", permanent=True)
        try:
            TelegramNotifier(token).send(str(config.get("chat_id") or ""), text)
        except NotifierError as exc:
            message = redact(str(exc))
            permanent = " 400" in message or " 401" in message or " 403" in message or " 404" in message
            raise DeliveryError(message[:300], permanent=permanent) from None
    else:
        raise DeliveryError(f"unknown channel type {channel_type}", permanent=True)


Sender = Callable[..., None]


def backoff_seconds(attempts: int) -> int:
    return int(min(BACKOFF_BASE_SECONDS * (2 ** max(0, attempts - 1)), BACKOFF_MAX_SECONDS))


def channel_config(channel: Any) -> Dict[str, Any]:
    from app.services.secret_box import decrypt_json

    return decrypt_json(getattr(channel, "config_encrypted", "") or "")


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------


def _claim(db: Any, now: datetime, limit: int) -> List[Any]:
    from app.models.notification_channel import NotificationDelivery

    query = db.query(NotificationDelivery).filter(
        NotificationDelivery.status.in_(("pending", "sending")),
        NotificationDelivery.next_attempt_at <= now,
    ).order_by(NotificationDelivery.id).limit(limit)
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)
    rows = query.all()
    for row in rows:
        row.status = "sending"
        row.next_attempt_at = now + timedelta(seconds=CLAIM_LEASE_SECONDS)
    db.commit()
    return rows


def digest_event(channel: Any, rows: List[Any], now: datetime) -> Dict[str, Any]:
    """One summary event for held deliveries (titles, kinds, severities, links)."""
    mode = str(getattr(channel, "digest_mode", "") or "off")
    reason = {"hourly": "hourly digest", "daily": "daily digest"}.get(mode, "rate limit digest")
    kinds: Dict[str, int] = {}
    worst = ""
    items = []
    for row in rows:
        payload = row.payload or {}
        kinds[row.event_kind] = kinds.get(row.event_kind, 0) + 1
        sev = str(payload.get("severity") or "")
        if sev in SEVERITY_RANK and SEVERITY_RANK[sev] > SEVERITY_RANK.get(worst, -1):
            worst = sev
        if len(items) < DIGEST_ITEM_LIMIT:
            items.append({"kind": row.event_kind, "title": str(payload.get("title") or "")[:200],
                          "severity": sev, "url": payload.get("url") or "",
                          "occurred_at": payload.get("occurred_at")})
    lines = [f"Prowl {reason}: {len(rows)} notification(s) "
             + "(" + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items())) + ")"]
    for item in items:
        sev = f"[{item['severity']}] " if item["severity"] else ""
        lines.append(f"- {sev}{item['title'] or item['kind']}")
    if len(rows) > len(items):
        lines.append(f"... and {len(rows) - len(items)} more")
    event = make_event("digest", title=f"Prowl {reason}: {len(rows)} notification(s)",
                       severity=worst, text="\n".join(lines),
                       data={"count": len(rows), "kinds": kinds, "items": items, "mode": mode})
    return event


def flush_digests(db: Any, now: datetime) -> int:
    """Fold held deliveries whose digest is due into one delivery per channel."""
    from app.models.notification_channel import NotificationChannel, NotificationDelivery

    query = (db.query(NotificationDelivery)
             .filter(NotificationDelivery.status == "held",
                     NotificationDelivery.next_attempt_at <= now)
             .order_by(NotificationDelivery.id).limit(2000))
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)
    rows = query.all()
    if not rows:
        return 0
    by_channel: Dict[int, List[Any]] = {}
    for row in rows:
        by_channel.setdefault(row.channel_id, []).append(row)
    made = 0
    for channel_id, held in by_channel.items():
        channel = db.get(NotificationChannel, channel_id)
        if channel is None or not channel.enabled:
            for row in held:
                row.status, row.last_error, row.next_attempt_at = (
                    "failed", "channel was disabled or deleted", None)
            continue
        digest = NotificationDelivery(
            organization_id=channel.organization_id, channel_id=channel.id, event_kind="digest",
            payload=digest_event(channel, held, now), status="pending", attempts=0,
            max_attempts=MAX_ATTEMPTS, next_attempt_at=now, created_at=now)
        db.add(digest)
        db.flush()
        for row in held:
            row.status, row.digest_id, row.next_attempt_at = "digested", digest.id, None
        made += 1
    db.commit()
    return made


def process_due(*, now: Optional[datetime] = None, limit: int = 20,
                sender: Optional[Sender] = None, session_factory: Optional[Callable] = None) -> int:
    """Send due deliveries once. Returns how many were attempted."""
    from app.models.notification_channel import NotificationChannel

    now = now or datetime.utcnow()
    sender = sender or send
    factory = session_factory or _session
    with factory() as db:
        try:
            flush_digests(db, now)
        except Exception:
            db.rollback()
            logger.warning("notification digest flush failed", exc_info=True)
        rows = _claim(db, now, limit)
        for row in rows:
            channel = db.get(NotificationChannel, row.channel_id)
            row.attempts = int(row.attempts or 0) + 1
            if channel is None or not channel.enabled:
                row.status = "failed"
                row.last_error = "channel was disabled or deleted"
                db.commit()
                continue
            try:
                sender(channel.type, channel_config(channel), dict(row.payload or {}),
                       organization_id=channel.organization_id)
            except Exception as exc:
                permanent = bool(getattr(exc, "permanent", False))
                error = str(exc)[:500] if isinstance(exc, DeliveryError) else (
                    f"{type(exc).__name__}")
                row.last_error = error
                if permanent or row.attempts >= int(row.max_attempts or MAX_ATTEMPTS):
                    row.status = "failed"
                    row.next_attempt_at = None
                else:
                    row.status = "pending"
                    row.next_attempt_at = now + timedelta(seconds=backoff_seconds(row.attempts))
                channel.last_status = "failed"
                channel.last_error = error[:500]
                logger.warning("Notification delivery %s to channel %s failed (attempt %s): %s",
                               row.id, channel.id, row.attempts, error)
            else:
                row.status = "sent"
                row.sent_at = datetime.utcnow()
                row.last_error = ""
                row.next_attempt_at = None
                channel.last_status = "sent"
                channel.last_error = ""
            db.commit()
        return len(rows)


def send_test(db: Any, channel: Any, *, sender: Optional[Sender] = None) -> Dict[str, Any]:
    """Send a test message now and record it in the delivery log."""
    from app.models.notification_channel import NotificationDelivery

    event = sample_event()
    event["kind"] = "test"
    row = NotificationDelivery(organization_id=channel.organization_id, channel_id=channel.id,
                               event_kind="test", payload=event, status="sending", attempts=1,
                               max_attempts=1, next_attempt_at=None)
    db.add(row)
    try:
        (sender or send)(channel.type, channel_config(channel), event,
                         organization_id=channel.organization_id)
    except Exception as exc:
        error = str(exc)[:500] if isinstance(exc, DeliveryError) else type(exc).__name__
        row.status, row.last_error = "failed", error
        channel.last_status, channel.last_error = "failed", error
        db.commit()
        return {"ok": False, "error": error, "delivery_id": row.id}
    row.status, row.sent_at = "sent", datetime.utcnow()
    channel.last_status, channel.last_error = "sent", ""
    db.commit()
    return {"ok": True, "error": "", "delivery_id": row.id}


def wake_worker() -> None:
    with _wake_lock:
        target = _wake
    if target is None:
        return
    loop, event = target
    try:
        loop.call_soon_threadsafe(event.set)
    except RuntimeError:
        pass


async def delivery_loop(interval: float = 5.0) -> None:
    """Run in the API process: send due deliveries, retrying with backoff."""
    global _wake
    event = asyncio.Event()
    with _wake_lock:
        _wake = (asyncio.get_running_loop(), event)
    while True:
        try:
            while await asyncio.to_thread(process_due) > 0:
                pass
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.debug("notification delivery pass failed", exc_info=True)
        try:
            await asyncio.wait_for(event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass
        event.clear()


# ---------------------------------------------------------------------------
# Event helpers used by the emission points
# ---------------------------------------------------------------------------


def emit_finding(organization_id: Optional[int], *, finding_id: Any, title: str, severity: str,
                 asset: str, verified: bool, text: str) -> Any:
    return emit(organization_id, "finding.created", make_event(
        "finding.created", title=title, severity=severity, text=text, path="/findings",
        data={"finding_id": finding_id, "asset": (asset or "")[:200], "verified": bool(verified)}))


def emit_run_end(organization_id: Optional[int], *, session_id: str, status: str, text: str,
                 objective: str) -> Any:
    kind = "run.failed" if status in ("error", "timeout") else "run.finished"
    return emit(organization_id, kind, make_event(
        kind, title=f"Run {status}: {(objective or '')[:120]}", text=text, path="/agent",
        data={"session_id": session_id, "status": status}))


def emit_approval_pending(organization_id: Optional[int], *, session_id: Optional[str],
                          tool_name: str, risk: Optional[Dict[str, Any]], expires_at: float) -> Any:
    score = (risk or {}).get("score") if isinstance(risk, dict) else None
    text = (f"Approval needed: the agent wants to run {tool_name}"
            + (f" (risk {score}/100)" if score is not None else "")
            + ". Decide in Prowl before it expires.")
    return emit(organization_id, "approval.pending", make_event(
        "approval.pending", title=f"Approval needed: {tool_name}", text=text, path="/agent",
        data={"session_id": session_id or "", "tool_name": tool_name, "risk": score,
              "expires_at": datetime.utcfromtimestamp(expires_at).isoformat() + "Z"}))


def emit_retest_verdict(organization_id: Optional[int], *, finding_id: Any, title: str,
                        severity: str, verdict: str, status: str) -> Any:
    text = (f"Retest of finding #{finding_id} ({(title or '')[:200]}): {verdict}. "
            f"Status is now {status}.")
    return emit(organization_id, "retest.verdict", make_event(
        "retest.verdict", title=f"Retest {verdict}: {(title or '')[:120]}", severity=severity,
        text=text, path="/findings",
        data={"finding_id": finding_id, "verdict": verdict, "status": status}))


def emit_finding_status_changed(organization_id: Optional[int], *, finding_id: Any, title: str,
                                severity: str, old_status: str, new_status: str,
                                changed_by: str = "") -> Any:
    """A person (or a bulk update) moved a finding to another status."""
    old_status = str(getattr(old_status, "value", old_status) or "")
    new_status = str(getattr(new_status, "value", new_status) or "")
    if not new_status or old_status == new_status:
        return None
    text = (f"Finding #{finding_id} ({(title or '')[:200]}) moved from {old_status or 'unknown'} "
            f"to {new_status}" + (f" by {changed_by[:120]}" if changed_by else "") + ".")
    return emit(organization_id, "finding.status_changed", make_event(
        "finding.status_changed", title=f"Finding {new_status}: {(title or '')[:120]}",
        severity=str(getattr(severity, "value", severity) or ""), text=text, path="/findings",
        data={"finding_id": finding_id, "old_status": old_status, "new_status": new_status}))


def emit_asset_added(organization_id: Optional[int], *, asset_id: Any, value: str,
                     asset_type: str = "") -> Any:
    """Asset creation event. Only event triggers consume it (no channel kind)."""
    return emit(organization_id, "asset.added", make_event(
        "asset.added", title=f"Asset added: {(value or '')[:200]}", text="", path="/assets",
        data={"asset_id": asset_id, "asset": (value or "")[:500], "asset_type": asset_type}))
