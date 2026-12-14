"""Notification channels, delivery log and the inbound chat bridge settings.

* ``GET  /notifications/meta``: channel types, event kinds, secret fields.
* ``GET/POST /notifications/channels``, ``PUT/DELETE /notifications/channels/{id}``
* ``POST /notifications/channels/{id}/test``: send a test message now.
* ``GET  /notifications/deliveries``: delivery log (status, attempts, error).
* ``POST /notifications/deliveries/{id}/retry``: queue a failed delivery again.
* ``GET/PUT /notifications/chat-bridge``, ``POST /notifications/chat-bridge/test``

Reads need the analyst role; changes need an org admin. Channel configs are
stored encrypted and returned masked; a masked value sent back unchanged keeps
the stored secret.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_admin, require_analyst
from app.models.chat_bridge import ChatBridgeConfig
from app.models.notification_channel import NotificationChannel, NotificationDelivery
from app.models.user import User
from app.services import notification_service as ns
from app.services.secret_box import (decrypt_text, encrypt_json, encrypt_text, is_masked,
                                     mask_config, mask_secret, merge_secrets)

router = APIRouter(prefix="/notifications", tags=["notifications"])


class ChannelPayload(BaseModel):
    type: str
    name: str = Field(min_length=1, max_length=120)
    config: Dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    min_severity: str = "high"
    event_kinds: List[str] = Field(default_factory=lambda: ["finding.created"])
    # d3: scope filters, rate limit (0 = off) and digest mode.
    filters: Optional[Dict[str, Any]] = None
    rate_limit_count: int = 0
    rate_limit_window_seconds: int = 3600
    digest_mode: str = "off"


class ChatBridgePayload(BaseModel):
    enabled: Optional[bool] = None
    bot_token: Optional[str] = None  # masked value keeps; "" clears (falls back to platform token)
    allowed_chat_ids: Optional[List[str]] = None
    allowed_user_ids: Optional[List[str]] = None
    share_text: Optional[bool] = None


def _org(user: User, organization_id: Optional[int]) -> int:
    if organization_id is not None and getattr(user, "is_superuser", False):
        return int(organization_id)
    if not user.organization_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    return int(user.organization_id)


def _actor(user: User) -> str:
    return getattr(user, "email", "") or getattr(user, "username", "") or ""


def _audit(action: str, user: User, org: int, target: str, detail: Optional[dict] = None) -> None:
    from app.services.platform_audit import record

    record(action, user=user, organization_id=org, target=target, detail=detail or {})


def _channel_out(row: NotificationChannel) -> Dict[str, Any]:
    return {
        "id": row.id, "type": row.type, "name": row.name, "enabled": bool(row.enabled),
        "min_severity": row.min_severity, "event_kinds": list(row.event_kinds or []),
        "config": mask_config(ns.channel_config(row), ns.SECRET_FIELDS.get(row.type, ())),
        "last_status": row.last_status or "", "last_error": row.last_error or "",
        "filters": _filters_out(row.filters),
        "rate_limit_count": int(row.rate_limit_count or 0),
        "rate_limit_window_seconds": int(row.rate_limit_window_seconds or 3600),
        "digest_mode": row.digest_mode or "off",
        "held_count": _held_count(row),
        "created_by": row.created_by or "",
        "created_at": row.created_at.isoformat() + "Z" if row.created_at else None,
        "updated_at": row.updated_at.isoformat() + "Z" if row.updated_at else None,
    }


def _filters_out(raw: Any) -> Dict[str, Any]:
    try:
        return ns.validate_channel_filters(raw if isinstance(raw, dict) else {})
    except ns.ConfigError:
        return ns.validate_channel_filters({})


def _held_count(row: NotificationChannel) -> int:
    from sqlalchemy.orm import object_session

    db = object_session(row)
    if db is None:
        return 0
    return db.query(NotificationDelivery.id).filter(
        NotificationDelivery.channel_id == row.id, NotificationDelivery.status == "held").count()


def _delivery_out(row: NotificationDelivery, names: Dict[int, str]) -> Dict[str, Any]:
    payload = row.payload or {}
    return {
        "id": row.id, "channel_id": row.channel_id, "channel_name": names.get(row.channel_id, ""),
        "event_kind": row.event_kind, "title": str(payload.get("title") or "")[:300],
        "severity": payload.get("severity") or "", "status": row.status,
        "attempts": row.attempts, "max_attempts": row.max_attempts,
        "last_error": row.last_error or "",
        "next_attempt_at": row.next_attempt_at.isoformat() + "Z" if row.next_attempt_at else None,
        "created_at": row.created_at.isoformat() + "Z" if row.created_at else None,
        "sent_at": row.sent_at.isoformat() + "Z" if row.sent_at else None,
        "digest_id": row.digest_id,
    }


def _get_channel(db: Session, org: int, channel_id: int) -> NotificationChannel:
    row = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id,
                                               NotificationChannel.organization_id == org).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Channel not found")
    return row


def _apply(row: NotificationChannel, body: ChannelPayload, old_config: Dict[str, Any]) -> None:
    secret_keys = ns.SECRET_FIELDS.get(body.type, ())
    raw = merge_secrets(body.config, old_config if row.type == body.type else {}, secret_keys)
    try:
        config = ns.validate_config(body.type, raw)
        severity, kinds = ns.validate_filters(body.min_severity, body.event_kinds)
        filters = ns.validate_channel_filters(body.filters if body.filters is not None
                                              else (row.filters or {}))
        rate_count, rate_window, digest_mode = ns.validate_delivery_policy(
            body.rate_limit_count, body.rate_limit_window_seconds, body.digest_mode)
    except ns.ConfigError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    row.type = body.type
    row.name = body.name.strip()[:120]
    row.enabled = body.enabled
    row.min_severity = severity
    row.event_kinds = kinds
    row.config_encrypted = encrypt_json(config)
    row.filters = filters
    row.rate_limit_count = rate_count
    row.rate_limit_window_seconds = rate_window
    row.digest_mode = digest_mode


@router.get("/meta")
def notifications_meta(current_user: User = Depends(require_analyst)):
    return {
        "channel_types": list(ns.CHANNEL_TYPES),
        "event_kinds": list(ns.EVENT_KINDS),
        "severities": list(reversed(ns.SEVERITIES)),
        "severity_filtered_kinds": sorted(ns.SEVERITY_FILTERED_KINDS),
        "secret_fields": {k: list(v) for k, v in ns.SECRET_FIELDS.items()},
        "webhook_methods": list(ns.WEBHOOK_METHODS),
        "template_fields": list(ns.TEMPLATE_FIELDS),
        "digest_modes": list(ns.DIGEST_MODES),
        "filter_kinds": sorted(ns.FINDING_KINDS),
    }


@router.get("/channels")
def list_channels(organization_id: Optional[int] = None, db: Session = Depends(get_db),
                  current_user: User = Depends(require_analyst)):
    org = _org(current_user, organization_id)
    rows = db.query(NotificationChannel).filter(NotificationChannel.organization_id == org) \
        .order_by(NotificationChannel.id).all()
    return [_channel_out(row) for row in rows]


@router.post("/channels", status_code=201)
def create_channel(body: ChannelPayload, organization_id: Optional[int] = None,
                   db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    if db.query(NotificationChannel).filter(NotificationChannel.organization_id == org).count() >= 50:
        raise HTTPException(status_code=409, detail="An organization can have at most 50 channels")
    row = NotificationChannel(organization_id=org, created_by=_actor(current_user))
    _apply(row, body, {})
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit("notifications.channel.create", current_user, org, f"channel:{row.id}",
           {"type": row.type, "name": row.name, "event_kinds": row.event_kinds})
    return _channel_out(row)


@router.put("/channels/{channel_id}")
def update_channel(channel_id: int, body: ChannelPayload, organization_id: Optional[int] = None,
                   db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _get_channel(db, org, channel_id)
    _apply(row, body, ns.channel_config(row))
    db.commit()
    db.refresh(row)
    _audit("notifications.channel.update", current_user, org, f"channel:{row.id}",
           {"type": row.type, "enabled": row.enabled, "event_kinds": row.event_kinds,
            "min_severity": row.min_severity, "filters": row.filters,
            "rate_limit_count": row.rate_limit_count, "digest_mode": row.digest_mode})
    return _channel_out(row)


@router.delete("/channels/{channel_id}", status_code=204)
def delete_channel(channel_id: int, organization_id: Optional[int] = None,
                   db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _get_channel(db, org, channel_id)
    db.query(NotificationDelivery).filter(NotificationDelivery.channel_id == row.id).delete()
    db.delete(row)
    db.commit()
    _audit("notifications.channel.delete", current_user, org, f"channel:{channel_id}")


@router.post("/channels/{channel_id}/test")
def test_channel(channel_id: int, organization_id: Optional[int] = None,
                 db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _get_channel(db, org, channel_id)
    result = ns.send_test(db, row)
    _audit("notifications.channel.test", current_user, org, f"channel:{row.id}",
           {"ok": result["ok"], "error": result["error"]})
    return result


@router.get("/deliveries")
def list_deliveries(organization_id: Optional[int] = None, channel_id: Optional[int] = None,
                    status: Optional[str] = None, limit: int = Query(100, ge=1, le=500),
                    db: Session = Depends(get_db), current_user: User = Depends(require_analyst)):
    org = _org(current_user, organization_id)
    query = db.query(NotificationDelivery).filter(NotificationDelivery.organization_id == org)
    if channel_id is not None:
        query = query.filter(NotificationDelivery.channel_id == channel_id)
    if status:
        query = query.filter(NotificationDelivery.status == status)
    rows = query.order_by(NotificationDelivery.id.desc()).limit(limit).all()
    names = {c.id: c.name for c in db.query(NotificationChannel).filter(
        NotificationChannel.organization_id == org).all()}
    return [_delivery_out(row, names) for row in rows]


@router.post("/deliveries/{delivery_id}/retry")
def retry_delivery(delivery_id: int, organization_id: Optional[int] = None,
                   db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = db.query(NotificationDelivery).filter(NotificationDelivery.id == delivery_id,
                                                NotificationDelivery.organization_id == org).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Delivery not found")
    if row.status != "failed" or row.event_kind == "test":
        raise HTTPException(status_code=409, detail="Only failed event deliveries can be retried")
    row.status = "pending"
    row.max_attempts = int(row.attempts or 0) + ns.MAX_ATTEMPTS
    row.next_attempt_at = datetime.utcnow()
    db.commit()
    ns.wake_worker()
    _audit("notifications.delivery.retry", current_user, org, f"delivery:{row.id}")
    return _delivery_out(row, {})


# ---------------------------------------------------------------------------
# Chat bridge (inbound Telegram bot)
# ---------------------------------------------------------------------------


def _bridge_row(db: Session, org: int) -> Optional[ChatBridgeConfig]:
    return db.query(ChatBridgeConfig).filter(ChatBridgeConfig.organization_id == org,
                                             ChatBridgeConfig.kind == "telegram").first()


def _bridge_out(row: Optional[ChatBridgeConfig]) -> Dict[str, Any]:
    from app.core.config import settings
    from app.services.chat_bridge import global_token

    token = decrypt_text(row.token_encrypted) if row is not None else ""
    return {
        "kind": "telegram",
        "worker_enabled": bool(getattr(settings, "CHAT_BRIDGE_ENABLED", False)),
        "platform_token_configured": bool(global_token()),
        "enabled": bool(row.enabled) if row else False,
        "bot_token": mask_secret(token),
        "uses_platform_token": not token,
        "allowed_chat_ids": list(row.allowed_chat_ids or []) if row else [],
        "allowed_user_ids": list(row.allowed_user_ids or []) if row else [],
        "share_text": bool(row.share_text) if row else False,
        "config_version": int(row.config_version or 1) if row else 0,
        "status": {"state": (row.status if row and row.enabled else "off"),
                   "last_error": row.last_error if row else "",
                   "bot_username": row.bot_username if row else ""},
    }


def _clean_ids(values: List[str], what: str) -> List[str]:
    out: List[str] = []
    for value in values:
        value = str(value).strip()
        if not value:
            continue
        if not re.fullmatch(r"-?\d{1,20}", value):
            raise HTTPException(status_code=422, detail=f"{what} must be numeric Telegram IDs")
        if value not in out:
            out.append(value)
    if len(out) > 100:
        raise HTTPException(status_code=422, detail=f"at most 100 {what}")
    return out


def _bot_id(token: str) -> str:
    """Telegram bot id (the part before ':'), which survives token rotation."""
    return (token or "").split(":", 1)[0].strip()


def _chat_owned_elsewhere(db: Session, org: int, row: ChatBridgeConfig) -> Optional[str]:
    """A chat id this row allowlists that another org allowlists on the same bot."""
    from app.services.chat_bridge import _row_token

    mine = set(row.allowed_chat_ids or [])
    bot = _bot_id(_row_token(row))
    if not mine or not bot:
        return None
    others = db.query(ChatBridgeConfig).filter(ChatBridgeConfig.organization_id != org,
                                               ChatBridgeConfig.kind == "telegram").all()
    for other in others:
        if _bot_id(_row_token(other)) != bot:
            continue
        shared = sorted(mine & set(other.allowed_chat_ids or []))
        if shared:
            return shared[0]
    return None


@router.get("/chat-bridge")
def get_chat_bridge(organization_id: Optional[int] = None, db: Session = Depends(get_db),
                    current_user: User = Depends(require_admin)):
    return _bridge_out(_bridge_row(db, _org(current_user, organization_id)))


@router.put("/chat-bridge")
def put_chat_bridge(body: ChatBridgePayload, organization_id: Optional[int] = None,
                    db: Session = Depends(get_db), current_user: User = Depends(require_admin)):
    org = _org(current_user, organization_id)
    row = _bridge_row(db, org)
    if row is None:
        row = ChatBridgeConfig(organization_id=org, kind="telegram", allowed_chat_ids=[],
                               allowed_user_ids=[])
        db.add(row)
    changed: Dict[str, Any] = {}
    if body.bot_token is not None and not is_masked(body.bot_token):
        token = body.bot_token.strip()
        if token and not re.fullmatch(r"\d{3,20}:[A-Za-z0-9_-]{20,100}", token):
            raise HTTPException(status_code=422, detail="bot_token does not look like a Telegram bot token")
        row.token_encrypted = encrypt_text(token)
        row.update_offset = 0  # update ids are per bot
        changed["bot_token"] = "changed" if token else "cleared"
    if body.allowed_chat_ids is not None:
        row.allowed_chat_ids = _clean_ids(body.allowed_chat_ids, "chat IDs")
        changed["allowed_chat_ids"] = row.allowed_chat_ids
    if body.allowed_user_ids is not None:
        row.allowed_user_ids = _clean_ids(body.allowed_user_ids, "user IDs")
        changed["allowed_user_ids"] = row.allowed_user_ids
    if body.share_text is not None:
        row.share_text = body.share_text
        changed["share_text"] = body.share_text
    if body.enabled is not None:
        row.enabled = body.enabled
        changed["enabled"] = body.enabled
        if not body.enabled:
            row.status = "off"
    clash = _chat_owned_elsewhere(db, org, row)
    if clash:
        db.rollback()
        _audit("chatbridge.update", current_user, org, "telegram",
               {"refused": "chat already allowlisted by another organization on this bot"})
        raise HTTPException(status_code=409, detail=(
            f"Chat {clash} is already allowlisted by another organization on the same bot. "
            "A chat can belong to one organization per bot: use a separate bot token, or ask "
            "a platform admin to remove it there first."))
    if changed:
        # Approval buttons bind the version they were sent under; a press
        # after any access change is refused (d3).
        row.config_version = int(row.config_version or 1) + 1
        changed["config_version"] = row.config_version
    db.commit()
    db.refresh(row)
    _audit("chatbridge.update", current_user, org, "telegram", changed)
    return _bridge_out(row)


@router.post("/chat-bridge/test")
def test_chat_bridge(organization_id: Optional[int] = None, db: Session = Depends(get_db),
                     current_user: User = Depends(require_admin)):
    from app.services.chat_bridge import BridgeApiError, TelegramBotApi, global_token

    org = _org(current_user, organization_id)
    row = _bridge_row(db, org)
    token = (decrypt_text(row.token_encrypted) if row is not None else "") or global_token()
    if not token:
        raise HTTPException(status_code=409, detail="No bot token: set one here or TELEGRAM_BOT_TOKEN on the server")
    try:
        me = TelegramBotApi(token).get_me()
    except BridgeApiError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "bot_username": me.get("username") or "", "bot_id": me.get("id")}

