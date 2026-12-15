"""Chat bridge transports: Telegram webhook and Slack slash command.

Each route only proves the request came from the chat app, normalizes it and
hands it to ``services.chat_bridge.handle``. Both are off (404) until the
deployment sets the matching secret.

* Telegram: register the webhook with ``secret_token`` set to
  TELEGRAM_WEBHOOK_SECRET; Telegram sends it back in
  ``X-Telegram-Bot-Api-Secret-Token``. The reply rides in the webhook
  response (``sendMessage``), so no outbound call is needed.
* Slack: a slash command (``/judah <command>``) whose requests are signed
  with the app's signing secret (``X-Slack-Signature``, v0 HMAC-SHA256 over
  ``v0:<timestamp>:<body>``); requests older than five minutes are refused.
  The reply is ephemeral (only the sender sees it).
"""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any, Dict
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.database import get_db
from app.services.chat_bridge import Update, handle

router = APIRouter(prefix="/chat-bridge", tags=["chat-bridge"])

MAX_BODY = 64 * 1024
SLACK_MAX_SKEW = 300


def _secret(name: str) -> str:
    return str(getattr(settings, name, "") or "").strip()


@router.post("/telegram")
async def telegram_webhook(request: Request, db: Session = Depends(get_db)) -> Dict[str, Any]:
    secret = _secret("TELEGRAM_WEBHOOK_SECRET")
    if not secret:
        raise HTTPException(status_code=404, detail="Not found")
    given = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not hmac.compare_digest(given.encode(), secret.encode()):
        raise HTTPException(status_code=403, detail="Forbidden")
    body = await request.body()
    if len(body) > MAX_BODY:
        return {}
    try:
        data = await request.json()
    except Exception:
        return {}
    msg = data.get("message") if isinstance(data, dict) else None
    if not isinstance(msg, dict) or not isinstance(msg.get("text"), str):
        return {}  # edits, joins, stickers: ignored
    chat, sender = msg.get("chat") or {}, msg.get("from") or {}
    if sender.get("is_bot") or chat.get("id") is None or sender.get("id") is None:
        return {}
    update = Update(transport="telegram", chat_id=str(chat["id"]), user_id=str(sender["id"]),
                    text=msg["text"][:2000], sent_at=float(msg.get("date") or 0) or None)
    reply = handle(db, update)
    if not reply:
        return {}
    return {"method": "sendMessage", "chat_id": chat["id"], "text": reply[:3500],
            "reply_to_message_id": msg.get("message_id"), "disable_web_page_preview": True}


def slack_signature_ok(secret: str, timestamp: str, body: bytes, signature: str,
                       now: float | None = None) -> bool:
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs((now if now is not None else time.time()) - ts) > SLACK_MAX_SKEW:
        return False
    base = b"v0:" + str(ts).encode() + b":" + body
    want = "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want.encode(), (signature or "").encode())


@router.post("/slack/command")
async def slack_command(request: Request, db: Session = Depends(get_db)) -> Dict[str, Any]:
    secret = _secret("SLACK_SIGNING_SECRET")
    if not secret:
        raise HTTPException(status_code=404, detail="Not found")
    body = await request.body()
    if len(body) > MAX_BODY or not slack_signature_ok(
            secret, request.headers.get("X-Slack-Request-Timestamp", ""), body,
            request.headers.get("X-Slack-Signature", "")):
        raise HTTPException(status_code=403, detail="Forbidden")
    form = {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace")).items() if v}
    if not form.get("channel_id") or not form.get("user_id"):
        return {"response_type": "ephemeral", "text": "Missing channel or user."}
    update = Update(transport="slack", chat_id=form["channel_id"], user_id=form["user_id"],
                    text=(form.get("text") or "help")[:2000])
    reply = handle(db, update) or "Nothing to do."
    return {"response_type": "ephemeral", "text": reply[:3500]}
