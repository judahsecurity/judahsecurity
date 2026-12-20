"""Backend log view for platform superusers (ring buffer, optional DB, SSE tail).

Superuser-only by design: log records carry no tenant, so an org admin could
otherwise read other tenants' hosts, user names and errors.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.deps import get_current_superuser, oauth2_scheme_optional
from app.db.database import get_db
from app.models.user import User
from app.services import log_view

router = APIRouter(prefix="/admin/logs", tags=["Admin"])

STREAM_POLL_SECONDS = 1.0
STREAM_KEEPALIVE_SECONDS = 15.0
STREAM_MAX_SECONDS = 1800.0
# x2 (audit G11): the stream re-checks that its user is still an active
# superuser (and, with a bearer token, that the session is still valid) this
# often, and ends when that no longer holds.
STREAM_RECHECK_SECONDS = 30.0
# Pages sent back to back while catching up, before the stream yields to the
# poll interval again.
STREAM_CATCHUP_PAGES = 20
Level = Query(None, pattern="^(?i:debug|info|warning|error|critical)$")


def _handler():
    handler = log_view.handler()
    if handler is None:
        raise HTTPException(status_code=404, detail="The backend log view is disabled (LOG_VIEW_ENABLED).")
    return handler


@router.get("")
def list_logs(
    level: Optional[str] = Level,
    logger: str = Query("", max_length=200),
    q: str = Query("", max_length=200),
    since_seq: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=1000),
    source: str = Query("memory", pattern="^(memory|db)$"),
    before_id: Optional[int] = Query(None, ge=1),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_superuser),
):
    from app.core.config import settings

    if source == "db":
        if not settings.LOG_VIEW_PERSIST:
            raise HTTPException(status_code=404, detail="Log persistence is off (LOG_VIEW_PERSIST).")
        return log_view.query_db(db, min_level=level, logger=logger, q=q, before_id=before_id,
                                 limit=limit)
    return _handler().query(min_level=level, logger=logger, q=q, since_seq=since_seq, limit=limit)


@router.get("/meta")
def logs_meta(_user: User = Depends(get_current_superuser)):
    from app.core.config import settings

    handler = log_view.handler()
    return {
        "enabled": handler is not None,
        "persist": bool(settings.LOG_VIEW_PERSIST),
        "retention_days": settings.LOG_VIEW_RETENTION_DAYS,
        "buffer_size": handler.records.maxlen if handler else 0,
        "min_level": settings.LOG_VIEW_MIN_LEVEL,
        "loggers": handler.loggers() if handler else [],
        "dropped": handler.dropped if handler else 0,
    }


def _recheck_superuser(user_id, token: Optional[str]) -> bool:
    """True while the streaming user still holds superuser access (blocking DB read)."""
    from app.api.deps import user_for_token
    from app.db.database import SessionLocal

    db = SessionLocal()
    try:
        if token:
            user = user_for_token(db, token)
        else:
            user = db.get(User, user_id) if user_id is not None else None
            if user is None or not user.is_active:
                return False
        return bool(user.is_superuser) and (user_id is None or user.id == user_id)
    except HTTPException:
        return False
    except Exception:
        # Fail closed: a stream that cannot prove access ends.
        return False
    finally:
        db.close()


def stream_access_check(
    user: User = Depends(get_current_superuser),
    token: Optional[str] = Depends(oauth2_scheme_optional),
):
    """Callable the stream runs periodically; True while access still holds."""
    user_id = getattr(user, "id", None)

    def check() -> bool:
        return _recheck_superuser(user_id, token)

    return check


@router.get("/stream")
async def stream_logs(
    request: Request,
    level: Optional[str] = Level,
    logger: str = Query("", max_length=200),
    q: str = Query("", max_length=200),
    since_seq: Optional[int] = Query(None, ge=0),
    _user: User = Depends(get_current_superuser),
    still_allowed=Depends(stream_access_check),
):
    """Server-sent events: ``event: logs`` with new records as they arrive.

    Each batch carries ``id: <last seq>`` so a client that reconnects with
    ``Last-Event-ID`` resumes after the last record it saw. A cursor ahead of
    the buffer means the backend restarted (sequence numbers start again), so
    the stream replays the new buffer and says ``reset`` in its ready event.

    A burst larger than one page is sent page by page from the retained ring
    (oldest first), so no line is skipped while it is still buffered; lines
    the ring evicted before they were sent are reported as ``missed``. Access
    is re-checked every ``STREAM_RECHECK_SECONDS``; the stream sends
    ``event: end`` and closes once the user is no longer an active superuser.
    """
    handler = _handler()
    last_event = request.headers.get("last-event-id", "").strip()
    if since_seq is None:
        since_seq = int(last_event) if last_event.isdigit() else handler.seq
    reset = int(since_seq) > handler.seq
    if reset:
        since_seq = 0

    async def events():
        position = int(since_seq)
        started = beat = checked = time.monotonic()
        ready = {"seq": position, "reset": reset}
        yield f"retry: 3000\nevent: ready\ndata: {json.dumps(ready)}\n\n"
        while time.monotonic() - started < STREAM_MAX_SECONDS:
            if await request.is_disconnected():
                break
            if time.monotonic() - checked >= STREAM_RECHECK_SECONDS:
                checked = time.monotonic()
                if not await asyncio.to_thread(still_allowed):
                    yield f"event: end\ndata: {json.dumps({'reason': 'unauthorized'})}\n\n"
                    return
            sent = False
            for _ in range(STREAM_CATCHUP_PAGES):
                page = handler.query(min_level=level, logger=logger, q=q,
                                     since_seq=position, limit=500, oldest_first=True)
                data = {"items": page["items"]}
                if page.get("missed"):
                    data["missed"] = page["missed"]
                position = max(position, int(page.get("next_seq") or 0))
                if page["items"] or page.get("missed"):
                    beat = time.monotonic()
                    sent = True
                    yield f"id: {position}\nevent: logs\ndata: {json.dumps(data)}\n\n"
                if not page.get("more"):
                    break
            if sent:
                continue
            if time.monotonic() - beat >= STREAM_KEEPALIVE_SECONDS:
                beat = time.monotonic()
                yield ": keepalive\n\n"
            await asyncio.sleep(STREAM_POLL_SECONDS)

    return StreamingResponse(events(), media_type="text/event-stream", headers={
        "Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
