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

from app.api.deps import get_current_superuser
from app.db.database import get_db
from app.models.user import User
from app.services import log_view

router = APIRouter(prefix="/admin/logs", tags=["Admin"])

STREAM_POLL_SECONDS = 1.0
STREAM_KEEPALIVE_SECONDS = 15.0
STREAM_MAX_SECONDS = 1800.0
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


@router.get("/stream")
async def stream_logs(
    request: Request,
    level: Optional[str] = Level,
    logger: str = Query("", max_length=200),
    q: str = Query("", max_length=200),
    since_seq: Optional[int] = Query(None, ge=0),
    _user: User = Depends(get_current_superuser),
):
    """Server-sent events: ``event: logs`` with new records as they arrive.

    Each batch carries ``id: <last seq>`` so a client that reconnects with
    ``Last-Event-ID`` resumes after the last record it saw. A cursor ahead of
    the buffer means the backend restarted (sequence numbers start again), so
    the stream replays the new buffer and says ``reset`` in its ready event.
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
        started = beat = time.monotonic()
        ready = {"seq": position, "reset": reset}
        yield f"retry: 3000\nevent: ready\ndata: {json.dumps(ready)}\n\n"
        while time.monotonic() - started < STREAM_MAX_SECONDS:
            if await request.is_disconnected():
                break
            page = handler.query(min_level=level, logger=logger, q=q, since_seq=position, limit=500)
            if page["items"]:
                position = page["items"][-1]["seq"]
                beat = time.monotonic()
                yield f"id: {position}\nevent: logs\ndata: {json.dumps({'items': page['items']})}\n\n"
                continue
            # Nothing matched: skip past filtered-out records.
            position = max(position, page["latest_seq"])
            if time.monotonic() - beat >= STREAM_KEEPALIVE_SECONDS:
                beat = time.monotonic()
                yield ": keepalive\n\n"
            await asyncio.sleep(STREAM_POLL_SECONDS)

    return StreamingResponse(events(), media_type="text/event-stream", headers={
        "Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
