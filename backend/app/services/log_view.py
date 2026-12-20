"""In-process view of backend log records for platform superusers.

A ``logging.Handler`` on the root logger keeps the last
``LOG_VIEW_BUFFER_SIZE`` records (at or above ``LOG_VIEW_MIN_LEVEL``) in a
ring buffer. Each record is masked before it is stored: bearer tokens,
cookies, ``name=value`` secrets, URL credentials and the literal values of
secret platform settings are replaced. Optionally (``LOG_VIEW_PERSIST``, off by
default) records at or above ``LOG_VIEW_PERSIST_MIN_LEVEL`` are also written to
``backend_log_records`` by a daemon thread and pruned after
``LOG_VIEW_RETENTION_DAYS``.

Log records do not carry a tenant, so the API is superuser-only (org admins
would otherwise see other tenants' hosts, users and errors).
"""

from __future__ import annotations

import logging
import queue
import re
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

LEVELS = {"DEBUG": 10, "INFO": 20, "WARNING": 30, "ERROR": 40, "CRITICAL": 50}
MAX_MESSAGE_CHARS = 4000
MAX_EXC_CHARS = 8000

_URL_CREDS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^:/@\s]+):([^@/\s]+)@")
_GUARD = threading.local()


def level_no(name: Any, default: int = 20) -> int:
    if isinstance(name, int):
        return name
    return LEVELS.get(str(name or "").strip().upper(), default)


def _secret_literals() -> List[str]:
    """Values of secret-looking settings (SECRET_KEY, *_API_KEY, ...)."""
    try:
        from app.core.config import settings
        from app.services.agent.observability import _SECRET_KEY
    except Exception:
        return []
    out = []
    for name in type(settings).model_fields:
        if not _SECRET_KEY.search(name) and not name.endswith("_KEY"):
            continue
        value = getattr(settings, name, None)
        if isinstance(value, str) and len(value) >= 8:
            out.append(value)
    return sorted(set(out), key=len, reverse=True)


class Masker:
    def __init__(self, literals: Optional[List[str]] = None):
        self.literals = literals if literals is not None else _secret_literals()

    def __call__(self, text: str) -> str:
        if not text:
            return text
        from app.services.agent.llm_usage import _redact_inline
        from app.services.agent.observability import redact_string

        for literal in self.literals:
            if literal in text:
                text = text.replace(literal, "[redacted]")
        text = _URL_CREDS.sub(r"\1\2:[redacted]@", text)
        return _redact_inline(redact_string(text))


class RingBufferHandler(logging.Handler):
    def __init__(self, capacity: int = 5000, level: int = logging.INFO,
                 masker: Optional[Masker] = None, sink: Optional["PersistSink"] = None):
        super().__init__(level=level)
        self.records: deque = deque(maxlen=max(100, int(capacity)))
        self.seq = 0
        self.lock_ = threading.Lock()
        self.masker = masker or Masker()
        self.sink = sink
        self.dropped = 0

    def emit(self, record: logging.LogRecord) -> None:
        if getattr(_GUARD, "active", False):
            return
        _GUARD.active = True
        try:
            message = record.getMessage()
            exc = ""
            if record.exc_info:
                exc = logging.Formatter().formatException(record.exc_info)
            elif record.exc_text:
                exc = record.exc_text
            item = {
                "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
                "level": record.levelname,
                "levelno": record.levelno,
                "logger": record.name[:200],
                "message": self.masker(message)[:MAX_MESSAGE_CHARS],
                "exc": self.masker(exc)[-MAX_EXC_CHARS:] if exc else "",
                "where": f"{record.module}:{record.funcName}:{record.lineno}"[:200],
                "thread": (record.threadName or "")[:64],
            }
            with self.lock_:
                self.seq += 1
                item["seq"] = self.seq
                self.records.append(item)
            if self.sink is not None:
                self.sink.offer(item)
        except Exception:
            self.dropped += 1
        finally:
            _GUARD.active = False

    def query(self, *, min_level: Any = None, logger: str = "", q: str = "",
              since_seq: int = 0, limit: int = 200,
              oldest_first: Optional[bool] = None) -> Dict[str, Any]:
        """Records matching the filters.

        Without a cursor (``since_seq`` 0) the newest ``limit`` matches are
        returned. With a cursor (or ``oldest_first``) the page is the OLDEST ``limit`` matches after
        it (x2, audit G11): a tail that fell behind catches up from the
        retained ring page by page instead of jumping to the newest record and
        silently dropping the lines in between. ``next_seq`` is where the next
        page starts (the last record examined, matched or not), ``more`` says
        whether retained records remain after it, and ``missed`` counts
        records after the cursor that the ring already evicted."""
        floor = level_no(min_level, 0) if min_level else 0
        needle = (q or "").lower()
        prefix = (logger or "").strip()
        with self.lock_:
            snapshot = list(self.records)
            latest = self.seq

        def matches(item: dict) -> bool:
            if item["levelno"] < floor:
                return False
            if prefix and not (item["logger"] == prefix or item["logger"].startswith(prefix + ".")):
                return False
            if needle and needle not in item["message"].lower() and needle not in item["exc"].lower():
                return False
            return True

        out = []
        since = max(0, int(since_seq or 0))
        next_seq = latest
        more = False
        missed = 0
        if oldest_first is None:
            oldest_first = since > 0
        if not oldest_first:
            for item in reversed(snapshot):
                if matches(item):
                    out.append(item)
                    if len(out) >= limit:
                        break
            out.reverse()
        else:
            oldest = snapshot[0]["seq"] if snapshot else latest + 1
            missed = max(0, oldest - since - 1)
            next_seq = since
            for item in snapshot:
                if item["seq"] <= since:
                    continue
                if len(out) >= limit:
                    more = True
                    break
                next_seq = item["seq"]
                if matches(item):
                    out.append(item)
            else:
                next_seq = max(since, latest)
        return {"items": out, "latest_seq": latest, "capacity": self.records.maxlen,
                "buffered": len(snapshot), "next_seq": next_seq, "more": more,
                "missed": missed}

    def loggers(self) -> List[str]:
        with self.lock_:
            return sorted({r["logger"] for r in self.records})


class PersistSink:
    """Queue + daemon thread writing masked records to the database."""

    def __init__(self, min_level: int, retention_days: int, db_factory=None, max_queue: int = 5000):
        self.min_level = min_level
        self.retention_days = max(1, int(retention_days))
        self.db_factory = db_factory
        self.queue: "queue.Queue[dict]" = queue.Queue(maxsize=max_queue)
        self.dropped = 0
        self._last_prune = 0.0
        self._thread: Optional[threading.Thread] = None

    def offer(self, item: dict) -> None:
        if item["levelno"] < self.min_level or item["logger"].startswith("sqlalchemy"):
            return
        try:
            self.queue.put_nowait(item)
        except queue.Full:
            self.dropped += 1
        self.start()

    def start(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._run, name="log-view-persist", daemon=True)
            self._thread.start()

    def _factory(self):
        if self.db_factory is not None:
            return self.db_factory
        from app.db.database import SessionLocal

        return SessionLocal

    def flush(self, max_items: int = 500, first: Optional[dict] = None) -> int:
        from app.models.backend_log import BackendLogRecord

        batch = [first] if first is not None else []
        while len(batch) < max_items:
            try:
                batch.append(self.queue.get_nowait())
            except queue.Empty:
                break
        if not batch:
            return 0
        _GUARD.active = True
        try:
            with self._factory()() as db:
                for item in batch:
                    db.add(BackendLogRecord(
                        created_at=datetime.fromisoformat(item["ts"]).replace(tzinfo=None),
                        level=item["level"][:16], levelno=item["levelno"],
                        logger=item["logger"], message=item["message"], exc=item["exc"] or None,
                        location=item["where"]))
                db.commit()
        finally:
            _GUARD.active = False
        return len(batch)

    def prune(self) -> int:
        from app.models.backend_log import BackendLogRecord

        cutoff = datetime.utcnow() - timedelta(days=self.retention_days)
        _GUARD.active = True
        try:
            with self._factory()() as db:
                removed = db.query(BackendLogRecord).filter(
                    BackendLogRecord.created_at < cutoff).delete(synchronize_session=False)
                db.commit()
        finally:
            _GUARD.active = False
        return int(removed or 0)

    def _run(self) -> None:
        _GUARD.active = True  # never log our own writes into the buffer
        while True:
            try:
                item = self.queue.get(timeout=30)
                self.flush(first=item)
                if time.monotonic() - self._last_prune > 3600:
                    self._last_prune = time.monotonic()
                    self.prune()
            except queue.Empty:
                continue
            except Exception:
                time.sleep(5)


_handler: Optional[RingBufferHandler] = None
_install_lock = threading.Lock()


def handler() -> Optional[RingBufferHandler]:
    return _handler


def install(root: Optional[logging.Logger] = None) -> Optional[RingBufferHandler]:
    """Attach the ring buffer handler once (idempotent)."""
    global _handler
    from app.core.config import settings

    if not getattr(settings, "LOG_VIEW_ENABLED", True):
        return None
    with _install_lock:
        if _handler is not None:
            return _handler
        sink = None
        if getattr(settings, "LOG_VIEW_PERSIST", False):
            sink = PersistSink(level_no(settings.LOG_VIEW_PERSIST_MIN_LEVEL, 30),
                               settings.LOG_VIEW_RETENTION_DAYS)
        _handler = RingBufferHandler(settings.LOG_VIEW_BUFFER_SIZE,
                                     level_no(settings.LOG_VIEW_MIN_LEVEL, 20), sink=sink)
        (root or logging.getLogger()).addHandler(_handler)
        return _handler


def query_db(db, *, min_level: Any = None, logger: str = "", q: str = "",
             before_id: Optional[int] = None, limit: int = 200) -> Dict[str, Any]:
    from app.models.backend_log import BackendLogRecord

    query = db.query(BackendLogRecord)
    if min_level:
        query = query.filter(BackendLogRecord.levelno >= level_no(min_level, 0))
    if logger:
        query = query.filter((BackendLogRecord.logger == logger)
                             | BackendLogRecord.logger.like(logger.replace("%", "") + ".%"))
    if q:
        query = query.filter(BackendLogRecord.message.ilike(f"%{q.replace('%', '')}%"))
    if before_id:
        query = query.filter(BackendLogRecord.id < before_id)
    rows = query.order_by(BackendLogRecord.id.desc()).limit(limit).all()
    items = [{"id": r.id, "seq": r.id, "ts": r.created_at.isoformat() + "Z", "level": r.level,
              "levelno": r.levelno, "logger": r.logger, "message": r.message, "exc": r.exc or "",
              "where": r.location or "", "thread": ""} for r in rows]
    items.reverse()
    return {"items": items}
