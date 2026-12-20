"""Per-call LLM usage rows, context telemetry and optional redacted records.

``ResilientFallbackChatModel`` reports every model attempt here (success or
failure). Rows are queued in memory and inserted by one daemon thread in
batches, so neither the event loop nor a worker thread waits on the database.
When the queue is full new rows are dropped (and counted) rather than blocking.

Context telemetry stores byte sizes per prompt section — system static
(cache-marked blocks), system dynamic, tools, and messages by role — never the
content itself.

Bodies (``llm_records``) are written only for orgs whose agent config has
``llm_records.enabled``; they pass through ``observability.redact_value`` and
are capped at ``llm_records.max_bytes`` per side.
"""

from __future__ import annotations

import json
import logging
import queue
import re
import threading
import time
import uuid
from contextvars import ContextVar
from datetime import datetime, timedelta
from typing import Any, Optional, Sequence

from app.core.config import settings

logger = logging.getLogger(__name__)

# Optional per-call attribution set by callers that know more than the router
# (e.g. a fireteam specialist name). The session id comes from
# ``tools.current_session_id`` when not set here.
llm_call_agent: ContextVar[Optional[str]] = ContextVar("llm_call_agent", default=None)
llm_call_session: ContextVar[Optional[str]] = ContextVar("llm_call_session", default=None)


def current_session_id() -> Optional[str]:
    sid = llm_call_session.get()
    if sid:
        return sid
    import sys

    tools = sys.modules.get("app.services.agent.tools")
    var = getattr(tools, "current_session_id", None) if tools else None
    try:
        return var.get() if var is not None else None
    except Exception:
        return None


# ── Context telemetry ─────────────────────────────────────────────────────

def _blen(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, str):
        return len(value.encode("utf-8", "ignore"))
    try:
        return len(json.dumps(value, default=str, ensure_ascii=False).encode("utf-8", "ignore"))
    except Exception:
        return len(str(value).encode("utf-8", "ignore"))


def context_sizes(messages: Sequence[Any], kwargs: Optional[dict] = None) -> dict:
    """Byte sizes by prompt section for one call. No content is returned."""
    out = {
        "system_static_bytes": 0, "system_dynamic_bytes": 0,
        "tools_bytes": 0, "tool_count": 0,
        "message_count": 0, "messages_user_bytes": 0, "messages_assistant_bytes": 0,
        "messages_tool_bytes": 0, "messages_other_bytes": 0, "last_message_bytes": 0,
    }
    for msg in messages or []:
        role = getattr(msg, "type", "") or ""
        content = getattr(msg, "content", "")
        if role == "system":
            if isinstance(content, list):
                for block in content:
                    size = _blen(block.get("text") if isinstance(block, dict) else block)
                    if isinstance(block, dict) and block.get("cache_control"):
                        out["system_static_bytes"] += size
                    else:
                        out["system_dynamic_bytes"] += size
            else:
                out["system_static_bytes"] += _blen(content)
            continue
        size = _blen(content)
        calls = getattr(msg, "tool_calls", None)
        if calls:
            size += _blen(calls)
        out["message_count"] += 1
        out["last_message_bytes"] = size
        if role == "human":
            out["messages_user_bytes"] += size
        elif role == "ai":
            out["messages_assistant_bytes"] += size
        elif role == "tool":
            out["messages_tool_bytes"] += size
        else:
            out["messages_other_bytes"] += size
    kwargs = kwargs or {}
    tools = kwargs.get("tools") or kwargs.get("functions")
    if kwargs.get("decision_tool"):
        tools = [kwargs["decision_tool"], *(tools or [])]
    if tools:
        out["tool_count"] = len(tools)
        out["tools_bytes"] = _blen(tools)
    return out


# ── Records (opt-in bodies) ───────────────────────────────────────────────

def records_policy(agent_config: Optional[dict]) -> dict:
    """Normalized ``llm_records`` org setting (off by default)."""
    raw = (agent_config or {}).get("llm_records") or {}
    if not isinstance(raw, dict):
        raw = {}
    ceiling = int(getattr(settings, "LLM_RECORDS_MAX_BYTES", 262144) or 262144)
    max_retention = int(getattr(settings, "LLM_RECORDS_MAX_RETENTION_DAYS", 30) or 30)
    try:
        max_bytes = int(raw.get("max_bytes") or 32768)
    except (TypeError, ValueError):
        max_bytes = 32768
    try:
        retention = int(raw.get("retention_days") or 7)
    except (TypeError, ValueError):
        retention = 7
    return {
        "enabled": bool(raw.get("enabled", False)),
        "max_bytes": max(1024, min(max_bytes, ceiling)),
        "retention_days": max(1, min(retention, max_retention)),
    }


# Unquoted ``name=value`` / ``name: value`` secrets in prose and form bodies,
# on top of observability.redact_value (bearer, cookies, quoted JSON keys).
_INLINE_SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|token|session(?:id)?)(\s*[=:]\s*)([^\s&\"',;]+)"
)


def _redact_inline(value: Any) -> Any:
    if isinstance(value, str):
        return _INLINE_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}[redacted]", value)
    if isinstance(value, list):
        return [_redact_inline(v) for v in value]
    if isinstance(value, dict):
        return {k: _redact_inline(v) for k, v in value.items()}
    return value


def _cap(text: str, limit: int) -> tuple[str, bool]:
    data = text.encode("utf-8", "ignore")
    if len(data) <= limit:
        return text, False
    return data[:limit].decode("utf-8", "ignore") + "\n…[truncated]", True


def serialize_request(messages: Sequence[Any], limit: int) -> tuple[str, bool]:
    from app.services.agent.observability import redact_value

    rows = []
    for msg in messages or []:
        rows.append({"role": getattr(msg, "type", ""),
                     "content": _redact_inline(redact_value(getattr(msg, "content", ""))),
                     **({"tool_calls": _redact_inline(redact_value(msg.tool_calls))}
                        if getattr(msg, "tool_calls", None) else {})})
    return _cap(json.dumps(rows, default=str, ensure_ascii=False, indent=1), limit)


def serialize_response(result: Any, error: Optional[BaseException], limit: int) -> tuple[str, bool]:
    from app.services.agent.observability import redact_string, redact_value

    if error is not None:
        return _cap(json.dumps({"error": type(error).__name__,
                                "message": _redact_inline(redact_string(str(error)))[:2000]}), limit)
    try:
        msg = result.generations[0].message
    except Exception:
        return "", False
    body = {"content": _redact_inline(redact_value(msg.content))}
    if getattr(msg, "tool_calls", None):
        body["tool_calls"] = _redact_inline(redact_value(msg.tool_calls))
    return _cap(json.dumps(body, default=str, ensure_ascii=False, indent=1), limit)


# ── Writer ────────────────────────────────────────────────────────────────

class _UsageWriter:
    MAX_QUEUE = 20000
    BATCH = 200
    PRUNE_EVERY = 3600.0

    def __init__(self) -> None:
        self._queue: "queue.Queue[tuple[str, dict]]" = queue.Queue(maxsize=self.MAX_QUEUE)
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._last_prune = 0.0
        self.dropped = 0
        self.written = 0

    def _ensure_thread(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._thread = threading.Thread(target=self._run, name="llm-usage-writer", daemon=True)
            self._thread.start()

    def submit(self, kind: str, row: dict) -> None:
        try:
            self._queue.put_nowait((kind, row))
        except queue.Full:
            self.dropped += 1
            return
        self._ensure_thread()

    def _drain(self, first: Optional[tuple] = None) -> list:
        items = [first] if first else []
        while len(items) < self.BATCH:
            try:
                items.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return items

    def _run(self) -> None:
        while True:
            try:
                first = self._queue.get(timeout=5.0)
            except queue.Empty:
                self._maybe_prune()
                continue
            items = self._drain(first)
            try:
                write_rows(items)
                self.written += len(items)
            except Exception:
                logger.warning("llm_usage write failed for %s rows", len(items), exc_info=True)
            finally:
                for _ in items:
                    self._queue.task_done()
            self._maybe_prune()

    def _maybe_prune(self) -> None:
        now = time.monotonic()
        if now - self._last_prune < self.PRUNE_EVERY:
            return
        self._last_prune = now
        try:
            prune()
        except Exception:
            logger.debug("llm usage prune failed", exc_info=True)

    def flush(self, timeout: float = 5.0) -> bool:
        """Block until queued rows are written (tests, shutdown)."""
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks:
            if time.monotonic() > deadline:
                return False
            time.sleep(0.01)
        return True


_WRITER = _UsageWriter()


def flush(timeout: float = 5.0) -> bool:
    return _WRITER.flush(timeout)


def writer_stats() -> dict:
    return {"queued": _WRITER._queue.qsize(), "dropped": _WRITER.dropped, "written": _WRITER.written}


def write_rows(items: list) -> None:
    from app.db import database
    from app.models.llm_profile import LLMRecord, LLMUsage

    with database.SessionLocal() as db:
        for kind, row in items:
            db.add(LLMUsage(**row) if kind == "usage" else LLMRecord(**row))
        db.commit()


def prune(now: Optional[datetime] = None) -> dict:
    """Delete usage rows past LLM_USAGE_RETENTION_DAYS and records past each
    org's ``llm_records.retention_days``."""
    from app.db import database
    from app.models.llm_profile import LLMRecord, LLMUsage
    from app.models.project_settings import MODULE_AGENT, ProjectSettings

    now = now or datetime.utcnow()
    usage_days = int(getattr(settings, "LLM_USAGE_RETENTION_DAYS", 180) or 180)
    removed = {"usage": 0, "records": 0}
    with database.SessionLocal() as db:
        removed["usage"] = db.query(LLMUsage).filter(
            LLMUsage.ts < now - timedelta(days=usage_days)).delete(synchronize_session=False)
        orgs = [r[0] for r in db.query(LLMRecord.organization_id).distinct().all()]
        for org in orgs:
            days = records_policy(
                ProjectSettings.get_config(db, org, MODULE_AGENT) if org is not None else {}
            )["retention_days"]
            q = db.query(LLMRecord).filter(LLMRecord.ts < now - timedelta(days=days))
            q = q.filter(LLMRecord.organization_id == org) if org is not None \
                else q.filter(LLMRecord.organization_id.is_(None))
            removed["records"] += q.delete(synchronize_session=False)
        db.commit()
    return removed


def usage_logging_enabled() -> bool:
    return bool(getattr(settings, "LLM_USAGE_LOG_ENABLED", True))


def report_call(
    *,
    tags: dict,
    member: dict,
    messages: Sequence[Any],
    kwargs: Optional[dict],
    result: Any,
    error: Optional[BaseException],
    error_class: Optional[str],
    latency_ms: int,
    status: Optional[str] = None,
) -> None:
    """Queue one usage row (and record, when enabled). Never raises.

    ``status`` overrides the derived ``ok``/``error`` (``skipped`` for a pool
    member passed over before any call; no record body is kept for it)."""
    # q4: one OpenTelemetry GenAI span per call when an OTLP endpoint is set
    # (llm_tracing; no content unless AGENT_OTEL_CAPTURE_CONTENT).
    try:
        from app.services.agent.llm_tracing import record_call

        record_call(tags=tags, member=member, messages=messages, result=result,
                    error_class=error_class or (type(error).__name__ if error is not None else None),
                    latency_ms=latency_ms, status=status)
    except Exception:
        logger.debug("llm span skipped", exc_info=True)
    if not usage_logging_enabled():
        return
    try:
        from app.services.agent.observability import estimate_cost_usd, usage_from_llm_response

        usage = {"input_tokens": 0, "output_tokens": 0}
        if result is not None:
            try:
                usage = usage_from_llm_response(result.generations[0].message)
            except Exception:
                pass
        model = member.get("model") or ""
        cost = 0.0
        if error is None:
            cost = estimate_cost_usd(
                member.get("label") or model, usage["input_tokens"], usage["output_tokens"],
                usage.get("cache_read_tokens", 0), usage.get("cache_write_tokens", 0),
                prices=member.get("prices"), organization_id=tags.get("organization_id"),
            )
        call_id = str(uuid.uuid4())
        session_id = tags.get("session_id") or current_session_id()
        agent = llm_call_agent.get() or tags.get("agent")
        row = {
            "call_id": call_id,
            "ts": datetime.utcnow(),
            "organization_id": tags.get("organization_id"),
            "session_id": (session_id or None) and str(session_id)[:64],
            "task": (tags.get("task") or None) and str(tags["task"])[:32],
            "agent": (agent or None) and str(agent)[:64],
            "profile_id": member.get("profile_id"),
            "provider": (member.get("provider") or "")[:32] or None,
            "model": model[:256] or None,
            "input_tokens": int(usage.get("input_tokens") or 0),
            "output_tokens": int(usage.get("output_tokens") or 0),
            "cache_read_tokens": int(usage.get("cache_read_tokens") or 0),
            "cache_write_tokens": int(usage.get("cache_write_tokens") or 0),
            "cost_usd": float(cost),
            "latency_ms": int(latency_ms),
            "status": status or ("error" if error is not None else "ok"),
            "error_class": error_class,
            "context": context_sizes(messages, kwargs)
            if getattr(settings, "LLM_CONTEXT_TELEMETRY", True) else None,
        }
        _WRITER.submit("usage", row)
        policy = tags.get("records") or {}
        if policy.get("enabled") and status != "skipped":
            limit = int(policy.get("max_bytes") or 32768)
            req, t1 = serialize_request(messages, limit)
            resp, t2 = serialize_response(result, error, limit)
            _WRITER.submit("record", {
                "call_id": call_id, "ts": row["ts"], "organization_id": row["organization_id"],
                "session_id": row["session_id"], "task": row["task"], "model": row["model"],
                "status": row["status"], "request_body": req, "response_body": resp,
                "truncated": bool(t1 or t2),
            })
    except Exception:
        logger.debug("llm usage report skipped", exc_info=True)
