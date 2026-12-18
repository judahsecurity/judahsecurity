"""OpenTelemetry GenAI spans for model calls (q4, P6/P12).

One span per model call (each attempt the router makes, success or error),
named ``chat <model>``, with the GenAI semantic-convention attributes:
provider, requested and response model, input/output/cache tokens, finish
reasons, ``error.type`` and the call's real start and end time. Spans of one
run share a trace id derived from the session id, so a run reads as one trace.

Off unless an OTLP endpoint is configured (``OTEL_EXPORTER_OTLP_ENDPOINT`` or
``LANGFUSE_OTLP_ENDPOINT``) and ``AGENT_OTEL_LLM_SPANS`` is on (default on).
Prompt and response content are never exported by default. With
``AGENT_OTEL_CAPTURE_CONTENT=true`` the redacted, clipped messages are added
as ``gen_ai.input.messages`` / ``gen_ai.output.messages``; the same switch
governs the model thoughts in the post-run replay export
(``observability.export_otlp_replay``).

Export is best-effort and bounded: spans go into a queue of
``MAX_QUEUE`` entries (new spans are dropped and counted when it is full) and
one daemon thread posts them as OTLP/JSON in batches. Neither the event loop
nor the model call ever waits on the collector.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import queue
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence

logger = logging.getLogger(__name__)

MAX_QUEUE = 2000
BATCH = 100
MAX_CONTENT_CHARS = 4000
SCOPE = "judah.agent.llm"

# Provider names as the GenAI conventions spell them.
_PROVIDERS = {
    "anthropic": "anthropic", "openai": "openai", "azure": "azure.ai.openai",
    "azure_openai": "azure.ai.openai", "bedrock": "aws.bedrock", "vertex": "gcp.vertex_ai",
    "google": "gcp.gemini", "gemini": "gcp.gemini", "mistral": "mistral_ai",
    "groq": "groq", "deepseek": "deepseek", "xai": "x_ai", "ollama": "ollama",
}


def _setting(name: str, default: Any) -> Any:
    try:
        from app.core.config import settings

        return getattr(settings, name, default)
    except Exception:  # pragma: no cover
        return default


def capture_content() -> bool:
    """Prompt/response text and model thoughts may leave the platform (default off)."""
    return bool(_setting("AGENT_OTEL_CAPTURE_CONTENT", False))


def enabled() -> bool:
    from app.services.agent.observability import otlp_endpoint

    return bool(_setting("AGENT_OTEL_LLM_SPANS", True)) and bool(otlp_endpoint())


def trace_id_for(session_id: Optional[str]) -> str:
    if session_id:
        return hashlib.sha256(f"judah-run:{session_id}".encode()).hexdigest()[:32]
    return os.urandom(16).hex()


def provider_name(provider: Any) -> str:
    key = str(provider or "").strip().lower()
    return _PROVIDERS.get(key, key or "unknown")


def _finish_reasons(message: Any) -> List[str]:
    meta = getattr(message, "response_metadata", None)
    if not isinstance(meta, dict):
        return []
    reason = meta.get("finish_reason") or meta.get("stop_reason") or meta.get("done_reason")
    if isinstance(reason, (list, tuple)):
        return [str(r)[:40] for r in reason if r][:4]
    return [str(reason)[:40]] if reason else []


def _response_model(message: Any) -> str:
    meta = getattr(message, "response_metadata", None)
    if not isinstance(meta, dict):
        return ""
    return str(meta.get("model_name") or meta.get("model") or "")[:200]


def _content_text(messages: Sequence[Any]) -> str:
    from app.services.agent.observability import redact_string

    parts = []
    for msg in messages or []:
        content = getattr(msg, "content", msg)
        if isinstance(content, list):
            content = " ".join(str(p.get("text", "")) if isinstance(p, dict) else str(p)
                               for p in content)
        parts.append({"role": str(getattr(msg, "type", "") or "user"),
                      "content": redact_string(str(content or ""))[:MAX_CONTENT_CHARS]})
    return json.dumps(parts, ensure_ascii=False)[:MAX_CONTENT_CHARS * 2]


def _attr(key: str, value: Any) -> Dict[str, Any]:
    from app.services.agent.observability import _attr as base_attr

    if isinstance(value, (list, tuple)):
        return {"key": key, "value": {"arrayValue": {"values": [
            {"stringValue": str(v)[:200]} for v in value]}}}
    if isinstance(value, str) and len(value) > 512:
        return {"key": key, "value": {"stringValue": value[:MAX_CONTENT_CHARS * 2]}}
    return base_attr(key, value)


def build_span(*, tags: Dict[str, Any], member: Dict[str, Any], messages: Sequence[Any],
               result: Any, error_class: Optional[str], latency_ms: int,
               status: Optional[str] = None, end_ns: Optional[int] = None,
               content: Optional[bool] = None) -> Dict[str, Any]:
    """The OTLP/JSON span for one model call. Holds no content unless ``content``."""
    end_ns = int(end_ns if end_ns is not None else time.time_ns())
    start_ns = end_ns - max(0, int(latency_ms)) * 1_000_000
    from app.services.agent.llm_usage import current_session_id
    from app.services.agent.observability import usage_from_llm_response

    message = None
    if result is not None:
        try:
            message = result.generations[0].message
        except Exception:
            message = None
    usage = usage_from_llm_response(message) if message is not None else {}
    model = str(member.get("model") or member.get("label") or "unknown")[:200]
    session_id = tags.get("session_id") or current_session_id()
    attrs = [
        _attr("gen_ai.operation.name", "chat"),
        _attr("gen_ai.provider.name", provider_name(member.get("provider"))),
        _attr("gen_ai.request.model", model),
    ]
    response_model = _response_model(message)
    if response_model:
        attrs.append(_attr("gen_ai.response.model", response_model))
    if message is not None:
        attrs += [_attr("gen_ai.usage.input_tokens", int(usage.get("input_tokens") or 0)),
                  _attr("gen_ai.usage.output_tokens", int(usage.get("output_tokens") or 0))]
        if usage.get("cache_read_tokens"):
            attrs.append(_attr("gen_ai.usage.cache_read.input_tokens", int(usage["cache_read_tokens"])))
        if usage.get("cache_write_tokens"):
            attrs.append(_attr("gen_ai.usage.cache_creation.input_tokens",
                               int(usage["cache_write_tokens"])))
        reasons = _finish_reasons(message)
        if reasons:
            attrs.append(_attr("gen_ai.response.finish_reasons", reasons))
    attrs.append(_attr("judah.llm.latency_ms", int(latency_ms)))
    for key, name in (("task", "judah.llm.task"), ("agent", "gen_ai.agent.name"),
                      ("organization_id", "judah.organization.id")):
        if tags.get(key) is not None:
            attrs.append(_attr(name, tags[key]))
    if session_id:
        attrs.append(_attr("session.id", str(session_id)[:64]))
    failed = bool(error_class) and status != "skipped"
    if error_class:
        attrs.append(_attr("error.type", str(error_class)[:80]))
    if status:
        attrs.append(_attr("judah.llm.status", status))
    if content if content is not None else capture_content():
        attrs.append(_attr("gen_ai.input.messages", _content_text(messages)))
        if message is not None:
            attrs.append(_attr("gen_ai.output.messages", _content_text([message])))
    return {
        "traceId": trace_id_for(session_id),
        "spanId": os.urandom(8).hex(),
        "name": f"chat {model}",
        "kind": 3,  # CLIENT
        "startTimeUnixNano": str(start_ns),
        "endTimeUnixNano": str(end_ns),
        "attributes": attrs,
        "status": {"code": 2 if failed else 1},
    }


class _SpanExporter:
    def __init__(self) -> None:
        self._queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=MAX_QUEUE)
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.dropped = 0
        self.sent = 0
        self.failed = 0

    def submit(self, span: Dict[str, Any]) -> None:
        try:
            self._queue.put_nowait(span)
        except queue.Full:
            self.dropped += 1
            return
        if self._thread is None or not self._thread.is_alive():
            with self._lock:
                if self._thread is None or not self._thread.is_alive():
                    self._thread = threading.Thread(target=self._run, name="llm-otel-exporter",
                                                    daemon=True)
                    self._thread.start()

    def _run(self) -> None:
        while True:
            try:
                first = self._queue.get(timeout=5.0)
            except queue.Empty:
                continue
            batch = [first]
            while len(batch) < BATCH:
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            try:
                if post_spans(batch):
                    self.sent += len(batch)
                else:
                    self.failed += len(batch)
            finally:
                for _ in batch:
                    self._queue.task_done()

    def flush(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks:
            if time.monotonic() > deadline:
                return False
            time.sleep(0.01)
        return True


_EXPORTER = _SpanExporter()


def post_spans(spans: List[Dict[str, Any]], *, timeout_sec: float = 3.0) -> bool:
    """POST one OTLP/JSON batch. Never raises."""
    from app.services.agent.observability import _otlp_headers, otlp_endpoint

    endpoint = otlp_endpoint()
    if not endpoint or not spans:
        return False
    url = endpoint if endpoint.endswith("/v1/traces") else f"{endpoint}/v1/traces"
    service = str(_setting("OTEL_SERVICE_NAME", "") or os.environ.get("OTEL_SERVICE_NAME")
                  or "judah-agent")
    payload = {"resourceSpans": [{
        "resource": {"attributes": [_attr("service.name", service)]},
        "scopeSpans": [{"scope": {"name": SCOPE}, "spans": spans}],
    }]}
    request = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                     headers=_otlp_headers(), method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout_sec) as resp:
            return 200 <= getattr(resp, "status", 200) < 300
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        logger.debug("LLM span export failed: %s", exc)
        return False


def record_call(*, tags: Dict[str, Any], member: Dict[str, Any], messages: Sequence[Any],
                result: Any, error_class: Optional[str], latency_ms: int,
                status: Optional[str] = None) -> bool:
    """Queue the span for one model call when tracing is on. Never raises."""
    try:
        if not enabled():
            return False
        _EXPORTER.submit(build_span(tags=tags, member=member, messages=messages, result=result,
                                    error_class=error_class, latency_ms=latency_ms,
                                    status=status))
        return True
    except Exception:
        logger.debug("LLM span skipped", exc_info=True)
        return False


def flush(timeout: float = 5.0) -> bool:
    return _EXPORTER.flush(timeout)


def exporter_stats() -> Dict[str, int]:
    return {"queued": _EXPORTER._queue.qsize(), "dropped": _EXPORTER.dropped,
            "sent": _EXPORTER.sent, "failed": _EXPORTER.failed}


__all__ = ["build_span", "capture_content", "enabled", "exporter_stats", "flush", "post_spans",
           "provider_name", "record_call", "trace_id_for"]
