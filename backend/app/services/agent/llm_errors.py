"""Classify model-call failures into a small, stable set of error classes.

The class drives three things:

* ``HARD_CLASSES`` (quota, billing, auth) advance a fallback chain at once and
  open the credential's breaker — retrying the same key cannot succeed.
* ``TRANSIENT_CLASSES`` may be retried on the same model (retry policy) and
  count toward the soft fail-streak breaker.
* Everything is recorded on ``llm_usage.error_class`` and the pool health view.

Only exception text, type names and HTTP status codes are inspected. Messages
are never stored by this module.
"""

from __future__ import annotations

from typing import Optional

QUOTA = "quota"
BILLING = "billing"
AUTH = "auth"
RATE_LIMIT = "rate_limit"
OVERLOADED = "overloaded"
SERVER = "server"
TIMEOUT = "timeout"
NETWORK = "network"
CONTEXT_LENGTH = "context_length"
BAD_REQUEST = "bad_request"
UNKNOWN = "unknown"

HARD_CLASSES = frozenset({QUOTA, BILLING, AUTH})
TRANSIENT_CLASSES = frozenset({RATE_LIMIT, OVERLOADED, SERVER, TIMEOUT, NETWORK})

_QUOTA_MARKERS = (
    "insufficient_quota", "insufficient quota", "exceeded your current quota",
    "exceeded your quota", "quota exceeded", "usage limit", "out of credits",
    "no credits", "credit balance", "purchase credits", "resource_exhausted",
    "monthly spend limit", "spend limit",
)
_BILLING_MARKERS = (
    "billing hard limit", "billing_not_active", "plans & billing", "plans and billing",
    "payment required", "billing",
)
_AUTH_MARKERS = (
    "authentication_error", "api key is invalid", "invalid api key", "invalid x-api-key",
    "incorrect api key", "invalid_api_key", "unauthorized", "permission_denied",
    "invalid bearer token", "the security token included in the request is invalid",
)
_CONTEXT_MARKERS = (
    "context_length_exceeded", "maximum context length", "prompt is too long",
    "too many tokens", "context window", "input is too long",
)
_RATE_MARKERS = ("rate limit", "rate_limit", "too many requests", "throttl")
_OVERLOAD_MARKERS = ("overloaded", "capacity", "service unavailable", "temporarily unavailable")
_TIMEOUT_MARKERS = ("timed out", "timeout", "deadline exceeded")
# A provider error sent inside an accepted stream arrives with the stream's
# HTTP 200 status, so only its error type says it is a server failure.
_SERVER_MARKERS = ("api_error", "internal server error", "internal_server_error",
                   "bad gateway", "upstream connect error", "incomplete chunked read",
                   "peer closed connection")
_NETWORK_MARKERS = ("connection error", "connection refused", "connecterror",
                    "name or service not known", "connection reset", "remotedisconnected")


def _status(exc: BaseException) -> Optional[int]:
    for obj in (exc, getattr(exc, "response", None), getattr(exc, "__cause__", None)):
        if obj is None:
            continue
        for attr in ("status_code", "status", "http_status"):
            value = getattr(obj, attr, None)
            if isinstance(value, int):
                return value
    return None


def _haystack(exc: BaseException) -> str:
    parts = [str(exc), type(exc).__name__]
    cause = getattr(exc, "__cause__", None)
    if cause is not None:
        parts += [str(cause), type(cause).__name__]
    for attr in ("message", "body", "code", "type"):
        value = getattr(exc, attr, None)
        if value is not None:
            parts.append(str(value))
    return " ".join(parts).lower()


def classify_llm_error(exc: BaseException) -> str:
    """Return one of the module's class constants for ``exc``."""
    text = _haystack(exc)
    status = _status(exc)
    name = type(exc).__name__.lower()

    if any(m in text for m in _CONTEXT_MARKERS):
        return CONTEXT_LENGTH
    if any(m in text for m in _QUOTA_MARKERS):
        return QUOTA
    if status == 402 or any(m in text for m in _BILLING_MARKERS):
        return BILLING
    if status in (401, 403) or "authentication" in name or "permissiondenied" in name \
            or any(m in text for m in _AUTH_MARKERS):
        return AUTH
    if status == 429 or "ratelimit" in name or any(m in text for m in _RATE_MARKERS):
        return RATE_LIMIT
    if status in (503, 529) or any(m in text for m in _OVERLOAD_MARKERS):
        return OVERLOADED
    if "timeout" in name or status in (408, 504) or any(m in text for m in _TIMEOUT_MARKERS):
        return TIMEOUT
    if "connection" in name or any(m in text for m in _NETWORK_MARKERS):
        return NETWORK
    if (status is not None and status >= 500) or (
            (status is None or status < 400) and any(m in text for m in _SERVER_MARKERS)):
        return SERVER
    if status in (400, 404, 422) or "badrequest" in name:
        return BAD_REQUEST
    return UNKNOWN


def is_hard_error(error_class: str) -> bool:
    return error_class in HARD_CLASSES


def is_transient_error(error_class: str) -> bool:
    return error_class in TRANSIENT_CLASSES
