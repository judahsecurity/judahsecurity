"""LLM platform tables: per-org model profiles, per-call usage, optional records.

* ``llm_profiles``  — a named, priced model endpoint an org admin configured
  (provider format, base URL, model, encrypted key, limits, cache affinity).
* ``llm_usage``     — one row per model call (tokens, cache, cost, latency,
  status, error class, prompt-section byte sizes). No prompt content.
* ``llm_records``   — redacted request/response bodies, only for orgs that
  turned recording on; size-capped and pruned by retention.

API keys and extra header values are Fernet-encrypted with the same cipher the
org API-key store uses (``app.models.api_config.get_cipher``).
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)

from app.db.database import Base
from app.models.api_config import get_cipher

PROVIDER_FORMATS = ("anthropic", "openai", "openai_compatible", "ollama", "bedrock_gateway")


def mask_secret(value: Optional[str]) -> str:
    """Display form of a secret: never more than the last four characters."""
    if not value:
        return ""
    if len(value) <= 8:
        return "••••"
    return "••••" + value[-4:]


class LLMProfile(Base):
    __tablename__ = "llm_profiles"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    name = Column(String(128), nullable=False)
    provider_format = Column(String(32), nullable=False)
    base_url = Column(String(512), nullable=True)
    model = Column(String(256), nullable=False)
    api_key_encrypted = Column(Text, nullable=True)
    extra_headers_encrypted = Column(Text, nullable=True)
    context_window = Column(Integer, nullable=True)
    max_output_tokens = Column(Integer, nullable=True)
    # USD per million tokens; None = use the built-in price table.
    input_price = Column(Float, nullable=True)
    output_price = Column(Float, nullable=True)
    cache_read_price = Column(Float, nullable=True)
    cache_write_price = Column(Float, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    priority = Column(Integer, nullable=False, default=100)
    # Cache affinity (OpenAI-format endpoints only).
    prompt_cache_key_mode = Column(String(16), nullable=False, default="off")   # off | session
    session_header_mode = Column(String(16), nullable=False, default="off")     # off | auto | custom
    session_header_name = Column(String(64), nullable=True)
    # P54: extra top-level request arguments merged into OpenAI-wire requests
    # (JSON object, validated in llm_profiles.validate_extra_body). "{}" = none.
    extra_body = Column(Text, nullable=False, default="{}")
    # P55: refusal-posture probe result. status: unknown | pass | fail.
    posture_status = Column(String(16), nullable=False, default="unknown")
    posture_checked_at = Column(DateTime, nullable=True)
    posture_result = Column(JSON, nullable=True)
    # f6: shared request rate limit (None = unlimited), applied by model_router.
    rate_per_second = Column(Float, nullable=True)
    rate_per_minute = Column(Integer, nullable=True)
    # f6: Anthropic extended thinking budget; OpenAI-wire reasoning_effort.
    thinking_budget_tokens = Column(Integer, nullable=True)
    reasoning_effort = Column(String(16), nullable=True)
    created_by = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def set_api_key(self, key: Optional[str]) -> None:
        self.api_key_encrypted = get_cipher().encrypt(key.encode()).decode() if key else None

    def get_api_key(self) -> Optional[str]:
        if not self.api_key_encrypted:
            return None
        try:
            return get_cipher().decrypt(self.api_key_encrypted.encode()).decode()
        except Exception:
            return None

    def set_extra_headers(self, headers: Optional[dict]) -> None:
        clean = {str(k): str(v) for k, v in (headers or {}).items() if str(k).strip()}
        self.extra_headers_encrypted = (
            get_cipher().encrypt(json.dumps(clean).encode()).decode() if clean else None
        )

    def get_extra_headers(self) -> dict:
        if not self.extra_headers_encrypted:
            return {}
        try:
            data = json.loads(get_cipher().decrypt(self.extra_headers_encrypted.encode()).decode())
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}

    def get_extra_body(self) -> dict:
        """Parsed ``extra_body`` object (empty dict when unset or invalid)."""
        if not self.extra_body:
            return {}
        try:
            data = json.loads(self.extra_body)
        except (ValueError, TypeError):
            return {}
        return data if isinstance(data, dict) else {}

    def prices(self) -> Optional[dict]:
        """Custom price dict for ``estimate_cost_usd``, or None for built-ins."""
        if self.input_price is None and self.output_price is None:
            return None
        out = {"input": float(self.input_price or 0.0), "output": float(self.output_price or 0.0)}
        if self.cache_read_price is not None:
            out["cache_read"] = float(self.cache_read_price)
        if self.cache_write_price is not None:
            out["cache_write"] = float(self.cache_write_price)
        return out

    @property
    def label(self) -> str:
        return f"profile:{self.id}:{self.model}"

    def to_public(self) -> dict:
        """API shape. The key and header values are masked, never decrypted out."""
        key = self.get_api_key()
        return {
            "id": self.id,
            "organization_id": self.organization_id,
            "name": self.name,
            "provider_format": self.provider_format,
            "base_url": self.base_url or "",
            "model": self.model,
            "has_api_key": bool(key),
            "api_key_masked": mask_secret(key),
            "extra_headers": {k: mask_secret(v) for k, v in self.get_extra_headers().items()},
            "context_window": self.context_window,
            "max_output_tokens": self.max_output_tokens,
            "input_price": self.input_price,
            "output_price": self.output_price,
            "cache_read_price": self.cache_read_price,
            "cache_write_price": self.cache_write_price,
            "enabled": bool(self.enabled),
            "priority": int(self.priority or 0),
            "prompt_cache_key_mode": self.prompt_cache_key_mode or "off",
            "session_header_mode": self.session_header_mode or "off",
            "session_header_name": self.session_header_name or "",
            "extra_body": self.get_extra_body(),
            "posture_status": self.posture_status or "unknown",
            "posture_checked_at": self.posture_checked_at.isoformat() if self.posture_checked_at else None,
            "posture_result": self.posture_result or None,
            "rate_per_second": self.rate_per_second,
            "rate_per_minute": self.rate_per_minute,
            "thinking_budget_tokens": self.thinking_budget_tokens,
            "reasoning_effort": self.reasoning_effort or "",
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class LLMUsage(Base):
    __tablename__ = "llm_usage"
    __table_args__ = (
        Index("ix_llm_usage_org_ts", "organization_id", "ts"),
        Index("ix_llm_usage_session", "session_id"),
    )

    id = Column(Integer, primary_key=True)
    call_id = Column(String(36), nullable=False, index=True)
    ts = Column(DateTime, default=datetime.utcnow, nullable=False)
    organization_id = Column(Integer, nullable=True)
    session_id = Column(String(64), nullable=True)
    task = Column(String(32), nullable=True)
    agent = Column(String(64), nullable=True)
    profile_id = Column(Integer, nullable=True)
    provider = Column(String(32), nullable=True)
    model = Column(String(256), nullable=True)
    input_tokens = Column(Integer, default=0)
    output_tokens = Column(Integer, default=0)
    cache_read_tokens = Column(Integer, default=0)
    cache_write_tokens = Column(Integer, default=0)
    cost_usd = Column(Float, default=0.0)
    latency_ms = Column(Integer, default=0)
    status = Column(String(16), nullable=False, default="ok")  # ok | error
    error_class = Column(String(32), nullable=True)
    # Prompt-section byte sizes (see llm_usage.context_sizes); no content.
    context = Column(JSON, nullable=True)

    def to_public(self) -> dict:
        return {
            "id": self.id,
            "call_id": self.call_id,
            "ts": self.ts.isoformat() if self.ts else None,
            "session_id": self.session_id,
            "task": self.task,
            "agent": self.agent,
            "profile_id": self.profile_id,
            "provider": self.provider,
            "model": self.model,
            "input_tokens": self.input_tokens or 0,
            "output_tokens": self.output_tokens or 0,
            "cache_read_tokens": self.cache_read_tokens or 0,
            "cache_write_tokens": self.cache_write_tokens or 0,
            "cost_usd": float(self.cost_usd or 0.0),
            "latency_ms": self.latency_ms or 0,
            "status": self.status,
            "error_class": self.error_class,
            "context": self.context or None,
        }


class LLMRecord(Base):
    __tablename__ = "llm_records"
    __table_args__ = (Index("ix_llm_records_org_ts", "organization_id", "ts"),)

    id = Column(Integer, primary_key=True)
    call_id = Column(String(36), nullable=False, index=True)
    ts = Column(DateTime, default=datetime.utcnow, nullable=False)
    organization_id = Column(Integer, nullable=True)
    session_id = Column(String(64), nullable=True, index=True)
    task = Column(String(32), nullable=True)
    model = Column(String(256), nullable=True)
    status = Column(String(16), nullable=False, default="ok")
    request_body = Column(Text, nullable=True)
    response_body = Column(Text, nullable=True)
    truncated = Column(Boolean, default=False)

    def to_public(self, *, bodies: bool = True) -> dict:
        out = {
            "id": self.id,
            "call_id": self.call_id,
            "ts": self.ts.isoformat() if self.ts else None,
            "session_id": self.session_id,
            "task": self.task,
            "model": self.model,
            "status": self.status,
            "truncated": bool(self.truncated),
            "request_bytes": len(self.request_body or ""),
            "response_bytes": len(self.response_body or ""),
        }
        if bodies:
            out["request_body"] = self.request_body or ""
            out["response_body"] = self.response_body or ""
        return out
