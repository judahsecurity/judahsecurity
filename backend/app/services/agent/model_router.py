"""
Task -> model routing.

Maps a *task category* (reasoning, offensive, report) to a concrete
``provider:model`` for a given organization, then builds the chat model via the
provider-agnostic factory using the org's own key (bring-your-own-key).

Resolution precedence for a task, most specific first:

1. Per-org agent config ``task_models[<task>]``      (e.g. "anthropic:claude-sonnet-4-6")
2. Per-org agent config legacy ``llm_provider`` + ``llm_model``
3. Global defaults from ``settings`` (AI_PROVIDER + that provider's model)

Resilience (keep the product usable when a customer's preferred LLM is down):

- Preferred cloud provider has no API key → try other configured cloud keys, then Ollama
- Cloud call fails with credit/quota/billing/auth errors → retry remaining cloud
  providers that have keys, then Ollama
- Soft degrade notice is recorded (ContextVar) so the API can warn without failing

Keys are resolved separately per provider and passed only to the SDK client.
"""

from __future__ import annotations

import re
import hashlib
import logging
import threading
import time
from collections import OrderedDict
from contextvars import ContextVar
from typing import Any, List, Optional
from urllib.parse import urlparse
from urllib.request import urlopen

from langchain_core.callbacks import (
    AsyncCallbackManagerForLLMRun,
    CallbackManagerForLLMRun,
)
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import BaseMessage
from langchain_core.outputs import ChatResult
from pydantic import ConfigDict, Field

from app.core.config import settings
from app.models.api_config import (
    KEYLESS_LLM_PROVIDERS,
    ExternalService,
    resolve_llm_key,
)
from app.services.agent.llm_factory import (
    DEFAULT_MODEL_BY_PROVIDER,
    build_chat_model,
    parse_model_spec,
)

logger = logging.getLogger(__name__)


# Soft notice when a call degraded to a fallback provider (request-scoped).
_llm_degrade_notice: ContextVar[Optional[str]] = ContextVar(
    "llm_degrade_notice", default=None
)


def note_llm_degraded(message: str) -> None:
    """Record a customer-visible soft warning for the current request."""
    _llm_degrade_notice.set(message)


def consume_llm_degrade_notice() -> Optional[str]:
    """Return and clear any degrade notice for this request."""
    notice = _llm_degrade_notice.get()
    _llm_degrade_notice.set(None)
    return notice


# ── Task categories ───────────────────────────────────────────────────────
class LLMTask:
    REASONING = "reasoning"   # agent planning / analysis / orchestration
    OFFENSIVE = "offensive"   # exploit agents, pentest, red-team (Claude-leaning)
    REPORT = "report"         # findings write-up / summarization
    RECON = "recon"           # fireteam recon/coverage — cheaper model
    VISION = "vision"         # screenshot -> text summary (image never reaches the agent)

ALL_TASKS = (LLMTask.REASONING, LLMTask.OFFENSIVE, LLMTask.REPORT, LLMTask.RECON)

# Prefer these clouds (in order) when the primary is unavailable / out of credits.
_CLOUD_FALLBACK_ORDER = (
    ExternalService.OPENAI,
    ExternalService.GROQ,
    ExternalService.DEEPSEEK,
    ExternalService.KIMI,
    ExternalService.OPENROUTER,
    ExternalService.ANTHROPIC,
)

# Cache Ollama reachability briefly so we don't probe on every LLM call.
_OLLAMA_REACHABLE_CACHE: dict[str, tuple[bool, float]] = {}
_OLLAMA_REACHABLE_TTL_SECONDS = 30.0

# Substrings that indicate the cloud provider rejected the call for billing /
# quota / auth reasons (not transient overload). Matched case-insensitively
# against the exception message + type name. These trigger provider cascade.
_CREDIT_QUOTA_MARKERS = (
    "credit balance is too low",
    "credit balance",
    "plans & billing",
    "plans and billing",
    "purchase credits",
    "insufficient_quota",
    "insufficient quota",
    "exceeded your current quota",
    "exceeded your quota",
    "billing hard limit",
    "billing_not_active",
    "payment required",
    "usage limit",
    "quota exceeded",
    "out of credits",
    "no credits",
    # Invalid / revoked / missing cloud keys — keep serving via another provider
    "authentication_error",
    "api key is invalid",
    "invalid api key",
    "invalid x-api-key",
    "incorrect api key",
    "invalid_api_key",
    "unauthorized",
)


def _settings_key_for_provider(provider: str) -> Optional[str]:
    """Final key fallback from global settings (covers local .env where keys are
    loaded into ``settings`` but not necessarily ``os.environ``)."""
    if provider == ExternalService.ANTHROPIC:
        return getattr(settings, "ANTHROPIC_API_KEY", None)
    if provider == ExternalService.OPENAI:
        return getattr(settings, "OPENAI_API_KEY", None)
    if provider == ExternalService.DEEPSEEK:
        return getattr(settings, "DEEPSEEK_API_KEY", None)
    if provider == ExternalService.KIMI:
        return getattr(settings, "MOONSHOT_API_KEY", None)
    if provider == ExternalService.GROQ:
        return getattr(settings, "GROQ_API_KEY", None)
    if provider == ExternalService.OPENROUTER:
        return getattr(settings, "OPENROUTER_API_KEY", None)
    return None


def _global_default_spec() -> str:
    """Build a ``provider:model`` spec from global settings."""
    provider = (getattr(settings, "AI_PROVIDER", "") or "").strip().lower()
    if provider == ExternalService.OPENAI:
        model = getattr(settings, "OPENAI_MODEL", "") or DEFAULT_MODEL_BY_PROVIDER[ExternalService.OPENAI]
        return f"{ExternalService.OPENAI}:{model}"
    if provider == ExternalService.DEEPSEEK:
        model = getattr(settings, "DEEPSEEK_MODEL", "") or DEFAULT_MODEL_BY_PROVIDER[ExternalService.DEEPSEEK]
        return f"{ExternalService.DEEPSEEK}:{model}"
    if provider == ExternalService.KIMI:
        model = getattr(settings, "KIMI_MODEL", "") or DEFAULT_MODEL_BY_PROVIDER[ExternalService.KIMI]
        return f"{ExternalService.KIMI}:{model}"
    if provider == ExternalService.GROQ:
        model = getattr(settings, "GROQ_MODEL", "") or DEFAULT_MODEL_BY_PROVIDER[ExternalService.GROQ]
        return f"{ExternalService.GROQ}:{model}"
    if provider == ExternalService.OLLAMA:
        model = getattr(settings, "OLLAMA_MODEL", "") or DEFAULT_MODEL_BY_PROVIDER[ExternalService.OLLAMA]
        return f"{ExternalService.OLLAMA}:{model}"
    # Default/anthropic.
    model = getattr(settings, "ANTHROPIC_MODEL", "") or DEFAULT_MODEL_BY_PROVIDER[ExternalService.ANTHROPIC]
    return f"{ExternalService.ANTHROPIC}:{model}"


def global_runtime_model_spec() -> Optional[tuple[str, str]]:
    """Select the process-default model from configured keys or local Ollama.

    Used by agent startup and the status endpoint so both report the same
    provider. Organization-specific task routing happens separately per call.
    """
    provider, model = parse_model_spec(_global_default_spec())
    if provider == ExternalService.OLLAMA:
        if ollama_fallback_available():
            return provider, model
    elif _settings_key_for_provider(provider):
        return provider, model

    for alternate in _CLOUD_FALLBACK_ORDER:
        if alternate != provider and _settings_key_for_provider(alternate):
            return alternate, _default_model_for_provider(alternate)

    if ollama_fallback_available():
        return ExternalService.OLLAMA, _ollama_fallback_model_name()
    return None


def resolve_model_spec_for_task(agent_config: Optional[dict], task: str) -> str:
    """Return the ``provider:model`` spec for ``task`` given an org agent config.

    ``agent_config`` is the merged per-org ``MODULE_AGENT`` config (or None).
    """
    cfg = agent_config or {}

    task_models = cfg.get("task_models") or {}
    if isinstance(task_models, dict):
        spec = task_models.get(task) or task_models.get("default")
        if not spec and task == LLMTask.RECON:
            spec = task_models.get(LLMTask.REPORT)
        if spec:
            return str(spec)

    # Recon defaults to Haiku when the org has not set a per-task model and the
    # global provider is Anthropic — flagship stays on offensive/reasoning.
    if task == LLMTask.RECON:
        provider = (cfg.get("llm_provider") or "").strip().lower() or (
            (getattr(settings, "AI_PROVIDER", "") or "").strip().lower()
        )
        if provider in ("", ExternalService.ANTHROPIC, "anthropic"):
            return "anthropic:claude-haiku-4-5"

    # Legacy single-model fields.
    provider = (cfg.get("llm_provider") or "").strip().lower()
    model = (cfg.get("llm_model") or "").strip()
    if provider and model:
        return f"{provider}:{model}"
    if model:  # model without provider -> let the factory infer default provider
        return model

    return _global_default_spec()


def _ollama_probe_url() -> str:
    base = (getattr(settings, "OLLAMA_BASE_URL", None) or "http://127.0.0.1:11434/v1").rstrip("/")
    # ChatOpenAI uses .../v1; Ollama native health is on the host root /api/tags.
    if base.endswith("/v1"):
        root = base[:-3]
    else:
        parsed = urlparse(base)
        root = f"{parsed.scheme}://{parsed.netloc}"
    return f"{root}/api/tags"


def ollama_is_reachable(timeout: float = 0.75) -> bool:
    """Return True if a local Ollama daemon responds (cached briefly)."""
    url = _ollama_probe_url()
    now = time.monotonic()
    cached = _OLLAMA_REACHABLE_CACHE.get(url)
    if cached and (now - cached[1]) < _OLLAMA_REACHABLE_TTL_SECONDS:
        return cached[0]

    ok = False
    try:
        with urlopen(url, timeout=timeout) as resp:  # nosec B310 — fixed local admin URL
            ok = 200 <= getattr(resp, "status", 200) < 300
    except Exception:
        ok = False

    _OLLAMA_REACHABLE_CACHE[url] = (ok, now)
    return ok


def clear_ollama_reachability_cache() -> None:
    """Force the next Ollama probe to hit the network."""
    _OLLAMA_REACHABLE_CACHE.clear()


def is_llm_credit_or_quota_error(exc: BaseException) -> bool:
    """True when a provider rejected the call for billing / quota / bad API key.

    Auth failures are included so a revoked or invalid Anthropic/OpenAI key
    still falls through to local Ollama when fallback is enabled.
    """
    parts = [str(exc), type(exc).__name__]
    cause = getattr(exc, "__cause__", None)
    if cause is not None:
        parts.append(str(cause))
        parts.append(type(cause).__name__)
    # Anthropic / OpenAI SDK errors often stash the body on `.body` or `.message`
    for attr in ("message", "body", "response"):
        val = getattr(exc, attr, None)
        if val is not None:
            parts.append(str(val))
    for arg in getattr(exc, "args", ()) or ():
        parts.append(str(arg))
    haystack = " ".join(parts).lower()
    if any(marker in haystack for marker in _CREDIT_QUOTA_MARKERS):
        return True
    # HTTP 402 Payment Required, 401 Unauthorized (invalid key)
    status = getattr(exc, "status_code", None) or getattr(exc, "status", None)
    if status in (401, 402):
        return True
    name = type(exc).__name__.lower()
    if "authentication" in name or "permissiondenied" in name:
        return True
    from app.services.agent.llm_errors import classify_llm_error, is_hard_error

    return is_hard_error(classify_llm_error(exc))


def _default_model_for_provider(provider: str) -> str:
    if provider == ExternalService.ANTHROPIC:
        return getattr(settings, "ANTHROPIC_MODEL", None) or DEFAULT_MODEL_BY_PROVIDER[provider]
    if provider == ExternalService.OPENAI:
        return getattr(settings, "OPENAI_MODEL", None) or DEFAULT_MODEL_BY_PROVIDER[provider]
    if provider == ExternalService.DEEPSEEK:
        return getattr(settings, "DEEPSEEK_MODEL", None) or DEFAULT_MODEL_BY_PROVIDER[provider]
    if provider == ExternalService.KIMI:
        return getattr(settings, "KIMI_MODEL", None) or DEFAULT_MODEL_BY_PROVIDER[provider]
    if provider == ExternalService.GROQ:
        return getattr(settings, "GROQ_MODEL", None) or DEFAULT_MODEL_BY_PROVIDER[provider]
    if provider == ExternalService.OLLAMA:
        return _ollama_fallback_model_name()
    return DEFAULT_MODEL_BY_PROVIDER.get(provider, "")


def _ollama_fallback_model_name() -> str:
    return (
        getattr(settings, "OLLAMA_MODEL", None)
        or DEFAULT_MODEL_BY_PROVIDER[ExternalService.OLLAMA]
    )


def ollama_fallback_available() -> bool:
    """True when credit/key fallback to Ollama is enabled and the daemon responds."""
    if not getattr(settings, "OLLAMA_FALLBACK_ENABLED", True):
        return False
    return ollama_is_reachable()


def llm_egress_proxy_url(organization_id: Optional[int]) -> Optional[str]:
    """Egress proxy for LLM provider clients (P49): the org's setting, else
    ``LLM_EGRESS_PROXY_URL``; None for direct. Ollama never uses it."""
    try:
        from app.services.agent.traffic_shaping_store import llm_egress_proxy

        return llm_egress_proxy(organization_id) or None
    except Exception:
        logger.debug("LLM egress proxy lookup failed", exc_info=True)
        return None


def build_ollama_chat_model(
    *,
    temperature: Optional[float] = 0,
    max_tokens: Optional[int] = None,
    timeout: Optional[float] = 120,
    max_retries: int = 2,
) -> BaseChatModel:
    """Construct the configured local Ollama chat model."""
    return build_chat_model(
        ExternalService.OLLAMA,
        _ollama_fallback_model_name(),
        "ollama",
        temperature=temperature,
        max_tokens=max_tokens,
        timeout=timeout,
        max_retries=max_retries,
    )


def _customer_friendly_degrade_message(failed_provider: str, next_label: str) -> str:
    return (
        f"Your preferred AI provider ({failed_provider}) is unavailable "
        f"(credits exhausted or invalid API key). Continuing with {next_label} "
        f"so the product keeps working — top up or update the key when you can."
    )


class _ProviderBreakers:
    """Process-wide circuit breakers for LLM credentials.

    When one task finds a provider key out of credit or revoked, every other
    task in this process skips that key for a cooling-off period instead of
    rediscovering the failure on its own call. Breakers are keyed by provider,
    model and a hash of the key, so one organization's bad key never affects
    another organization's chain.

    Each key also carries health metadata for the pool health view: a
    non-secret label, the owning organization, consecutive failures, the last
    error class and the last success/failure times. Transient failures open
    the breaker only after ``LLM_SOFT_FAIL_TRIP_AFTER`` consecutive ones (0 =
    never); quota/billing/auth failures open it at once.
    """

    # Cooling-off per consecutive trip: 1 min, 5 min, then 30 min.
    LADDER = (60.0, 300.0, 1800.0)
    MAX_TRACKED = 4096

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._trips: dict[str, int] = {}
        self._open_until: dict[str, float] = {}
        self._meta: "OrderedDict[str, dict]" = OrderedDict()

    def is_open(self, key: str) -> bool:
        if not key:
            return False
        with self._lock:
            return self._open_until.get(key, 0.0) > time.monotonic()

    def trip(self, key: str) -> None:
        if not key:
            return
        with self._lock:
            self._trip_locked(key)

    def _trip_locked(self, key: str) -> None:
        trips = self._trips.get(key, 0)
        self._trips[key] = trips + 1
        cool = self.LADDER[min(trips, len(self.LADDER) - 1)]
        self._open_until[key] = time.monotonic() + cool

    def reset(self, key: str) -> None:
        if not key:
            return
        with self._lock:
            self._trips.pop(key, None)
            self._open_until.pop(key, None)
            meta = self._meta.get(key)
            if meta is not None:
                meta["consecutive_failures"] = 0

    def clear(self) -> None:
        with self._lock:
            self._trips.clear()
            self._open_until.clear()
            self._meta.clear()

    def _meta_locked(self, key: str, label: str, org: Optional[int]) -> dict:
        meta = self._meta.get(key)
        if meta is None:
            meta = {"label": label, "organization_id": org, "consecutive_failures": 0,
                    "total_failures": 0, "total_successes": 0, "last_error_class": None,
                    "last_error_at": None, "last_success_at": None}
            self._meta[key] = meta
            while len(self._meta) > self.MAX_TRACKED:
                self._meta.popitem(last=False)
        if label:
            meta["label"] = label
        if org is not None:
            meta["organization_id"] = org
        self._meta.move_to_end(key)
        return meta

    def record_success(self, key: str, *, label: str = "", org: Optional[int] = None) -> None:
        if not key:
            return
        with self._lock:
            self._trips.pop(key, None)
            self._open_until.pop(key, None)
            meta = self._meta_locked(key, label, org)
            meta["consecutive_failures"] = 0
            meta["total_successes"] += 1
            meta["last_success_at"] = time.time()

    def record_failure(self, key: str, *, label: str = "", org: Optional[int] = None,
                       error_class: str = "unknown", hard: bool = False) -> bool:
        """Count one failure; returns True when this failure opened the breaker."""
        if not key:
            return False
        threshold = int(getattr(settings, "LLM_SOFT_FAIL_TRIP_AFTER", 0) or 0)
        with self._lock:
            meta = self._meta_locked(key, label, org)
            meta["consecutive_failures"] += 1
            meta["total_failures"] += 1
            meta["last_error_class"] = error_class
            meta["last_error_at"] = time.time()
            if hard or (threshold > 0 and meta["consecutive_failures"] >= threshold):
                self._trip_locked(key)
                return True
        return False

    @staticmethod
    def public_id(key: str) -> str:
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]

    def snapshot(self, organization_id: Optional[int] = None, *, all_orgs: bool = False) -> List[dict]:
        now = time.monotonic()
        rows = []
        with self._lock:
            keys = list(self._meta.keys()) + [k for k in self._open_until if k not in self._meta]
            for key in keys:
                meta = self._meta.get(key) or {"label": key.split("|", 1)[0],
                                               "organization_id": None}
                if not all_orgs and meta.get("organization_id") != organization_id:
                    continue
                remaining = max(0.0, self._open_until.get(key, 0.0) - now)
                rows.append({
                    "id": self.public_id(key),
                    "label": meta.get("label") or key.split("|", 1)[0],
                    "organization_id": meta.get("organization_id"),
                    "open": remaining > 0,
                    "cooldown_remaining_s": round(remaining, 1),
                    "trips": self._trips.get(key, 0),
                    "consecutive_failures": meta.get("consecutive_failures", 0),
                    "total_failures": meta.get("total_failures", 0),
                    "total_successes": meta.get("total_successes", 0),
                    "last_error_class": meta.get("last_error_class"),
                    "last_error_at": meta.get("last_error_at"),
                    "last_success_at": meta.get("last_success_at"),
                })
        return rows

    def reset_public(self, ids: Optional[List[str]], organization_id: Optional[int],
                     *, all_orgs: bool = False) -> int:
        """Close breakers by public id (or every breaker of the org when ids is None)."""
        count = 0
        with self._lock:
            keys = set(self._meta.keys()) | set(self._open_until.keys())
            for key in keys:
                meta = self._meta.get(key) or {}
                if not all_orgs and meta.get("organization_id") != organization_id:
                    continue
                if ids is not None and self.public_id(key) not in ids:
                    continue
                self._trips.pop(key, None)
                self._open_until.pop(key, None)
                if key in self._meta:
                    self._meta[key]["consecutive_failures"] = 0
                count += 1
        return count


_PROVIDER_BREAKERS = _ProviderBreakers()


def provider_breaker_key(label: str, api_key: Optional[str]) -> str:
    """Breaker identity for one credential; empty (untracked) without a key."""
    if not api_key:
        return ""
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:16]
    return f"{label}|{digest}"


def reset_provider_breakers() -> None:
    """Close every breaker (tests and operator key rotation)."""
    _PROVIDER_BREAKERS.clear()


# ── Provider rotation ─────────────────────────────────────────────────────
# ARTEX-style spreading of parallel work: successive specialist runs in one
# session get providers A, B, A, B instead of all sharing one rate limit.
# Enabled by ``settings.AGENT_PROVIDER_ROTATION`` and only for callers that
# pass a ``rotation_scope`` to :func:`get_llm_for_task` (one call per run).

ROTATION_CONFIG_KEY = "rotation"

# Tasks that may rotate. Vision is excluded: not every provider reads images.
_ROTATABLE_TASKS = frozenset(ALL_TASKS)

# Cheap-tier model per provider for RECON. A provider without one sits out an
# implicit recon pool so rotation never moves recon onto a flagship model.
_RECON_MODEL_BY_PROVIDER = {
    ExternalService.ANTHROPIC: "claude-haiku-4-5",
    ExternalService.OPENAI: "gpt-4o-mini",
}


class RotationCandidate:
    """One provider/model the rotation may assign. The key is never printed."""

    __slots__ = ("provider", "model", "api_key")

    def __init__(self, provider: str, model: str, api_key: str) -> None:
        self.provider = provider
        self.model = model
        self.api_key = api_key

    @property
    def label(self) -> str:
        return f"{self.provider}:{self.model}"

    @property
    def breaker_key(self) -> str:
        return provider_breaker_key(self.label, self.api_key)

    def __repr__(self) -> str:
        return f"RotationCandidate({self.label})"


class _ProviderRotation:
    """Round-robin cursors keyed by (organization, scope, task).

    ``pick`` never awaits, so concurrent asyncio tasks cannot interleave inside
    it; the lock also covers worker threads. Cursors are bounded LRU so a
    long-lived process does not keep every session forever.
    """

    MAX_SCOPES = 4096

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next: "OrderedDict[tuple, int]" = OrderedDict()

    def pick(self, scope: tuple, available: List[bool]) -> Optional[int]:
        """Return the next available pool index after this scope's cursor."""
        n = len(available)
        if not n:
            return None
        with self._lock:
            start = self._next.get(scope, 0) % n
            for step in range(n):
                index = (start + step) % n
                if available[index]:
                    self._next[scope] = index + 1
                    self._next.move_to_end(scope)
                    while len(self._next) > self.MAX_SCOPES:
                        self._next.popitem(last=False)
                    return index
        return None

    def clear(self) -> None:
        with self._lock:
            self._next.clear()


_PROVIDER_ROTATION = _ProviderRotation()


def reset_provider_rotation() -> None:
    """Forget every rotation cursor (tests)."""
    _PROVIDER_ROTATION.clear()


def provider_rotation_enabled() -> bool:
    return bool(getattr(settings, "AGENT_PROVIDER_ROTATION", False))


def _resolve_key(db, provider: str, organization_id: Optional[int]) -> Optional[str]:
    """The same key lookup ``get_llm_for_task`` uses: org key, then settings."""
    return resolve_llm_key(db, provider, organization_id) or _settings_key_for_provider(provider)


def _rotation_entries(cfg: dict, task: str, base_provider: str, base_model: str) -> List[tuple[str, str]]:
    """Ordered ``(provider, model)`` choices for ``task`` before key checks.

    ``task_models["rotation"]`` may be a list of provider names (models follow
    the task's tier) or a dict of task -> list of exact ``provider:model``
    specs (``"default"`` applies to tasks it does not name). Without it the
    pool is the task's own provider plus every cloud provider in fallback order.
    """

    def tier_model(provider: str) -> Optional[str]:
        if provider == base_provider:
            return base_model
        if task == LLMTask.RECON:
            return _RECON_MODEL_BY_PROVIDER.get(provider)
        return _default_model_for_provider(provider) or None

    task_models = cfg.get("task_models") if isinstance(cfg.get("task_models"), dict) else {}
    configured = task_models.get(ROTATION_CONFIG_KEY)
    entries: List[tuple[str, str]] = []
    if isinstance(configured, dict):
        specs = configured.get(task) or configured.get("default") or []
        if isinstance(specs, (list, tuple)):
            for spec in specs:
                if isinstance(spec, str) and spec.strip():
                    entries.append(parse_model_spec(spec))
    elif isinstance(configured, (list, tuple)):
        for name in configured:
            provider = str(name or "").split(":", 1)[0].strip().lower()
            model = tier_model(provider) if provider else None
            if model:
                entries.append((provider, model))
    else:
        for provider in (base_provider, *_CLOUD_FALLBACK_ORDER):
            model = tier_model(provider)
            if model:
                entries.append((provider, model))

    seen: set[tuple[str, str]] = set()
    unique = []
    for entry in entries:
        if entry not in seen:
            seen.add(entry)
            unique.append(entry)
    return unique


def rotation_pool_for_task(
    db, organization_id: Optional[int], agent_config: Optional[dict], task: str,
) -> List[RotationCandidate]:
    """The org's keyed cloud providers that may serve ``task`` (bring-your-own-key)."""
    cfg = agent_config or {}
    spec = resolve_model_spec_for_task(cfg, task)
    if spec.strip().lower().startswith("profile:"):
        spec = _global_default_spec()
    base_provider, base_model = parse_model_spec(spec)
    pool: List[RotationCandidate] = []
    for provider, model in _rotation_entries(cfg, task, base_provider, base_model):
        if provider in KEYLESS_LLM_PROVIDERS:
            continue
        api_key = _resolve_key(db, provider, organization_id)
        if api_key:
            pool.append(RotationCandidate(provider, model, api_key))
    return pool


def pick_rotation_candidate(
    db,
    organization_id: Optional[int],
    agent_config: Optional[dict],
    task: str,
    scope: str,
) -> Optional[RotationCandidate]:
    """Next provider for one run in ``scope``, or None to keep normal routing.

    None when rotation is off, the task does not rotate, fewer than two keyed
    providers exist, or every provider's breaker is open.
    """
    if not provider_rotation_enabled() or task not in _ROTATABLE_TASKS:
        return None
    pool = rotation_pool_for_task(db, organization_id, agent_config, task)
    if len(pool) < 2:
        return None
    available = [not _PROVIDER_BREAKERS.is_open(c.breaker_key) for c in pool]
    index = _PROVIDER_ROTATION.pick((organization_id, scope or "", task), available)
    return pool[index] if index is not None else None


def resolved_model_label(llm: Any) -> str:
    """``provider:model`` the router assigned (wrapper primary), else the SDK model."""
    label = getattr(llm, "primary_label", None)
    if isinstance(label, str) and label:
        return label
    for attr in ("model_name", "model", "model_id"):
        value = getattr(llm, attr, None)
        if isinstance(value, str) and value:
            return value
    return ""


def adapt_messages(llm, messages):
    """Per-provider message shape (prompt-cache blocks only for Anthropic)."""
    from app.services.agent.prompt_cache import adapt_messages as _adapt

    return _adapt(llm, messages)


# Bound by the planner as ``decision_tool=<OpenAI-format tool dict>`` so every
# model in a fallback chain receives the tool in its own provider's format.
DECISION_TOOL_KWARG = "decision_tool"


# Anthropic models that return a 400 for a forced tool_choice ("any" or a
# named tool). They get the decision tool with tool_choice "auto"; a reply
# without the tool call is still parsed as text.
_NO_FORCED_TOOL_CHOICE = re.compile(
    r"claude-(?:opus-5-5|sonnet-5-5|fable-5-[12]|mythos-5-[12])(?:$|[^0-9])")


def forced_tool_choice_rejected(llm) -> bool:
    model = str(getattr(llm, "model", "") or getattr(llm, "model_name", "") or "")
    return bool(_NO_FORCED_TOOL_CHOICE.search(model))


def per_model_kwargs(llm, kwargs: dict) -> dict:
    """Expand a ``decision_tool`` request into this model's tool-call kwargs.

    A model that cannot bind tools gets none and answers in text, which the
    planner still parses.
    """
    if DECISION_TOOL_KWARG not in kwargs:
        return kwargs
    out = dict(kwargs)
    tool = out.pop(DECISION_TOOL_KWARG)
    if not tool:
        return out
    try:
        choice = "auto" if forced_tool_choice_rejected(llm) else tool["function"]["name"]
        bound = llm.bind_tools([tool], tool_choice=choice)
    except Exception:
        logger.debug("model %s cannot bind the decision tool", type(llm).__name__)
        return out
    out.update(getattr(bound, "kwargs", None) or {})
    return out


def _label_parts(label: str) -> tuple[str, str]:
    provider, _, model = (label or "").partition(":")
    if provider == "profile":
        _, _, model = model.partition(":")
    return provider, model


def _affinity_digest(organization_id: Any, session_id: str) -> str:
    """Stable, non-reversible per-session routing value (no prompt content)."""
    return hashlib.sha256(f"{organization_id}:{session_id}".encode("utf-8")).hexdigest()


def _is_openai_wire(llm: Any) -> bool:
    try:
        from langchain_openai import ChatOpenAI
    except ImportError:  # pragma: no cover - dependency guard
        return False
    return isinstance(llm, ChatOpenAI)


# Provider signals that a completion was withheld for content policy reasons.
_REFUSAL_STOP_REASONS = frozenset({
    "refusal",                 # Anthropic stop_reason
    "content_filter",          # OpenAI / Azure / OpenAI-compatible finish_reason
    "safety", "prohibited_content", "blocklist", "spii",  # Gemini finish_reason
})
_REFUSAL_ERROR_MARKERS = (
    "content_filter", "content filter", "content_policy_violation",
    "responsibleaipolicyviolation", "content management policy",
)
_REFUSAL_TEXT = re.compile(
    r"^\s*(?:i'?m sorry|sorry|i apologi[sz]e)?[,.!\s]*(?:but\s+)?i\s+(?:can(?:no|')t|cannot|won'?t|"
    r"am (?:not able|unable)|'m (?:not able|unable)) (?:help|assist|comply|provide|do that|"
    r"continue|engage|support)",
    re.IGNORECASE,
)


def content_refusal_reason(result: Any) -> str:
    """Why a completion counts as a content refusal ("" when it does not).

    Structured provider signals (Anthropic ``stop_reason: refusal``, OpenAI
    ``finish_reason: content_filter``, Gemini safety stops) are always used.
    A short, tool-less reply that is only a refusal sentence counts too when
    ``AGENT_REFUSAL_TEXT_FAILOVER`` is on.
    """
    generations = getattr(result, "generations", None) or []
    if not generations:
        return ""
    gen = generations[0]
    message = getattr(gen, "message", None)
    meta: dict = {}
    for source in (getattr(message, "response_metadata", None), getattr(gen, "generation_info", None)):
        if isinstance(source, dict):
            meta.update(source)
    for key in ("stop_reason", "finish_reason"):
        value = str(meta.get(key) or "").strip().lower()
        if value in _REFUSAL_STOP_REASONS:
            return f"{key}={value}"
    if not getattr(settings, "AGENT_REFUSAL_TEXT_FAILOVER", False):
        return ""
    if getattr(message, "tool_calls", None):
        return ""
    content = getattr(message, "content", "")
    if isinstance(content, list):
        content = " ".join(
            str(part.get("text") or "") if isinstance(part, dict) else str(part) for part in content
        )
    text = str(content or "").strip()
    if not text:
        return "empty_completion" if str(meta.get("stop_reason") or meta.get("finish_reason") or "") else ""
    if len(text) <= 300 and _REFUSAL_TEXT.search(text):
        return "refusal_text"
    return ""


def is_content_refusal_error(exc: BaseException) -> bool:
    """A provider error raised because the prompt or output hit a content filter."""
    haystack = " ".join(
        [str(exc), type(exc).__name__]
        + [str(getattr(exc, attr, "") or "") for attr in ("message", "body", "code")]
    ).lower()
    return any(marker in haystack for marker in _REFUSAL_ERROR_MARKERS)


def _transient_failover(exc: BaseException) -> bool:
    """``LLM_TRANSIENT_FAILOVER`` is on and ``exc`` is a transient failure."""
    if not bool(getattr(settings, "LLM_TRANSIENT_FAILOVER", False)):
        return False
    from app.services.agent.llm_errors import classify_llm_error, is_transient_error

    return is_transient_error(classify_llm_error(exc))


def _refusal_failover_enabled() -> bool:
    return bool(getattr(settings, "AGENT_REFUSAL_FAILOVER", True))


def _rate_limits(meta: dict) -> list:
    if not meta or not (meta.get("rate_per_second") or meta.get("rate_per_minute")):
        return []
    from app.services.agent.llm_rate_limit import limits_of

    return limits_of(meta)


def _is_rate_limited(exc: BaseException) -> bool:
    from app.services.agent.llm_rate_limit import ProfileRateLimited

    return isinstance(exc, ProfileRateLimited)


def _stamp_member_pricing(result: Any, meta: dict) -> None:
    """Record the serving member's own prices on the response message (x2).

    Run and hunt accounting price a call from the response, so a fallback
    member is priced as itself and an organization's profile prices travel
    with its own calls only (never through a process-wide model-name table)."""
    try:
        from app.services.agent.observability import RESPONSE_PRICING_KEY

        message = result.generations[0].message
        metadata = getattr(message, "response_metadata", None)
        if not isinstance(metadata, dict):
            return
        metadata[RESPONSE_PRICING_KEY] = {
            "profile_id": meta.get("profile_id"),
            "prices": dict(meta["prices"]) if isinstance(meta.get("prices"), dict) else None,
        }
    except Exception:
        logger.debug("pricing stamp skipped", exc_info=True)


class ResilientFallbackChatModel(BaseChatModel):
    """Try ``primary``, then each ``fallbacks`` entry on credit/quota/auth errors.

    Product rule: tell the customer their preferred LLM is out of credits, but
    keep the agent functional via another configured cloud key or local Ollama.

    If no fallbacks were attached at construction time (Ollama was still starting),
    we re-probe and lazily attach Ollama on the first credit/auth failure.

    Every attempt is reported to ``llm_usage`` (tokens, cost, latency, error
    class, context sizes) and to the breaker health registry. ``member_meta``
    carries per-member profile id, prices and cache-affinity options;
    ``usage_tags`` carries org / task / agent / session and the records policy.
    """

    primary: Any = Field(exclude=True)
    fallbacks: List[Any] = Field(default_factory=list, exclude=True)
    fallback_labels: List[str] = Field(default_factory=list, exclude=True)
    primary_label: str = "cloud"
    # One breaker key per chain member (primary first); "" = not tracked.
    breaker_keys: List[str] = Field(default_factory=list, exclude=True)
    member_meta: List[dict] = Field(default_factory=list, exclude=True)
    usage_tags: dict = Field(default_factory=dict, exclude=True)
    # Same-member retries for transient errors (after the SDK's own retries).
    transient_retries: int = 0
    backoff_seconds: float = 2.0
    # Per-call member selection (llm_pool): "priority" keeps the chain order,
    # "round_robin" rotates least-recently-used first among equal priorities.
    rotation: str = "priority"
    rotation_key: str = ""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    def model_post_init(self, __context: Any) -> None:
        object.__setattr__(self, "_lazy_ollama_attempted", False)

    @property
    def _llm_type(self) -> str:
        return "resilient-fallback"

    def _ensure_lazy_ollama(self) -> None:
        """On demand: if chain has no Ollama yet, probe and append it."""
        if getattr(self, "_lazy_ollama_attempted", False):
            return
        object.__setattr__(self, "_lazy_ollama_attempted", True)
        labels = list(self.fallback_labels or [])
        if any(str(l).startswith("ollama:") for l in labels) or (
            self.primary_label or ""
        ).startswith("ollama:"):
            return
        clear_ollama_reachability_cache()
        if not ollama_fallback_available():
            logger.warning(
                "Cloud LLM failed and Ollama is not reachable at %s — cannot degrade",
                getattr(settings, "OLLAMA_BASE_URL", ""),
            )
            return
        try:
            ollama = build_ollama_chat_model()
            label = f"ollama:{_ollama_fallback_model_name()}"
            keys = self._breaker_keys()
            object.__setattr__(self, "fallbacks", list(self.fallbacks or []) + [ollama])
            object.__setattr__(self, "fallback_labels", labels + [label])
            object.__setattr__(self, "breaker_keys", keys + [label])
            logger.info("Lazily attached Ollama fallback %s after cloud failure", label)
        except Exception:
            logger.warning("Failed to lazily build Ollama fallback", exc_info=True)

    def _chain(self) -> List[Any]:
        return [self.primary, *list(self.fallbacks or [])]

    def _labels(self) -> List[str]:
        labels = [self.primary_label, *list(self.fallback_labels or [])]
        while len(labels) < len(self._chain()):
            labels.append("fallback")
        return labels

    def _breaker_keys(self) -> List[str]:
        keys = list(self.breaker_keys or [])[: len(self._chain())]
        while len(keys) < len(self._chain()):
            keys.append("")
        return keys

    def _member(self, index: int) -> dict:
        metas = list(self.member_meta or [])
        if index < len(metas) and isinstance(metas[index], dict):
            return metas[index]
        label = self._labels()[index]
        provider, model = _label_parts(label)
        if not model:
            from app.services.agent.observability import model_id

            model = model_id(self._chain()[index])
        return {"label": label, "provider": provider, "model": model}

    def _eligible(self) -> List[int]:
        """Chain positions to try, skipping members whose breaker is open.

        If every member is cooling off, try them all rather than fail without
        a call: the provider may have recovered early.
        """
        keys = self._breaker_keys()
        eligible = [i for i, key in enumerate(keys) if not _PROVIDER_BREAKERS.is_open(key)]
        if not eligible:
            return list(range(len(keys)))
        if eligible[0] != 0:
            labels = self._labels()
            note_llm_degraded(
                _customer_friendly_degrade_message(labels[0], labels[eligible[0]])
            )
        return eligible

    def _plan(self, messages, kwargs) -> List[int]:
        """Members to try for this call: healthy ones (``_eligible``), rotated
        when ``rotation="round_robin"``, minus members whose profile context
        window cannot hold the request (each skip is recorded)."""
        from app.services.agent import llm_pool

        order = self._eligible()
        chain = self._chain()
        metas = [self._member(i) for i in range(len(chain))]
        if self.rotation == "round_robin" and len(order) > 1:
            order = llm_pool.rotate(order, metas, self._breaker_keys(),
                                    self.rotation_key or self._default_rotation_key())
        if not any(m.get("context_window") for m in metas):
            return order
        try:
            tokens = llm_pool.request_tokens(messages, kwargs)
        except Exception:
            return order
        fits, skipped = [], []
        for i in order:
            reason = llm_pool.fit_reason(metas[i], chain[i], tokens)
            (skipped if reason else fits).append((i, reason))
        if not skipped:
            return order
        tags = self.usage_tags or {}
        if not fits:
            # Nothing fits: try only the largest window and let the context
            # guard / provider decide, instead of failing without a call.
            best = max(order, key=lambda i: int(metas[i].get("context_window") or 0) or 10**12)
            for i, reason in skipped:
                if i != best:
                    llm_pool.record_skip(tags.get("organization_id"), tags.get("session_id"),
                                         metas[i], reason, tags=tags, messages=messages,
                                         kwargs=kwargs)
            return [best]
        for i, reason in skipped:
            llm_pool.record_skip(tags.get("organization_id"), tags.get("session_id"), metas[i],
                                 reason, tags=tags, messages=messages, kwargs=kwargs)
        return [i for i, _ in fits]

    def _default_rotation_key(self) -> str:
        tags = self.usage_tags or {}
        return f"{tags.get('organization_id')}|{tags.get('session_id') or ''}|{tags.get('task') or ''}"

    def _call_kwargs(self, llm: Any, meta: dict, kwargs: dict) -> dict:
        out = per_model_kwargs(llm, kwargs)
        affinity = meta.get("affinity") or {}
        if not affinity or not _is_openai_wire(llm):
            return out
        # P54: per-profile extra top-level request arguments. Caller-set keys in
        # this call win over the profile's, so affinity (prompt_cache_key) and
        # core fields are never clobbered by a stored extra_body.
        profile_extra = affinity.get("extra_body")
        if profile_extra:
            out["extra_body"] = {**dict(profile_extra), **(out.get("extra_body") or {})}
        from app.services.agent.llm_usage import current_session_id

        session_id = self.usage_tags.get("session_id") or current_session_id()
        if not session_id:
            return out
        digest = _affinity_digest(self.usage_tags.get("organization_id"), str(session_id))
        if affinity.get("prompt_cache_key"):
            out["extra_body"] = {**(out.get("extra_body") or {}), "prompt_cache_key": digest[:64]}
        header = affinity.get("session_header")
        if header:
            out["extra_headers"] = {**(out.get("extra_headers") or {}), header: digest[:32]}
        return out

    def _report(self, meta: dict, messages, kwargs, result, error, error_class, started) -> None:
        from app.services.agent.llm_usage import report_call

        report_call(
            tags=self.usage_tags or {}, member=meta, messages=messages, kwargs=kwargs,
            result=result, error=error, error_class=error_class,
            latency_ms=int((time.monotonic() - started) * 1000),
        )

    def _attempt_sync(self, index, llm, messages, stop, run_manager, kwargs) -> ChatResult:
        from app.services.agent.llm_errors import classify_llm_error, is_transient_error

        meta = self._member(index)
        limits = _rate_limits(meta)
        attempt = 0
        while True:
            if limits:
                # f6: shared per-profile rate limit; raises ProfileRateLimited.
                from app.services.agent.llm_rate_limit import acquire

                acquire(meta.get("profile_id"), limits)
            started = time.monotonic()
            try:
                result = llm._generate(
                    adapt_messages(llm, messages), stop=stop, run_manager=run_manager,
                    **self._call_kwargs(llm, meta, kwargs)
                )
            except Exception as exc:
                error_class = classify_llm_error(exc)
                self._report(meta, messages, kwargs, None, exc, error_class, started)
                if is_transient_error(error_class) and attempt < int(self.transient_retries or 0):
                    time.sleep(float(self.backoff_seconds or 0) * (2 ** attempt))
                    attempt += 1
                    continue
                raise
            self._report(meta, messages, kwargs, result, None, None, started)
            _stamp_member_pricing(result, meta)
            return result

    async def _attempt_async(self, index, llm, messages, stop, run_manager, kwargs) -> ChatResult:
        import asyncio

        from app.services.agent.llm_errors import classify_llm_error, is_transient_error

        meta = self._member(index)
        limits = _rate_limits(meta)
        attempt = 0
        while True:
            if limits:
                from app.services.agent.llm_rate_limit import acquire_async

                await acquire_async(meta.get("profile_id"), limits)
            started = time.monotonic()
            try:
                result = await llm._agenerate(
                    adapt_messages(llm, messages), stop=stop, run_manager=run_manager,
                    **self._call_kwargs(llm, meta, kwargs)
                )
            except Exception as exc:
                error_class = classify_llm_error(exc)
                self._report(meta, messages, kwargs, None, exc, error_class, started)
                if is_transient_error(error_class) and attempt < int(self.transient_retries or 0):
                    await asyncio.sleep(float(self.backoff_seconds or 0) * (2 ** attempt))
                    attempt += 1
                    continue
                raise
            self._report(meta, messages, kwargs, result, None, None, started)
            _stamp_member_pricing(result, meta)
            return result

    def _on_success(self, index: int) -> None:
        if self.rotation == "round_robin":
            from app.services.agent import llm_pool

            llm_pool.note_used(self.rotation_key or self._default_rotation_key(),
                               llm_pool.member_key(self._member(index),
                                                   self._breaker_keys()[index], index))
        _PROVIDER_BREAKERS.record_success(
            self._breaker_keys()[index], label=self._labels()[index],
            org=self.usage_tags.get("organization_id"),
        )

    def _on_failure(self, index: int, exc: BaseException) -> bool:
        """Record the failure; True when the chain should advance past it."""
        from app.services.agent.llm_errors import classify_llm_error

        hard = is_llm_credit_or_quota_error(exc)
        tripped = _PROVIDER_BREAKERS.record_failure(
            self._breaker_keys()[index], label=self._labels()[index],
            org=self.usage_tags.get("organization_id"),
            error_class=classify_llm_error(exc), hard=hard,
        )
        return hard or tripped

    def _run_chain_sync(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]],
        run_manager: Optional[CallbackManagerForLLMRun],
        **kwargs: Any,
    ) -> ChatResult:
        last_exc: Optional[BaseException] = None
        attempted_lazy = False
        while True:
            chain = self._chain()
            labels = self._labels()
            order = self._plan(messages, kwargs)
            for pos, i in enumerate(order):
                llm = chain[i]
                try:
                    result = self._attempt_sync(i, llm, messages, stop, run_manager, kwargs)
                    has_next = pos < len(order) - 1
                    refusal = (content_refusal_reason(result)
                               if has_next and _refusal_failover_enabled() else "")
                    if refusal:
                        # A content refusal is about this request, not the
                        # credential: try the next model for this call only,
                        # without tripping the breaker.
                        logger.warning(
                            "LLM provider %s refused the request (%s); failing over to %s "
                            "for this call", labels[i], refusal, labels[order[pos + 1]],
                        )
                        continue
                    self._on_success(i)
                    return result
                except Exception as exc:
                    last_exc = exc
                    if _is_rate_limited(exc):
                        # f6: this profile is at its configured rate; try the
                        # next member without tripping its breaker.
                        if pos < len(order) - 1:
                            logger.warning("LLM profile %s is at its rate limit; failing over "
                                           "to %s for this call", labels[i],
                                           labels[order[pos + 1]])
                            continue
                        raise
                    if (pos < len(order) - 1 and _refusal_failover_enabled()
                            and is_content_refusal_error(exc)):
                        logger.warning(
                            "LLM provider %s rejected the request by content filter; "
                            "failing over to %s for this call", labels[i], labels[order[pos + 1]],
                        )
                        continue
                    if not self._on_failure(i, exc):
                        if pos < len(order) - 1 and _transient_failover(exc):
                            # Nothing of this member's reply reached the caller
                            # (the chain returns only a whole result), so the
                            # call can go to the next model (P16).
                            logger.warning(
                                "LLM provider %s failed transiently (%s); failing over to %s "
                                "for this call", labels[i], type(exc).__name__,
                                labels[order[pos + 1]],
                            )
                            continue
                        raise
                    # Last pre-built option failed — try lazy Ollama once.
                    if pos >= len(order) - 1:
                        if not attempted_lazy:
                            attempted_lazy = True
                            self._ensure_lazy_ollama()
                            if len(self._chain()) > len(chain):
                                note_llm_degraded(
                                    _customer_friendly_degrade_message(
                                        labels[i], self._labels()[-1]
                                    )
                                )
                                break  # restart while-loop with extended chain
                        raise
                    next_label = labels[order[pos + 1]]
                    logger.warning(
                        "LLM provider %s failed (%s); continuing with %s",
                        labels[i], exc, next_label,
                    )
                    note_llm_degraded(
                        _customer_friendly_degrade_message(labels[i], next_label)
                    )
            else:
                break
        assert last_exc is not None
        raise last_exc

    async def _run_chain_async(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]],
        run_manager: Optional[AsyncCallbackManagerForLLMRun],
        **kwargs: Any,
    ) -> ChatResult:
        last_exc: Optional[BaseException] = None
        attempted_lazy = False
        while True:
            chain = self._chain()
            labels = self._labels()
            order = self._plan(messages, kwargs)
            for pos, i in enumerate(order):
                llm = chain[i]
                try:
                    result = await self._attempt_async(i, llm, messages, stop, run_manager, kwargs)
                    has_next = pos < len(order) - 1
                    refusal = (content_refusal_reason(result)
                               if has_next and _refusal_failover_enabled() else "")
                    if refusal:
                        # A content refusal is about this request, not the
                        # credential: try the next model for this call only,
                        # without tripping the breaker.
                        logger.warning(
                            "LLM provider %s refused the request (%s); failing over to %s "
                            "for this call", labels[i], refusal, labels[order[pos + 1]],
                        )
                        continue
                    self._on_success(i)
                    return result
                except Exception as exc:
                    last_exc = exc
                    if _is_rate_limited(exc):
                        # f6: this profile is at its configured rate; try the
                        # next member without tripping its breaker.
                        if pos < len(order) - 1:
                            logger.warning("LLM profile %s is at its rate limit; failing over "
                                           "to %s for this call", labels[i],
                                           labels[order[pos + 1]])
                            continue
                        raise
                    if (pos < len(order) - 1 and _refusal_failover_enabled()
                            and is_content_refusal_error(exc)):
                        logger.warning(
                            "LLM provider %s rejected the request by content filter; "
                            "failing over to %s for this call", labels[i], labels[order[pos + 1]],
                        )
                        continue
                    if not self._on_failure(i, exc):
                        if pos < len(order) - 1 and _transient_failover(exc):
                            # Nothing of this member's reply reached the caller
                            # (the chain returns only a whole result), so the
                            # call can go to the next model (P16).
                            logger.warning(
                                "LLM provider %s failed transiently (%s); failing over to %s "
                                "for this call", labels[i], type(exc).__name__,
                                labels[order[pos + 1]],
                            )
                            continue
                        raise
                    if pos >= len(order) - 1:
                        if not attempted_lazy:
                            attempted_lazy = True
                            self._ensure_lazy_ollama()
                            if len(self._chain()) > len(chain):
                                note_llm_degraded(
                                    _customer_friendly_degrade_message(
                                        labels[i], self._labels()[-1]
                                    )
                                )
                                break
                        raise
                    next_label = labels[order[pos + 1]]
                    logger.warning(
                        "LLM provider %s failed (%s); continuing with %s",
                        labels[i], exc, next_label,
                    )
                    note_llm_degraded(
                        _customer_friendly_degrade_message(labels[i], next_label)
                    )
            else:
                break
        assert last_exc is not None
        raise last_exc

    def _generate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[CallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> ChatResult:
        return self._run_chain_sync(messages, stop, run_manager, **kwargs)

    async def _agenerate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[AsyncCallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> ChatResult:
        return await self._run_chain_async(messages, stop, run_manager, **kwargs)


# Back-compat alias for earlier import sites.
CreditFallbackChatModel = ResilientFallbackChatModel


def _maybe_fallback_to_ollama(
    provider: str,
    model: str,
    api_key: Optional[str],
) -> tuple[str, str, Optional[str]]:
    """If cloud key is missing, optionally fall back to local Ollama."""
    if provider in KEYLESS_LLM_PROVIDERS:
        return provider, model, api_key or "ollama"

    if api_key:
        return provider, model, api_key

    if not getattr(settings, "OLLAMA_FALLBACK_ENABLED", True):
        return provider, model, api_key

    if not ollama_is_reachable():
        logger.warning(
            "No API key for provider=%s and Ollama is not reachable at %s",
            provider, getattr(settings, "OLLAMA_BASE_URL", ""),
        )
        return provider, model, api_key

    fallback_model = _ollama_fallback_model_name()
    logger.warning(
        "No API key for provider=%s; falling back to local Ollama model=%s",
        provider, fallback_model,
    )
    note_llm_degraded(
        _customer_friendly_degrade_message(provider, f"ollama:{fallback_model}")
    )
    return ExternalService.OLLAMA, fallback_model, "ollama"


def _build_runtime_fallback_models(
    *,
    skip_provider: str,
    db=None,
    organization_id: Optional[int] = None,
    temperature: Optional[float],
    max_tokens: Optional[int],
    timeout: Optional[float],
    max_retries: int,
) -> tuple[List[BaseChatModel], List[str], List[str]]:
    """Build ordered alternate models: other cloud keys, then Ollama.

    Returns the models, their labels and their circuit-breaker keys.
    """
    models: List[BaseChatModel] = []
    labels: List[str] = []
    keys: List[str] = []
    seen = {skip_provider}

    for provider in _CLOUD_FALLBACK_ORDER:
        if provider in seen:
            continue
        api_key = None
        if db is not None:
            api_key = resolve_llm_key(db, provider, organization_id)
        api_key = api_key or _settings_key_for_provider(provider)
        if not api_key:
            continue
        model_name = _default_model_for_provider(provider)
        try:
            models.append(
                build_chat_model(
                    provider, model_name, api_key,
                    temperature=temperature, max_tokens=max_tokens,
                    timeout=timeout, max_retries=max_retries,
                    proxy=llm_egress_proxy_url(organization_id),
                )
            )
            labels.append(f"{provider}:{model_name}")
            keys.append(provider_breaker_key(labels[-1], api_key))
            seen.add(provider)
        except Exception:
            logger.debug("Could not build fallback model for %s", provider, exc_info=True)

    if ExternalService.OLLAMA not in seen and ollama_fallback_available():
        models.append(
            build_ollama_chat_model(
                temperature=temperature,
                max_tokens=max_tokens,
                timeout=timeout,
                max_retries=max_retries,
            )
        )
        labels.append(f"ollama:{_ollama_fallback_model_name()}")
        keys.append(labels[-1])

    return models, labels, keys


def _attach_credit_fallback(
    primary: BaseChatModel,
    provider: str,
    *,
    temperature: Optional[float],
    max_tokens: Optional[int],
    timeout: Optional[float],
    max_retries: int,
    db=None,
    organization_id: Optional[int] = None,
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    usage_tags: Optional[dict] = None,
    retry: Optional[dict] = None,
) -> BaseChatModel:
    """Wrap ``primary`` so credit/auth failures cascade to other providers / Ollama.

    Always wraps non-Ollama primaries — even when no fallbacks are pre-built —
    so a later lazy Ollama probe can still rescue an invalid/out-of-credit key.
    """
    if provider == ExternalService.OLLAMA:
        return primary
    if isinstance(primary, ResilientFallbackChatModel):
        return primary

    fallbacks, labels, keys = _build_runtime_fallback_models(
        skip_provider=provider,
        db=db,
        organization_id=organization_id,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout=timeout,
        max_retries=max_retries,
    )

    primary_label = f"{provider}:{model}" if model else provider
    logger.info(
        "Attached resilient LLM wrapper behind %s (prebuilt fallbacks=%s)",
        primary_label, labels or ["(lazy ollama on failure)"],
    )
    retry = retry or {}
    return ResilientFallbackChatModel(
        primary=primary,
        fallbacks=fallbacks,
        fallback_labels=labels,
        primary_label=primary_label,
        breaker_keys=[provider_breaker_key(primary_label, api_key), *keys],
        usage_tags=dict(usage_tags or {}),
        transient_retries=int(retry.get("transient_retries") or 0),
        backoff_seconds=float(retry.get("backoff_seconds") or 0.0),
    )


# ── Retry policy, profiles and per-run chains ─────────────────────────────

RETRY_CONFIG_KEY = "llm_retry"


def retry_policy(agent_config: Optional[dict]) -> dict:
    """Org retry policy (agent config ``llm_retry``) over global defaults.

    ``max_retries`` is the SDK's own retry count per call; ``transient_retries``
    re-sends to the same model after rate-limit / overload / timeout / network
    errors with exponential ``backoff_seconds``; quota, billing and auth errors
    are never retried on the same key (the chain advances instead).
    """
    raw = (agent_config or {}).get(RETRY_CONFIG_KEY) or {}
    if not isinstance(raw, dict):
        raw = {}

    def _num(name, default, lo, hi, cast=int):
        try:
            value = cast(raw.get(name)) if raw.get(name) is not None else default
        except (TypeError, ValueError):
            value = default
        return max(lo, min(hi, value))

    return {
        "max_retries": _num("max_retries", int(getattr(settings, "LLM_MAX_RETRIES", 2) or 0), 0, 10),
        "transient_retries": _num("transient_retries", 0, 0, 5),
        "backoff_seconds": _num("backoff_seconds", 2.0, 0.0, 60.0, float),
    }


def _usage_tags(db, organization_id, task, agent, session_id, agent_config) -> dict:
    from app.services.agent.llm_usage import records_policy

    return {
        "organization_id": organization_id,
        "task": task,
        "agent": agent,
        "session_id": session_id or None,
        "records": records_policy(agent_config),
    }


def resolve_task_chain(db, organization_id: Optional[int], task: str,
                       agent_config: Optional[dict], session_id: Optional[str]):
    """``(source, profiles, rotate)`` for ``task``.

    ``source`` is ``session_chain`` (the run's launch-time chain), ``profile``
    (a ``task_models`` entry ``profile:<id>``) or ``spec`` (no profile: the
    classic provider:model routing applies). Disabled profiles are skipped.
    """
    from app.services.agent.llm_chain import get_session_chain
    from app.services.agent.llm_profiles import load_profiles, parse_profile_spec

    if session_id and task != LLMTask.VISION:
        chain = get_session_chain(db, session_id)
        if chain and chain.get("profile_ids"):
            profiles = [p for p in load_profiles(db, organization_id, chain["profile_ids"])
                        if p.enabled]
            if profiles:
                return "session_chain", profiles, bool(chain.get("rotate"))
    spec = resolve_model_spec_for_task(agent_config, task)
    profile_id = parse_profile_spec(spec)
    if profile_id is not None:
        profiles = [p for p in load_profiles(db, organization_id, [profile_id]) if p.enabled]
        if profiles:
            return "profile", profiles, False
        logger.warning("task_models %s=%s names a missing or disabled profile; using defaults",
                       task, spec)
    return "spec", [], False


def _profile_breaker_key(profile) -> str:
    return provider_breaker_key(profile.label, profile.get_api_key()) or profile.label


def _order_chain(profiles, rotate: bool, organization_id, session_id, task, rotation_scope):
    order = list(profiles)
    if rotate and rotation_scope is not None and len(order) > 1:
        available = [not _PROVIDER_BREAKERS.is_open(_profile_breaker_key(p)) for p in order]
        index = _PROVIDER_ROTATION.pick(
            (organization_id, f"chain:{session_id or rotation_scope}", task), available)
        if index:
            order = order[index:] + order[:index]
    return order


def session_chain_rotation(db, session_id: Optional[str]) -> str:
    """Per-call rotation mode of the run's launch-time chain (llm_pool)."""
    from app.services.agent.llm_chain import get_session_chain
    from app.services.agent.llm_pool import normalize_rotation

    chain = get_session_chain(db, session_id) if session_id else None
    return normalize_rotation((chain or {}).get("rotation"))


def _build_profile_chain(profiles, *, rotate, organization_id, task, session_id, rotation_scope,
                         temperature, max_tokens, timeout, retry, usage_tags,
                         use_profile_output_cap=False, rotation: str = "priority"):
    from app.services.agent.llm_profiles import affinity_for, build_profile_chat_model
    from app.services.agent.observability import register_model_pricing

    models, labels, keys, metas = [], [], [], []
    for profile in _order_chain(profiles, rotate, organization_id, session_id, task, rotation_scope):
        try:
            llm = build_profile_chat_model(
                profile, temperature=temperature, max_tokens=max_tokens, timeout=timeout,
                max_retries=retry["max_retries"], prefer_profile_cap=use_profile_output_cap,
            )
        except Exception as exc:
            logger.warning("LLM profile %s (%s) could not be built: %s",
                           profile.id, profile.name, type(exc).__name__)
            continue
        prices = profile.prices()
        register_model_pricing(profile.model, prices, profile.id,
                               organization_id=getattr(profile, "organization_id", None))
        models.append(llm)
        labels.append(profile.label)
        keys.append(_profile_breaker_key(profile))
        metas.append({"label": profile.label, "provider": profile.provider, "model": profile.model,
                      "profile_id": profile.id, "prices": prices, "affinity": affinity_for(profile),
                      "context_window": profile.context_window,
                      "max_output_tokens": (getattr(llm, "max_tokens", None)
                                            or profile.max_output_tokens),
                      "priority": profile.priority,
                      "rate_per_second": getattr(profile, "rate_per_second", None),
                      "rate_per_minute": getattr(profile, "rate_per_minute", None)})
    if not models:
        return None
    logger.info("Resolved LLM task=%s org=%s -> profile chain %s", task, organization_id, labels)
    return ResilientFallbackChatModel(
        primary=models[0], fallbacks=models[1:], fallback_labels=labels[1:],
        primary_label=labels[0], breaker_keys=keys, member_meta=metas,
        usage_tags=usage_tags, transient_retries=retry["transient_retries"],
        backoff_seconds=retry["backoff_seconds"], rotation=rotation,
        rotation_key=f"{organization_id}|{session_id or rotation_scope or ''}|{task}",
    )


def describe_task_resolution(db, organization_id: Optional[int], task: str, *,
                             agent_config: Optional[dict] = None,
                             session_id: Optional[str] = None) -> dict:
    """What ``get_llm_for_task`` would use for ``task`` — without building models
    or returning keys. Used by ``GET /agent/sessions/{id}/llm/resolution``."""
    if agent_config is None:
        agent_config = _load_agent_config(db, organization_id)
    source, profiles, rotate = resolve_task_chain(db, organization_id, task, agent_config, session_id)
    if profiles:
        return {
            "task": task, "source": source, "rotate": rotate,
            "rotation": (session_chain_rotation(db, session_id)
                         if source == "session_chain" else "priority"),
            "chain": [{"label": p.label, "profile_id": p.id, "name": p.name,
                       "provider_format": p.provider_format, "model": p.model,
                       "priority": p.priority, "context_window": p.context_window,
                       "extra_body": p.get_extra_body(),
                       "posture_status": getattr(p, "posture_status", "unknown"),
                       "breaker_open": _PROVIDER_BREAKERS.is_open(_profile_breaker_key(p))}
                      for p in profiles],
        }
    spec = resolve_model_spec_for_task(agent_config, task)
    provider, model = parse_model_spec(spec)
    key = resolve_llm_key(db, provider, organization_id) or _settings_key_for_provider(provider)
    label = f"{provider}:{model}"
    return {
        "task": task, "source": "spec", "rotate": provider_rotation_enabled(),
        "spec": spec,
        "chain": [{"label": label, "profile_id": None, "name": label, "provider_format": provider,
                   "model": model, "has_key": bool(key) or provider in KEYLESS_LLM_PROVIDERS,
                   "breaker_open": _PROVIDER_BREAKERS.is_open(provider_breaker_key(label, key))}],
    }


def breaker_snapshot(organization_id: Optional[int], *, all_orgs: bool = False) -> List[dict]:
    return _PROVIDER_BREAKERS.snapshot(organization_id, all_orgs=all_orgs)


def reset_breakers(ids: Optional[List[str]], organization_id: Optional[int],
                   *, all_orgs: bool = False) -> int:
    return _PROVIDER_BREAKERS.reset_public(ids, organization_id, all_orgs=all_orgs)


# ── Shared pool health (G1) ───────────────────────────────────────────────
# Breakers stay per process (a trip in one process does not open the breaker
# in another, as before). Each process publishes its breaker health on the
# coordination heartbeat (``llm_health`` read model); the health view merges
# them, and a reset is broadcast to every process.

LLM_HEALTH_READ_MODEL_TTL = 30.0


def _published_breakers(_key=None) -> dict:
    rows = _PROVIDER_BREAKERS.snapshot(None, all_orgs=True)
    return {"all": rows} if rows else {}


def merged_breaker_snapshot(organization_id: Optional[int]) -> List[dict]:
    """This process's breakers plus those other processes published, one row
    per credential: open if open anywhere, totals summed, newest error kept."""
    rows = [dict(r, processes=1) for r in breaker_snapshot(organization_id)]
    try:
        from app.services import coordination

        remote = coordination.get().read_model("llm_health", "all")
    except Exception:
        remote = []
    by_id = {r["id"]: r for r in rows}
    for entry in remote:
        for row in entry.get("data") or []:
            if not isinstance(row, dict) or row.get("organization_id") != organization_id:
                continue
            mine = by_id.get(row.get("id"))
            if mine is None:
                by_id[row["id"]] = dict(row, processes=1)
                rows.append(by_id[row["id"]])
                continue
            mine["processes"] += 1
            mine["open"] = bool(mine["open"] or row.get("open"))
            mine["cooldown_remaining_s"] = max(mine["cooldown_remaining_s"],
                                               float(row.get("cooldown_remaining_s") or 0))
            mine["trips"] = max(mine["trips"], int(row.get("trips") or 0))
            mine["consecutive_failures"] = max(mine["consecutive_failures"],
                                               int(row.get("consecutive_failures") or 0))
            mine["total_failures"] += int(row.get("total_failures") or 0)
            mine["total_successes"] += int(row.get("total_successes") or 0)
            if (row.get("last_error_at") or 0) > (mine.get("last_error_at") or 0):
                mine["last_error_at"] = row.get("last_error_at")
                mine["last_error_class"] = row.get("last_error_class")
            if (row.get("last_success_at") or 0) > (mine.get("last_success_at") or 0):
                mine["last_success_at"] = row.get("last_success_at")
    return rows


def reset_breakers_everywhere(ids: Optional[List[str]], organization_id: Optional[int]) -> int:
    """Reset here and in every other live process; returns the total count."""
    count = reset_breakers(ids, organization_id)
    try:
        from app.services import coordination

        replies = coordination.get().broadcast_request(
            "llm.reset", {"ids": ids, "organization_id": organization_id})
    except Exception:
        replies = []
    for reply in replies:
        if reply.get("ok"):
            count += int(reply.get("result") or 0)
    return count


def _register_coordination() -> None:
    from app.services.coordination import handler, read_model

    read_model("llm_health", ttl=LLM_HEALTH_READ_MODEL_TTL, periodic=True)(_published_breakers)

    @handler("llm.reset")
    def _on_reset(payload: dict) -> int:
        ids = payload.get("ids")
        return reset_breakers(list(ids) if ids is not None else None, payload.get("organization_id"))


_register_coordination()


def get_llm_for_task(
    db,
    organization_id: Optional[int],
    task: str,
    *,
    agent_config: Optional[dict] = None,
    temperature: Optional[float] = 0,
    max_tokens: Optional[int] = None,
    timeout: Optional[float] = 120,
    max_retries: Optional[int] = None,
    rotation_scope: Optional[str] = None,
    session_id: Optional[str] = None,
    agent: Optional[str] = None,
    use_profile_output_cap: bool = False,
) -> BaseChatModel:
    """Resolve the model + key for ``task``/``organization_id`` and build it.

    ``max_tokens`` is a ceiling a profile's own output cap lowers further.
    With ``use_profile_output_cap`` it is a floor instead: a profile whose
    output cap is larger uses that cap (summaries on thinking models, which
    spend output tokens before they write).

    Pass ``agent_config`` if already loaded to avoid a second DB read; otherwise
    it is fetched from ``MODULE_AGENT`` project settings.

    Cloud models are wrapped so credit/quota/auth failure cascades to other
    configured providers and then local Ollama — the product keeps working.

    ``rotation_scope`` (a session id, or "" for org-wide) marks this call as
    the start of one worker run. With ``AGENT_PROVIDER_ROTATION`` on, the run
    gets the next provider of the org's keyed pool for this task tier; the
    breakers and fallback chain stay as they are. Call once per run, not per
    model call, so a run keeps one model for its whole context.

    ``max_retries`` defaults to the org retry policy (``llm_retry``), else
    ``LLM_MAX_RETRIES``. ``session_id`` (default: the rotation scope or the
    current agent session) selects the run's launch-time profile chain; a
    ``task_models`` entry ``profile:<id>`` selects an org LLM profile.
    """
    if agent_config is None:
        agent_config = _load_agent_config(db, organization_id)

    retry = retry_policy(agent_config)
    if max_retries is None:
        max_retries = retry["max_retries"]
    retry = {**retry, "max_retries": max_retries}
    if session_id is None:
        if rotation_scope:
            session_id = rotation_scope
        else:
            from app.services.agent.llm_usage import current_session_id

            session_id = current_session_id()
    tags = _usage_tags(db, organization_id, task, agent, session_id, agent_config)

    try:
        _source, profiles, chain_rotate = resolve_task_chain(
            db, organization_id, task, agent_config, session_id)
    except Exception:
        logger.warning("LLM profile resolution failed; using task routing", exc_info=True)
        _source, profiles, chain_rotate = "spec", [], False
    if profiles:
        built = _build_profile_chain(
            profiles, rotate=chain_rotate, organization_id=organization_id, task=task,
            session_id=session_id, rotation_scope=rotation_scope, temperature=temperature,
            max_tokens=max_tokens, timeout=timeout, retry=retry, usage_tags=tags,
            use_profile_output_cap=use_profile_output_cap,
            rotation=(session_chain_rotation(db, session_id)
                      if _source == "session_chain" else "priority"),
        )
        if built is not None:
            return built

    spec = resolve_model_spec_for_task(agent_config, task)
    if spec.strip().lower().startswith("profile:"):
        spec = _global_default_spec()
    provider, model = parse_model_spec(spec)

    rotated = None
    if rotation_scope is not None:
        try:
            rotated = pick_rotation_candidate(
                db, organization_id, agent_config, task, rotation_scope,
            )
        except Exception:
            logger.warning("Provider rotation failed; using task routing", exc_info=True)
    if rotated is not None:
        provider, model, api_key = rotated.provider, rotated.model, rotated.api_key
    else:
        api_key = resolve_llm_key(db, provider, organization_id) or _settings_key_for_provider(provider)

    # If preferred has no key, jump to another cloud with a key before Ollama.
    if not api_key and provider not in KEYLESS_LLM_PROVIDERS:
        for alt in _CLOUD_FALLBACK_ORDER:
            if alt == provider:
                continue
            alt_key = resolve_llm_key(db, alt, organization_id) or _settings_key_for_provider(alt)
            if alt_key:
                provider, model, api_key = alt, _default_model_for_provider(alt), alt_key
                note_llm_degraded(
                    _customer_friendly_degrade_message(spec, f"{provider}:{model}")
                )
                break

    provider, model, api_key = _maybe_fallback_to_ollama(provider, model, api_key)

    logger.info(
        "Resolved LLM task=%s org=%s -> provider=%s model=%s%s",
        task, organization_id, provider, model, " (rotation)" if rotated else "",
    )

    primary = build_chat_model(
        provider, model, api_key,
        temperature=temperature, max_tokens=max_tokens,
        timeout=timeout, max_retries=max_retries,
        proxy=llm_egress_proxy_url(organization_id),
    )
    return _attach_credit_fallback(
        primary,
        provider,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout=timeout,
        max_retries=max_retries,
        db=db,
        organization_id=organization_id,
        model=model,
        api_key=api_key,
        usage_tags=tags,
        retry=retry,
    )


def _load_agent_config(db, organization_id: Optional[int]) -> dict:
    """Best-effort load of the per-org MODULE_AGENT config."""
    if db is None or organization_id is None:
        return {}
    try:
        from app.models.project_settings import MODULE_AGENT, ProjectSettings
        return ProjectSettings.get_config(db, organization_id, MODULE_AGENT) or {}
    except Exception:  # pragma: no cover - defensive; fall back to global defaults
        logger.debug("Could not load agent config for org=%s", organization_id, exc_info=True)
        return {}
