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
from typing import Any, AsyncIterator, Iterator, List, Optional
from urllib.parse import urlparse
from urllib.request import urlopen

from langchain_core.callbacks import (
    AsyncCallbackManagerForLLMRun,
    CallbackManagerForLLMRun,
)
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, AIMessageChunk, BaseMessage, BaseMessageChunk
from langchain_core.outputs import ChatGenerationChunk, ChatResult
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
from app.services.agent.llm_state_store import (
    get_llm_state_store,
    rotation_scope_key,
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


# A provider content/safety refusal (OpenAI cyber_policy and friends): another
# model may well accept the same request, so fail over to it, but the key is
# fine, so the breaker is not tripped (ARTEX llmpool isContentPolicyRefusal).
_REFUSAL_MARKERS = ("cyber_policy", "content_policy_violation", "invalid_prompt",
                    "content_filter", "content management policy", "responsibleaipolicyviolation")
# Ordinary rate limits that some providers word as "quota exceeded"
# (Google quota metrics, RPM/TPM). They recover with time: fail over softly and
# never count them as exhausted credit (ARTEX llmpolicy transientQuotaLimit).
_TRANSIENT_QUOTA = re.compile(
    r"(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|"
    r"(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|"
    r"tokens?[_\s-]*per[_\s-]*(?:minute|second)|"
    r"generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second))", re.I)
_TRANSIENT_NAMES = ("apiconnectionerror", "apitimeouterror", "connecterror", "readtimeout",
                    "connecttimeout", "remoteprotocolerror", "internalservererror",
                    "overloadederror", "serviceunavailableerror", "ratelimiterror")


def _error_text(exc: BaseException) -> str:
    parts = [str(exc), type(exc).__name__]
    cause = getattr(exc, "__cause__", None)
    if cause is not None:
        parts.extend([str(cause), type(cause).__name__])
    for attr in ("message", "body", "response"):
        val = getattr(exc, attr, None)
        if val is not None:
            parts.append(str(val))
    for arg in getattr(exc, "args", ()) or ():
        parts.append(str(arg))
    return " ".join(parts).lower()


def _status_of(exc: BaseException) -> Optional[int]:
    for obj in (exc, getattr(exc, "response", None), getattr(exc, "__cause__", None)):
        if obj is None:
            continue
        status = getattr(obj, "status_code", None) or getattr(obj, "status", None)
        if isinstance(status, int):
            return status
    return None


def is_content_policy_refusal(exc: BaseException) -> bool:
    text = _error_text(exc)
    return any(marker in text for marker in _REFUSAL_MARKERS)


def is_transient_llm_error(exc: BaseException) -> bool:
    """Rate limit, overload, 5xx or a transport failure: worth another
    provider now, but not a reason to bench this one."""
    status = _status_of(exc)
    if status in (408, 409, 429) or (isinstance(status, int) and status >= 500):
        return True
    name = type(exc).__name__.lower()
    cause = getattr(exc, "__cause__", None)
    names = name + " " + (type(cause).__name__.lower() if cause is not None else "")
    if any(n in names for n in _TRANSIENT_NAMES):
        return True
    text = _error_text(exc)
    return bool(_TRANSIENT_QUOTA.search(text)) or "overloaded" in text


def classify_llm_failure(exc: BaseException) -> str:
    """"hard": credit/quota/auth, fail over and trip the breaker; "soft":
    refusal or transient, fail over without tripping it; "raise": anything
    else (a malformed request fails the same way everywhere)."""
    if is_content_policy_refusal(exc):
        return "soft"
    # Before the transient check: real out-of-quota often arrives as HTTP 429.
    if is_llm_credit_or_quota_error(exc):
        return "hard"
    if is_transient_llm_error(exc):
        return "soft"
    return "raise"


# Context windows by provider (tokens), for skipping a fallback too small for
# the request (ARTEX llmpool WindowTokens). Unknown providers are never skipped.
_CONTEXT_WINDOWS = {
    "anthropic": 200_000, "openai": 128_000, "google": 1_000_000, "gemini": 1_000_000,
    "deepseek": 64_000, "mistral": 128_000,
}


def _context_window(label: str) -> Optional[int]:
    provider, _, model = str(label or "").lower().partition(":")
    if provider == "ollama":
        try:
            return int(getattr(settings, "AGENT_OLLAMA_CONTEXT_TOKENS", 8192) or 8192)
        except (TypeError, ValueError):
            return 8192
    if provider == "openai" and ("gpt-4.1" in model or "gpt-5" in model):
        return 400_000
    return _CONTEXT_WINDOWS.get(provider)


def _request_tokens(messages: List[BaseMessage]) -> int:
    from app.services.agent.context_telemetry import estimate_tokens

    try:
        out = int(getattr(settings, "AGENT_MAX_OUTPUT_TOKENS", 4096) or 4096)
    except (TypeError, ValueError):
        out = 4096
    return estimate_tokens(messages) + out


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
    # "Quota exceeded" for requests per minute is a rate limit, not credit.
    rate_limited = bool(_TRANSIENT_QUOTA.search(haystack))
    if any(marker in haystack for marker in _CREDIT_QUOTA_MARKERS) and not (
            rate_limited and not any(m in haystack for m in (
                "credit balance", "insufficient_quota", "billing", "payment required",
                "out of credits", "no credits", "invalid api key", "invalid_api_key",
                "authentication_error", "invalid x-api-key", "incorrect api key"))):
        return True
    # HTTP 402 Payment Required, 401 Unauthorized (invalid key)
    status = getattr(exc, "status_code", None) or getattr(exc, "status", None)
    if status in (401, 402):
        return True
    name = type(exc).__name__.lower()
    if "authentication" in name or "permissiondenied" in name:
        return True
    return False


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

    State is also written to the shared LLM state store (Redis when
    configured, see ``llm_state_store``) so a restart, or another worker
    process, does not forget an open breaker. A key's persisted state is
    re-read at most every ``SYNC_SECONDS``; without a store this is a no-op.
    """

    # Cooling-off per consecutive trip: 1 min, 5 min, then 30 min.
    LADDER = (60.0, 300.0, 1800.0)
    SYNC_SECONDS = 10.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._trips: dict[str, int] = {}
        self._open_until: dict[str, float] = {}
        self._synced: dict[str, float] = {}

    def is_open(self, key: str) -> bool:
        if not key:
            return False
        now = time.monotonic()
        with self._lock:
            if self._open_until.get(key, 0.0) > now:
                return True
            last = self._synced.get(key)
            if last is not None and (now - last) < self.SYNC_SECONDS:
                return False
            self._synced[key] = now
        persisted = get_llm_state_store().get_breaker(key)
        if not persisted:
            return False
        trips, open_until_epoch = persisted
        remaining = open_until_epoch - time.time()
        with self._lock:
            self._trips[key] = max(self._trips.get(key, 0), int(trips))
            if remaining > 0:
                self._open_until[key] = max(self._open_until.get(key, 0.0), now + remaining)
                return True
        return False

    def trip(self, key: str) -> None:
        if not key:
            return
        with self._lock:
            trips = self._trips.get(key, 0)
            self._trips[key] = trips + 1
            cool = self.LADDER[min(trips, len(self.LADDER) - 1)]
            self._open_until[key] = time.monotonic() + cool
            self._synced[key] = time.monotonic()
        # TTL equals the cooling-off window: the store forgets it when it closes.
        get_llm_state_store().set_breaker(key, trips + 1, time.time() + cool, cool)

    def reset(self, key: str) -> None:
        if not key:
            return
        with self._lock:
            known = key in self._trips or key in self._open_until
            self._trips.pop(key, None)
            self._open_until.pop(key, None)
        if known:
            get_llm_state_store().delete_breaker(key)

    def clear(self) -> None:
        with self._lock:
            self._trips.clear()
            self._open_until.clear()
            self._synced.clear()
        get_llm_state_store().clear("breaker")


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

    def pick(
        self, scope: tuple, available: List[bool], store_key: Optional[str] = None,
    ) -> Optional[int]:
        """Return the next available pool index after this scope's cursor.

        With ``store_key``, a scope this process has not seen starts from the
        persisted cursor (if any) and every pick writes the cursor back, so a
        restart continues the A, B, A, B sequence instead of starting at A.
        """
        n = len(available)
        if not n:
            return None
        store = get_llm_state_store() if store_key else None
        ttl = float(getattr(settings, "AGENT_LLM_ROTATION_CURSOR_TTL_SECONDS", 86400) or 86400)
        # Shared store: one atomic ticket per pick, so parallel workers in
        # different processes alternate too (A, B, A, B across the fleet).
        ticket = store.next_cursor(store_key, ttl) if store is not None else None
        persisted = None
        if ticket is None and store is not None and scope not in self._next:
            persisted = store.get_cursor(store_key)
        chosen: Optional[int] = None
        with self._lock:
            if ticket is not None:
                self._next[scope] = ticket - 1
            elif persisted is not None and scope not in self._next:
                self._next[scope] = persisted
            start = self._next.get(scope, 0) % n
            for step in range(n):
                index = (start + step) % n
                if available[index]:
                    self._next[scope] = index + 1
                    self._next.move_to_end(scope)
                    while len(self._next) > self.MAX_SCOPES:
                        self._next.popitem(last=False)
                    chosen = index
                    break
        if chosen is not None and store is not None and ticket is None:
            store.set_cursor(store_key, chosen + 1, ttl)
        return chosen

    def clear(self) -> None:
        with self._lock:
            self._next.clear()
        get_llm_state_store().clear("rot")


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
    base_provider, base_model = parse_model_spec(resolve_model_spec_for_task(cfg, task))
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
    index = _PROVIDER_ROTATION.pick(
        (organization_id, scope or "", task),
        available,
        store_key=rotation_scope_key(organization_id, scope or "", task),
    )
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


CACHE_KEY_KWARG = "prowl_prompt_cache_key"


def is_official_openai(llm: Any) -> bool:
    """ChatOpenAI talking to api.openai.com (not a compatible gateway)."""
    if type(llm).__name__ != "ChatOpenAI":
        return False
    base = str(getattr(llm, "openai_api_base", None) or "")
    return not base or "api.openai.com" in base


def prompt_cache_kwargs(llm: Any, key: str) -> dict:
    """Call kwargs that route repeated prompts to the same OpenAI cache shard
    (``prompt_cache_key``; ARTEX llmpolicy session affinity). Anthropic caches
    by explicit breakpoints instead (prompt_cache.py); other providers get
    nothing, so a strict gateway never sees an unknown field."""
    if not key:
        return {}
    if isinstance(llm, ResilientFallbackChatModel):
        return {CACHE_KEY_KWARG: key}
    if is_official_openai(llm):
        extra = dict(getattr(llm, "extra_body", None) or {})
        extra["prompt_cache_key"] = key[:64]
        return {"extra_body": extra}
    return {}


def per_model_kwargs(llm, kwargs: dict) -> dict:
    """Expand a ``decision_tool`` request into this model's tool-call kwargs,
    and a prompt-cache key into what this member accepts.

    A model that cannot bind tools gets none and answers in text, which the
    planner still parses.
    """
    if CACHE_KEY_KWARG in kwargs:
        kwargs = dict(kwargs)
        key = kwargs.pop(CACHE_KEY_KWARG)
        kwargs.update(prompt_cache_kwargs(llm, key) if not isinstance(
            llm, ResilientFallbackChatModel) else {})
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


# ── Mid-stream-safe failover helpers ───────────────────────────────────────
# A streaming member may only be abandoned before any of its output reached
# the caller. Opening events that carry no output (Anthropic's message_start,
# an empty text/thinking block start, usage-only chunks) are held back until
# the first content chunk, so a provider that accepts the request and then
# errors still lands in the safe window. Idea from ARTEX llmpool.Pool.Stream
# (github.com/BaaRai/ARTEX, llmpool/pool.go); independent implementation.

_EMPTY_WHEN_BLANK_BLOCKS = {"text": "text", "thinking": "thinking", "reasoning": "reasoning"}


def _block_has_content(block: Any) -> bool:
    if isinstance(block, str):
        return bool(block)
    if not isinstance(block, dict):
        return block is not None
    field = _EMPTY_WHEN_BLANK_BLOCKS.get(str(block.get("type") or ""))
    if field is not None:
        return bool(block.get(field))
    return True


def stream_chunk_has_content(chunk: Any) -> bool:
    """True once a chunk carries output the caller would see (text or a tool call)."""
    message = getattr(chunk, "message", chunk)
    content = getattr(message, "content", None)
    if isinstance(content, str) and content:
        return True
    if isinstance(content, list) and any(_block_has_content(b) for b in content):
        return True
    if getattr(message, "tool_call_chunks", None) or getattr(message, "tool_calls", None):
        return True
    extra = getattr(message, "additional_kwargs", None) or {}
    return bool(extra.get("function_call") or extra.get("tool_calls"))


def _overrides(llm: Any, name: str) -> bool:
    return getattr(type(llm), name, None) is not getattr(BaseChatModel, name)


def _as_message_chunk(message: BaseMessage) -> BaseMessageChunk:
    if isinstance(message, BaseMessageChunk):
        return message
    if isinstance(message, AIMessage):
        return AIMessageChunk(
            content=message.content,
            additional_kwargs=dict(message.additional_kwargs or {}),
            response_metadata=dict(message.response_metadata or {}),
            tool_calls=list(message.tool_calls or []),
            usage_metadata=message.usage_metadata,
            id=message.id,
        )
    return AIMessageChunk(content=message.content, id=getattr(message, "id", None))


def _result_chunks(result: ChatResult) -> Iterator[ChatGenerationChunk]:
    for generation in result.generations:
        yield ChatGenerationChunk(
            message=_as_message_chunk(generation.message),
            generation_info=generation.generation_info,
        )


def _member_stream(llm: Any, messages, stop, kwargs: dict) -> Iterator[ChatGenerationChunk]:
    """Stream one chain member; a member without streaming yields one chunk.

    ``run_manager`` is not passed down: the outer ``stream()`` already reports
    each chunk this wrapper yields, so passing it would double every token.
    """
    if _overrides(llm, "_stream") and getattr(llm, "disable_streaming", False) is not True:
        yield from llm._stream(messages, stop=stop, run_manager=None, **kwargs)
        return
    yield from _result_chunks(llm._generate(messages, stop=stop, run_manager=None, **kwargs))


async def _amember_stream(llm: Any, messages, stop, kwargs: dict) -> AsyncIterator[ChatGenerationChunk]:
    streams = (_overrides(llm, "_astream") or _overrides(llm, "_stream")) and (
        getattr(llm, "disable_streaming", False) is not True
    )
    if streams:
        async for chunk in llm._astream(messages, stop=stop, run_manager=None, **kwargs):
            yield chunk
        return
    result = await llm._agenerate(messages, stop=stop, run_manager=None, **kwargs)
    for chunk in _result_chunks(result):
        yield chunk


class ResilientFallbackChatModel(BaseChatModel):
    """Try ``primary``, then each ``fallbacks`` entry on credit/quota/auth errors.

    Product rule: tell the customer their preferred LLM is out of credits, but
    keep the agent functional via another configured cloud key or local Ollama.

    If no fallbacks were attached at construction time (Ollama was still starting),
    we re-probe and lazily attach Ollama on the first credit/auth failure.

    ``stream``/``astream`` fail over the same way, but only before any output
    reached the caller: opening events without content are held until the
    first content chunk. Once text or a tool call has been yielded, a failure
    is raised as-is rather than splicing a second provider's answer onto the
    first. ``invoke`` is atomic and keeps the full chain.
    """

    primary: Any = Field(exclude=True)
    fallbacks: List[Any] = Field(default_factory=list, exclude=True)
    fallback_labels: List[str] = Field(default_factory=list, exclude=True)
    primary_label: str = "cloud"
    # One breaker key per chain member (primary first); "" = not tracked.
    breaker_keys: List[str] = Field(default_factory=list, exclude=True)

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

    def _eligible(self, messages: Optional[List[BaseMessage]] = None) -> List[int]:
        """Chain positions to try, skipping members whose breaker is open and
        members whose context window cannot hold the request.

        If every member is cooling off, try them all rather than fail without
        a call: the provider may have recovered early. The window check only
        drops a member while another one remains.
        """
        keys = self._breaker_keys()
        eligible = [i for i, key in enumerate(keys) if not _PROVIDER_BREAKERS.is_open(key)]
        if not eligible:
            eligible = list(range(len(keys)))
        if messages:
            need = _request_tokens(messages)
            labels = self._labels()
            fits = [i for i in eligible
                    if (_context_window(labels[i] if i < len(labels) else "") or need) >= need]
            if fits and len(fits) < len(eligible):
                logger.info("skipping fallback models too small for a ~%d-token request", need)
                eligible = fits
        if not eligible:
            return list(range(len(keys)))
        if eligible[0] != 0:
            labels = self._labels()
            note_llm_degraded(
                _customer_friendly_degrade_message(labels[0], labels[eligible[0]])
            )
        return eligible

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
            keys = self._breaker_keys()
            order = self._eligible(messages)
            for pos, i in enumerate(order):
                llm = chain[i]
                try:
                    result = llm._generate(
                        adapt_messages(llm, messages), stop=stop, run_manager=run_manager,
                        **per_model_kwargs(llm, kwargs)
                    )
                    _PROVIDER_BREAKERS.reset(keys[i])
                    return result
                except Exception as exc:
                    last_exc = exc
                    kind = classify_llm_failure(exc)
                    if kind == "raise":
                        raise
                    if kind == "hard":
                        _PROVIDER_BREAKERS.trip(keys[i])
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
            keys = self._breaker_keys()
            order = self._eligible(messages)
            for pos, i in enumerate(order):
                llm = chain[i]
                try:
                    result = await llm._agenerate(
                        adapt_messages(llm, messages), stop=stop, run_manager=run_manager,
                        **per_model_kwargs(llm, kwargs)
                    )
                    _PROVIDER_BREAKERS.reset(keys[i])
                    return result
                except Exception as exc:
                    last_exc = exc
                    kind = classify_llm_failure(exc)
                    if kind == "raise":
                        raise
                    if kind == "hard":
                        _PROVIDER_BREAKERS.trip(keys[i])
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

    # ── Streaming ─────────────────────────────────────────────────────────
    def _should_stream(self, *, async_api: bool, run_manager=None, **kwargs: Any) -> bool:
        """Stream only for explicit ``stream``/``astream`` calls.

        ``invoke`` keeps the atomic ``_generate`` path (full failover) even when
        a streaming callback handler is attached.
        """
        if not kwargs.get("stream"):
            return False
        return super()._should_stream(async_api=async_api, run_manager=run_manager, **kwargs)

    def _should_use_protocol_streaming(self, *, async_api: bool, run_manager=None, **kwargs: Any) -> bool:
        return False

    def _stream_failure(
        self,
        exc: BaseException,
        *,
        pos: int,
        order: List[int],
        index: int,
        chain_len: int,
        labels: List[str],
        keys: List[str],
        attempted_lazy: bool,
    ) -> str:
        """Decide what to do after a member failed before emitting output.

        Returns "next" (try the next member), "restart" (Ollama was attached
        lazily; rebuild the order) or "raise".
        """
        kind = classify_llm_failure(exc)
        if kind == "raise":
            return "raise"
        if kind == "hard":
            _PROVIDER_BREAKERS.trip(keys[index])
        if pos >= len(order) - 1:
            if not attempted_lazy:
                self._ensure_lazy_ollama()
                if len(self._chain()) > chain_len:
                    note_llm_degraded(
                        _customer_friendly_degrade_message(labels[index], self._labels()[-1])
                    )
                    return "restart"
            return "raise"
        next_label = labels[order[pos + 1]]
        logger.warning(
            "LLM provider %s failed before streaming output (%s); continuing with %s",
            labels[index], exc, next_label,
        )
        note_llm_degraded(_customer_friendly_degrade_message(labels[index], next_label))
        return "next"

    def _mid_stream_failure(self, exc: BaseException, label: str, key: str) -> None:
        """Output already reached the caller: record the failure, never splice."""
        if is_llm_credit_or_quota_error(exc):
            _PROVIDER_BREAKERS.trip(key)
        logger.warning(
            "LLM provider %s failed mid-stream after output was delivered (%s); "
            "not failing over so another provider's output is not spliced in",
            label, exc,
        )

    def _stream(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[CallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> Iterator[ChatGenerationChunk]:
        last_exc: Optional[BaseException] = None
        attempted_lazy = False
        while True:
            chain = self._chain()
            labels = self._labels()
            keys = self._breaker_keys()
            order = self._eligible(messages)
            restart = False
            for pos, i in enumerate(order):
                llm = chain[i]
                held: List[ChatGenerationChunk] = []
                emitted = False
                try:
                    for chunk in _member_stream(
                        llm, adapt_messages(llm, messages), stop, per_model_kwargs(llm, kwargs),
                    ):
                        if not emitted and not stream_chunk_has_content(chunk):
                            held.append(chunk)
                            continue
                        if not emitted:
                            emitted = True
                            yield from held
                            held = []
                        yield chunk
                except Exception as exc:
                    if emitted:
                        self._mid_stream_failure(exc, labels[i], keys[i])
                        raise
                    last_exc = exc
                    action = self._stream_failure(
                        exc, pos=pos, order=order, index=i, chain_len=len(chain),
                        labels=labels, keys=keys, attempted_lazy=attempted_lazy,
                    )
                    if action == "raise":
                        raise
                    if action == "restart":
                        attempted_lazy = restart = True
                        break
                    continue
                yield from held
                _PROVIDER_BREAKERS.reset(keys[i])
                return
            if not restart:
                break
        assert last_exc is not None
        raise last_exc

    async def _astream(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[AsyncCallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> AsyncIterator[ChatGenerationChunk]:
        last_exc: Optional[BaseException] = None
        attempted_lazy = False
        while True:
            chain = self._chain()
            labels = self._labels()
            keys = self._breaker_keys()
            order = self._eligible(messages)
            restart = False
            for pos, i in enumerate(order):
                llm = chain[i]
                held: List[ChatGenerationChunk] = []
                emitted = False
                try:
                    async for chunk in _amember_stream(
                        llm, adapt_messages(llm, messages), stop, per_model_kwargs(llm, kwargs),
                    ):
                        if not emitted and not stream_chunk_has_content(chunk):
                            held.append(chunk)
                            continue
                        if not emitted:
                            emitted = True
                            for pending in held:
                                yield pending
                            held = []
                        yield chunk
                except Exception as exc:
                    if emitted:
                        self._mid_stream_failure(exc, labels[i], keys[i])
                        raise
                    last_exc = exc
                    action = self._stream_failure(
                        exc, pos=pos, order=order, index=i, chain_len=len(chain),
                        labels=labels, keys=keys, attempted_lazy=attempted_lazy,
                    )
                    if action == "raise":
                        raise
                    if action == "restart":
                        attempted_lazy = restart = True
                        break
                    continue
                for pending in held:
                    yield pending
                _PROVIDER_BREAKERS.reset(keys[i])
                return
            if not restart:
                break
        assert last_exc is not None
        raise last_exc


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
    thinking: Optional[bool] = None,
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
                    timeout=timeout, max_retries=max_retries, thinking=thinking,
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
    thinking: Optional[bool] = None,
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
        thinking=thinking,
    )

    primary_label = f"{provider}:{model}" if model else provider
    logger.info(
        "Attached resilient LLM wrapper behind %s (prebuilt fallbacks=%s)",
        primary_label, labels or ["(lazy ollama on failure)"],
    )
    return ResilientFallbackChatModel(
        primary=primary,
        fallbacks=fallbacks,
        fallback_labels=labels,
        primary_label=primary_label,
        breaker_keys=[provider_breaker_key(primary_label, api_key), *keys],
    )


def get_llm_for_task(
    db,
    organization_id: Optional[int],
    task: str,
    *,
    agent_config: Optional[dict] = None,
    temperature: Optional[float] = 0,
    max_tokens: Optional[int] = None,
    timeout: Optional[float] = 120,
    max_retries: int = 2,
    rotation_scope: Optional[str] = None,
) -> BaseChatModel:
    """Resolve the model + key for ``task``/``organization_id`` and build it.

    Pass ``agent_config`` if already loaded to avoid a second DB read; otherwise
    it is fetched from ``MODULE_AGENT`` project settings.

    Cloud models are wrapped so credit/quota/auth failure cascades to other
    configured providers and then local Ollama — the product keeps working.

    ``rotation_scope`` (a session id, or "" for org-wide) marks this call as
    the start of one worker run. With ``AGENT_PROVIDER_ROTATION`` on, the run
    gets the next provider of the org's keyed pool for this task tier; the
    breakers and fallback chain stay as they are. Call once per run, not per
    model call, so a run keeps one model for its whole context.
    """
    if agent_config is None:
        agent_config = _load_agent_config(db, organization_id)

    spec = resolve_model_spec_for_task(agent_config, task)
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

    from app.services.agent.llm_factory import thinking_for_task

    thinking = thinking_for_task(task)
    primary = build_chat_model(
        provider, model, api_key,
        temperature=temperature, max_tokens=max_tokens,
        timeout=timeout, max_retries=max_retries, thinking=thinking,
    )
    return _attach_credit_fallback(
        primary,
        provider,
        thinking=thinking,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout=timeout,
        max_retries=max_retries,
        db=db,
        organization_id=organization_id,
        model=model,
        api_key=api_key,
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
