"""
Provider-agnostic LLM factory.

Builds a LangChain chat model for any supported provider from a single
``provider:model`` spec, so the rest of the codebase never has to branch on
``ChatAnthropic`` vs ``ChatOpenAI`` vs a DeepSeek endpoint.

Security invariant
------------------
API keys handled here are ONLY ever passed to the SDK client constructor. They
are never logged, never returned, and must never be placed into an LLM prompt,
tool output, or agent state. Logging in this module deliberately records the
provider and model only.

Adding a provider is a registry change, not new call-site code.

Egress proxy (P49)
------------------
``proxy`` (an ``http(s)://[user:pass@]host:port`` URL, normally from
``traffic_shaping_store.llm_egress_proxy``) routes the provider SDK's HTTP
client through that proxy: explicit httpx clients for the OpenAI and
Anthropic SDKs, the httpx transport of the Bedrock model. With a proxy the
environment's proxy variables are not used for that client. The platform
Ollama and ``ollama`` profiles never use it (local daemons). The profile
base-URL SSRF guard runs before construction exactly as without a proxy.
Gemini (gRPC) ignores it.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Optional

from langchain_core.language_models.chat_models import BaseChatModel

from app.models.api_config import ExternalService

logger = logging.getLogger(__name__)


# OpenAI-compatible providers only differ by base_url + which key they read.
# Ollama's URL is resolved at construct time from settings (host vs Docker).
_OPENAI_COMPATIBLE_BASE_URLS = {
    ExternalService.DEEPSEEK: "https://api.deepseek.com/v1",
    ExternalService.OPENROUTER: "https://openrouter.ai/api/v1",
    # International Moonshot endpoint. China mainland: https://api.moonshot.cn/v1
    ExternalService.KIMI: "https://api.moonshot.ai/v1",
    ExternalService.GROQ: "https://api.groq.com/openai/v1",
}

# Fallback default model per provider, used when a spec omits the model half.
DEFAULT_MODEL_BY_PROVIDER = {
    ExternalService.ANTHROPIC: "claude-sonnet-4-6",
    ExternalService.OPENAI: "gpt-4o",
    ExternalService.DEEPSEEK: "deepseek-chat",
    ExternalService.KIMI: "kimi-k3",
    ExternalService.GROQ: "llama-3.3-70b-versatile",
    ExternalService.OLLAMA: "qwen2.5:14b",
    ExternalService.GEMINI: "gemini-2.5-pro",
    ExternalService.OPENROUTER: "openai/gpt-4o",
}


class UnsupportedProviderError(ValueError):
    """Raised when a provider has no factory mapping."""


def parse_model_spec(spec: str, default_provider: str = ExternalService.ANTHROPIC) -> tuple[str, str]:
    """Split a ``"provider:model"`` spec into ``(provider, model)``.

    Accepts a bare model string too (falls back to ``default_provider``). Only
    the first ``:`` is treated as the provider separator so model IDs that
    themselves contain ``:`` (e.g. Bedrock-style) survive intact.
    """
    spec = (spec or "").strip()
    if not spec:
        return default_provider, DEFAULT_MODEL_BY_PROVIDER.get(default_provider, "")

    if ":" in spec:
        provider, model = spec.split(":", 1)
        provider = provider.strip().lower()
        model = model.strip()
        if provider in DEFAULT_MODEL_BY_PROVIDER:
            return provider, (model or DEFAULT_MODEL_BY_PROVIDER[provider])

    # No recognized provider prefix -> treat the whole string as a model name.
    return default_provider, spec


def _key_fingerprint(api_key: Optional[str]) -> str:
    if not api_key:
        return "none"
    return hashlib.sha256(api_key.encode()).hexdigest()[:8]


def _proxy_fingerprint(proxy: Optional[str]) -> str:
    return hashlib.sha256(proxy.encode()).hexdigest()[:12] if proxy else ""


def httpx_proxy_kwargs(proxy: str) -> dict:
    """``{"proxy": url}`` or ``{"proxies": url}`` for this httpx version."""
    import inspect

    import httpx

    name = "proxy" if "proxy" in inspect.signature(httpx.Client).parameters else "proxies"
    return {name: proxy}


def _proxied_sdk_clients(sdk: str, proxy: str) -> tuple:
    """(sync, async) httpx clients for the ``openai`` or ``anthropic`` SDK."""
    if sdk == "anthropic":
        import anthropic as module
    else:
        import openai as module

    def make(cls):
        # The SDKs may bundle their own httpx flavour; newer ones take
        # ``proxy=``, older ones ``proxies=``.
        try:
            return cls(proxy=proxy)
        except TypeError:
            return cls(proxies=proxy)

    return make(module.DefaultHttpxClient), make(module.DefaultAsyncHttpxClient)


def _apply_proxy(kwargs: dict, sdk: str, proxy: Optional[str]) -> None:
    if proxy:
        kwargs["http_client"], kwargs["http_async_client"] = _proxied_sdk_clients(sdk, proxy)


def _apply_pin(kwargs: dict, sdk: str, proxy: Optional[str], pinner: Any) -> None:
    """SDK clients on a pinned transport (no proxy: with one, the proxy resolves)."""
    if pinner is None or proxy:
        return
    from app.services.pinned_transport import enabled, pinned_sdk_clients

    if enabled():
        kwargs["http_client"], kwargs["http_async_client"] = pinned_sdk_clients(sdk, pinner)


def _ollama_base_url() -> str:
    from app.core.config import settings
    return (getattr(settings, "OLLAMA_BASE_URL", None) or "http://127.0.0.1:11434/v1").rstrip("/")


def _base_url_for_provider(provider: str) -> Optional[str]:
    if provider == ExternalService.OLLAMA:
        return _ollama_base_url()
    return _OPENAI_COMPATIBLE_BASE_URLS.get(provider)


# Cache constructed models. Keyed by everything that affects construction,
# including a NON-reversible fingerprint of the key (never the key itself).
_MODEL_CACHE: dict[tuple, BaseChatModel] = {}


def build_chat_model(
    provider: str,
    model: str,
    api_key: Optional[str],
    *,
    temperature: Optional[float] = 0,
    max_tokens: Optional[int] = None,
    timeout: Optional[float] = 120,
    max_retries: int = 2,
    use_cache: bool = True,
    proxy: Optional[str] = None,
) -> BaseChatModel:
    """Construct (or return a cached) LangChain chat model for ``provider``.

    ``provider`` must be one of the LLM ``ExternalService`` names. ``api_key``
    is passed straight to the SDK client and is otherwise never retained in a
    loggable form.
    """
    provider = (provider or "").strip().lower()
    if provider == ExternalService.OLLAMA:
        proxy = None  # local daemon

    cache_key = (
        provider, model, _key_fingerprint(api_key),
        temperature, max_tokens, timeout, max_retries,
        _base_url_for_provider(provider) if provider == ExternalService.OLLAMA else None,
        _proxy_fingerprint(proxy),
    )
    if use_cache and cache_key in _MODEL_CACHE:
        return _MODEL_CACHE[cache_key]

    logger.info("Building chat model provider=%s model=%s (key=%s, proxy=%s)",
                provider, model, "set" if api_key else "MISSING", "yes" if proxy else "no")

    llm = _construct(
        provider, model, api_key,
        temperature=temperature, max_tokens=max_tokens,
        timeout=timeout, max_retries=max_retries, proxy=proxy,
    )

    if use_cache:
        _MODEL_CACHE[cache_key] = llm
    return llm


def _construct(
    provider: str,
    model: str,
    api_key: Optional[str],
    *,
    temperature: Optional[float],
    max_tokens: Optional[int],
    timeout: Optional[float],
    max_retries: int,
    proxy: Optional[str] = None,
) -> BaseChatModel:
    # Common kwargs; drop None so provider defaults apply (e.g. reasoning models
    # that reject an explicit temperature).
    common: dict = {"timeout": timeout, "max_retries": max_retries}
    if temperature is not None:
        common["temperature"] = temperature
    if max_tokens is not None:
        common["max_tokens"] = max_tokens

    if provider == ExternalService.ANTHROPIC:
        from langchain_anthropic import ChatAnthropic
        kwargs = dict(common)
        if api_key:
            kwargs["api_key"] = api_key
        _apply_proxy(kwargs, "anthropic", proxy)
        return ChatAnthropic(model=model, **kwargs)

    if provider == ExternalService.OPENAI:
        from langchain_openai import ChatOpenAI
        kwargs = dict(common)
        if api_key:
            kwargs["api_key"] = api_key
        _apply_proxy(kwargs, "openai", proxy)
        return ChatOpenAI(model=model, **kwargs)

    base_url = _base_url_for_provider(provider)
    if base_url:
        # DeepSeek / Groq / Kimi / Ollama / OpenRouter speak the OpenAI wire protocol.
        from langchain_openai import ChatOpenAI
        kwargs = dict(common)
        # Ollama accepts any non-empty key; SDKs often require one to be set.
        if api_key:
            kwargs["api_key"] = api_key
        elif provider == ExternalService.OLLAMA:
            kwargs["api_key"] = "ollama"
        kwargs["base_url"] = base_url
        if provider != ExternalService.OLLAMA:
            _apply_proxy(kwargs, "openai", proxy)
        return ChatOpenAI(model=model, **kwargs)

    if provider == ExternalService.GEMINI:
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI
        except ImportError as exc:
            raise UnsupportedProviderError(
                "Gemini support requires the 'langchain-google-genai' package"
            ) from exc
        kwargs = dict(common)
        if api_key:
            kwargs["google_api_key"] = api_key
        return ChatGoogleGenerativeAI(model=model, **kwargs)

    raise UnsupportedProviderError(f"Unsupported LLM provider: {provider!r}")


def build_profile_model(
    provider_format: str,
    model: str,
    api_key: Optional[str],
    *,
    base_url: Optional[str],
    headers: Optional[dict] = None,
    temperature: Optional[float] = 0,
    max_tokens: Optional[int] = None,
    timeout: Optional[float] = 120,
    max_retries: int = 2,
    use_cache: bool = True,
    cache_tag: str = "",
    proxy: Optional[str] = None,
    pinner: Any = None,
    extra_body: Optional[dict] = None,
    thinking_budget_tokens: Optional[int] = None,
    reasoning_effort: Optional[str] = None,
) -> BaseChatModel:
    """Chat model for an org LLM profile (``llm_profiles`` row).

    f6: ``thinking_budget_tokens`` turns on Anthropic extended thinking (the
    temperature is then left to the provider, and ``max_tokens`` is raised
    above the budget when needed); ``reasoning_effort`` is passed to OpenAI-wire
    models (temperature left unset, as reasoning models reject other values).

    ``base_url`` has already passed the SSRF guard (``llm_profiles``). Same
    key-handling invariant as :func:`build_chat_model`. With ``pinner`` (and
    no ``proxy``) the SDK's HTTP clients connect only to addresses the pinner
    validates (``pinned_transport``), closing the DNS-rebinding window.
    """
    headers = dict(headers or {})
    extra_body = dict(extra_body or {})
    if provider_format == "ollama":
        proxy = None  # local daemon
    cache_key = (
        "profile", cache_tag, provider_format, model, base_url, _key_fingerprint(api_key),
        hashlib.sha256(repr(sorted(headers.items())).encode()).hexdigest()[:8],
        hashlib.sha256(json.dumps(extra_body, sort_keys=True).encode()).hexdigest()[:8],
        temperature, max_tokens, timeout, max_retries, _proxy_fingerprint(proxy),
        "pinned" if pinner is not None else "", thinking_budget_tokens or 0, reasoning_effort or "",
    )
    if use_cache and cache_key in _MODEL_CACHE:
        return _MODEL_CACHE[cache_key]

    logger.info("Building profile chat model format=%s model=%s (key=%s)",
                provider_format, model, "set" if api_key else "MISSING")
    common: dict = {"timeout": timeout, "max_retries": max_retries}
    if temperature is not None:
        common["temperature"] = temperature
    if max_tokens is not None:
        common["max_tokens"] = max_tokens

    if provider_format == "anthropic":
        from langchain_anthropic import ChatAnthropic
        kwargs = dict(common)
        if thinking_budget_tokens:
            budget = int(thinking_budget_tokens)
            kwargs["thinking"] = {"type": "enabled", "budget_tokens": budget}
            kwargs.pop("temperature", None)
            kwargs["max_tokens"] = max(int(kwargs.get("max_tokens") or 0), budget + 1024)
        if api_key:
            kwargs["api_key"] = api_key
        if base_url:
            kwargs["base_url"] = base_url
        if headers:
            kwargs["default_headers"] = headers
        _apply_proxy(kwargs, "anthropic", proxy)
        _apply_pin(kwargs, "anthropic", proxy, pinner)
        llm: BaseChatModel = ChatAnthropic(model=model, **kwargs)
    elif provider_format in ("openai", "openai_compatible", "ollama"):
        from langchain_openai import ChatOpenAI
        kwargs = dict(common)
        kwargs["api_key"] = api_key or ("ollama" if provider_format == "ollama" else "none")
        if base_url:
            kwargs["base_url"] = base_url
        if headers:
            kwargs["default_headers"] = headers
        if extra_body:
            kwargs["extra_body"] = extra_body
        if reasoning_effort and provider_format in ("openai", "openai_compatible"):
            kwargs["reasoning_effort"] = reasoning_effort
            kwargs.pop("temperature", None)
        _apply_proxy(kwargs, "openai", proxy)
        _apply_pin(kwargs, "openai", proxy, pinner)
        llm = ChatOpenAI(model=model, **kwargs)
    elif provider_format == "bedrock_gateway":
        from app.services.agent.bedrock_gateway import BedrockGatewayChatModel
        llm = BedrockGatewayChatModel(
            model=model, base_url=base_url or "", api_key=api_key or None, headers=headers,
            temperature=temperature, max_tokens=max_tokens, timeout=timeout,
            max_retries=max_retries, proxy=proxy or None, pinner=pinner,
        )
    else:
        raise UnsupportedProviderError(f"Unsupported profile format: {provider_format!r}")

    if use_cache:
        _MODEL_CACHE[cache_key] = llm
    return llm
