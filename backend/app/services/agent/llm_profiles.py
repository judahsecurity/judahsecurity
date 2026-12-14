"""LLM profiles: validation, SSRF guard, model construction, model list, test.

A profile is an org-owned, named model endpoint. ``build_profile_chat_model``
turns one into a LangChain chat model; ``model_router`` calls it for
``task_models`` entries of the form ``profile:<id>`` and for per-run chains.

Security
--------
* ``base_url`` must be http(s) and resolve only to public addresses, unless
  the host (or one of its addresses) is on ``LLM_PRIVATE_BASE_URL_ALLOWLIST``
  (Ollama / vLLM on the LAN). Plain http is accepted only for such hosts.
  The check runs on save, on model-list / connection-test requests and when a
  runtime model is built (cached briefly per host).
* Outbound helper requests never follow redirects.
* Keys are decrypted only to hand to the SDK client or an auth header.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
import time
from dataclasses import dataclass
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

from app.core.config import settings

logger = logging.getLogger(__name__)

PROVIDER_FORMATS = ("anthropic", "openai", "openai_compatible", "ollama", "bedrock_gateway")
OPENAI_WIRE_FORMATS = ("openai", "openai_compatible", "ollama")

_DEFAULT_BASE_URL = {
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com/v1",
}

# Hosts whose sticky-session header is known (``session_header_mode=auto``).
# Exact host match only; anything else needs an explicit custom header name.
AUTO_SESSION_HEADERS = {
    "openrouter.ai": "x-session-id",
    "api.fireworks.ai": "x-session-affinity",
}


class BaseUrlRejected(ValueError):
    """The base URL is not allowed (scheme, host or resolved address)."""


# ── SSRF guard ────────────────────────────────────────────────────────────

def _allowlist() -> tuple[set[str], list]:
    raw = str(getattr(settings, "LLM_PRIVATE_BASE_URL_ALLOWLIST", "") or "")
    hosts: set[str] = set()
    nets: list = []
    for item in raw.split(","):
        item = item.strip().lower()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            hosts.add(item.rstrip("."))
    return hosts, nets


def _is_public(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv6Address) and ip.sixtofour is not None:
        ip = ip.sixtofour
    return bool(ip.is_global) and not ip.is_multicast and not ip.is_unspecified


def _resolve(host: str) -> list[ipaddress._BaseAddress]:
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    out = []
    for info in infos:
        addr = info[4][0].split("%", 1)[0]
        try:
            out.append(ipaddress.ip_address(addr))
        except ValueError:
            continue
    return out


_GUARD_CACHE: dict[str, tuple[float, Optional[str]]] = {}
_GUARD_TTL = 300.0
_GUARD_LOCK = threading.Lock()


def check_base_url(url: str, *, resolve: bool = True, resolver=None) -> str:
    """Return the normalized URL or raise :class:`BaseUrlRejected`.

    ``resolver`` (host -> list of ip objects) is injectable for tests.
    """
    url = (url or "").strip()
    if not url:
        raise BaseUrlRejected("Base URL is required")
    if len(url) > 512:
        raise BaseUrlRejected("Base URL is too long")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise BaseUrlRejected("Base URL must use http or https")
    if parsed.username or parsed.password:
        raise BaseUrlRejected("Base URL must not contain credentials")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise BaseUrlRejected("Base URL has no host")
    if parsed.query or parsed.fragment:
        raise BaseUrlRejected("Base URL must not contain a query or fragment")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise BaseUrlRejected("Base URL has an invalid port") from exc

    allow_hosts, allow_nets = _allowlist()
    host_allowed = host in allow_hosts

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        addrs: list = [literal]
    elif not resolve:
        addrs = []
    else:
        try:
            addrs = (resolver or _resolve)(host)
        except (OSError, UnicodeError) as exc:
            raise BaseUrlRejected(f"Base URL host {host!r} does not resolve") from exc
        if not addrs:
            raise BaseUrlRejected(f"Base URL host {host!r} does not resolve")

    private = [ip for ip in addrs if not _is_public(ip)]
    if private and not host_allowed:
        if not all(any(ip in net for net in allow_nets) for ip in private):
            raise BaseUrlRejected(
                "Base URL resolves to a private, loopback or link-local address; "
                "an operator must add it to LLM_PRIVATE_BASE_URL_ALLOWLIST"
            )
    lan = host_allowed or bool(private)
    if parsed.scheme == "http" and not lan:
        raise BaseUrlRejected("Plain http is only allowed for allowlisted LAN hosts")
    return url.rstrip("/")


def check_base_url_cached(url: str) -> str:
    """``check_base_url`` with a short per-URL cache for the runtime build path."""
    now = time.monotonic()
    with _GUARD_LOCK:
        hit = _GUARD_CACHE.get(url)
    if hit and now - hit[0] < _GUARD_TTL:
        if hit[1]:
            raise BaseUrlRejected(hit[1])
        return url.rstrip("/")
    try:
        result = check_base_url(url)
        err = None
    except BaseUrlRejected as exc:
        result, err = "", str(exc)
    with _GUARD_LOCK:
        _GUARD_CACHE[url] = (now, err)
        if len(_GUARD_CACHE) > 1024:
            _GUARD_CACHE.clear()
    if err:
        raise BaseUrlRejected(err)
    return result


def clear_guard_cache() -> None:
    with _GUARD_LOCK:
        _GUARD_CACHE.clear()


# ── Profile validation ────────────────────────────────────────────────────

_HEADER_NAME_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
_FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection"}


def validate_header_name(name: str) -> str:
    name = (name or "").strip()
    if not name or len(name) > 64 or any(c not in _HEADER_NAME_OK for c in name):
        raise ValueError(f"Invalid header name {name!r}")
    if name.lower() in _FORBIDDEN_HEADERS:
        raise ValueError(f"Header {name!r} cannot be overridden")
    return name


def validate_extra_headers(headers: Optional[dict]) -> dict:
    out = {}
    for key, value in (headers or {}).items():
        name = validate_header_name(str(key))
        value = str(value)
        if len(value) > 2048 or any(c in value for c in "\r\n\x00"):
            raise ValueError(f"Invalid value for header {name!r}")
        out[name] = value
    if len(out) > 16:
        raise ValueError("At most 16 extra headers")
    return out


def same_origin(a: Optional[str], b: Optional[str]) -> bool:
    """True if two URLs send to the same scheme, host and port.

    Used before reusing a stored credential for an edited URL: a saved key
    is only sent where it was originally configured to go."""
    from urllib.parse import urlsplit

    def key(url: Optional[str]):
        parts = urlsplit(str(url or "").strip())
        scheme = (parts.scheme or "").lower()
        try:
            port = parts.port or {"http": 80, "https": 443}.get(scheme)
        except ValueError:
            port = None
        return scheme, (parts.hostname or "").lower().rstrip("."), port

    if not a or not b:
        return False
    return key(a) == key(b)


def effective_base_url(provider_format: str, base_url: Optional[str]) -> Optional[str]:
    base_url = (base_url or "").strip().rstrip("/")
    if base_url:
        return base_url
    if provider_format == "ollama":
        return (getattr(settings, "OLLAMA_BASE_URL", "") or "http://127.0.0.1:11434/v1").rstrip("/")
    return _DEFAULT_BASE_URL.get(provider_format)


def needs_guard(provider_format: str, base_url: Optional[str]) -> bool:
    """Operator-set defaults (Ollama from settings, vendor URLs) are trusted."""
    return bool((base_url or "").strip())


def validate_profile_fields(provider_format: str, base_url: Optional[str], *,
                            resolver=None) -> Optional[str]:
    if provider_format not in PROVIDER_FORMATS:
        raise ValueError(f"provider_format must be one of {', '.join(PROVIDER_FORMATS)}")
    base_url = (base_url or "").strip()
    if provider_format in ("openai_compatible", "bedrock_gateway") and not base_url:
        raise ValueError(f"{provider_format} profiles need a base_url")
    if base_url:
        return check_base_url(base_url, resolver=resolver)
    return None


# ── Cache affinity ────────────────────────────────────────────────────────

def session_header_for(profile: Any) -> str:
    mode = (getattr(profile, "session_header_mode", "") or "off").lower()
    if mode == "custom":
        name = (getattr(profile, "session_header_name", "") or "").strip()
        return name
    if mode == "auto":
        host = (urlparse(effective_base_url(profile.provider_format, profile.base_url) or "").hostname
                or "").lower()
        return AUTO_SESSION_HEADERS.get(host, "")
    return ""


def affinity_for(profile: Any) -> dict:
    """Per-call affinity settings carried on the fallback wrapper's member meta."""
    if profile.provider_format not in OPENAI_WIRE_FORMATS:
        return {}
    out = {}
    if (getattr(profile, "prompt_cache_key_mode", "") or "off").lower() == "session":
        out["prompt_cache_key"] = True
    header = session_header_for(profile)
    if header:
        out["session_header"] = header
    return out


# ── Model construction ────────────────────────────────────────────────────

def provider_name(provider_format: str) -> str:
    """Provider string used for labels, pricing prefixes and breakers."""
    return {"openai_compatible": "openai", "bedrock_gateway": "bedrock"}.get(provider_format,
                                                                          provider_format)


def egress_proxy_for(profile: Any) -> str:
    """The org's LLM egress proxy for this profile ("" = direct; never for Ollama)."""
    if getattr(profile, "provider_format", "") == "ollama":
        return ""
    try:
        from app.services.agent.traffic_shaping_store import llm_egress_proxy

        return llm_egress_proxy(getattr(profile, "organization_id", None))
    except Exception:
        logger.debug("LLM egress proxy lookup failed", exc_info=True)
        return ""


def build_profile_chat_model(
    profile: Any,
    *,
    temperature: Optional[float] = 0,
    max_tokens: Optional[int] = None,
    timeout: Optional[float] = 120,
    max_retries: int = 2,
    use_cache: bool = True,
    prefer_profile_cap: bool = False,
):
    """LangChain chat model for ``profile`` (an ``LLMProfile`` row or lookalike).

    The profile's ``max_output_tokens`` caps ``max_tokens``. With
    ``prefer_profile_cap`` a larger profile cap replaces ``max_tokens``
    instead (the caller's value is then a floor, not a ceiling).
    """
    from app.services.agent.llm_factory import build_profile_model

    fmt = profile.provider_format
    if fmt not in PROVIDER_FORMATS:
        raise ValueError(f"Unsupported provider format {fmt!r}")
    base_url = effective_base_url(fmt, profile.base_url)
    if needs_guard(fmt, profile.base_url):
        base_url = check_base_url_cached(base_url)
    if profile.max_output_tokens:
        if prefer_profile_cap:
            max_tokens = max(max_tokens or 0, profile.max_output_tokens)
        else:
            max_tokens = (min(max_tokens, profile.max_output_tokens) if max_tokens
                          else profile.max_output_tokens)
    return build_profile_model(
        fmt,
        profile.model,
        profile.get_api_key(),
        base_url=base_url,
        headers=profile.get_extra_headers(),
        temperature=temperature,
        max_tokens=max_tokens,
        timeout=timeout,
        max_retries=max_retries,
        use_cache=use_cache,
        cache_tag=f"profile:{profile.id}:{getattr(profile, 'updated_at', '')}",
        proxy=egress_proxy_for(profile) or None,
    )


# ── Profile lookup ────────────────────────────────────────────────────────

@dataclass
class ProfileRef:
    """Detached copy of a profile row (safe to keep after the DB session closes)."""

    id: int
    organization_id: int
    name: str
    provider_format: str
    base_url: Optional[str]
    model: str
    api_key: Optional[str]
    headers: dict
    context_window: Optional[int]
    max_output_tokens: Optional[int]
    prices_: Optional[dict]
    enabled: bool
    priority: int
    prompt_cache_key_mode: str
    session_header_mode: str
    session_header_name: Optional[str]
    updated_at: Any = None

    def get_api_key(self) -> Optional[str]:
        return self.api_key

    def get_extra_headers(self) -> dict:
        return dict(self.headers or {})

    def prices(self) -> Optional[dict]:
        return self.prices_

    @property
    def provider(self) -> str:
        return provider_name(self.provider_format)

    @property
    def label(self) -> str:
        return f"profile:{self.id}:{self.model}"


def detach(row: Any) -> ProfileRef:
    return ProfileRef(
        id=row.id, organization_id=row.organization_id, name=row.name,
        provider_format=row.provider_format, base_url=row.base_url, model=row.model,
        api_key=row.get_api_key(), headers=row.get_extra_headers(),
        context_window=row.context_window, max_output_tokens=row.max_output_tokens,
        prices_=row.prices(), enabled=bool(row.enabled), priority=int(row.priority or 0),
        prompt_cache_key_mode=row.prompt_cache_key_mode or "off",
        session_header_mode=row.session_header_mode or "off",
        session_header_name=row.session_header_name, updated_at=row.updated_at,
    )


def load_profiles(db, organization_id: Optional[int], ids: Iterable[int]) -> list[ProfileRef]:
    """Org-scoped profiles in the order of ``ids`` (unknown / foreign ids dropped)."""
    ids = [int(i) for i in ids if str(i).strip().lstrip("-").isdigit()]
    if db is None or organization_id is None or not ids:
        return []
    from app.models.llm_profile import LLMProfile

    try:
        rows = db.query(LLMProfile).filter(
            LLMProfile.organization_id == organization_id, LLMProfile.id.in_(ids),
        ).all()
    except Exception:
        logger.debug("LLM profile lookup failed", exc_info=True)
        return []
    by_id = {row.id: detach(row) for row in rows}
    return [by_id[i] for i in ids if i in by_id]


def parse_profile_spec(spec: str) -> Optional[int]:
    """``"profile:12"`` -> 12; anything else -> None."""
    spec = (spec or "").strip()
    if not spec.lower().startswith("profile:"):
        return None
    rest = spec.split(":", 1)[1].split(":", 1)[0].strip()
    return int(rest) if rest.isdigit() else None


# ── Model list + connection test ──────────────────────────────────────────

def _http_get_json(url: str, headers: dict, timeout: float = 15.0, proxy: str = "") -> Any:
    import httpx

    from app.services.agent.llm_factory import httpx_proxy_kwargs

    extra = httpx_proxy_kwargs(proxy) if proxy else {}
    with httpx.Client(timeout=timeout, follow_redirects=False, **extra) as client:
        resp = client.get(url, headers=headers)
    if resp.status_code >= 400:
        err = RuntimeError(f"HTTP {resp.status_code} from model list endpoint")
        err.status_code = resp.status_code  # type: ignore[attr-defined]
        raise err
    return resp.json()


def list_models(profile: Any, *, http_get=None) -> list[str]:
    """Model ids the endpoint advertises (provider-specific list call)."""
    if http_get is None:
        proxy = egress_proxy_for(profile)

        def http_get(url: str, headers: dict) -> Any:
            if proxy:
                return _http_get_json(url, headers, proxy=proxy)
            return _http_get_json(url, headers)
    fmt = profile.provider_format
    base = effective_base_url(fmt, profile.base_url) or ""
    if needs_guard(fmt, profile.base_url):
        base = check_base_url(base)
    key = profile.get_api_key()
    headers = dict(profile.get_extra_headers())
    if fmt == "anthropic":
        if key:
            headers["x-api-key"] = key
        headers["anthropic-version"] = "2023-06-01"
        root = base[:-3] if base.endswith("/v1") else base
        data = http_get(f"{root}/v1/models?limit=100", headers)
        return sorted({str(m.get("id")) for m in (data or {}).get("data", []) if m.get("id")})
    if fmt == "ollama":
        root = base[:-3] if base.endswith("/v1") else base
        data = http_get(f"{root}/api/tags", headers)
        return sorted({str(m.get("name")) for m in (data or {}).get("models", []) if m.get("name")})
    if fmt == "bedrock_gateway":
        from app.services.agent.bedrock_gateway import (
            parse_aws_credentials, region_from_url, sigv4_headers,
        )

        aws = parse_aws_credentials(key)
        if aws is not None:
            region = region_from_url(base)
            if not region:
                raise BaseUrlRejected(
                    "SigV4 credentials need a bedrock-runtime.<region>.amazonaws.com base URL")
            # Model listing is a control-plane call (bedrock, not bedrock-runtime).
            url = f"https://bedrock.{region}.amazonaws.com/foundation-models"
            data = http_get(url, sigv4_headers("GET", url, headers, b"", aws, region))
        else:
            if key:
                headers["Authorization"] = f"Bearer {key}"
            data = http_get(f"{base}/foundation-models", headers)
        rows = (data or {}).get("modelSummaries") or (data or {}).get("data") or []
        return sorted({str(m.get("modelId") or m.get("id")) for m in rows
                       if m.get("modelId") or m.get("id")})
    if key:
        headers["Authorization"] = f"Bearer {key}"
    data = http_get(f"{base}/models", headers)
    return sorted({str(m.get("id")) for m in (data or {}).get("data", []) if m.get("id")})


def run_connection_test(profile: Any) -> dict:
    """Send one tiny completion; never raises. The key is never echoed."""
    from langchain_core.messages import HumanMessage

    from app.services.agent.llm_errors import classify_llm_error
    from app.services.agent.observability import redact_string, usage_from_llm_response

    started = time.monotonic()
    try:
        llm = build_profile_chat_model(profile, temperature=0, max_tokens=16, timeout=30,
                                       max_retries=0, use_cache=False)
        reply = llm.invoke([HumanMessage(content="Connection test. Reply with the single word: ok")])
        text = reply.content if isinstance(reply.content, str) else str(reply.content)
        return {
            "ok": True,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "model": profile.model,
            "reply": text[:80],
            "usage": usage_from_llm_response(reply),
        }
    except BaseUrlRejected as exc:
        return {"ok": False, "latency_ms": 0, "model": profile.model,
                "error_class": "base_url_rejected", "error": str(exc)}
    except Exception as exc:
        message = redact_string(str(exc))
        key = profile.get_api_key()
        if key:
            message = message.replace(key, "[redacted]")
        return {
            "ok": False,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "model": profile.model,
            "error_class": classify_llm_error(exc),
            "error": message[:400],
        }
