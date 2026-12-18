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
* Connect-time pinning (g2): SDK clients, model-list calls and the Bedrock
  gateway connect through ``pinned_transport`` with :func:`base_url_validator`,
  so every address actually connected to passes the same rule as the check
  (no DNS rebinding between check and connect). Without an egress proxy only;
  with one, the proxy resolves the name.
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
from app.services.agent.llm_content import reply_text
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
    # IPv4-mapped, NAT64 and 6to4 addresses are judged by the IPv4 they reach.
    from app.services.pinned_transport import is_public

    return is_public(ip)


def base_url_validator():
    """Connect-time rule for profile base URLs (same as :func:`check_base_url`).

    The allowlist is read at each connection, so an operator change applies
    to cached models too."""
    from app.services.pinned_transport import effective_ips

    def validate(host: str, ip) -> Optional[str]:
        if _is_public(ip):
            return None
        allow_hosts, allow_nets = _allowlist()
        if host in allow_hosts or any(c in net for net in allow_nets for c in effective_ips(ip)):
            return None
        return ("private, loopback or link-local address; an operator must add it to "
                "LLM_PRIVATE_BASE_URL_ALLOWLIST")

    return validate


def base_url_pinner(*, resolver=None):
    """A ``Pinner`` for profile endpoints (every address judged by
    :func:`base_url_validator`). ``resolver`` (host -> list of ip objects) is
    the injectable resolver :func:`check_base_url` takes."""
    from app.services.pinned_transport import Pinner

    pin_resolver = None
    if resolver is not None:
        def pin_resolver(host: str, port: int):
            return [str(a) for a in resolver(host)]
    return Pinner(base_url_validator(), resolver=pin_resolver, label="LLM base URL")


def check_base_url_pinned(url: str, *, resolver=None) -> tuple:
    """(normalized URL, Pinner seeded with the addresses this check judged).

    Raises :class:`BaseUrlRejected` like :func:`check_base_url`. A request
    sent through the pinner goes to exactly the judged addresses: there is no
    second DNS lookup to rebind."""
    seen: dict = {}

    def capture(host: str):
        found = (resolver or _resolve)(host)
        seen[host] = [str(a) for a in found]
        return found

    url = check_base_url(url, resolver=capture)
    pinner = base_url_pinner(resolver=resolver)
    for host, addresses in seen.items():
        pinner.seed(host, addresses)
    return url, pinner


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


# ── Extra request body (P54) ───────────────────────────────────────────────
# Keys we never let a profile set through extra_body: they are the fields the
# router/SDK own and overriding them would silently break a run (swap the
# model, replace the conversation, flip streaming) or defeat the budget guard.
# ``prompt_cache_key`` / ``session_header`` stay reserved so cache-affinity is
# the single source of those.
EXTRA_BODY_RESERVED = {
    "model", "messages", "input", "tools", "tool_choice", "functions",
    "function_call", "stream", "stream_options", "max_tokens",
    "max_completion_tokens", "max_output_tokens", "n", "prompt_cache_key",
    "store", "extra_headers",
}
# A short allow list of otherwise-reserved keys an admin may set deliberately.
EXTRA_BODY_RESERVED_ALLOWED = {"store"}
EXTRA_BODY_MAX_BYTES = 8192
EXTRA_BODY_MAX_DEPTH = 6
EXTRA_BODY_MAX_KEYS = 64


def _extra_body_depth(value: Any, depth: int = 1) -> int:
    if depth > EXTRA_BODY_MAX_DEPTH:
        raise ValueError(f"extra_body nests deeper than {EXTRA_BODY_MAX_DEPTH} levels")
    if isinstance(value, dict):
        for item in value.values():
            _extra_body_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _extra_body_depth(item, depth + 1)
    return depth


def validate_extra_body(raw: Any) -> dict:
    """Normalize a profile ``extra_body``: a JSON object, size/depth-capped,
    with no key that would override a core request field.

    Accepts a dict or a JSON string; returns the parsed dict ({} when empty).
    Raises :class:`ValueError` with a readable reason.
    """
    import json as _json

    if raw in (None, "", {}):
        return {}
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            data = _json.loads(text)
        except ValueError as exc:
            raise ValueError(f"extra_body is not valid JSON: {exc}") from None
    else:
        data = raw
    if not isinstance(data, dict):
        raise ValueError("extra_body must be a JSON object")
    # Re-serialize so the stored size reflects exactly what we send.
    try:
        encoded = _json.dumps(data, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"extra_body is not JSON-serializable: {exc}") from None
    if len(encoded.encode("utf-8")) > EXTRA_BODY_MAX_BYTES:
        raise ValueError(f"extra_body is too large (at most {EXTRA_BODY_MAX_BYTES} bytes)")
    if len(data) > EXTRA_BODY_MAX_KEYS:
        raise ValueError(f"extra_body has too many keys (at most {EXTRA_BODY_MAX_KEYS})")
    _extra_body_depth(data)
    for key in data:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("extra_body keys must be non-empty strings")
        low = key.strip().lower()
        if low in EXTRA_BODY_RESERVED and low not in EXTRA_BODY_RESERVED_ALLOWED:
            raise ValueError(f"extra_body may not override the core field {key!r}")
    return data


def extra_body_supported(provider_format: str) -> bool:
    """Only OpenAI-wire formats carry extra_body into the request (ChatOpenAI's
    ``extra_body`` kwarg; Anthropic and the Bedrock gateway do not)."""
    return provider_format in OPENAI_WIRE_FORMATS


# ── f6: rate limits and reasoning controls ─────────────────────────────────

REASONING_EFFORTS = ("minimal", "low", "medium", "high")
THINKING_MIN, THINKING_MAX = 1024, 128_000


def thinking_supported(provider_format: str) -> bool:
    """Anthropic extended thinking (``thinking.budget_tokens``)."""
    return provider_format == "anthropic"


def reasoning_effort_supported(provider_format: str) -> bool:
    """OpenAI ``reasoning_effort`` (OpenAI and OpenAI-compatible endpoints)."""
    return provider_format in ("openai", "openai_compatible")


def validate_reasoning_fields(provider_format: str, *, rate_per_second: Any = None,
                              rate_per_minute: Any = None, thinking_budget_tokens: Any = None,
                              reasoning_effort: Any = None,
                              max_output_tokens: Any = None) -> dict:
    """Normalised values; ValueError with an operator-readable reason."""
    out: dict = {}
    if rate_per_second in ("", None):
        out["rate_per_second"] = None
    else:
        rps = float(rate_per_second)
        if not 0 < rps <= 1000:
            raise ValueError("rate_per_second must be greater than 0 and at most 1000")
        out["rate_per_second"] = rps
    if rate_per_minute in ("", None):
        out["rate_per_minute"] = None
    else:
        rpm = int(rate_per_minute)
        if not 1 <= rpm <= 100_000:
            raise ValueError("rate_per_minute must be between 1 and 100000")
        out["rate_per_minute"] = rpm
    if thinking_budget_tokens in ("", None, 0):
        out["thinking_budget_tokens"] = None
    else:
        budget = int(thinking_budget_tokens)
        if not thinking_supported(provider_format):
            raise ValueError("thinking_budget_tokens is only sent for Anthropic profiles")
        if not THINKING_MIN <= budget <= THINKING_MAX:
            raise ValueError(f"thinking_budget_tokens must be between {THINKING_MIN} and {THINKING_MAX}")
        if max_output_tokens and int(max_output_tokens) <= budget:
            raise ValueError("max_output_tokens must be larger than thinking_budget_tokens")
        out["thinking_budget_tokens"] = budget
    effort = str(reasoning_effort or "").strip().lower()
    if not effort:
        out["reasoning_effort"] = None
    else:
        if not reasoning_effort_supported(provider_format):
            raise ValueError("reasoning_effort is only sent for OpenAI and OpenAI-compatible profiles")
        if effort not in REASONING_EFFORTS:
            raise ValueError(f"reasoning_effort must be one of {', '.join(REASONING_EFFORTS)}")
        out["reasoning_effort"] = effort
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
    extra = profile.get_extra_body() if hasattr(profile, "get_extra_body") else {}
    if extra:
        out["extra_body"] = extra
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
    pinner = None
    if needs_guard(fmt, profile.base_url):
        base_url = check_base_url_cached(base_url)
        # Long-lived client: no seeded pin; every connection resolves (60 s
        # cache) and each address must pass the base-URL rule.
        pinner = base_url_pinner()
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
        pinner=pinner,
        extra_body=((profile.get_extra_body() if hasattr(profile, "get_extra_body") else None)
                    if extra_body_supported(fmt) else None),
        thinking_budget_tokens=(getattr(profile, "thinking_budget_tokens", None)
                                if thinking_supported(fmt) else None),
        reasoning_effort=((getattr(profile, "reasoning_effort", "") or None)
                          if reasoning_effort_supported(fmt) else None),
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
    extra_body_: dict = None  # type: ignore[assignment]
    posture_status: str = "unknown"
    updated_at: Any = None
    rate_per_second: Optional[float] = None
    rate_per_minute: Optional[int] = None
    thinking_budget_tokens: Optional[int] = None
    reasoning_effort: str = ""

    def get_api_key(self) -> Optional[str]:
        return self.api_key

    def get_extra_headers(self) -> dict:
        return dict(self.headers or {})

    def get_extra_body(self) -> dict:
        return dict(self.extra_body_ or {})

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
        session_header_name=row.session_header_name,
        extra_body_=row.get_extra_body() if hasattr(row, "get_extra_body") else {},
        posture_status=getattr(row, "posture_status", "unknown") or "unknown",
        updated_at=row.updated_at,
        rate_per_second=getattr(row, "rate_per_second", None),
        rate_per_minute=getattr(row, "rate_per_minute", None),
        thinking_budget_tokens=getattr(row, "thinking_budget_tokens", None),
        reasoning_effort=getattr(row, "reasoning_effort", "") or "",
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

def _http_get_json(url: str, headers: dict, timeout: float = 15.0, proxy: str = "",
                   pinner: Any = None) -> Any:
    import httpx

    from app.services.agent.llm_factory import httpx_proxy_kwargs

    if pinner is not None and not proxy:
        from app.services.pinned_transport import pinned_client

        client = pinned_client(pinner, timeout=timeout, follow_redirects=False)
    else:
        extra = httpx_proxy_kwargs(proxy) if proxy else {}
        client = httpx.Client(timeout=timeout, follow_redirects=False, **extra)
    with client:
        resp = client.get(url, headers=headers)
    if resp.status_code >= 400:
        err = RuntimeError(f"HTTP {resp.status_code} from model list endpoint")
        err.status_code = resp.status_code  # type: ignore[attr-defined]
        raise err
    return resp.json()


_TOKEN_COUNT_MAX = 2**31 - 1


def _token_count(*values: Any) -> int:
    """First value that is a positive whole number fitting an int column; else 0.

    Providers put limits in different fields and some send junk (strings,
    booleans, negatives); none of that should reach a profile's limits.
    """
    for value in values:
        if isinstance(value, bool):
            continue
        if isinstance(value, float) and value.is_integer():
            value = int(value)
        if isinstance(value, int) and 0 < value <= _TOKEN_COUNT_MAX:
            return value
    return 0


def model_limits(row: Any) -> dict:
    """Context window / max output a model-list entry reports, model fields first.

    Understands OpenAI-compatible ``context_window``/``max_output_tokens``,
    OpenRouter ``context_length`` and ``top_provider`` and Anthropic
    ``max_input_tokens``/``max_tokens``. Empty when nothing usable is there.
    """
    if not isinstance(row, dict):
        return {}
    top = row.get("top_provider") if isinstance(row.get("top_provider"), dict) else {}
    out = {}
    window = _token_count(row.get("context_window"), row.get("context_length"),
                          row.get("max_input_tokens"), top.get("context_length"))
    output = _token_count(row.get("max_output_tokens"), row.get("max_completion_tokens"),
                          row.get("max_tokens"), top.get("max_completion_tokens"))
    if window:
        out["context_window"] = window
    if output:
        out["max_output_tokens"] = output
    return out


def _collect(rows: Any, id_field: str, alt_field: str = "") -> tuple[list[str], dict]:
    ids: set = set()
    limits: dict = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        model_id = row.get(id_field) or (row.get(alt_field) if alt_field else None)
        if not model_id:
            continue
        model_id = str(model_id)
        ids.add(model_id)
        found = model_limits(row)
        if found and model_id not in limits:
            limits[model_id] = found
    return sorted(ids), limits


def list_models(profile: Any, *, http_get=None) -> list[str]:
    """Model ids the endpoint advertises (provider-specific list call)."""
    return list_models_detailed(profile, http_get=http_get)[0]


def list_models_detailed(profile: Any, *, http_get=None) -> tuple[list[str], dict]:
    """Model ids plus the per-model token limits the provider reported.

    Returns ``(ids, limits)`` where ``limits`` maps a model id to
    ``{"context_window": int, "max_output_tokens": int}`` (either key may be
    missing); models without reported limits are absent from it.
    """
    fmt = profile.provider_format
    base = effective_base_url(fmt, profile.base_url) or ""
    pinner = None
    if needs_guard(fmt, profile.base_url):
        if http_get is None:
            # Connect to the addresses this check judged (no second lookup).
            base, pinner = check_base_url_pinned(base)
        else:
            base = check_base_url(base)
    if http_get is None:
        proxy = egress_proxy_for(profile)

        def http_get(url: str, headers: dict) -> Any:
            if proxy:
                return _http_get_json(url, headers, proxy=proxy)
            if pinner is not None:
                return _http_get_json(url, headers, pinner=pinner)
            return _http_get_json(url, headers)
    key = profile.get_api_key()
    headers = dict(profile.get_extra_headers())
    if fmt == "anthropic":
        if key:
            headers["x-api-key"] = key
        headers["anthropic-version"] = "2023-06-01"
        root = base[:-3] if base.endswith("/v1") else base
        data = http_get(f"{root}/v1/models?limit=100", headers)
        return _collect((data or {}).get("data", []), "id")
    if fmt == "ollama":
        root = base[:-3] if base.endswith("/v1") else base
        data = http_get(f"{root}/api/tags", headers)
        return _collect((data or {}).get("models", []), "name")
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
        return _collect(rows, "modelId", "id")
    if key:
        headers["Authorization"] = f"Bearer {key}"
    data = http_get(f"{base}/models", headers)
    return _collect((data or {}).get("data", []), "id")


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
        text = reply_text(reply)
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
