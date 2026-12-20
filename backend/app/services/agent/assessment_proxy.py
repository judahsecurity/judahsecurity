"""Explicit, certificate-verified proxy for target assessment traffic only.

Do not set process-wide HTTP_PROXY: the backend also calls model providers and
internal services. Callers opt in when sending an in-scope target request.

These helpers are also where the per-host egress governor
(``egress_governor.py``, ``AGENT_EGRESS_PROFILE``) attaches: httpx clients built
from ``assessment_httpx_options()`` and urllib openers from
``assessment_build_opener()`` share one per-run limiter. Under the default
``passthrough`` profile both return exactly what they did before.

Connect-time pinning (g2, ``assessment_pinning``): without a recording or
upstream proxy, target connections go through ``pinned_transport`` so the
address connected to is the one judged (metadata, RoE exclusions, P11
scope-request pins). httpx call sites wrap their options with
:func:`pin_assessment_options`; :func:`assessment_urllib_handlers` returns
pinned HTTP(S) handlers. Through a proxy, the proxy resolves the name.
"""

from __future__ import annotations

import inspect
import io
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

PROXY_PAGE_SCAN_BYTES = 20000


class AssessmentProxyAnswered(RuntimeError):
    """The assessment proxy answered with its own error page; the target never did.

    Recording that page as the target's response gives every request the same
    fake 500, so replays, mutations and comparisons all look identical.
    """


def proxy_answered(status: int | None, headers: dict | None, body: str = "",
                   title: str = "") -> bool:
    """True when a 5xx response came from the assessment proxy (Caido), not the target."""
    if status is None or status < 500 or not assessment_proxy_url():
        return False
    if not title and body:
        match = re.search(r"<title[^>]*>(.*?)</title>", body[:PROXY_PAGE_SCAN_BYTES], re.I | re.S)
        title = match.group(1).strip() if match else ""
    lowered = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    return (
        "caido" in (title or "").lower()
        or "caido" in lowered.get("server", "")
        or any(name.startswith("x-caido") for name in lowered)
    )


def proxy_page_reason(body: str) -> str:
    """Visible text of the proxy's error page, so the run says why the proxy failed."""
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", body[:PROXY_PAGE_SCAN_BYTES])
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()[:300]


def proxy_answered_message(status: int | None, url: str, body: str = "") -> str:
    reason = proxy_page_reason(body)
    return (
        f"The assessment proxy (AEGIS_ASSESSMENT_PROXY_URL) returned its own HTTP {status} "
        f"page for {urlsplit(url).path or '/'} instead of the target's response. Nothing "
        "reached the target, so this is not evidence about the target. Check that the proxy "
        "has an active project and can reach the target (DNS, outbound network, upstream TLS)."
        + (f" Proxy page said: {reason}" if reason else "")
    )


def _forget_readiness(url: str) -> None:
    from app.services.agent.assessment_proxy_bootstrap import invalidate

    invalidate(url)


def assessment_proxy_url() -> str | None:
    value = os.environ.get("AEGIS_ASSESSMENT_PROXY_URL", "").strip()
    if not value:
        return None
    try:
        parsed = urlsplit(value)
        valid = (
            parsed.scheme == "http"
            and bool(parsed.hostname)
            and parsed.port is not None
            and parsed.username is None
            and parsed.password is None
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
            and not any(char.isspace() for char in value)
        )
    except ValueError as exc:
        raise ValueError("Invalid AEGIS_ASSESSMENT_PROXY_URL") from exc
    if not valid:
        raise ValueError("AEGIS_ASSESSMENT_PROXY_URL must be an HTTP proxy URL without credentials or a path")
    return value.rstrip("/")


def assessment_ca_bundle(proxy_url: str | None) -> str | bool:
    bundle = os.environ.get("AEGIS_ASSESSMENT_CA_BUNDLE", "").strip()
    insecure = os.environ.get("AEGIS_ALLOW_INSECURE_TLS", "").lower() in ("1", "true", "yes")
    if proxy_url:
        if insecure:
            raise ValueError("Assessment proxy requires TLS verification; disable AEGIS_ALLOW_INSECURE_TLS")
        if not bundle or not Path(bundle).is_file():
            raise ValueError("Assessment proxy requires a readable AEGIS_ASSESSMENT_CA_BUNDLE")
        return bundle
    return False if insecure else (bundle or True)


async def _reject_proxy_error_page(response) -> None:
    """httpx response hook: never let the proxy's own error page pass as the target's."""
    if response.status_code < 500:
        return
    await response.aread()
    body = response.text or ""
    if proxy_answered(response.status_code, dict(response.headers), body):
        url = str(response.request.url)
        _forget_readiness(url)
        raise AssessmentProxyAnswered(proxy_answered_message(response.status_code, url, body))


async def _record_write_response(response) -> None:
    """Record writes and look for new leads in any counted client's responses."""
    request = response.request
    if request.extensions.get("prowl_write_recorded"):
        return  # the agent's own exchange records (and observes) itself
    from app.services.agent.live_hunt import observe_response
    from app.services.agent.write_ledger import record_write

    record_write(request.method, str(request.url), response.status_code,
                 headers=dict(response.headers), source="http_client")
    observe_response(request.method, str(request.url), response.status_code,
                     source="http_client")


def assessment_httpx_options(*, governed: bool = True, phase: str | None = None) -> dict:
    """Keyword arguments for an ``httpx.AsyncClient`` that sends target traffic.

    With an egress profile other than ``passthrough`` the client gets a
    governed transport (proxy and TLS settings move onto it). Pass
    ``governed=False`` only for a probe whose correctness needs requests to
    leave together (the race probe's bounded burst). ``phase`` is the request
    budget phase the requests count against (default: testing).

    Either way the client carries the request-budget hooks, rejects the
    assessment proxy's own error pages, and records writes it sends.
    """
    from app.services.agent.egress_governor import GovernedAsyncTransport, active_profile
    from app.services.agent.request_budget import httpx_event_hooks

    from app.services.agent import traffic_shaping

    proxy_url = assessment_proxy_url()
    verify = assessment_ca_bundle(proxy_url)
    options = {"verify": verify, "trust_env": False}
    import httpx

    hooks = httpx_event_hooks(phase) if phase else httpx_event_hooks()
    if proxy_url:
        hooks["response"] = [_reject_proxy_error_page]
    if traffic_shaping.enabled():
        # Rewrite rules, identification and signing hooks (traffic_shaping.py)
        # run last on the request, so signatures cover the final request.
        hooks.setdefault("request", []).append(traffic_shaping.httpx_request_hook)
        hooks.setdefault("response", []).append(traffic_shaping.httpx_response_hook)
    # Any write another tool sends through this client is recorded too
    # (no body here; the agent's own exchanges record theirs with it).
    hooks.setdefault("response", []).append(_record_write_response)
    # x2 (T80): per-host outage detection sees every assessment response.
    from app.services.agent.target_health import httpx_response_hook as _health_hook

    hooks["response"].append(_health_hook)
    if hooks:
        options["event_hooks"] = hooks
    # Without a recording proxy, the organization's selected upstream proxy
    # (proxy pool, P49) carries assessment egress.
    upstream = "" if proxy_url else traffic_shaping.peek_upstream_proxy()
    route = proxy_url or upstream

    if governed and GovernedAsyncTransport is not None and active_profile().enabled:
        if route:
            inner = httpx.AsyncHTTPTransport(verify=verify, trust_env=False, proxy=httpx.Proxy(route))
        else:
            from app.services.agent.assessment_pinning import assessment_pinner
            from app.services.pinned_transport import pinned_transport

            inner = pinned_transport(assessment_pinner(), asynchronous=True, verify=verify,
                                     trust_env=False)
        options["transport"] = GovernedAsyncTransport(inner)
        return options
    if route:
        argument = "proxy" if "proxy" in inspect.signature(httpx.AsyncClient).parameters else "proxies"
        options[argument] = route
    return options


def pin_assessment_options(options: dict) -> dict:
    """``options`` with a pinned transport when the client would connect directly.

    Wrap ``assessment_httpx_options()`` at a call site:
    ``httpx.AsyncClient(**pin_assessment_options(assessment_httpx_options()))``.
    Options that already carry a transport (the governed transport, which is
    pinned inside, or a test transport) or a proxy are returned unchanged."""
    from app.services import pinned_transport

    if (not pinned_transport.enabled() or "transport" in options or options.get("proxy")
            or options.get("proxies")):
        return options
    from app.services.agent.assessment_pinning import assessment_pinner

    out = dict(options)
    out["transport"] = pinned_transport.pinned_transport(
        assessment_pinner(), asynchronous=True, verify=options.get("verify", True), trust_env=False)
    return out


class AssessmentScopeRefused(RuntimeError):
    """A request (the first, or a redirect hop) left the assessment scope."""


def scoped_assessment_options(*, check=None, verify=None, phase: str | None = None,
                              governed: bool = True) -> dict:
    """``httpx.AsyncClient`` options for target traffic with a scope check per request.

    The assessment transport (pinning: never-list, RoE address exclusions,
    scope-request pins; the assessment proxy; no environment proxies) plus a
    request hook that runs ``check(url)`` before every request the client
    sends, each redirect hop included. ``check`` returns a refusal reason or
    None, or raises ``ValueError`` (``assert_url_in_scope``); either refuses
    with :class:`AssessmentScopeRefused`. ``verify=False`` keeps a caller's
    unverified TLS when no assessment proxy is configured (a proxy always
    needs its CA bundle)."""
    options = assessment_httpx_options(governed=governed, phase=phase)
    if verify is False and not assessment_proxy_url() and "transport" not in options:
        options["verify"] = False
    options = pin_assessment_options(options)
    if check is not None:
        async def _scope_hook(request) -> None:
            url = str(request.url)
            try:
                why = check(url)
            except ValueError as exc:
                why = str(exc) or "outside the assessment scope"
            if why:
                raise AssessmentScopeRefused(f"{url[:200]} refused: {why}"[:400])

        hooks = {key: list(value) for key, value in (options.get("event_hooks") or {}).items()}
        hooks["request"] = [_scope_hook] + hooks.get("request", [])
        options["event_hooks"] = hooks
    return options


def _proxy_error_page_handler():
    from urllib.request import BaseHandler
    from urllib.response import addinfourl

    class ProxyErrorPageHandler(BaseHandler):
        # Before HTTPErrorProcessor (1000) turns a 5xx into an HTTPError that
        # probes would record as the target's answer.
        handler_order = 900

        def http_response(self, request, response):
            if response.code < 500:
                return response
            data = response.read()
            body = data[:PROXY_PAGE_SCAN_BYTES].decode("utf-8", "replace")
            if proxy_answered(response.code, dict(response.headers), body):
                url = request.full_url
                _forget_readiness(url)
                raise AssessmentProxyAnswered(proxy_answered_message(response.code, url, body))
            replay = addinfourl(io.BytesIO(data), response.headers, response.url, response.code)
            replay.msg = getattr(response, "msg", "")
            return replay

        https_response = http_response

    return ProxyErrorPageHandler()


def assessment_urllib_handlers() -> list:
    """Build a target-only urllib opener with Caido's CA when configured."""
    import ssl
    from urllib.request import HTTPSHandler, ProxyHandler

    proxy_url = assessment_proxy_url()
    certificate = assessment_ca_bundle(proxy_url)
    handlers = [ProxyHandler({"http": proxy_url, "https": proxy_url} if proxy_url else {})]
    context = ssl.create_default_context(cafile=certificate) if isinstance(certificate, str) else None
    from app.services import pinned_transport

    if not proxy_url and pinned_transport.enabled():
        # Direct connections go to judged addresses; a request the shaping
        # handler routes through an upstream proxy is sent unpinned.
        from app.services.agent.assessment_pinning import assessment_pinner

        handlers.extend(pinned_transport.pinned_urllib_handlers(assessment_pinner(), context))
    elif context is not None:
        handlers.append(HTTPSHandler(context=context))
    if proxy_url:
        handlers.append(_proxy_error_page_handler())
    from app.services.agent.request_budget import urllib_handler

    budget_handler = urllib_handler()
    if budget_handler is not None:
        handlers.append(budget_handler)
    from app.services.agent import traffic_shaping

    if traffic_shaping.enabled():
        handlers.append(traffic_shaping.urllib_handler())
    return handlers


def assessment_governed_opener(opener):
    """Put the per-host egress governor in front of a target-traffic opener.

    Returns ``opener`` unchanged under ``passthrough``; otherwise a
    ``GovernedOpener`` whose ``open`` waits for the per-host limiter. Call
    ``open`` from a worker thread (``asyncio.to_thread``), never on the loop.
    """
    from app.services.agent.egress_governor import GovernedOpener, active_profile

    return GovernedOpener(opener) if active_profile().enabled else opener


def assessment_browser_proxy() -> dict | None:
    proxy_url = assessment_proxy_url()
    if proxy_url:
        assessment_ca_bundle(proxy_url)
        return {"server": proxy_url}
    return None
