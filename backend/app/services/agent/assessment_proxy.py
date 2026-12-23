"""Explicit, certificate-verified proxy for target assessment traffic only.

Do not set process-wide HTTP_PROXY: the backend also calls model providers and
internal services. Callers opt in when sending an in-scope target request.

These helpers are also where the per-host egress governor
(``egress_governor.py``, ``AGENT_EGRESS_PROFILE``) attaches: httpx clients built
from ``assessment_httpx_options()`` and urllib openers from
``assessment_build_opener()`` share one per-run limiter. Under the default
``passthrough`` profile both return exactly what they did before.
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


class RedirectOutOfScope(RuntimeError):
    """An in-scope request was redirected to a host outside the session scope."""


def _session_scope_hosts() -> set:
    """The session's registered scope (as published to its forward proxy),
    plus the seed target and any autonomy host limit. Empty outside a run."""
    from app.services.agent import egress_forward_proxy as fwd

    hosts = set(fwd.published_scope(fwd._session_key()))
    extra, limit_hosts = fwd._context_scope_hosts()
    hosts |= extra
    if limit_hosts:
        hosts |= set(limit_hosts)
    return hosts


async def _note_bot_checkpoint(response) -> None:
    """httpx response hook: record a JS bot challenge for the running tool call."""
    if response.status_code not in (200, 202, 403, 405, 429, 503):
        return
    from app.services.agent import bot_checkpoint

    if not bot_checkpoint.collecting():
        return  # only inside a tool call, which reports what was seen
    headers = response.headers
    body = ""
    try:
        length = int(headers.get("content-length") or 0)
    except ValueError:
        length = 0
    if length > 2_000_000:
        body = ""  # never buffer a large download just to look for a challenge page
    elif response.status_code != 200 or "text/html" in headers.get("content-type", ""):
        try:
            await response.aread()
            body = response.text[:bot_checkpoint.BODY_SCAN]
        except Exception:
            body = ""
    bot_checkpoint.note_response(str(response.request.url), response.status_code, headers, body)


async def _guard_redirect_scope(response) -> None:
    """httpx response hook: never follow a redirect off the session scope.

    The forward proxy and probe-egress check every hop, but in-process
    clients with follow_redirects=True only had the first URL checked by the
    tool guard (ARTEX intercept/target_redirect.go checks each hop). Runs
    before httpx follows the redirect, so nothing is sent off scope. Outside a
    run, or with no scope registered, it does nothing.
    """
    if not response.has_redirect_location:
        return
    from urllib.parse import urljoin

    import httpx

    from app.services.agent.assessment_scope import host_in_scope

    scope = _session_scope_hosts()
    if not scope:
        return
    current = (response.request.url.host or "").lower()
    if not host_in_scope(current, scope):
        return  # the hop that got here was not ours to police
    location = urljoin(str(response.request.url), response.headers.get("location", ""))
    target = (httpx.URL(location).host or "").lower()
    if target and not host_in_scope(target, scope):
        raise RedirectOutOfScope(
            f"Redirect from {current} to out-of-scope host {target} was not followed. "
            "Request scope for the host if it belongs to the engagement.")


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


def assessment_httpx_options(*, governed: bool = True, verify_target: bool = True,
                             budget_phase: str | None = None) -> dict:
    """Keyword arguments for an ``httpx.AsyncClient`` that sends target traffic.

    With an egress profile other than ``passthrough`` the client gets a
    governed transport (proxy and TLS settings move onto it). Pass
    ``governed=False`` only for a probe whose correctness needs requests to
    leave together (the race probe's bounded burst).

    ``verify_target=False`` keeps a tool's old ``verify=False`` behaviour when
    no assessment proxy is configured (self-signed lab targets). With a proxy,
    the client always verifies the proxy's CA bundle; the proxy deals with the
    target's certificate.

    ``budget_phase`` is the request-ceiling share the client draws from
    (``request_budget.DISCOVERY`` for crawls/JS inspection; testing otherwise).

    Either way the client carries the request-budget hooks, rejects the
    assessment proxy's own error pages, and records writes it sends.
    """
    from app.services.agent.egress_governor import GovernedAsyncTransport, active_profile
    from app.services.agent.request_budget import httpx_event_hooks

    proxy_url = assessment_proxy_url()
    verify = assessment_ca_bundle(proxy_url)
    if not verify_target and not proxy_url:
        verify = False
    options = {"verify": verify, "trust_env": False}
    import httpx

    hooks = httpx_event_hooks(budget_phase) if budget_phase else httpx_event_hooks()
    if proxy_url:
        hooks["response"] = [_reject_proxy_error_page]
    # Any write another tool sends through this client is recorded too
    # (no body here; the agent's own exchanges record theirs with it).
    hooks.setdefault("response", []).append(_record_write_response)
    hooks["response"].append(_guard_redirect_scope)
    hooks["response"].append(_note_bot_checkpoint)
    if hooks:
        options["event_hooks"] = hooks

    if governed and GovernedAsyncTransport is not None and active_profile().enabled:
        inner = httpx.AsyncHTTPTransport(
            verify=verify, trust_env=False,
            proxy=httpx.Proxy(proxy_url) if proxy_url else None,
        )
        options["transport"] = GovernedAsyncTransport(inner)
        return options
    if proxy_url:
        argument = "proxy" if "proxy" in inspect.signature(httpx.AsyncClient).parameters else "proxies"
        options[argument] = proxy_url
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
    if isinstance(certificate, str):
        handlers.append(HTTPSHandler(context=ssl.create_default_context(cafile=certificate)))
    if proxy_url:
        handlers.append(_proxy_error_page_handler())
    from app.services.agent.request_budget import urllib_handler

    budget_handler = urllib_handler()
    if budget_handler is not None:
        handlers.append(budget_handler)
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
    """Playwright ``proxy`` launch option for the assessment browser.

    Under an egress profile other than ``passthrough`` (and inside an agent
    run) this is the run's local governed forward proxy
    (``egress_forward_proxy.py``), which chains to the assessment proxy when
    one is configured. Otherwise it is the assessment proxy itself, or None.
    """
    proxy_url = assessment_proxy_url()
    if proxy_url:
        assessment_ca_bundle(proxy_url)
    from app.services.agent.egress_forward_proxy import browser_proxy_for_current_run

    governed = browser_proxy_for_current_run()
    if governed:
        return governed
    if proxy_url:
        return {"server": proxy_url}
    return None
