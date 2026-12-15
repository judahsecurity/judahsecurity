"""Traffic shaping in the assessment transport (parity T9, T10, T46, T34 pins, P49).

For every in-scope request an agent sends through the assessment transport
(httpx clients from ``assessment_httpx_options``, urllib openers from
``assessment_urllib_handlers``) this module, in order:

1. checks the DNS pin of a host an operator approved through a scope request
   (the host must still resolve inside the addresses seen at approval);
2. applies the enabled request rewrite rules (``rewrite_rules.py``);
3. applies the engagement identification: the organization's User-Agent
   replaces a default agent User-Agent (a probe's deliberate User-Agent is
   kept) and its identification header (e.g. ``X-Pentest-ID``) is added;
4. runs the enabled signing hooks (``signing_hooks.py``) last, so a signature
   covers the final request;

and on the response applies the response rewrite rules. The ids of the rules
and hooks that changed the exchange are put in the request's
``extensions["prowl_shaping"]`` (httpx) or ``request.prowl_shaping`` (urllib);
``_http_exchange`` copies them into the evidence record as ``rewritten_by``
and ``signed_by``.

Nothing here can change the destination: rules refuse to touch scheme, host,
port and path, hooks only set headers, and an out-of-scope URL is never
shaped (the tools refuse it before the transport anyway).

``settings.AGENT_TRAFFIC_SHAPING`` turns the whole layer off.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import logging
import re
import shlex
import socket
import sys
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from app.services.agent import traffic_shaping_store as store
from app.services.agent.rewrite_rules import Message, apply_rules
from app.services.agent.signing_hooks import SigningRefused, run_hooks  # noqa: F401

logger = logging.getLogger(__name__)

MAX_RESPONSE_REWRITE_BYTES = 1024 * 1024
_DEFAULT_UA_PREFIXES = ("python-httpx/", "python-urllib/", "python-requests/", "aiohttp/")
# Generic User-Agents agent code used before engagement identification
# existed; treated as "no deliberate choice" and replaced.
LEGACY_AGENT_USER_AGENTS = frozenset({
    "mozilla/5.0 (security assessment)", "mozilla/5.0 (authorized security test)",
    "mozilla/5.0 (race condition test)", "aegis-vanguard/1.0", "judahasm-kickoff/1.0",
})


class PinMismatch(ValueError):
    """An approved host now resolves outside the addresses pinned at approval."""


def enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_TRAFFIC_SHAPING", True))
    except Exception:
        return False


def default_user_agent() -> str:
    try:
        from app.core.config import settings

        return str(getattr(settings, "AGENT_DEFAULT_USER_AGENT", "") or "") or \
            "Mozilla/5.0 (compatible; JudahSecurity-Prowl/1.0)"
    except Exception:
        return "Mozilla/5.0 (compatible; JudahSecurity-Prowl/1.0)"


def _context_value(module_name: str, attribute: str):
    module = sys.modules.get(module_name)
    var = getattr(module, attribute, None)
    try:
        return var.get() if var is not None else None
    except Exception:
        return None


def current_context() -> tuple:
    return (_context_value("app.services.agent.tools", "current_organization_id"),
            _context_value("app.services.agent.tools", "current_session_id"))


def _live_scope_check(url: str) -> bool:
    try:
        from app.services.agent.assessment_scope import assert_url_in_scope
        from app.services.agent.traffic_workbench import _live_manager

        manager = _live_manager()
        if manager is None:
            return False
        assert_url_in_scope(manager, url)
        return True
    except Exception:
        return False


# Replaceable in tests; returns True only for a registered in-scope origin.
scope_checker: Callable[[str], bool] = _live_scope_check


def in_scope(url: str) -> bool:
    try:
        return bool(scope_checker(url))
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Pure shaping
# ---------------------------------------------------------------------------


def overridable_user_agent(value: str) -> bool:
    lowered = (value or "").strip().lower()
    return (not lowered or lowered.startswith(_DEFAULT_UA_PREFIXES)
            or lowered in LEGACY_AGENT_USER_AGENTS
            or lowered == default_user_agent().lower())


def _set(headers: list, name: str, value: str) -> list:
    lowered = name.lower()
    return [(k, v) for k, v in headers if k.lower() != lowered] + [(name, value)]


def identify(policy, message: Message) -> tuple[Message, bool]:
    headers = list(message.headers)
    changed = False
    if policy.user_agent and overridable_user_agent(message.header("user-agent")):
        headers = _set(headers, "User-Agent", policy.user_agent)
        changed = True
    if policy.header_name and policy.header_value:
        headers = _set(headers, policy.header_name, policy.header_value)
        changed = True
    return Message(message.method, message.url, headers, message.body, message.status), changed


def shape_request(policy, message: Message, **run_kwargs: Any) -> tuple[Message, dict]:
    """Rewrite, identify and sign one in-scope request. Raises SigningRefused
    when a fail-closed hook cannot sign."""
    provenance: dict = {"rewritten_by": [], "signed_by": [], "identified": False,
                        "rewrite_trace": []}
    message, applied = apply_rules(policy.rules, message, "request",
                                   trace=provenance["rewrite_trace"], url_guard=in_scope)
    provenance["rewritten_by"] = list(applied)
    message, provenance["identified"] = identify(policy, message)
    message, provenance["signed_by"], errors = run_hooks(policy.hooks, message, **run_kwargs)
    if errors:
        provenance["signing_errors"] = errors
    return message, provenance


def shape_response(policy, message: Message, trace: Optional[list] = None) -> tuple[Message, list]:
    return apply_rules(policy.rules, message, "response", trace=trace)


def response_needs_body(policy, message: Message) -> bool:
    return any(rule.phase == "response" and rule.needs_body
               and rule.matches(message, body_pending=True) for rule in policy.rules)


def response_rules_match(policy, message: Message) -> bool:
    return any(rule.phase == "response" and rule.matches(message, body_pending=True)
               for rule in policy.rules)


# ---------------------------------------------------------------------------
# DNS pins of hosts approved through scope requests
# ---------------------------------------------------------------------------


def _pin_check(addresses: set, pinned: list, host: str) -> None:
    if pinned and not addresses <= set(pinned):
        raise PinMismatch(
            f"{host} now resolves to {sorted(addresses - set(pinned))}, outside the addresses "
            f"pinned when it was approved ({sorted(pinned)}). Ask for access again.")


async def check_pin_async(policy, url: str) -> None:
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    pinned = policy.pins.get(host)
    if not pinned:
        return
    try:
        ipaddress.ip_address(host)
        return  # a literal address is its own pin
    except ValueError:
        pass
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    _pin_check({info[4][0] for info in infos}, pinned, host)


def check_pin_sync(policy, url: str) -> None:
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    pinned = policy.pins.get(host)
    if not pinned:
        return
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    _pin_check({info[4][0] for info in infos}, pinned, host)


# ---------------------------------------------------------------------------
# httpx event hooks
# ---------------------------------------------------------------------------


async def _policy_async():
    org, session = current_context()
    if org in (None, ""):
        return None
    policy = await asyncio.to_thread(store.load_policy, org, session)
    return None if policy.empty else policy


async def httpx_request_hook(request) -> None:
    import httpx

    if not enabled():
        return
    policy = await _policy_async()
    if policy is None:
        return
    url = str(request.url)
    if not in_scope(url):
        return
    await check_pin_async(policy, url)
    try:
        body = request.content
    except httpx.RequestNotRead:
        body = None
    message = Message(request.method, url, list(request.headers.multi_items()), body)
    shaped, provenance = shape_request(policy, message)
    request.extensions["prowl_shaping_policy"] = policy
    request.extensions["prowl_shaping"] = provenance
    if shaped.url != message.url:
        request.url = httpx.URL(shaped.url)
    if shaped.method != message.method:
        request.method = shaped.method
    headers = list(shaped.headers)
    if shaped.body is not None and shaped.body != body:
        request._content = shaped.body
        request.stream = httpx.ByteStream(shaped.body)
        headers = [(k, v) for k, v in headers if k.lower() != "content-length"]
        headers.append(("Content-Length", str(len(shaped.body))))
    if headers != message.headers:
        request.headers = httpx.Headers(headers)


async def httpx_response_hook(response) -> None:
    request = response.request
    policy = request.extensions.get("prowl_shaping_policy")
    if policy is None or not any(r.phase == "response" for r in policy.rules):
        return
    headers = list(response.headers.multi_items())
    probe = Message(request.method, str(request.url), headers, None, response.status_code)
    if not response_rules_match(policy, probe):
        return
    body = None
    if response_needs_body(policy, probe):
        length = response.headers.get("content-length", "")
        if length.isdigit() and int(length) <= MAX_RESPONSE_REWRITE_BYTES:
            body = await response.aread()  # decoded by httpx
            headers = [(k, v) for k, v in headers if k.lower() != "content-encoding"]
    message = Message(request.method, str(request.url), headers, body, response.status_code)
    trace: list = []
    shaped, applied = shape_response(policy, message, trace)
    if not applied:
        return
    import httpx

    if shaped.status is not None and shaped.status != response.status_code:
        response.status_code = int(shaped.status)
    out = list(shaped.headers)
    if body is not None and shaped.body != body:
        response._content = shaped.body
        out = [(k, v) for k, v in out if k.lower() not in ("content-length", "content-encoding")]
        out.append(("Content-Length", str(len(shaped.body))))
    response.headers = httpx.Headers(out)
    provenance = request.extensions.setdefault("prowl_shaping", {"rewritten_by": [],
                                                                  "signed_by": []})
    provenance["rewritten_by"] = list(provenance.get("rewritten_by") or []) + list(applied)
    provenance["rewrite_trace"] = list(provenance.get("rewrite_trace") or []) + trace


def provenance_of(request_or_response: Any) -> dict:
    """{"rewritten_by": [...], "signed_by": [...]} for an exchange, empty when untouched."""
    request = getattr(request_or_response, "request", request_or_response)
    data = {}
    try:
        data = request.extensions.get("prowl_shaping") or {}
    except Exception:
        data = getattr(request, "prowl_shaping", None) or {}
    out = {}
    if data.get("rewritten_by"):
        out["rewritten_by"] = list(dict.fromkeys(data["rewritten_by"]))
    if data.get("signed_by"):
        out["signed_by"] = list(data["signed_by"])
    if data.get("signing_errors"):
        out["signing_errors"] = list(data["signing_errors"])
    if data.get("identified"):
        out["identified"] = True
    if data.get("rewrite_trace"):
        out["rewrite_trace"] = list(data["rewrite_trace"])[:100]
    return out


def peek_upstream_proxy() -> str:
    """The organization's selected upstream proxy, if its policy is cached."""
    if not enabled():
        return ""
    org, session = current_context()
    policy = store.peek_policy(org, session) if org not in (None, "") else None
    return policy.upstream_proxy if policy is not None else ""


async def prime() -> None:
    """Load the current context's policy into the cache (before building clients)."""
    if not enabled():
        return
    org, session = current_context()
    if org in (None, ""):
        return
    await asyncio.to_thread(store.load_policy, org, session)
    try:
        await asyncio.to_thread(store.org_retention_seconds, org)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# urllib handler
# ---------------------------------------------------------------------------


def _on_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def _sync_policy():
    org, session = current_context()
    if org in (None, ""):
        return None
    if _on_event_loop():  # never block the loop on the database
        policy = store.peek_policy(org, session)
    else:
        policy = store.load_policy(org, session)
    return None if policy is None or policy.empty and not policy.upstream_proxy else policy


def urllib_handler():
    from urllib.request import BaseHandler
    from urllib.response import addinfourl

    class ShapingHandler(BaseHandler):
        handler_order = 950  # after the proxy-page check (900) on responses

        def http_request(self, request):
            if not enabled():
                return request
            policy = _sync_policy()
            if policy is None:
                return request
            url = request.full_url
            self._route(policy, request)
            if policy.empty or not in_scope(url):
                return request
            check_pin_sync(policy, url)
            message = Message(request.get_method(), url, list(request.header_items()),
                              request.data if isinstance(request.data, (bytes, type(None))) else None)
            shaped, provenance = shape_request(policy, message)
            request.prowl_shaping = provenance
            request.prowl_shaping_policy = policy
            if shaped.url != url:
                request.full_url = shaped.url
            if shaped.method != message.method:
                request.method = shaped.method
            headers = list(shaped.headers)
            if shaped.body is not None and shaped.body != message.body:
                request.data = shaped.body
                headers = [(k, v) for k, v in headers if k.lower() != "content-length"]
                headers.append(("Content-length", str(len(shaped.body))))
            if headers != message.headers:
                for name, _ in message.headers:
                    request.remove_header(name.capitalize())
                for name, value in headers:
                    request.add_unredirected_header(name.capitalize(), value)
            return request

        @staticmethod
        def _route(policy, request) -> None:
            from app.services.agent.assessment_proxy import assessment_proxy_url

            if not policy.upstream_proxy or assessment_proxy_url() or request.has_proxy():
                return
            parts = urlsplit(policy.upstream_proxy)
            hostport = f"{parts.hostname}:{parts.port}"
            if parts.username is not None:
                from urllib.parse import unquote

                token = base64.b64encode(
                    f"{unquote(parts.username)}:{unquote(parts.password or '')}".encode()).decode()
                request.add_unredirected_header("Proxy-authorization", f"Basic {token}")
            request.set_proxy(hostport, "http")

        https_request = http_request

        def http_response(self, request, response):
            policy = getattr(request, "prowl_shaping_policy", None)
            if policy is None or not any(r.phase == "response" for r in policy.rules):
                return response
            headers = list(response.headers.items())
            probe = Message(request.get_method(), request.full_url, headers, None, response.code)
            if not response_rules_match(policy, probe):
                return response
            body = None
            data = None
            if response_needs_body(policy, probe):
                length = response.headers.get("Content-Length", "")
                if length.isdigit() and int(length) <= MAX_RESPONSE_REWRITE_BYTES:
                    data = response.read()
                    body = data
            message = Message(request.get_method(), request.full_url, headers, body, response.code)
            trace: list = []
            shaped, applied = shape_response(policy, message, trace)
            if not applied and data is None:
                return response
            from email.message import Message as EmailMessage

            new_headers = EmailMessage()
            out_body = shaped.body if shaped.body is not None else data
            for name, value in (shaped.headers if applied else headers):
                if out_body is not None and name.lower() == "content-length":
                    continue
                new_headers[name] = value
            if out_body is not None:
                new_headers["Content-Length"] = str(len(out_body))
            import io

            replay = addinfourl(io.BytesIO(out_body if out_body is not None else response.read()),
                                new_headers, response.url,
                                shaped.status if applied and shaped.status else response.code)
            replay.msg = getattr(response, "msg", "")
            if applied:
                provenance = getattr(request, "prowl_shaping", None) or {"rewritten_by": []}
                provenance["rewritten_by"] = list(provenance.get("rewritten_by") or []) + applied
                provenance["rewrite_trace"] = list(provenance.get("rewrite_trace") or []) + trace
                request.prowl_shaping = provenance
                replay.prowl_shaping = provenance
            return replay

        https_response = http_response

    return ShapingHandler()


# ---------------------------------------------------------------------------
# Identification for the browser, CLI tools and the probe sandbox
# ---------------------------------------------------------------------------


def identification_for(url: str) -> dict:
    """{"user_agent", "headers"} to apply to a browser or CLI aimed at ``url``,
    empty when shaping is off, nothing is configured or ``url`` is out of scope.
    Uses only the cached policy (safe on the event loop)."""
    if not enabled():
        return {}
    org, session = current_context()
    policy = store.peek_policy(org, session) if org not in (None, "") else None
    if policy is None or not (policy.user_agent or policy.header_name) or not in_scope(url):
        return {}
    headers = {policy.header_name: policy.header_value} if (
        policy.header_name and policy.header_value) else {}
    return {"user_agent": policy.user_agent, "headers": headers,
            "cli": policy.identify_cli_tools}


# tool -> (user-agent flag, header flag); None when the tool has no such flag.
CLI_FLAGS = {
    "nuclei": ("-H", "-H"), "httpx": ("-H", "-H"), "katana": ("-H", "-H"),
    "ffuf": ("-H", "-H"), "dalfox": ("--user-agent", "-H"), "sqlmap": ("--user-agent", "--headers"),
    "nikto": ("-useragent", None), "wpscan": ("--user-agent", "--headers"),
    "feroxbuster": ("--user-agent", "-H"), "gobuster": ("--useragent", "-H"),
    "curl": ("-A", "-H"), "whatweb": ("--user-agent", "--header"),
    "arjun": (None, "--headers"), "dirsearch": ("--user-agent", "-H"),
}
_UA_PRESENT = re.compile(r"(?i)(user-agent|--user-agent|-useragent|--useragent|(^|\s)-A\s|--random-agent)")
_URL = re.compile(r"https?://[^\s'\"]+")


def cli_args_with_identity(tool: str, args: str, identity: Optional[dict] = None) -> str:
    """Append the engagement's User-Agent and identification header to a CLI
    tool's arguments, when every URL in them is in scope and the tool takes
    such flags. A User-Agent the operator or agent already passed is kept."""
    name = tool.replace("execute_", "").strip().lower()
    flags = CLI_FLAGS.get(name)
    if not flags or not isinstance(args, str) or not args.strip():
        return args
    urls = _URL.findall(args)
    if not urls:
        return args
    if identity is None:
        identities = [identification_for(u) for u in urls]
        if not all(identities):
            return args
        identity = identities[0]
    if not identity or not identity.get("cli", True):
        return args
    ua_flag, header_flag = flags
    extra = []
    ua = identity.get("user_agent") or ""
    if ua and not _UA_PRESENT.search(args):
        if ua_flag == "-H":
            extra += ["-H", f"User-Agent: {ua}"]
        elif ua_flag:
            extra += [ua_flag, ua]
    for header, value in (identity.get("headers") or {}).items():
        if header_flag and header.lower() not in args.lower():
            extra += [header_flag, f"{header}: {value}"]
    if not extra:
        return args
    return args + " " + " ".join(shlex.quote(part) for part in extra)


def sandbox_rules_enabled() -> bool:
    """f8: the full rule set and the signing hooks travel to the sandbox relay."""
    try:
        from app.core.config import settings

        return enabled() and bool(getattr(settings, "AGENT_SANDBOX_TRAFFIC_RULES", True))
    except Exception:
        return False


def sandbox_rule_reach(rule: Any) -> dict:
    """Whether a rewrite rule (a validated dict or a ``CompiledRule``) applies
    to sandboxed tools' traffic too, and why not when it does not."""
    if not enabled():
        return {"applies": False, "reason": "traffic shaping is off (AGENT_TRAFFIC_SHAPING)"}
    if sandbox_rules_enabled():
        return {"applies": True, "reason": "the sandbox egress relay applies every rule"}
    phase = rule.get("phase") if isinstance(rule, dict) else rule.phase
    match = (rule.get("match") if isinstance(rule, dict) else rule.match) or {}
    actions = (rule.get("actions") if isinstance(rule, dict) else rule.actions) or []
    if phase != "request" or any(a.get("type") not in ("set_header", "remove_header")
                                 for a in actions):
        return {"applies": False, "reason": "AGENT_SANDBOX_TRAFFIC_RULES is off: only "
                "header-only request rules reach the sandbox"}
    if match.get("headers") or match.get("body_regex"):
        return {"applies": False, "reason": "AGENT_SANDBOX_TRAFFIC_RULES is off: the sandbox "
                "matches host, path and method only"}
    return {"applies": True, "reason": "a header-only request rule"}


def sandbox_hook_reach() -> dict:
    if not enabled():
        return {"applies": False, "reason": "traffic shaping is off (AGENT_TRAFFIC_SHAPING)"}
    if sandbox_rules_enabled():
        return {"applies": True, "reason": "the sandbox egress relay runs the signing hooks"}
    return {"applies": False, "reason": "AGENT_SANDBOX_TRAFFIC_RULES is off: signing hooks "
            "apply to the backend transport only"}


def _relay_token() -> str:
    try:
        from app.core.config import settings

        return str(getattr(settings, "AGENT_PROBE_RUNNER_TOKEN", "") or "")
    except Exception:
        return ""


def sandbox_spec(allowed_hosts: list, job_id: str = "") -> Optional[dict]:
    """Shaping for the probe sandbox's egress relay (cached policy).

    f8 (``AGENT_SANDBOX_TRAFFIC_RULES``, the default): the organization's and
    session's enabled rewrite rules (both phases, every action) and signing
    hooks in the versioned ``traffic_rules_core`` wire format, size-capped;
    hook secrets and sensitive rule values sealed to the relay's token and
    ``job_id``. The relay re-validates the set and applies it after its own
    scope, never-list and method checks. Off: only request rules made of
    header actions, and the identification headers (pre-f8 behaviour).
    """
    if not enabled():
        return None
    org, session = current_context()
    policy = store.peek_policy(org, session) if org not in (None, "") else None
    if policy is None or policy.empty:
        return None
    identification = {"user_agent": policy.user_agent, "header_name": policy.header_name,
                      "header_value": policy.header_value,
                      "default_user_agents": sorted(LEGACY_AGENT_USER_AGENTS
                                                    | {default_user_agent().lower()})}
    if sandbox_rules_enabled() and job_id:
        from app.services.agent.rewrite_rules import fingerprint_key
        from app.services.agent.traffic_rules_core import WireTooLarge, build_wire

        if policy.rules or policy.hooks:
            try:
                wire = build_wire(policy.rules, policy.hooks, token=_relay_token(), job_id=job_id,
                                  fingerprint_key=fingerprint_key())
                return {**wire, **identification}
            except WireTooLarge as exc:
                logger.warning("Sandbox rule set not sent (organization %s): %s", org, exc)
            except Exception:
                logger.warning("Sandbox rule set not sent (organization %s)", org, exc_info=True)
        if not (policy.user_agent or policy.header_name):
            return None
        return {"version": 2, "rules": [], "hooks": [], **identification}
    rules = []
    for rule in policy.rules:
        if rule.phase != "request" or any(a["type"] not in ("set_header", "remove_header")
                                          for a in rule.actions):
            continue
        if rule.match.get("headers") or rule.match.get("body_regex"):
            continue  # the egress relay matches host/path/method only
        rules.append({"id": rule.id, "priority": rule.priority, "match": rule.match,
                      "actions": rule.actions})
    spec = {"rules": rules, **identification}
    return spec if (rules or policy.user_agent or policy.header_name) else None


def sandbox_provenance(exchange: dict) -> dict:
    """f8: ``signed_by`` / ``signing_errors`` / ``rewrite_trace`` of an
    exchange the sandbox relay recorded, cleaned for the evidence record (the
    relay already redacted signatures and scrubbed secret values); counts the
    relay's rule hits in the rules' stats like the backend transport's."""
    from app.services.agent.rewrite_rules import record_hit

    out: dict = {}
    signed = exchange.get("signed_by")
    if isinstance(signed, list):
        out["signed_by"] = [{"hook": s.get("hook"), "version": s.get("version")}
                            for s in signed[:20] if isinstance(s, dict)
                            and isinstance(s.get("hook"), (int, str))]
    errors = exchange.get("signing_errors")
    if isinstance(errors, list):
        out["signing_errors"] = [{"hook": e.get("hook"), "version": e.get("version"),
                                  "error": str(e.get("error") or "")[:200]}
                                 for e in errors[:20] if isinstance(e, dict)]
    trace = exchange.get("rewrite_trace")
    if isinstance(trace, list):
        out["rewrite_trace"] = [t for t in trace[:100] if isinstance(t, dict)]
    for rule_id in exchange.get("rewritten_by") or []:
        if isinstance(rule_id, int):
            record_hit(rule_id)
    return {k: v for k, v in out.items() if v}


def note_sandbox_result(result: Any) -> None:
    """f8: rule errors the relay hit (timeouts, refused rewrites) become the
    rules' last error, as backend-transport errors do. Pops the relay's
    shaping summary off the result (operator detail, not model input)."""
    if not isinstance(result, dict):
        return
    result.pop("shaping", None)
    errors = result.pop("shaping_errors", None)
    if not isinstance(errors, list):
        return
    from app.services.agent.rewrite_rules import record_error

    for item in errors[:50]:
        if isinstance(item, dict) and isinstance(item.get("rule"), int):
            record_error(item["rule"], "sandbox: " + str(item.get("error") or "")[:280])
