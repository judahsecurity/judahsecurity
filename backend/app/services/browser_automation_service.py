"""
Browser Automation Service for security testing.

Provides Playwright-based headless browser automation for the AI agent
to perform live web application exploit testing:
- XSS payload injection and reflected/stored detection
- Form-based injection testing (SQLi, command injection, template injection)
- Authentication bypass (cookie manipulation, forced browsing)
- SSRF detection via network request interception
- JavaScript execution and DOM inspection
- Multi-step exploit chains with session persistence

Actions are submitted as JSON and executed sequentially in a single
browser context, preserving cookies/sessions across steps.
"""

import asyncio
import json
import logging
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field, asdict
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

logger = logging.getLogger(__name__)

SCREENSHOTS_DIR = os.environ.get("SCREENSHOTS_DIR", "/app/data/screenshots")
MAX_ACTIONS = 20
PAGE_TIMEOUT_MS = 20000
ACTION_TIMEOUT_MS = 10000
MAX_NETWORK_REQUESTS = 1000


@dataclass
class ActionResult:
    action: str
    success: bool
    data: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


@dataclass
class BrowserSessionResult:
    success: bool
    actions_executed: int
    results: List[Dict[str, Any]] = field(default_factory=list)
    console_logs: List[str] = field(default_factory=list)
    network_requests: List[Dict[str, Any]] = field(default_factory=list)
    network_requests_total: int = 0
    network_requests_dropped: int = 0
    application_operations: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    final_url: Optional[str] = None
    final_cookies: List[Dict[str, str]] = field(default_factory=list)
    # m2: writes the run's rules refuse, answered locally and recorded.
    harvest: Optional[Any] = None


def _check_playwright() -> bool:
    try:
        from playwright.async_api import async_playwright  # noqa: F401
        return True
    except ImportError:
        return False


def _request_metadata(request, allowed_origin: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Keep request shape and method without query values or credential material."""
    from app.services.agent.evidence_store import origin

    parsed = urlsplit(str(getattr(request, "url", "") or ""))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    try:
        port = parsed.port
        in_scope = allowed_origin is None or origin(request.url) == origin(allowed_origin)
    except ValueError:
        return None
    authority = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    if port and port != (443 if parsed.scheme == "https" else 80):
        authority += f":{port}"
    return {
        "method": str(getattr(request, "method", "GET") or "GET").upper(),
        "url": urlunsplit((parsed.scheme, authority, parsed.path or "/", "", "")),
        "query_keys": sorted({key[:80] for key, _ in parse_qsl(
            parsed.query, keep_blank_values=True
        )})[:50],
        "resource_type": str(getattr(request, "resource_type", "") or "")[:32],
        "in_scope": in_scope,
    }


def _page_surface_summary(content: str, page_url: str) -> tuple[list[str], list[dict]]:
    """Summarize same-origin navigation and form shapes without field values."""
    from bs4 import BeautifulSoup
    from app.services.agent.evidence_store import origin

    try:
        expected = origin(page_url)
    except ValueError:
        return [], []
    soup = BeautifulSoup(content, "html.parser")
    links: list[str] = []
    for anchor in soup.select("a[href]"):
        try:
            absolute = urljoin(page_url, anchor.get("href") or "")
            if origin(absolute) != expected:
                continue
            parsed = urlsplit(absolute)
        except ValueError:
            continue
        path = (parsed.path or "/")[:180]
        keys = sorted({key[:80] for key, _ in parse_qsl(parsed.query, keep_blank_values=True)})[:12]
        label = path + (f" [query keys: {','.join(keys)}]" if keys else "")
        if label not in links:
            links.append(label)
        if len(links) >= 30:
            break

    forms: list[dict] = []
    for form in soup.select("form")[:20]:
        try:
            action = urljoin(page_url, form.get("action") or page_url)
            if origin(action) != expected:
                continue
            path = (urlsplit(action).path or "/")[:180]
        except ValueError:
            continue
        names = list(dict.fromkeys(
            str(field.get("name"))[:80] for field in form.select("input[name], select[name], textarea[name]")
            if field.get("name")
        ))[:30]
        forms.append({"method": str(form.get("method") or "GET").upper()[:8],
                      "path": path, "input_names": names})
    return links, forms


async def execute_browser_actions(
    actions_json: str, *, capture_callback=None, capture_non_2xx: bool = False,
) -> Dict[str, Any]:
    """
    Execute a sequence of browser actions for security testing.

    Args:
        actions_json: JSON string describing the action sequence.

    Supported action types:
        navigate      — {"action": "navigate", "url": "https://target.com/login"}
        fill          — {"action": "fill", "selector": "#username", "value": "admin"}
        click         — {"action": "click", "selector": "#submit"}
        type          — {"action": "type", "selector": "input", "value": "text", "delay": 50}
        execute_js    — {"action": "execute_js", "script": "document.cookie"}
        get_source    — {"action": "get_source"}
        get_cookies   — {"action": "get_cookies"}
        set_cookie    — {"action": "set_cookie", "name": "role", "value": "admin", "url": "..."}
        screenshot    — {"action": "screenshot"}
        wait          — {"action": "wait", "ms": 2000}
        check_xss     — {"action": "check_xss", "url": "https://target.com/search?q=<script>alert(1)</script>"}
        submit_form   — {"action": "submit_form", "url": "https://target.com/login",
                         "fields": {"username": "admin", "password": "test"}, "submit_selector": "#login-btn"}
        check_response— {"action": "check_response", "url": "https://target.com/admin",
                         "expected_status": 403, "description": "auth bypass test"}

    Returns:
        Dict with results of all actions, console logs, and intercepted network requests.
    """
    if not _check_playwright():
        return {
            "success": False,
            "output": "Playwright not installed. Run: pip install playwright && playwright install chromium",
            "error": "playwright_not_available",
        }

    try:
        if isinstance(actions_json, dict):
            spec = actions_json
        else:
            spec = json.loads(actions_json)
    except (json.JSONDecodeError, TypeError) as e:
        return {
            "success": False,
            "output": f"Invalid JSON: {e}. Pass a JSON object with an 'actions' array.",
            "error": "invalid_json",
        }

    actions = spec if isinstance(spec, list) else spec.get("actions", [])
    if not actions:
        return {
            "success": False,
            "output": "No actions provided. Include an 'actions' array.",
            "error": "no_actions",
        }

    if len(actions) > MAX_ACTIONS:
        actions = actions[:MAX_ACTIONS]

    # Shared browser (P10, AGENT_SHARED_BROWSER): one persistent context per
    # agent session, with operator take-over. Same scope gating per call.
    if not isinstance(spec, list):
        from app.services.agent import shared_browser

        try:
            shared = await shared_browser.session_for_agent_call()
        except shared_browser.SharedBrowserError as exc:
            return {"success": False, "output": str(exc), "error": "shared_browser_unavailable",
                    "exit_code": 1}
        except Exception:
            logger.exception("Shared browser launch failed; using a private browser for this call")
            shared = None
        if shared is not None:
            async def chain(context, page, call_spec, call_actions, *, configure_scope, listen, interrupted):
                session, exported, authenticated = await _run_action_chain(
                    context, page, call_spec, call_actions, capture_callback=capture_callback,
                    capture_non_2xx=capture_non_2xx, configure_scope=configure_scope,
                    listen=listen, interrupted=interrupted,
                )
                return _session_result(session, exported, authenticated)

            return await shared_browser.run_agent_call(shared, spec, actions, chain)

    # Auth handoff from deep_crawl / prior browser session
    storage_state = None if isinstance(spec, list) else spec.get("storage_state")

    from playwright.async_api import async_playwright

    async with async_playwright() as pw:
        browser_args = ["--disable-dev-shm-usage", "--disable-gpu"]
        if os.environ.get("AEGIS_BROWSER_DISABLE_SANDBOX", "").lower() in ("1", "true", "yes"):
            logger.warning("Chromium sandbox disabled by explicit assessment configuration")
            browser_args.extend(["--no-sandbox", "--disable-setuid-sandbox"])
        try:
            browser = await pw.chromium.launch(headless=True, args=browser_args)
        except Exception:
            # Managed browser missing (e.g. `playwright install` skipped): use
            # the system Chromium the crawler already falls back to.
            from app.services.deep_crawl_service import _find_system_chromium

            system = _find_system_chromium()
            if not system:
                raise
            browser = await pw.chromium.launch(headless=True, args=browser_args,
                                               executable_path=system)
        try:
            ctx_kwargs: Dict[str, Any] = {
                "viewport": {"width": 1280, "height": 720},
                "ignore_https_errors": os.environ.get(
                    "AEGIS_ALLOW_INSECURE_TLS", ""
                ).lower() in ("1", "true", "yes"),
                "user_agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0.0.0 Safari/537.36"
                ),
            }
            if isinstance(storage_state, dict) and storage_state:
                ctx_kwargs["storage_state"] = storage_state
            allowed_origin = None if isinstance(spec, list) else spec.get("allowed_origin")
            if not isinstance(spec, list) and spec.get("extra_headers"):
                ctx_kwargs["extra_http_headers"] = spec["extra_headers"]
            if allowed_origin:
                ctx_kwargs["service_workers"] = "block"
            context = await browser.new_context(**ctx_kwargs)
            page = await context.new_page()
            session, exported_storage_state, login_authenticated = await _run_action_chain(
                context, page, spec, actions, capture_callback=capture_callback,
                capture_non_2xx=capture_non_2xx,
                seed_cookies_allowed=not storage_state,
            )
            await context.close()
            from app.services.agent.stubbed_harvest import forget_socket_route

            forget_socket_route(context)
        finally:
            await browser.close()

    return _session_result(session, exported_storage_state, login_authenticated)


def _origin_of(url: str) -> str:
    parts = urlsplit(str(url or ""))
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


async def _run_action_chain(
    context, page, spec, actions, *, capture_callback=None, capture_non_2xx: bool = False,
    configure_scope: bool = True, seed_cookies_allowed: bool = True, listen=None,
    interrupted=None,
):
    """Run one action chain in an open context and page.

    Ephemeral calls own the context; shared-browser calls (P10) pass
    ``listen`` so every listener registered here can be removed afterwards,
    ``configure_scope=False`` for a read-only call during an operator hold,
    and ``interrupted`` so an operator take-over stops the chain.
    """
    shared_context = listen is not None
    listen = listen or (lambda target: target)
    seed_cookies = None if isinstance(spec, list) else spec.get("cookies")
    login_spec = None if isinstance(spec, list) else spec.get("login")
    allowed_origin = None if isinstance(spec, list) else spec.get("allowed_origin")
    session = BrowserSessionResult(success=True, actions_executed=0)
    exported_storage_state = None
    login_authenticated = False

    recorder = None
    socket_handler = None
    stub_login_requested = isinstance(spec, dict) and bool(spec.get("stub_login"))
    if allowed_origin and configure_scope:
        from app.services.agent.assessment_sessions import configure_browser_origin
        await configure_browser_origin(
            listen(context), allowed_origin,
            allowed_methods=spec.get("allowed_methods"),
            approved_post_paths=spec.get("approved_post_paths"),
            approved_delete_paths=spec.get("approved_delete_paths"),
            identity=str(spec.get("identity") or "") if isinstance(spec, dict) else "",
        )
        # m2: a click or submit whose write the run's rules refuse is answered
        # by the harvest stub and recorded instead of aborted; nothing it
        # stubs is sent. Writes the rules allow go out unchanged.
        from app.services.agent.stubbed_harvest import (
            _never_write, harvest_socket_route, real_identity_from_opts, recorder_for_browser,
        )

        recorder = recorder_for_browser(spec)
        if recorder is not None:
            recorder.page_key = lambda: urlsplit(getattr(page, "url", "") or "").path or "/"
            recorder.action_ref = lambda: f"action-{session.actions_executed + 1}"
            if stub_login_requested and not real_identity_from_opts(spec):
                # s5: a synthetic signed-in view without a real identity: the
                # app's state is fake, so no write is let through, whatever
                # the run's rules say.
                recorder.write_allowed = _never_write
            # Registered after the scope route, so it runs first.
            await context.route("**/*", recorder)
            if not getattr(recorder.write_allowed, "writes_open", False):
                # Client frames are writes too: mock in-scope sockets.
                socket_handler = harvest_socket_route(recorder, allowed_origin)
            recorder.active = True
            session.harvest = recorder
    elif configure_scope and isinstance(spec, dict) and (
            spec.get("stub_writes") is True or stub_login_requested):
        # n1: an unscoped call whose writes are held (AGENT_STUBBED_HARVEST_UNSCOPED
        # or "stub_writes": true). Same recorder; it refuses every write.
        # s5: ``stub_login`` in an unscoped call holds writes too.
        from app.services.agent.stubbed_harvest import (
            harvest_socket_route, recorder_for_unscoped_browser,
        )

        recorder = recorder_for_unscoped_browser(dict(spec, stub_writes=True))
        if recorder is not None:
            recorder.page_key = lambda: urlsplit(getattr(page, "url", "") or "").path or "/"
            recorder.action_ref = lambda: f"action-{session.actions_executed + 1}"
            await context.route("**/*", recorder)
            socket_handler = harvest_socket_route(recorder, recorder.allowed_origin)
            recorder.active = True
            session.harvest = recorder
    if configure_scope:
        # s5: one replaceable socket route per context; a shared context no
        # longer keeps an earlier call's harvest socket route.
        from app.services.agent.stubbed_harvest import route_sockets

        if socket_handler is not None or shared_context:
            try:
                await route_sockets(context, socket_handler)
            except Exception as exc:
                if socket_handler is not None:
                    raise
                session.errors.append(f"socket route: {str(exc)[:120]}")
    if stub_login_requested and configure_scope:
        # s5: logged-in stub mode, the same shaped-user logic as the deep crawl.
        if recorder is None:
            session.errors.append(
                "stub_login needs the stubbed harvest (AGENT_STUBBED_HARVEST on and "
                "stub_writes not false); it was not applied")
        else:
            from app.services.agent.stubbed_harvest import apply_stub_login, stub_login_init_script

            apply_stub_login(recorder, spec)
            if not recorder.real_identity and recorder.allowed_origin:
                if shared_context:
                    recorder.note("stub_login: localStorage keys are not seeded in the shared "
                                  "browser; bootstrap and API calls are still stubbed")
                else:
                    await context.add_init_script(stub_login_init_script(
                        spec, user_override=recorder.synthetic_user,
                        origin=_origin_of(recorder.allowed_origin)))
    if (configure_scope and seed_cookies_allowed and isinstance(seed_cookies, list)
            and seed_cookies):
        try:
            await context.add_cookies(seed_cookies)
        except Exception as e:
            session.errors.append(f"cookies: {str(e)[:120]}")
    page_events = listen(page)

    from app.services.agent.runtime_mapper import normalize_request, merge_operations
    request_rows: Dict[int, int] = {}

    def capture_request(req):
        try:
            if recorder is not None and recorder.intercepts(req):
                return  # answered locally by the harvest stub; never sent
            metadata = _request_metadata(req, allowed_origin)
            if metadata is None:
                return
            session.network_requests_total += 1
            if metadata["in_scope"]:
                request = dict(method=req.method, url=req.url,
                               headers=req.headers, body=req.post_data)
                identity = "anonymous" if isinstance(spec, list) else spec.get("identity", "anonymous")
                operations = normalize_request(request, identity=identity, source="browser")
                session.application_operations = merge_operations(session.application_operations, operations)
            if len(session.network_requests) < MAX_NETWORK_REQUESTS:
                request_rows[id(req)] = len(session.network_requests)
                session.network_requests.append(metadata)
            else:
                session.network_requests_dropped += 1
        except Exception:
            session.errors.append("Request metadata capture failed")
    page_events.on("request", capture_request)

    def capture_response(response):
        try:
            req = response.request
            if recorder is not None:
                from app.services.agent.stubbed_harvest import STUB_MARKER_HEADER
                if STUB_MARKER_HEADER in (response.headers or {}):
                    return
            index = request_rows.get(id(req))
            if index is not None:
                session.network_requests[index]["status"] = int(response.status)
            metadata = _request_metadata(req, allowed_origin)
            if metadata is not None and metadata["in_scope"]:
                request = dict(method=req.method, url=req.url,
                               headers=req.headers, body=req.post_data)
                identity = "anonymous" if isinstance(spec, list) else spec.get("identity", "anonymous")
                operations = normalize_request(request, identity=identity, source="browser")
                for operation in operations:
                    operation["status"] = int(response.status)
                    content_type = response.headers.get("content-type") if response.headers else None
                    if content_type:
                        operation["content_type"] = str(content_type)[:100]
                session.application_operations = merge_operations(
                    session.application_operations, operations
                )
            if capture_callback is None or (not capture_non_2xx
                                            and not 200 <= response.status < 300):
                return
            capture_callback(dict(method=req.method, url=req.url,
                                  headers=req.headers, body=req.post_data,
                                  resource_type=req.resource_type,
                                  status=int(response.status)))
        except Exception:
            session.errors.append("Replay template capture failed")
    page_events.on("response", capture_response)

    def capture_request_failed(request):
        index = request_rows.get(id(request))
        if index is not None:
            session.network_requests[index]["failed"] = True
    page_events.on("requestfailed", capture_request_failed)
    def capture_socket(socket):
        operations = normalize_request(dict(url=socket.url),
            identity="anonymous" if isinstance(spec, list) else spec.get("identity", "anonymous"), source="browser")
        session.application_operations = merge_operations(session.application_operations, operations)
    page_events.on("websocket", capture_socket)
    if recorder is not None:
        # s5: shapes of frames the target sends on sockets that really connect.
        from app.services.agent.stubbed_harvest import attach_frame_observer

        attach_frame_observer(page_events, recorder)


    # Optional self-service login before the action chain
    if configure_scope and isinstance(login_spec, dict) and login_spec:
        try:
            from app.services.deep_crawl_service import _perform_login
            login_result = type("R", (), {"errors": []})()
            ok = await _perform_login(page, login_spec, 25000, login_result)
            login_authenticated = bool(ok)
            session.results.append(asdict(ActionResult(
                action="login",
                success=bool(ok),
                data={"authenticated": bool(ok)},
                error=None if ok else "; ".join(getattr(login_result, "errors", [])[:3]),
            )))
            session.actions_executed += 1
        except Exception as e:
            session.errors.append(f"login: {str(e)[:200]}")

    page_events.on("console", lambda msg: session.console_logs.append(
        f"[{msg.type}] {msg.text}"
    ))


    for action_spec in actions:
        if interrupted is not None and interrupted():
            session.errors.append("Stopped: an operator took over the shared browser")
            break
        if not isinstance(action_spec, dict):
            session.errors.append(f"Invalid action (not a dict): {action_spec}")
            continue
        action_type = action_spec.get("action", "").lower()
        try:
            result = await _execute_action(page, context, action_type, action_spec, session)
            session.results.append(asdict(result))
            session.actions_executed += 1
        except Exception as e:
            err_msg = f"Action '{action_type}' failed: {str(e)[:500]}"
            session.results.append(asdict(ActionResult(
                action=action_type, success=False, error=err_msg
            )))
            session.errors.append(err_msg)
            session.actions_executed += 1

    session.final_url = page.url
    try:
        cookies = await context.cookies()
        session.final_cookies = [
            {"name": c["name"], "value": c["value"], "domain": c.get("domain", "")}
            for c in cookies
        ]
    except Exception:
        pass
    try:
        exported_storage_state = await context.storage_state()
    except Exception:
        exported_storage_state = None
    if recorder is not None:
        identity = spec.get("identity", "anonymous") if isinstance(spec, dict) else "anonymous"
        session.application_operations = merge_operations(
            session.application_operations, recorder.operations(identity=str(identity or "anonymous")))
    return session, exported_storage_state, login_authenticated


def _session_result(session: BrowserSessionResult, exported_storage_state,
                    login_authenticated: bool) -> Dict[str, Any]:
    output = _format_session_output(session)
    auth_session = None
    if isinstance(exported_storage_state, dict) and exported_storage_state:
        auth_session = {
            "target": session.final_url,
            "authenticated": login_authenticated,
            "storage_state": exported_storage_state,
            "cookies": exported_storage_state.get("cookies") or [],
        }
    harvest_summary = None
    stubbed_requests: List[Dict[str, Any]] = []
    if session.harvest is not None:
        from app.services.agent.stubbed_harvest import format_stubbed_section, stubbed_request_lines

        harvest_summary = session.harvest.summary()
        stubbed_requests = stubbed_request_lines(session.harvest.records, limit=100)
        if session.harvest.records or session.harvest.stubs_served or session.harvest.server_frames:
            output += "\n\n" + format_stubbed_section(
                session.harvest, heading="## Stubbed requests (recorded, NOT sent)")
    return {
        "success": session.success and not session.errors,
        "output": output,
        "stubbed_harvest": harvest_summary,
        "stubbed_requests": stubbed_requests,
        "error": "; ".join(session.errors) if session.errors else None,
        "exit_code": 0 if not session.errors else 1,
        "auth_session": auth_session,
        "network_requests": session.network_requests,
        "network_requests_total": session.network_requests_total,
        "network_requests_dropped": session.network_requests_dropped,
        "application_operations": session.application_operations,
        "browser_evidence": [r["data"] for r in session.results
                             if r.get("action") == "check_xss" and r.get("success") and r.get("data")],
    }


async def _execute_action(
    page, context, action_type: str, spec: Dict[str, Any], session: BrowserSessionResult
) -> ActionResult:
    """Dispatch and execute a single browser action."""

    if action_type == "navigate":
        url = spec.get("url", "")
        if not url:
            return ActionResult(action="navigate", success=False, error="'url' required")
        try:
            resp = await page.goto(url, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
        except Exception as exc:
            from playwright.async_api import TimeoutError as PlaywrightTimeoutError
            if not isinstance(exc, PlaywrightTimeoutError):
                raise
            # A slow DOMContentLoaded event can occur after the browser has
            # already reached the requested page. Preserve that observation
            # only when a substantive same-origin document is present.
            from app.services.agent.evidence_store import origin
            try:
                same_origin = origin(page.url) == origin(url)
                source = await asyncio.wait_for(page.content(), timeout=3)
            except Exception:
                same_origin, source = False, ""
            if not same_origin or len(source) < 200:
                raise
            return ActionResult(action="navigate", success=True, data={
                "url": page.url, "status": None, "partial": True,
                "navigation_timeout": True,
                "source_bytes": len(source.encode()),
            })
        await asyncio.sleep(0.5)
        status = resp.status if resp else None
        title = await page.title()
        return ActionResult(action="navigate", success=True, data={
            "url": page.url, "status": status, "title": title,
        })

    elif action_type == "fill":
        selector = spec.get("selector", "")
        value = spec.get("value", "")
        await page.fill(selector, value, timeout=ACTION_TIMEOUT_MS)
        return ActionResult(action="fill", success=True, data={
            "selector": selector, "value": value,
        })

    elif action_type == "click":
        selector = spec.get("selector", "")
        await page.click(selector, timeout=ACTION_TIMEOUT_MS)
        await asyncio.sleep(0.5)
        return ActionResult(action="click", success=True, data={
            "selector": selector, "url_after": page.url,
        })

    elif action_type == "type":
        selector = spec.get("selector", "")
        value = spec.get("value", "")
        delay = spec.get("delay", 50)
        await page.type(selector, value, delay=delay, timeout=ACTION_TIMEOUT_MS)
        return ActionResult(action="type", success=True, data={
            "selector": selector, "value": value,
        })

    elif action_type == "execute_js":
        script = spec.get("script", "")
        if not script:
            return ActionResult(action="execute_js", success=False, error="'script' required")
        result = await page.evaluate(script)
        result_str = str(result)[:5000] if result is not None else "undefined"
        return ActionResult(action="execute_js", success=True, data={
            "result": result_str,
        })

    elif action_type == "get_source":
        content = await page.content()
        truncated = content[:10000]
        links, forms = _page_surface_summary(content, page.url)
        return ActionResult(action="get_source", success=True, data={
            "length": len(content),
            "content": truncated + ("..." if len(content) > 10000 else ""),
            "navigation_paths": links,
            "forms": forms,
        })

    elif action_type == "get_cookies":
        cookies = await context.cookies()
        return ActionResult(action="get_cookies", success=True, data={
            "cookies": [
                {"name": c["name"], "value": c["value"][:200], "domain": c.get("domain", ""),
                 "httpOnly": c.get("httpOnly", False), "secure": c.get("secure", False),
                 "sameSite": c.get("sameSite", "")}
                for c in cookies
            ]
        })

    elif action_type == "set_cookie":
        name = spec.get("name", "")
        value = spec.get("value", "")
        url = spec.get("url", page.url)
        await context.add_cookies([{
            "name": name, "value": value, "url": url,
        }])
        return ActionResult(action="set_cookie", success=True, data={
            "name": name, "value": value,
        })

    elif action_type == "screenshot":
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S_%f")
        path = os.path.join(SCREENSHOTS_DIR, "browser_auto", f"screenshot_{ts}.png")
        Path(os.path.dirname(path)).mkdir(parents=True, exist_ok=True)
        await page.screenshot(path=path, full_page=spec.get("full_page", False))
        return ActionResult(action="screenshot", success=True, data={
            "path": path,
        })

    elif action_type == "wait":
        ms = min(spec.get("ms", 1000), 10000)
        await asyncio.sleep(ms / 1000)
        return ActionResult(action="wait", success=True, data={"ms": ms})

    elif action_type == "check_xss":
        url = spec.get("url", "")
        payload = spec.get("payload", "")
        if not url:
            return ActionResult(action="check_xss", success=False, error="'url' required")

        dialog_triggered = []
        def on_dialog(d):
            return _handle_dialog(d, dialog_triggered)

        page.on("dialog", on_dialog)
        try:
            resp = await page.goto(url, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
            await asyncio.sleep(1)
            source = await page.content()
        finally:
            # A shared-browser page (P10) outlives this call: drop the handler.
            remover = getattr(page, "remove_listener", None)
            if callable(remover):
                try:
                    remover("dialog", on_dialog)
                except Exception:
                    pass

        reflected = False
        if payload:
            reflected = payload in source
        else:
            from urllib.parse import urlparse, parse_qs
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            for vals in params.values():
                for v in vals:
                    if v in source and ("<" in v or ">" in v or "script" in v.lower()):
                        reflected = True
                        break

        xss_detected = bool(dialog_triggered)  # Reflection alone does not demonstrate execution.
        alert_text = dialog_triggered[0] if dialog_triggered else None

        return ActionResult(action="check_xss", success=True, data={
            "xss_detected": xss_detected,
            "dialog_triggered": bool(dialog_triggered),
            "alert_text": alert_text,
            "reflected_in_source": reflected,
            "url": page.url,
            "status": resp.status if resp else None,
        })

    elif action_type == "submit_form":
        url = spec.get("url", "")
        fields = spec.get("fields", {})
        submit_selector = spec.get("submit_selector", "")

        if url:
            await page.goto(url, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
            await asyncio.sleep(0.5)

        for selector, value in fields.items():
            try:
                await page.fill(selector, str(value), timeout=ACTION_TIMEOUT_MS)
            except Exception:
                try:
                    await page.type(selector, str(value), timeout=ACTION_TIMEOUT_MS)
                except Exception as e:
                    return ActionResult(action="submit_form", success=False,
                                       error=f"Failed to fill '{selector}': {e}")

        if submit_selector:
            await page.click(submit_selector, timeout=ACTION_TIMEOUT_MS)
        else:
            await page.keyboard.press("Enter")
        await asyncio.sleep(1)

        status = None
        title = await page.title()
        source_snippet = (await page.content())[:3000]

        return ActionResult(action="submit_form", success=True, data={
            "url_after": page.url,
            "title": title,
            "response_snippet": source_snippet,
        })

    elif action_type == "check_response":
        url = spec.get("url", "")
        expected_status = spec.get("expected_status")
        description = spec.get("description", "response check")

        if not url:
            return ActionResult(action="check_response", success=False, error="'url' required")

        resp = await page.goto(url, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
        actual_status = resp.status if resp else None
        title = await page.title()
        source_snippet = (await page.content())[:3000]

        bypass_detected = False
        if expected_status and actual_status and actual_status != expected_status:
            bypass_detected = True

        return ActionResult(action="check_response", success=True, data={
            "description": description,
            "url": page.url,
            "status": actual_status,
            "expected_status": expected_status,
            "bypass_detected": bypass_detected,
            "title": title,
            "response_snippet": source_snippet,
        })

    else:
        return ActionResult(
            action=action_type, success=False,
            error=f"Unknown action: '{action_type}'. Supported: navigate, fill, click, type, "
                  f"execute_js, get_source, get_cookies, set_cookie, screenshot, wait, "
                  f"check_xss, submit_form, check_response"
        )


async def _handle_dialog(dialog, triggered_list: list):
    """Accept dialogs (alert/confirm/prompt) and record them."""
    triggered_list.append(dialog.message)
    try:
        await dialog.accept()
    except Exception:
        pass


def _format_session_output(session: BrowserSessionResult) -> str:
    """Format session results for the agent."""
    lines = [f"Browser session completed: {session.actions_executed} actions executed\n"]

    for i, r in enumerate(session.results, 1):
        status = "OK" if r.get("success") else "FAIL"
        lines.append(f"--- Action {i}: {r.get('action', '?')} [{status}] ---")
        if r.get("data"):
            for k, v in r["data"].items():
                if k in {"navigation_paths", "forms"} and isinstance(v, list):
                    lines.append(f"  {k}:")
                    for item in v[:30]:
                        lines.append(f"    {json.dumps(item, default=str)}")
                    continue
                selector = str((r.get("data") or {}).get("selector") or "")
                sensitive = k == "value" and re.search(
                    r"password|passwd|secret|token|otp|totp|one-time|verification|code",
                    selector,
                    re.IGNORECASE,
                )
                val_str = "[redacted]" if sensitive else str(v)
                if len(val_str) > 500:
                    val_str = val_str[:500] + "..."
                lines.append(f"  {k}: {val_str}")
        if r.get("error"):
            lines.append(f"  ERROR: {r['error']}")
        lines.append("")

    if session.console_logs:
        lines.append(f"--- Console Logs ({len(session.console_logs)}) ---")
        for log in session.console_logs[:30]:
            lines.append(f"  {log[:300]}")
        if len(session.console_logs) > 30:
            lines.append(f"  ... ({len(session.console_logs) - 30} more)")
        lines.append("")

    if session.final_url:
        lines.append(f"Final URL: {session.final_url}")
    if session.final_cookies:
        lines.append(f"Session Cookies: {len(session.final_cookies)}")
        for c in session.final_cookies[:10]:
            lines.append(f"  {c['name']}=[redacted] (domain={c['domain']})")

    outgoing = [r for r in session.network_requests if not r["url"].startswith("data:")]
    if outgoing:
        unique_domains = set()
        for r in outgoing:
            try:
                from urllib.parse import urlparse
                unique_domains.add(urlparse(r["url"]).netloc)
            except Exception:
                pass
        total = session.network_requests_total or len(outgoing)
        lines.append(f"\nNetwork: {total} requests observed to {len(unique_domains)} domains"
                     f" ({session.network_requests_dropped} metadata rows omitted)")
        for d in sorted(unique_domains)[:20]:
            lines.append(f"  - {d}")
        interesting = [r for r in outgoing if r.get("in_scope", True) and (
            r.get("query_keys") or r.get("method") != "GET"
            or r.get("resource_type") in ("xhr", "fetch", "document")
        )]
        for row in interesting[:30]:
            keys = ",".join(row.get("query_keys") or [])
            status = row.get("status", "failed" if row.get("failed") else "pending")
            lines.append(f"  {row['method']} {row['url']} status={status}"
                         + (f" query_keys={keys}" if keys else ""))
        if len(interesting) > 30:
            lines.append(f"  ... ({len(interesting) - 30} more request shapes in evidence)")

    return "\n".join(lines)
