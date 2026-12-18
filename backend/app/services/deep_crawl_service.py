"""
Deep Crawl Service — Interceptor-style interaction-first web recon.

Modelled on Hacker-Valley Interceptor Site Spider: think of it as **katana
running inside a real Chrome tab**. CDN/WAF-fronted apps (Cloudflare, Akamai)
and SPAs hide most attack surface behind JavaScript that only loads when a
user interacts. Plain CLI katana/gau/waybackurls often see only the initial
HTML (or get blocked). This service drives Chromium the way a user would —
scroll, expand menus/`<details>`, click tabs and safe buttons — so the site's
own JS loads lazy chunks, preloads, and SPA route bundles through normal
fetches the WAF trusts. Bundles are then fetched in the tab's credentialed
context and mined for hidden endpoints/routes.

**Discovery priority (skill contract):**
  1. Interaction (scroll + click + menu expansion) — primary
  2. BFS / link-following — secondary
  3. robots.txt / sitemap.xml — opt-in only (not primary seeds)

While that happens we *passively* capture the full client-side traffic using
only standard Web APIs (no CDP/debugger footprint):

    fetch() · XMLHttpRequest · EventSource (SSE) · WebSocket ·
    navigator.sendBeacon · BroadcastChannel

plus Playwright's own request/response/websocket events. Every JS bundle that
loads is recorded, fetched with the browser's credentialed context, and mined
for API endpoints, routes, params, and source maps that scanners miss.

The result is a structured map of the *real* attack surface:
    - first-party API endpoints (method + URL + params), grouped by host
    - third-party / out-of-scope calls
    - WebSocket + SSE channels
    - JS files and source maps
    - forms and their inputs, including form-less / JS-submitted inputs
      (search boxes, React controlled inputs) that have no ``<form>`` ancestor

The safe-click pass never clicks state-mutating controls (logout/delete/pay/
submit are filtered out). With ``AGENT_STUBBED_HARVEST`` on (k2), a separate,
bounded pass fills and submits forms and clicks write controls, but every
in-scope non-safe request (POST/PUT/PATCH/DELETE and state-changing GETs) is
answered locally by ``agent/stubbed_harvest.HarvestRecorder`` and recorded as a
harvested, never-sent operation; non-safe requests to other origins are
aborted. Nothing the harvest triggers is written on the target. Without the
flag, a form-less input's request is never observed, so the input element
itself (captured above) is the only record that the sink exists.

Runs on headless Linux/Ubuntu servers (Playwright + Chromium are baked into the
Docker images). To look like a *normal user* rather than a bot, the crawl:
    - masks the common headless/automation fingerprints (navigator.webdriver,
      missing plugins/languages, headless UA, WebGL vendor, permissions quirks)
    - sends realistic client hints, Accept-Language, locale, timezone, and a
      real desktop Chrome User-Agent
    - moves the mouse, scrolls in irregular steps, and pauses like a human

It can also crawl *as a logged-in user*. Pass any of these (JSON args):
    cookies        list[dict]  — Playwright cookie objects (name/value/domain/…)
    storage_state  dict|str    — Playwright storage_state object or a file path
    headers        dict        — extra HTTP headers (e.g. Authorization: Bearer …)
    basic_auth     dict        — {"username": ..., "password": ...} (HTTP Basic)
    local_storage  dict        — {origin: {key: value}} seeded before navigation
    user_agent     str         — override the default desktop Chrome UA
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import re
import secrets
import shutil
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urljoin, urlparse, urlsplit

from app.services.crawl_priority import route_family, route_visit_allowed

logger = logging.getLogger(__name__)


async def _emit_crawl_progress(thought: str) -> None:
    """Push a thinking heartbeat so the agent UI does not idle-timeout mid-crawl."""
    try:
        from app.services.agent.orchestrator import _status_callback_var

        cb = _status_callback_var.get(None)
        if not cb:
            return
        msg = {
            "type": "thinking",
            "phase": "informational",
            "thought": thought[:500],
        }
        maybe = cb(msg)
        if asyncio.iscoroutine(maybe):
            await maybe
    except Exception:
        pass

# Common launch flags — safe under both root (scanner, user 0:0) and non-root
# (backend appuser) containers.
from app.services.agent.scoped_assessment.browser_runtime import QUIET_CHROMIUM_ARGS

# Images, fonts and media hold no links, forms or inputs. Fetching them made a
# 12-page crawl of ginandjuice.shop cost ~713 target requests, spending the
# operator's request ceiling before any input check ran. Asset URLs with a
# query string still load: they can carry an input (a tracking pixel that
# echoes the search term, for instance).
SKIPPED_CRAWL_RESOURCES = frozenset({"image", "media", "font"})


def skip_static_asset(resource_type: str, url: str) -> bool:
    return resource_type in SKIPPED_CRAWL_RESOURCES and not urlparse(url).query


# Playwright disables the browser HTTP cache whenever request routing is on,
# and scope enforcement routes every request, so each crawled page used to
# download the same scripts and stylesheets again. They are cached per crawl.
CACHED_CRAWL_RESOURCES = frozenset({"script", "stylesheet"})
MAX_CACHED_ASSET_BYTES = 4 * 1024 * 1024


def crawl_asset_route(allowed_origin: str):
    """Route that skips static media and serves repeat same-origin assets from memory."""
    from app.services.agent.evidence_store import origin as exact_origin
    from app.services.agent.pilot_policy import current_pilot
    from app.services.agent.request_budget import RequestBudgetExhausted, active

    try:
        expected = exact_origin(allowed_origin) if allowed_origin else ""
    except ValueError:
        expected = ""
    cache: Dict[str, Dict[str, Any]] = {}
    budget = active()
    stats = {"cache_hits": 0, "skipped_assets": 0}

    async def route_asset(route):
        request = route.request
        if skip_static_asset(request.resource_type, request.url):
            stats["skipped_assets"] += 1
            await route.abort()
            return
        cacheable = (expected and current_pilot() is None
                     and request.method.upper() == "GET"
                     and request.resource_type in CACHED_CRAWL_RESOURCES)
        if cacheable:
            try:
                cacheable = exact_origin(request.url) == expected
            except ValueError:
                cacheable = False
        if not cacheable:
            # Hand the request to the scope route (or the network) unchanged.
            await route.fallback()
            return
        hit = cache.get(request.url)
        if hit is not None:
            stats["cache_hits"] += 1
            await route.fulfill(status=hit["status"], headers=hit["headers"], body=hit["body"])
            return
        if budget is not None:
            try:
                await budget.acquire_async("discovery")
            except RequestBudgetExhausted:
                await route.abort()
                return
        response = await route.fetch()
        body = await response.body()
        if response.status == 200 and len(body) <= MAX_CACHED_ASSET_BYTES:
            cache[request.url] = {"status": response.status,
                                  "headers": dict(response.headers), "body": body}
        await route.fulfill(response=response, body=body)

    route_asset.stats = stats
    route_asset.cache = cache
    return route_asset


_LAUNCH_ARGS = [
    *QUIET_CHROMIUM_ARGS,
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-dev-shm-usage",
    "--headless=new",
    "--disable-blink-features=AutomationControlled",
    "--disable-features=IsolateOrigins,site-per-process",
    "--window-size=1920,1080",
    "--start-maximized",
    "--lang=en-US",
]

# System Chromium candidates, tried when Playwright's managed browser is absent
# (e.g. a cloud build where `playwright install` was skipped/failed). The apt
# `chromium` package is installed in both Docker images, so one of these exists.
_SYSTEM_CHROMIUM_CANDIDATES = [
    os.environ.get("CHROME_BIN", ""),
    os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE", ""),
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
]


def _find_system_chromium() -> Optional[str]:
    """Return the path to a system-installed Chromium/Chrome, if any."""
    for cand in _SYSTEM_CHROMIUM_CANDIDATES:
        if cand and os.path.exists(cand) and os.access(cand, os.X_OK):
            return cand
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        found = shutil.which(name)
        if found:
            return found
    return None


async def _launch_chromium(pw):
    """
    Launch Chromium, resilient to a missing Playwright-managed browser.

    Cloud builds sometimes skip `playwright install` (the Dockerfile guards it
    with `|| true`). When the managed browser isn't there, fall back to the
    system Chromium the images always apt-install. Raises RuntimeError with an
    actionable message if neither is available.
    """
    try:
        return await pw.chromium.launch(headless=True, args=_LAUNCH_ARGS)
    except Exception as managed_err:
        sys_chrome = _find_system_chromium()
        if not sys_chrome:
            raise RuntimeError(
                "No usable Chromium. Playwright's managed browser failed to launch "
                f"({str(managed_err)[:160]}) and no system Chromium was found. In the "
                "image, ensure either `playwright install chromium` succeeded or the "
                "`chromium` apt package is present (set CHROME_BIN to override)."
            )
        logger.warning(
            "Playwright-managed Chromium unavailable (%s); using system Chromium at %s",
            str(managed_err)[:120], sys_chrome,
        )
        return await pw.chromium.launch(
            headless=True, args=_LAUNCH_ARGS, executable_path=sys_chrome,
        )

# Bounds — keep a single crawl cheap and predictable for agent sessions.
DEFAULT_MAX_PAGES = 12
HARD_MAX_PAGES = 24
DEFAULT_MAX_CLICKS = 14
DEFAULT_DEPTH = 3  # Interceptor spider skill: SPA/deep app uses --depth 3
HARD_MAX_DEPTH = 6
PAGE_TIMEOUT_MS = 20000
SETTLE_MS = 800
MAX_JS_FETCH = 25
MAX_JS_BYTES = 2_000_000
MAX_CAPTURED_CALLS = 4000
# Hard wall-clock for one deep_crawl (agent must not block for an hour).
CRAWL_BUDGET_SEC = int(os.environ.get("DEEP_CRAWL_BUDGET_SEC", "600") or "600")

# Text on a control that means "do not click" — avoids state changes / logout.
_DESTRUCTIVE_TEXT = re.compile(
    r"(log\s?out|sign\s?out|delete|remove|destroy|deactivate|"
    r"pay|purchase|checkout|buy|order|confirm|submit|save|"
    r"unsubscribe|cancel\s?subscription|reset|wipe)",
    re.IGNORECASE,
)

# Prefer pages that reveal *functionality* over static/marketing spam.
_FUNC_HIGH = re.compile(
    r"(login|signin|sign-in|signup|register|auth|sso|oauth|account|dashboard|"
    r"admin|portal|console|app|product|demo|trial|contact|quote|pricing|"
    r"checkout|cart|api|graphql|docs|swagger|wp-admin|wp-login|search|"
    r"upload|settings|profile|workspace|project)",
    re.IGNORECASE,
)
_FUNC_MED = re.compile(
    r"(feature|solution|service|resource|support|help|faq|blog|"
    r"download|library|gallery|shop|store|about|team)",
    re.IGNORECASE,
)
_STATIC_SKIP = re.compile(
    r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|pdf|"
    r"zip|gz|mp4|webm|mp3)(?:\?|$)|/(?:cdn-cgi|static|assets/img)/",
    re.IGNORECASE,
)

# Endpoint extraction (kept consistent with js_recon_service).
_ENDPOINT_PATTERN = re.compile(
    r"""(?xi)
    (?:["'`])
    (
        (?:https?://[^\s"'`<>]+)
        |
        (?:/[A-Za-z0-9_\-/.?=&%#]{3,200})
    )
    (?:["'`])
    """
)
_SOURCEMAP_PATTERN = re.compile(r"//[#@]\s*sourceMappingURL\s*=\s*([^\s]+)", re.IGNORECASE)

# Default desktop Chrome identity — kept in sync with the client hints below so
# the UA string and Sec-CH-UA headers tell the same story (mismatches are a
# classic bot tell).
_CHROME_MAJOR = "124"
_DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    f"(KHTML, like Gecko) Chrome/{_CHROME_MAJOR}.0.0.0 Safari/537.36"
)
_DEFAULT_HEADERS = {
    "Accept-Language": "en-US,en;q=0.9",
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,image/apng,*/*;q=0.8"
    ),
    "sec-ch-ua": f'"Chromium";v="{_CHROME_MAJOR}", "Google Chrome";v="{_CHROME_MAJOR}", "Not-A.Brand";v="99"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "Upgrade-Insecure-Requests": "1",
}

# Runs before any page script (document_start, MAIN world). Neutralises the
# fingerprints that headless Chromium leaks so anti-automation checks that gate
# content behind "is this a real browser?" let the crawl through.
_STEALTH = r"""
(() => {
  try {
    // navigator.webdriver -> undefined (the #1 headless tell)
    Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
  } catch (e) {}
  try {
    // Real browsers report languages
    Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
  } catch (e) {}
  try {
    // Non-empty plugins/mimeTypes array shape
    const fake = [1, 2, 3, 4, 5];
    Object.defineProperty(navigator, 'plugins', { get: () => fake });
  } catch (e) {}
  try {
    // window.chrome runtime object present in real Chrome
    if (!window.chrome) { window.chrome = {}; }
    if (!window.chrome.runtime) { window.chrome.runtime = {}; }
  } catch (e) {}
  try {
    // Notification permission query shouldn't reveal automation
    const orig = navigator.permissions && navigator.permissions.query;
    if (orig) {
      navigator.permissions.query = (p) =>
        p && p.name === 'notifications'
          ? Promise.resolve({ state: Notification.permission })
          : orig(p);
    }
  } catch (e) {}
  try {
    // Spoof a plausible GPU vendor/renderer instead of "Google SwiftShader"
    const getParam = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function (p) {
      if (p === 37445) return 'Intel Inc.';                 // UNMASKED_VENDOR_WEBGL
      if (p === 37446) return 'Intel Iris OpenGL Engine';   // UNMASKED_RENDERER_WEBGL
      return getParam.call(this, p);
    };
  } catch (e) {}
  try {
    // hardwareConcurrency / deviceMemory in a normal desktop range
    Object.defineProperty(navigator, 'hardwareConcurrency', { get: () => 8 });
    Object.defineProperty(navigator, 'deviceMemory', { get: () => 8 });
  } catch (e) {}
})();
"""

# Injected into every frame before any page script runs. Instruments the
# standard client-side networking primitives and records each call into a
# window-scoped ring buffer we drain after interaction.
_INSTRUMENTATION = r"""
(() => {
  if (window.__interceptor_installed) return;
  window.__interceptor_installed = true;
  window.__interceptor_calls = [];
  const MAX = 4000;
  const rec = (o) => {
    try {
      if (window.__interceptor_calls.length < MAX) {
        o.ts = Date.now();
        window.__interceptor_calls.push(o);
      }
    } catch (e) {}
  };
  // fetch()
  try {
    const _fetch = window.fetch;
    window.fetch = function (input, init) {
      try {
        const url = (typeof input === 'string') ? input : (input && input.url) || '';
        const method = (init && init.method) || (input && input.method) || 'GET';
        rec({ kind: 'fetch', method: String(method).toUpperCase(), url: String(url) });
      } catch (e) {}
      return _fetch.apply(this, arguments);
    };
  } catch (e) {}
  // XMLHttpRequest
  try {
    const _open = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) {
      try { rec({ kind: 'xhr', method: String(method || 'GET').toUpperCase(), url: String(url || '') }); } catch (e) {}
      return _open.apply(this, arguments);
    };
  } catch (e) {}
  // navigator.sendBeacon
  try {
    const _beacon = navigator.sendBeacon;
    if (_beacon) {
      navigator.sendBeacon = function (url, data) {
        try { rec({ kind: 'beacon', method: 'POST', url: String(url || '') }); } catch (e) {}
        return _beacon.apply(this, arguments);
      };
    }
  } catch (e) {}
  // EventSource (SSE)
  try {
    const _ES = window.EventSource;
    if (_ES) {
      window.EventSource = function (url, cfg) {
        try { rec({ kind: 'sse', method: 'GET', url: String(url || '') }); } catch (e) {}
        return new _ES(url, cfg);
      };
      window.EventSource.prototype = _ES.prototype;
    }
  } catch (e) {}
  // WebSocket
  try {
    const _WS = window.WebSocket;
    if (_WS) {
      window.WebSocket = function (url, protocols) {
        try { rec({ kind: 'websocket', method: 'WS', url: String(url || '') }); } catch (e) {}
        return new _WS(url, protocols);
      };
      window.WebSocket.prototype = _WS.prototype;
    }
  } catch (e) {}
  // BroadcastChannel
  try {
    const _BC = window.BroadcastChannel;
    if (_BC) {
      window.BroadcastChannel = function (name) {
        try { rec({ kind: 'broadcast', method: '-', url: 'channel:' + String(name || '') }); } catch (e) {}
        return new _BC(name);
      };
    }
  } catch (e) {}
})();
"""


@dataclass
class CrawlResult:
    target: str = ""
    scope: str = ""
    authenticated: Optional[bool] = None
    pages_visited: List[str] = field(default_factory=list)
    route_variants_skipped: int = 0
    # Value-free, same-origin links observed in page markup, including pages
    # that the crawl budget did not permit us to visit.
    discovered_links: List[Dict[str, Any]] = field(default_factory=list)
    js_files: Set[str] = field(default_factory=set)
    source_maps: Set[str] = field(default_factory=set)
    # host -> {"METHOD path" : True}
    api_calls: Dict[str, Set[str]] = field(default_factory=dict)
    third_party: Set[str] = field(default_factory=set)
    websockets: Set[str] = field(default_factory=set)
    sse: Set[str] = field(default_factory=set)
    forms: List[Dict[str, Any]] = field(default_factory=list)
    endpoints_from_js: Set[str] = field(default_factory=set)
    errors: List[str] = field(default_factory=list)
    # Playwright storage_state for authenticated handoff (cookies + origins)
    storage_state: Optional[Dict[str, Any]] = None
    # Sample first-party XHR for replay (method/url/headers/postData)
    api_samples: List[Dict[str, Any]] = field(default_factory=list)
    # Value-free browser traffic and distinct first-party request operations.
    network_requests: List[Dict[str, Any]] = field(default_factory=list)
    network_requests_total: int = 0
    # Requests the browser issued that never reached the target: static media
    # skipped and repeat scripts/stylesheets served from the crawl's cache.
    skipped_assets: int = 0
    asset_cache_hits: int = 0
    network_requests_dropped: int = 0
    application_operations: List[Dict[str, Any]] = field(default_factory=list)
    action_checkpoints: List[Dict[str, Any]] = field(default_factory=list)
    js_file_actions: Dict[str, str] = field(default_factory=dict)
    js_endpoint_sources: Dict[str, Set[str]] = field(default_factory=dict)
    # Which page made which request (app_graph.py): (page path, "calls" or
    # "loads_script", method, request path). Paths only, no query values.
    page_requests: Set[Tuple[str, str, str, str, str]] = field(default_factory=set)
    reflection_observations: List[Dict[str, Any]] = field(default_factory=list)
    # Value-free links: an id-like field of one response sent in a later
    # request (agent/value_flow.py). Producer, field, consumer, location.
    value_flows: List[Dict[str, Any]] = field(default_factory=list)
    # k2 stubbed harvest: summary, recorded (never sent) requests, and the
    # number of parameters inferred from real validation-error responses.
    harvest: Optional[Dict[str, Any]] = None
    harvested_requests: List[Dict[str, Any]] = field(default_factory=list)
    inferred_parameters: int = 0
    # m2: client-side routes read from bundles and the ones forced with
    # history.pushState (route, status, whether the view changed).
    client_routes: List[str] = field(default_factory=list)
    forced_routes: List[Dict[str, Any]] = field(default_factory=list)


def _check_playwright() -> bool:
    try:
        from playwright.async_api import async_playwright  # noqa: F401
        return True
    except ImportError:
        return False


def _managed_browser_present() -> bool:
    """True if a Playwright-managed Chromium appears installed on disk."""
    base = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    candidates = [base] if base else []
    candidates.append(os.path.expanduser("~/.cache/ms-playwright"))
    for path in candidates:
        try:
            if path and os.path.isdir(path):
                if any(name.startswith("chromium") for name in os.listdir(path)):
                    return True
        except Exception:
            continue
    return False


def _apex(host: str) -> str:
    """Best-effort registrable apex (last two labels)."""
    parts = (host or "").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host or ""


def _in_scope(host: str, scope_apex: str) -> bool:
    if not host or not scope_apex:
        return False
    host = host.lower()
    return host == scope_apex or host.endswith("." + scope_apex)


def _observed_link(href: str, page_url: str, allowed_origin: str) -> Optional[Dict[str, Any]]:
    """Return a same-origin link path and query names without query values."""
    if not isinstance(href, str) or not href or len(href) > 4096:
        return None
    try:
        parsed = urlsplit(urljoin(page_url, href))
        allowed = urlsplit(allowed_origin)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        allowed_port = allowed.port or (443 if allowed.scheme == "https" else 80)
        if (parsed.scheme not in {"http", "https"} or parsed.username or parsed.password
                or (parsed.scheme, parsed.hostname, port) !=
                (allowed.scheme, allowed.hostname, allowed_port)):
            return None
        path = parsed.path or "/"
        if len(path) > 300 or not path.startswith("/") or path.startswith("//"):
            return None
        if _STATIC_SKIP.search(path):
            return None
        from app.services.agent.scoped_assessment.browser_actions import allowed_discovery_path
        if not allowed_discovery_path(path):
            return None
        names = sorted({name for name, _ in parse_qsl(
            parsed.query[:2048], keep_blank_values=True, max_num_fields=100,
        ) if re.fullmatch(r"[A-Za-z_/][A-Za-z0-9_./*\[\]-]{0,79}", name)})[:20]
        authority = parsed.hostname.lower()
        if port != (443 if parsed.scheme == "https" else 80):
            authority += f":{port}"
        return {"url": f"{parsed.scheme}://{authority}{path}", "query_keys": names,
                "source_path": urlsplit(page_url).path or "/"}
    except (TypeError, ValueError):
        return None


def _functionality_score(url: str) -> int:
    """Higher = more likely to expose app functionality (auth, forms, products, APIs)."""
    if not url or _STATIC_SKIP.search(url):
        return -100
    path = urlparse(url).path or "/"
    blob = f"{path}?{urlparse(url).query}"
    score = 0
    if _FUNC_HIGH.search(blob):
        score += 50
    if _FUNC_MED.search(blob):
        score += 20
    # Prefer short app routes over deep marketing trees
    depth_hint = path.count("/")
    if depth_hint <= 2:
        score += 5
    if depth_hint >= 5:
        score -= 5
    # Query params often mean real features
    if "?" in url and "=" in url:
        score += 10
    return score


def _api_sample_family(sample: Dict[str, Any]) -> tuple:
    """Identify a replay shape without retaining request values in the key."""
    method = str(sample.get("method") or "GET").upper()
    route = route_family(str(sample.get("url") or ""))
    headers = sample.get("headers") or {}
    content_type = str(headers.get("content-type") or "").split(";", 1)[0].lower()
    body = str(sample.get("body") or "")
    fields: tuple[str, ...] = ()
    if content_type == "application/x-www-form-urlencoded":
        try:
            fields = tuple(sorted({name for name, _ in parse_qsl(
                body, keep_blank_values=True, max_num_fields=80,
            )}))
        except ValueError:
            pass
    elif content_type == "application/json" or content_type.endswith("+json"):
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                fields = tuple(sorted(str(key) for key in parsed))
        except (TypeError, ValueError):
            pass
    elif "xml" in content_type:
        root = re.search(r"<([A-Za-z_][A-Za-z0-9_.:-]*)\b", body)
        if root:
            fields = (root.group(1),)
    return method, route, content_type, fields


def _enqueue_func(
    queue: List[tuple],
    seen: Set[str],
    url: str,
    depth: int,
    max_depth: int,
    max_queue: int,
) -> None:
    """Add URL to priority queue as (-score, depth, url) if within hop budget."""
    if depth > max_depth:
        return
    norm = url.split("#")[0]
    if not norm.startswith("http") or norm in seen:
        return
    if any(norm == item[2] for item in queue):
        return
    if len(queue) >= max_queue:
        return
    score = _functionality_score(norm)
    if score < -50:
        return
    # Sort key: higher functionality first, then shallower depth.
    queue.append((-score, depth, norm))
    queue.sort(key=lambda t: (t[0], t[1]))


def _resolve_secret(value: Any) -> Optional[str]:
    """
    Resolve a credential that may be a literal, an env reference, or a secret.

    So credentials don't have to sit inline in the agent's tool args / trace:
        "env:NAME"    -> os.environ["NAME"]
        "secret:NAME" -> contents of $SECRETS_DIR/NAME (or /run/secrets/NAME —
                         Docker/K8s mounted secrets)
        "file:/path"  -> contents of that file
        anything else -> returned as-is (a literal value)

    Returns None if a reference is given but can't be resolved.
    """
    if value is None:
        return None
    s = str(value)
    if s.startswith("env:"):
        return os.environ.get(s[4:].strip()) or None
    if s.startswith("secret:"):
        name = s[7:].strip()
        base = os.environ.get("SECRETS_DIR", "").strip() or "/run/secrets"
        path = os.path.join(base, name)
        try:
            return open(path, encoding="utf-8").read().strip() if os.path.isfile(path) else None
        except Exception:
            return None
    if s.startswith("file:"):
        path = s[5:].strip()
        try:
            return open(path, encoding="utf-8").read().strip() if os.path.isfile(path) else None
        except Exception:
            return None
    return s


def _load_storage_state(value: Any) -> Optional[Any]:
    """storage_state may be a dict, a JSON string, or a path to a JSON file."""
    if not value:
        return None
    if isinstance(value, dict):
        return value
    s = str(value).strip()
    if not s:
        return None
    # Inline JSON?
    if s.startswith("{"):
        try:
            return json.loads(s)
        except (json.JSONDecodeError, TypeError):
            return None
    # Otherwise treat as a file path Playwright can read directly.
    try:
        return s if os.path.isfile(s) else None
    except Exception:
        return None


def _build_context_kwargs(opts: Dict[str, Any]) -> Dict[str, Any]:
    """Assemble new_context() kwargs for a realistic, optionally authed session."""
    ua = str(opts.get("user_agent") or "").strip() or _DEFAULT_UA

    extra_headers = dict(_DEFAULT_HEADERS)
    caller_headers = opts.get("headers")
    if isinstance(caller_headers, dict):
        # Caller headers (e.g. Authorization) win over defaults. Values may be
        # env:/secret:/file: references so tokens don't sit inline in the trace.
        for k, v in caller_headers.items():
            if k and v is not None:
                resolved = _resolve_secret(v)
                if resolved is not None:
                    extra_headers[str(k)] = str(resolved)

    kwargs: Dict[str, Any] = {
        "viewport": {"width": 1366, "height": 768},
        "screen": {"width": 1920, "height": 1080},
        "device_scale_factor": 1,
        "is_mobile": False,
        "has_touch": False,
        "locale": str(opts.get("locale") or "en-US"),
        "timezone_id": str(opts.get("timezone") or "America/New_York"),
        "ignore_https_errors": True,
        "user_agent": ua,
        "extra_http_headers": extra_headers,
    }

    basic = opts.get("basic_auth")
    if isinstance(basic, dict) and basic.get("username"):
        kwargs["http_credentials"] = {
            "username": str(_resolve_secret(basic.get("username")) or ""),
            "password": str(_resolve_secret(basic.get("password")) or ""),
        }

    storage = _load_storage_state(opts.get("storage_state"))
    if storage is not None:
        kwargs["storage_state"] = storage

    return kwargs


def _parse_args(args: Any) -> Dict[str, Any]:
    """Accept a bare URL string or a JSON object."""
    if isinstance(args, dict):
        return args
    s = str(args or "").strip()
    if not s:
        return {}
    if s.startswith("{"):
        try:
            return json.loads(s)
        except (json.JSONDecodeError, TypeError):
            return {"url": s}
    return {"url": s}


async def run_deep_crawl(args: Any) -> Dict[str, Any]:
    """
    Interaction-first crawl with passive client-side traffic capture.

    Args (bare URL string, or JSON object):
        url        (str, required) — seed URL/host to crawl
        max_pages  (int)  — in-scope pages to visit (default 12, cap 24)
        max_pages_per_route (int) — sibling URL samples per route shape (default 3, cap 4)
        depth      (int)  — max link hops from seed (default 3, cap 6)
        interact   (bool) — click safe tabs/menus/buttons (default True)
        scope      (str)  — apex to constrain crawl (default: derived from url)
        capture_js (bool) — fetch + mine JS bundles for endpoints (default True)
        timeout_ms (int)  — per-page navigation timeout (default 20000)
        budget_sec (int)  — hard wall-clock for the whole crawl (default 600)

    Crawl policy is functionality-first: enter pages and prioritize auth, forms,
    products/demos, APIs, and nav over static assets / deep marketing trees.

    Authenticated / normal-user session (all optional):
        cookies       (list[dict]) — Playwright cookie objects
        storage_state (dict|str)   — Playwright storage_state (object or file path)
        headers       (dict)       — extra HTTP headers (e.g. Authorization)
        basic_auth    (dict)       — {"username", "password"} for HTTP Basic
        local_storage (dict)       — {origin: {key: value}} seeded pre-navigation
        user_agent    (str)        — override the desktop Chrome UA
        locale        (str)        — default "en-US"
        timezone      (str)        — default "America/New_York"

    Self-service login (optional) — the crawler logs itself in, no cookies needed:
        login (dict) with:
            url                 (str, required)  — login page URL
            username            (str, required)  — literal or env:/secret:/file: ref
            password            (str, required)  — literal or env:/secret:/file: ref
            username_env        (str, optional)  — env var name to read username from
            password_env        (str, optional)  — env var name to read password from
            username_selector   (str, optional)  — auto-detected if omitted
            password_selector   (str, optional)  — auto-detected if omitted
            submit_selector     (str, optional)  — auto-detected / Enter if omitted
            extra_fields        (dict, optional)  — {selector: value} (tenant/otp/…)
            success_url         (str, optional)  — substring expected in URL after login
            success_selector    (str, optional)  — element expected after login

    Stubbed write harvest (k2, AGENT_STUBBED_HARVEST):
        stub_writes (bool)       — false opts this call out of the harvest
        stub_login  (bool|dict)  — stub /me, session, token-refresh, permission and
                                   menu calls with a synthetic user ({"user": {...},
                                   "local_storage": {...}, "auth_gates": {"roles": [],
                                   "permissions": [], "flags": []}} to shape it) so guarded
                                   SPA views render; without a real identity, the
                                   SPA's in-scope API GETs are answered locally too.
                                   The user is also shaped from the role/permission
                                   checks found in the crawled bundles (m2).
        force_routes (bool)      — false skips forcing client-side routes read from
                                   bundles (m2, AGENT_ROUTE_FORCING)

    Credential references (keep secrets out of the agent trace) — usable for
    login username/password, extra_fields values, basic_auth, and header values:
        "env:NAME"    read from environment variable NAME
        "secret:NAME" read from $SECRETS_DIR/NAME (default /run/secrets/NAME)
        "file:/path"  read from a file

    Returns the ASM tool envelope: {success, output, error, exit_code}.
    """
    if not _check_playwright():
        return {
            "success": False,
            "output": "Playwright not installed. Run: pip install playwright && playwright install chromium",
            "error": "playwright_not_available",
            "exit_code": -1,
        }
    if not _find_system_chromium() and not _managed_browser_present():
        logger.warning(
            "No system Chromium detected and Playwright browser dir looks empty; "
            "launch will attempt the managed browser and surface a clear error if missing."
        )

    opts = _parse_args(args)
    seed = str(opts.get("url") or opts.get("target") or "").strip()
    if not seed:
        return {
            "success": False,
            "output": "No target. Pass a URL, e.g. execute_deep_crawl(args=\"https://target.com\").",
            "error": "no_target",
            "exit_code": 1,
        }
    if not seed.startswith("http"):
        seed = f"https://{seed}"

    max_pages = min(int(opts.get("max_pages", DEFAULT_MAX_PAGES) or DEFAULT_MAX_PAGES), HARD_MAX_PAGES)
    try:
        max_pages_per_route = int(opts.get("max_pages_per_route") or 3)
    except (TypeError, ValueError):
        max_pages_per_route = 3
    max_pages_per_route = max(1, min(max_pages_per_route, 4))
    try:
        max_depth = int(opts.get("depth", DEFAULT_DEPTH) or DEFAULT_DEPTH)
    except (TypeError, ValueError):
        max_depth = DEFAULT_DEPTH
    max_depth = max(1, min(max_depth, HARD_MAX_DEPTH))
    interact = bool(opts.get("interact", True))
    capture_js = bool(opts.get("capture_js", True))
    timeout_ms = int(opts.get("timeout_ms", PAGE_TIMEOUT_MS) or PAGE_TIMEOUT_MS)
    try:
        budget_sec = int(opts.get("budget_sec", CRAWL_BUDGET_SEC) or CRAWL_BUDGET_SEC)
    except (TypeError, ValueError):
        budget_sec = CRAWL_BUDGET_SEC
    budget_sec = max(60, min(budget_sec, 1800))  # 1–30 minutes
    crawl_deadline = time.monotonic() + budget_sec
    # Keep a small tail for observed-input canaries. Otherwise a busy browser
    # crawl or JS mining can consume the entire budget before they run.
    navigation_deadline = crawl_deadline - min(20, max(8, budget_sec // 20))

    seed_host = urlparse(seed).netloc
    scope_apex = str(opts.get("scope") or "").strip().lower() or _apex(seed_host)

    result = CrawlResult(target=seed, scope=scope_apex)
    run_ref = secrets.token_hex(4)
    current_action_ref = f"{run_ref}-initial"
    action_seq = 0

    def _start_action(kind: str, label: str = "") -> str:
        nonlocal current_action_ref, action_seq
        action_seq += 1
        current_action_ref = f"{run_ref}-action-{action_seq}"
        return current_action_ref

    def _finish_action(ref: str, kind: str, label: str, status: str,
                       before_path: str, after_path: str) -> None:
        if len(result.action_checkpoints) < 200:
            result.action_checkpoints.append({
                "ref": ref, "kind": kind, "label": label[:60], "status": status,
                "before_path": before_path[:300], "after_path": after_path[:300],
            })

    from playwright.async_api import async_playwright

    def _record_request(method: str, url: str) -> None:
        if not url or url.startswith(("data:", "blob:")):
            return
        try:
            host = urlparse(url).netloc
        except Exception:
            return
        if _in_scope(host, scope_apex):
            path = urlparse(url).path or "/"
            q = urlparse(url).query
            key = f"{method.upper()} {path}" + (f"?{q[:120]}" if q else "")
            result.api_calls.setdefault(host, set()).add(key)
        else:
            if host:
                result.third_party.add(host)

    from app.services.agent.stubbed_harvest import recorder_for_crawl

    recorder = recorder_for_crawl(opts, seed)
    page_holder: Dict[str, Any] = {}
    if recorder is not None:
        recorder.page_key = lambda: (urlparse(getattr(page_holder.get("page"), "url", "") or "").path or "/")
        recorder.action_ref = lambda: current_action_ref

    try:
        async with async_playwright() as pw:
            # --headless=new is far closer to headed Chrome than legacy headless
            # and drops many of the old automation tells (see _LAUNCH_ARGS). Falls
            # back to the system Chromium when the managed browser is missing.
            browser = await _launch_chromium(pw)
            try:
                context_options = _build_context_kwargs(opts)
                if opts.get("allowed_origin") or recorder is not None:
                    # Service-worker fetches bypass context routing.
                    context_options["service_workers"] = "block"
                context = await browser.new_context(**context_options)
                if opts.get("allowed_origin"):
                    from app.services.agent.assessment_sessions import configure_browser_origin
                    await configure_browser_origin(
                        context, opts["allowed_origin"],
                        allowed_methods=opts.get("allowed_methods"),
                        approved_post_paths=opts.get("approved_post_paths"),
                        approved_delete_paths=opts.get("approved_delete_paths"),
                        phase="discovery",
                        identity=str(opts.get("identity") or ""),
                    )
                # Registered after the scope route so it runs first (Playwright
                # runs matching routes in reverse registration order); skipped
                # assets never reach the scope check or the pilot budget.
                asset_route = crawl_asset_route(opts.get("allowed_origin") or seed)
                await context.route("**/*", asset_route)
                if recorder is not None:
                    # Registered last so it runs first: a non-safe request is
                    # answered locally before the asset cache, the scope route
                    # or the network ever see it.
                    await context.route("**/*", recorder)
                    if hasattr(context, "route_web_socket"):
                        await context.route_web_socket(
                            "**/*", _harvest_socket_route(recorder, result,
                                                          opts.get("allowed_origin") or seed))

                # Seed authenticated cookies, if provided.
                cookies = opts.get("cookies")
                if isinstance(cookies, list) and cookies:
                    try:
                        await context.add_cookies(cookies)
                    except Exception as e:
                        result.errors.append(f"cookies: {str(e)[:120]}")

                # Stealth runs first so page scripts never see the automation
                # tells; instrumentation runs next to capture traffic.
                await context.add_init_script(_STEALTH)
                await context.add_init_script(_INSTRUMENTATION)

                # Seed localStorage (e.g. SPA auth tokens) before navigation.
                local_storage = opts.get("local_storage")
                if isinstance(local_storage, dict) and local_storage:
                    ls_json = json.dumps(local_storage)
                    await context.add_init_script(
                        "(() => { try { const d = " + ls_json + ";"
                        " const o = d[location.origin]; if (o) { for (const k in o)"
                        " localStorage.setItem(k, o[k]); } } catch(e){} })()"
                    )

                if (recorder is not None and recorder.stub_login
                        and not recorder.real_identity):
                    from app.services.agent.stubbed_harvest import stub_login_local_storage

                    stub_ls = json.dumps(stub_login_local_storage(opts))
                    await context.add_init_script(
                        "(() => { try { const d = " + stub_ls + ";"
                        " for (const k in d) { if (localStorage.getItem(k) === null)"
                        " localStorage.setItem(k, d[k]); } } catch(e){} })()"
                    )

                page = await context.new_page()
                page_holder["page"] = page

                # Playwright-level passive capture (covers navigations, images,
                # scripts, and any traffic the JS hooks might miss).
                from app.services.agent.runtime_mapper import normalize_request, merge_operations
                from app.services.browser_automation_service import MAX_NETWORK_REQUESTS, _request_metadata
                request_rows: Dict[int, int] = {}
                api_sample_rows: Dict[int, int] = {}
                from app.services.agent.value_flow import MAX_BODY_BYTES, ValueFlowTracker
                value_flows = ValueFlowTracker(result.value_flows)
                body_reads: Set[asyncio.Future] = set()

                async def _read_json_body(resp, method: str, url: str, content_type: str,
                                          seen_at: float) -> None:
                    try:
                        length = int((resp.headers or {}).get("content-length") or 0)
                        if length > MAX_BODY_BYTES:
                            return
                        body = await resp.body()
                        value_flows.observe_response(method, url, content_type, body, seen_at)
                    except Exception:
                        pass
                api_sample_families: Set[tuple] = set()

                def _on_request(req):
                    try:
                        url = req.url
                        _record_request(req.method, url)
                        if recorder is not None and recorder.intercepts(req):
                            # Answered locally by the harvest stub; never sent.
                            return
                        metadata = _request_metadata(req, opts.get("allowed_origin") or seed)
                        if metadata is not None:
                            result.network_requests_total += 1
                            if metadata["in_scope"]:
                                request = dict(method=req.method, url=req.url,
                                               headers=req.headers, body=req.post_data)
                                operations = normalize_request(
                                    request, identity=str(opts.get("identity") or "anonymous"),
                                    source="deep_crawl",
                                )
                                # Which navigation or click sent this request.
                                for operation in operations:
                                    operation["action_refs"] = [current_action_ref]
                                try:
                                    value_flows.observe_request(
                                        req.method, req.url, req.post_data,
                                        (req.headers or {}).get("content-type", ""),
                                        current_action_ref)
                                except Exception:
                                    pass
                                result.application_operations = merge_operations(
                                    result.application_operations, operations
                                )
                            if len(result.network_requests) < MAX_NETWORK_REQUESTS:
                                request_rows[id(req)] = len(result.network_requests)
                                result.network_requests.append(metadata)
                            else:
                                result.network_requests_dropped += 1
                        rtype = req.resource_type
                        if rtype in ("xhr", "fetch", "script") and len(result.page_requests) < 800:
                            try:
                                page_path = urlparse(req.frame.url).path or "/"
                            except Exception:
                                page_path = ""
                            if page_path and _in_scope(urlparse(url).netloc, scope_apex):
                                result.page_requests.add((
                                    page_path[:300],
                                    "loads_script" if rtype == "script" else "calls",
                                    str(req.method or "GET").upper(),
                                    (urlparse(url).path or "/")[:300],
                                    str(opts.get("identity") or "")[:40]))
                        if rtype == "script" or url.split("?")[0].endswith(".js"):
                            if _in_scope(urlparse(url).netloc, scope_apex):
                                script_url = url.split("?")[0]
                                result.js_files.add(script_url)
                                if len(result.js_file_actions) < 120:
                                    result.js_file_actions.setdefault(script_url, current_action_ref)
                        # Keep a small sample of XHR/fetch for replay_http_request
                        if (
                            rtype in ("xhr", "fetch")
                            and _in_scope(urlparse(url).netloc, scope_apex)
                            and len(result.api_samples) < 40
                        ):
                            headers = {}
                            try:
                                raw_h = req.headers or {}
                                for hk in (
                                    "content-type", "accept", "authorization",
                                    "x-requested-with", "x-csrf-token",
                                ):
                                    if hk in raw_h:
                                        headers[hk] = raw_h[hk][:200]
                            except Exception:
                                pass
                            sample = {
                                "method": req.method,
                                "url": url[:500],
                                "headers": headers,
                                "action_ref": current_action_ref,
                                "resource_type": rtype,
                            }
                            try:
                                pd = req.post_data
                                if pd:
                                    sample["body"] = pd[:4000]
                            except Exception:
                                pass
                            family = _api_sample_family(sample)
                            if family not in api_sample_families:
                                api_sample_families.add(family)
                                api_sample_rows[id(req)] = len(result.api_samples)
                                result.api_samples.append(sample)
                    except Exception:
                        pass

                inference_reads: List[int] = [0]

                async def _infer_from_error(resp, method: str, url: str, content_type: str,
                                            status: int) -> None:
                    from app.services.agent.stubbed_harvest import (
                        infer_parameters_from_error, inferred_operation_rows,
                    )
                    try:
                        length = int((resp.headers or {}).get("content-length") or 0)
                        if length > 262144:
                            return
                        body = await resp.body()
                        params = infer_parameters_from_error(
                            body[:262144], content_type, method=method, status=status)
                        rows = inferred_operation_rows(
                            method, url, params, identity=str(opts.get("identity") or "anonymous"),
                            content_type=content_type)
                        if rows:
                            result.inferred_parameters += len(params)
                            result.application_operations = merge_operations(
                                result.application_operations, rows)
                    except Exception:
                        pass

                def _on_response(resp):
                    try:
                        req = resp.request
                        if recorder is not None:
                            from app.services.agent.stubbed_harvest import STUB_MARKER_HEADER
                            if STUB_MARKER_HEADER in (resp.headers or {}):
                                return
                        index = request_rows.get(id(req))
                        if index is not None:
                            result.network_requests[index]["status"] = int(resp.status)
                        metadata = _request_metadata(req, opts.get("allowed_origin") or seed)
                        if metadata is not None and metadata["in_scope"]:
                            request = dict(method=req.method, url=req.url,
                                           headers=req.headers, body=req.post_data)
                            operations = normalize_request(
                                request, identity=str(opts.get("identity") or "anonymous"),
                                source="deep_crawl",
                            )
                            for operation in operations:
                                operation["status"] = int(resp.status)
                                content_type = resp.headers.get("content-type") if resp.headers else None
                                if content_type:
                                    operation["content_type"] = str(content_type)[:100]
                            result.application_operations = merge_operations(
                                result.application_operations, operations
                            )
                        if (recorder is not None and metadata is not None and metadata["in_scope"]
                                and resp.status in (400, 422) and inference_reads[0] < 60
                                and req.resource_type in ("xhr", "fetch", "document")):
                            # k2: a real validation error names fields the
                            # operation accepts.
                            inference_reads[0] += 1
                            task = asyncio.ensure_future(_infer_from_error(
                                resp, req.method, req.url,
                                str((resp.headers or {}).get("content-type") or ""),
                                int(resp.status)))
                            body_reads.add(task)
                            task.add_done_callback(body_reads.discard)
                        if req.resource_type not in ("xhr", "fetch"):
                            return
                        if metadata is not None and metadata["in_scope"] and resp.ok:
                            content_type = str((resp.headers or {}).get("content-type") or "")
                            if "json" in content_type.lower() and len(body_reads) < 200:
                                task = asyncio.ensure_future(_read_json_body(
                                    resp, req.method, req.url, content_type, time.monotonic()))
                                body_reads.add(task)
                                task.add_done_callback(body_reads.discard)
                        sample_index = api_sample_rows.pop(id(req), None)
                        if sample_index is not None:
                            sample = result.api_samples[sample_index]
                            sample["status"] = resp.status
                            try:
                                rh = resp.headers or {}
                                resp_headers = {}
                                for hk in (
                                    "server", "x-powered-by", "via", "cf-ray",
                                    "cf-cache-status", "content-type",
                                    "x-amzn-requestid", "x-amz-apigw-id",
                                    "x-envoy-upstream-service-time",
                                ):
                                    if hk in rh:
                                        resp_headers[hk] = str(rh[hk])[:200]
                                if resp_headers:
                                    sample["response_headers"] = resp_headers
                                sc = rh.get("set-cookie")
                                if sc:
                                    sample["set_cookie"] = str(sc).split("=", 1)[0][:80]
                            except Exception:
                                pass
                    except Exception:
                        pass

                page.on("request", _on_request)
                page.on("response", _on_response)
                def _on_request_failed(req):
                    index = request_rows.get(id(req))
                    if index is not None:
                        result.network_requests[index]["failed"] = True
                    sample_index = api_sample_rows.pop(id(req), None)
                    if sample_index is not None:
                        result.api_samples[sample_index]["failed"] = True
                page.on("requestfailed", _on_request_failed)
                page.on("websocket", lambda ws: result.websockets.add(ws.url)
                        if len(result.websockets) < 100 else None)
                if recorder is not None:
                    # s5: shapes of frames the target sends on sockets that
                    # really connect (before the harvest activates).
                    from app.services.agent.stubbed_harvest import attach_frame_observer

                    attach_frame_observer(page, recorder)

                # Authenticate first (optional) so the whole crawl runs as a
                # logged-in user. Cookies/localStorage set by the login persist
                # in this context for every subsequent page.
                login = opts.get("login")
                if isinstance(login, dict) and login:
                    authed = await _perform_login(page, login, timeout_ms, result)
                    result.authenticated = authed
                # The operator's own login is the only write sent for real;
                # from here every non-safe request is answered by the stub.
                if recorder is not None:
                    recorder.active = True

                # Functionality-first crawl: hop depth + priority queue (auth/forms/
                # products/APIs before static marketing spam). Seed = depth 0.
                queue: List[tuple] = [(-_functionality_score(seed), 0, seed)]
                seen: Set[str] = set()
                link_rows: Dict[str, Dict[str, Any]] = {}
                from app.services.crawl_priority import next_crawl_index
                visited_families: Dict[tuple[str, tuple[str, ...]], int] = {}

                async def record_surface(child_depth: int) -> None:
                    """Keep forms on the original page even when safe clicks navigate."""
                    links, forms = await _harvest(page)
                    page_url = page.url
                    for form in forms:
                        row = dict(form)
                        row.setdefault("page", page_url)
                        if len(result.forms) < 60 and row not in result.forms:
                            result.forms.append(row)
                    for link in links:
                        absu = urljoin(page_url, link).split("#")[0]
                        observed = _observed_link(
                            link, page_url, str(opts.get("allowed_origin") or seed)
                        )
                        if observed:
                            prior = link_rows.get(observed["url"])
                            if prior is not None:
                                prior["query_keys"] = sorted(set(prior["query_keys"]) |
                                                             set(observed["query_keys"]))[:20]
                            elif len(link_rows) < 500:
                                link_rows[observed["url"]] = observed
                        host = urlparse(absu).netloc
                        if absu.startswith("http") and _in_scope(host, scope_apex):
                            _enqueue_func(
                                queue, seen, absu, child_depth, max_depth, HARD_MAX_PAGES * 4
                            )
                    result.discovered_links = list(link_rows.values())

                from app.services.agent.crawl_novelty import (
                    make_tracker, novelty_stop_enabled,
                )
                novelty = make_tracker() if novelty_stop_enabled() else None
                harvest_seen: Set[str] = set()
                while queue and len(result.pages_visited) < max_pages:
                    if time.monotonic() >= navigation_deadline:
                        result.errors.append(
                            f"navigation_budget_exhausted after {budget_sec}s "
                            f"({len(result.pages_visited)}/{max_pages} pages) — finishing input checks"
                        )
                        await _emit_crawl_progress(
                            f"deep_crawl: budget exhausted at {len(result.pages_visited)} pages — finishing"
                        )
                        break

                    _score, depth, url = queue.pop(
                        next_crawl_index(queue, visited_families)
                    )
                    norm = url.split("#")[0]
                    if norm in seen:
                        continue
                    seen.add(norm)
                    if not route_visit_allowed(norm, visited_families, max_pages_per_route):
                        result.route_variants_skipped += 1
                        continue

                    nav_ref = _start_action("navigate", url)
                    before_path = urlparse(page.url).path or "/"
                    try:
                        # Cap per-page nav by remaining budget
                        remaining_ms = int(max(1000, (navigation_deadline - time.monotonic()) * 1000))
                        nav_timeout = min(timeout_ms, remaining_ms)
                        await page.goto(url, wait_until="domcontentloaded", timeout=nav_timeout)
                    except Exception as e:
                        _finish_action(nav_ref, "navigate", "", type(e).__name__,
                                       before_path, urlparse(page.url).path or "/")
                        result.errors.append(f"nav {url[:120]}: {str(e)[:160]}")
                        continue

                    _finish_action(nav_ref, "navigate", "", "completed",
                                   before_path, urlparse(page.url).path or "/")

                    result.pages_visited.append(page.url)
                    requested_family = route_family(norm)
                    visited_families[requested_family] = visited_families.get(requested_family, 0) + 1
                    family = route_family(page.url)
                    if family != requested_family:
                        visited_families[family] = visited_families.get(family, 0) + 1
                    page_score = _functionality_score(page.url)

                    try:
                        await _emit_crawl_progress(
                            f"deep_crawl: page {len(result.pages_visited)}/{max_pages} "
                            f"depth={depth}/{max_depth} score={page_score} — {page.url[:140]}"
                        )
                    except Exception:
                        pass

                    # Capture the page as loaded. Interactions can move away from
                    # a search form before the later settled-DOM harvest runs.
                    try:
                        await record_surface(depth + 1)
                    except Exception as e:
                        result.errors.append(f"harvest initial {url[:80]}: {str(e)[:120]}")

                    # High-value pages get more safe clicks (understand functionality).
                    click_budget = DEFAULT_MAX_CLICKS + (8 if page_score >= 40 else 0)
                    try:
                        await _drive_page(page, interact, max_clicks=click_budget,
                                          on_action_start=_start_action,
                                          on_action_complete=_finish_action)
                    except Exception as e:
                        result.errors.append(f"interact {url[:80]}: {str(e)[:120]}")

                    # k2: fill and submit forms, click write controls; the stub
                    # answers every resulting write locally.
                    if (recorder is not None and interact
                            and time.monotonic() < navigation_deadline - 5):
                        try:
                            await _stub_submit_page(page, recorder, harvest_seen,
                                                    timeout_ms=timeout_ms,
                                                    on_action_start=_start_action,
                                                    on_action_complete=_finish_action)
                        except Exception as e:
                            result.errors.append(f"stub harvest {url[:80]}: {str(e)[:120]}")

                    # Let lazy fetches settle.
                    await asyncio.sleep(SETTLE_MS / 1000)

                    # Drain the in-page instrumentation buffer.
                    await _drain_calls(page, result)

                    # Harvest links + forms from the settled DOM.
                    try:
                        await record_surface(depth + 1)
                    except Exception as e:
                        result.errors.append(f"harvest {url[:80]}: {str(e)[:120]}")
                    # Let the streaming first pass test what this page revealed.
                    from app.services.agent.streaming_first_pass import report_crawl_progress
                    report_crawl_progress(result)

                    if novelty is not None and novelty.record(result):
                        result.errors.append(f"novelty_stop: {novelty.reason()}")
                        await _emit_crawl_progress(
                            f"deep_crawl: stopping early — {novelty.reason()}")
                        break

                # m2: render views no link points to. Client-side routes read
                # from the bundles are opened with history.pushState under the
                # same harvest stub; the stub login user is first shaped from
                # the role/permission checks those bundles make.
                if (recorder is not None and interact and opts.get("force_routes") is not False
                        and _route_forcing_enabled()
                        and time.monotonic() < navigation_deadline - 5):
                    try:
                        await _force_routes_phase(
                            page, recorder, result, opts,
                            seed=seed, allowed_origin=str(opts.get("allowed_origin") or seed),
                            asset_cache=asset_route.cache, deadline=navigation_deadline,
                            timeout_ms=timeout_ms, harvest_seen=harvest_seen,
                            record_surface=record_surface,
                            on_action_start=_start_action, on_action_complete=_finish_action)
                    except Exception as e:
                        result.errors.append(f"route forcing: {str(e)[:160]}")

                # A small follow-up to the observed GET surface. These alphanumeric
                # canaries only establish reflection, never XSS or script execution.
                if time.monotonic() < crawl_deadline - 2:
                    from app.services.agent.capability_map import build_capability_map_from_crawl
                    from app.services.agent.reflection_probe import probe_reflections

                    inventory = build_capability_map_from_crawl(result).parameter_inventory
                    result.reflection_observations = await probe_reflections(
                        context, seed, inventory, deadline=crawl_deadline,
                    )

                # Mine collected JS bundles after the input checks so a large
                # bundle does not starve the reflection evidence handoff.
                if capture_js and result.js_files and time.monotonic() < crawl_deadline:
                    await _mine_js(context, result, deadline=crawl_deadline,
                                   allowed_origin=opts.get("allowed_origin"),
                                   asset_cache=asset_route.cache)
                elif capture_js and result.js_files:
                    result.errors.append("skipped JS mining — crawl budget exhausted")

                # Export session so the agent can hand off auth to execute_browser /
                # privileged re-crawls (tester methodology: login once, reuse session).
                try:
                    result.storage_state = await context.storage_state()
                except Exception as e:
                    result.errors.append(f"storage_state: {str(e)[:120]}")

                # Let pending JSON body reads finish so their value flows land.
                if body_reads:
                    try:
                        await asyncio.wait(set(body_reads), timeout=5)
                    except Exception:
                        pass

                if recorder is not None:
                    recorder.active = False
                    result.harvest = recorder.summary()
                    result.harvested_requests = list(recorder.records)
                    result.application_operations = merge_operations(
                        result.application_operations,
                        recorder.operations(identity=str(opts.get("identity") or "anonymous")))

                # Report requests that actually reached the target.
                result.skipped_assets = asset_route.stats["skipped_assets"]
                result.asset_cache_hits = asset_route.stats["cache_hits"]
                result.network_requests_total = max(
                    0, result.network_requests_total - result.skipped_assets
                    - result.asset_cache_hits)
                await context.close()
            finally:
                await browser.close()
    except Exception as e:
        logger.error("deep_crawl failed: %s", e)
        return {
            "success": False,
            "output": f"Deep crawl error: {str(e)[:400]}",
            "error": str(e),
            "exit_code": -1,
            "network_requests": result.network_requests,
            "network_requests_total": result.network_requests_total,
            "network_requests_dropped": result.network_requests_dropped,
            "application_operations": result.application_operations,
            "stubbed_harvest": result.harvest,
        }

    for checkpoint in result.action_checkpoints:
        ref = checkpoint["ref"]
        checkpoint["request_count"] = sum(
            sample.get("action_ref") == ref for sample in result.api_samples
        )
        checkpoint["scripts_added"] = sum(
            action_ref == ref for action_ref in result.js_file_actions.values()
        )

    from app.services.agent.capability_map import build_capability_map_from_crawl

    cmap = build_capability_map_from_crawl(result)
    cmap_dict = cmap.to_dict()
    text = _format_output(result)
    text += "\n\n" + _format_capability_map_section(cmap_dict)
    if result.harvest is not None:
        text += "\n\n" + _format_harvest_section(result)

    auth_session = None
    if isinstance(result.storage_state, dict) and result.storage_state:
        cookies = result.storage_state.get("cookies") or []
        auth_session = {
            "target": result.target,
            "scope": result.scope,
            "authenticated": result.authenticated,
            "storage_state": result.storage_state,
            "cookies": cookies[:80],
            "cookie_names": [c.get("name") for c in cookies[:40] if isinstance(c, dict)],
        }
        text += (
            f"\n\n## Auth session export\n"
            f"Authenticated={result.authenticated!r}. "
            f"{len(cookies)} cookies exported for handoff to execute_browser / "
            f"execute_deep_crawl (storage_state). Cookie names: "
            f"{', '.join(auth_session['cookie_names'][:15]) or '(none)'}."
        )

    return {
        "success": True,
        "output": text,
        "error": "; ".join(result.errors[:5]) if result.errors else None,
        "exit_code": 0,
        "capability_map": cmap_dict,
        "auth_session": auth_session,
        "network_requests": result.network_requests,
        "network_requests_total": result.network_requests_total,
        "network_requests_dropped": result.network_requests_dropped,
        "skipped_assets": result.skipped_assets,
        "asset_cache_hits": result.asset_cache_hits,
        "route_variants_skipped": result.route_variants_skipped,
        "application_operations": result.application_operations,
        "stubbed_harvest": result.harvest,
        "harvested_requests": result.harvested_requests,
        "inferred_parameters": result.inferred_parameters,
        "client_routes": result.client_routes,
        "forced_routes": result.forced_routes,
    }


# Fallback field-detection selectors, tried in order (case-insensitive attrs).
_USERNAME_SELECTORS = [
    'input[type="email"]',
    'input[autocomplete="username"]',
    'input[name*="user" i]',
    'input[name*="email" i]',
    'input[name*="login" i]',
    'input[id*="user" i]',
    'input[id*="email" i]',
    'input[type="text"]',
    'input:not([type="password"]):not([type="hidden"]):not([type="submit"]):not([type="checkbox"]):not([type="radio"])',
]
_SUBMIT_SELECTORS = [
    'button[type="submit"]',
    'input[type="submit"]',
    'button[name*="login" i]',
    'button[id*="login" i]',
    'button[id*="signin" i]',
    'button[class*="login" i]',
    'button',
]
_TOTP_SELECTORS = [
    'input[autocomplete="one-time-code"]',
    'input[name*="totp" i]',
    'input[name*="otp" i]',
    'input[name*="verification" i]',
    'input[name="code"]',
    'input[id*="totp" i]',
    'input[id*="otp" i]',
    'input[id*="verification" i]',
    'input[placeholder*="authenticator" i]',
    'input[placeholder*="verification code" i]',
]
_TOTP_SUBMIT_SELECTORS = [
    'button[type="submit"]',
    'input[type="submit"]',
    'button:has-text("Verify")',
    'button:has-text("Continue")',
    'button:has-text("Confirm")',
    'button:has-text("Authenticate")',
]


async def _first_visible(page, selectors: List[str]):
    """Return the first visible element matching any selector, else None."""
    for sel in selectors:
        if not sel:
            continue
        try:
            for h in await page.query_selector_all(sel):
                try:
                    if await h.is_visible():
                        return h
                except Exception:
                    continue
        except Exception:
            continue
    return None


async def _perform_login(page, login: Dict[str, Any], timeout_ms: int, result: "CrawlResult") -> bool:
    """
    Log in from a username/password so the crawl runs as an authenticated user.

    Auto-detects the login form when selectors aren't given: it finds the visible
    password field, the best-matching username field, and a submit control (or
    presses Enter). Verifies success (explicit success_url/selector, else the
    heuristic "no visible password field remains"). Cookies/localStorage set by
    the login persist in the browser context for the rest of the crawl.
    """
    login_url = str(login.get("url") or login.get("login_url") or "").strip()

    # Credentials may be given inline, via *_env keys, or as env:/secret:/file:
    # references so they never have to sit inline in the agent's tool trace.
    raw_user = f"env:{login['username_env']}" if login.get("username_env") else login.get("username")
    raw_pass = f"env:{login['password_env']}" if login.get("password_env") else login.get("password")
    raw_totp = (
        f"env:{login['totp_secret_env']}"
        if login.get("totp_secret_env")
        else login.get("totp_secret")
    )
    username = _resolve_secret(raw_user)
    password = _resolve_secret(raw_pass)
    totp_secret = _resolve_secret(raw_totp) if raw_totp else None

    if not login_url:
        result.errors.append("login requires a url")
        return False
    if not username or password is None:
        result.errors.append(
            "login credentials missing or unresolved — provide username/password, "
            "username_env/password_env, or env:/secret:/file: references"
        )
        return False
    if not login_url.startswith("http"):
        login_url = f"https://{login_url}"

    try:
        await page.goto(login_url, wait_until="domcontentloaded", timeout=timeout_ms)
    except Exception as e:
        result.errors.append(f"login nav: {str(e)[:120]}")
        return False
    await asyncio.sleep(SETTLE_MS / 1000)

    pass_sel = login.get("password_selector") or 'input[type="password"]'
    pass_handle = await _first_visible(page, [pass_sel])
    if not pass_handle:
        result.errors.append("login: no visible password field found")
        return False

    user_sel = login.get("username_selector")
    user_handle = (
        await _first_visible(page, [user_sel]) if user_sel
        else await _first_visible(page, _USERNAME_SELECTORS)
    )
    if not user_handle:
        result.errors.append("login: no username field found")
        return False

    try:
        await user_handle.fill(str(username))
        await asyncio.sleep(random.uniform(0.1, 0.3))
        await pass_handle.fill(str(password))
        await asyncio.sleep(random.uniform(0.1, 0.3))
    except Exception as e:
        result.errors.append(f"login fill: {str(e)[:120]}")
        return False

    # Optional extra fields (e.g. tenant/company/otp) as {selector: value}.
    # Values may also be env:/secret:/file: references.
    for sel, val in (login.get("extra_fields") or {}).items():
        h = await _first_visible(page, [sel])
        if h:
            resolved = _resolve_secret(val)
            if resolved is None:
                continue
            try:
                await h.fill(str(resolved))
            except Exception:
                pass

    # Submit: explicit selector, else a detected submit control, else Enter.
    submitted = False
    submit_sel = login.get("submit_selector")
    submit_handle = (
        await _first_visible(page, [submit_sel]) if submit_sel
        else await _first_visible(page, _SUBMIT_SELECTORS)
    )
    try:
        if submit_handle:
            await submit_handle.click(timeout=5000)
            submitted = True
    except Exception:
        submitted = False
    if not submitted:
        try:
            await pass_handle.press("Enter")
        except Exception as e:
            result.errors.append(f"login submit: {str(e)[:120]}")
            return False

    # Wait for the post-login navigation / XHR to settle.
    try:
        await page.wait_for_load_state("networkidle", timeout=timeout_ms)
    except Exception:
        await asyncio.sleep(SETTLE_MS / 1000)

    # Complete an RFC 6238 authenticator challenge when the application asks
    # for one. Generate the code only after the challenge renders so it has as
    # much of its 30-second validity window remaining as possible.
    totp_handle = None
    totp_sel = login.get("totp_selector")
    totp_candidates = [totp_sel] if totp_sel else _TOTP_SELECTORS
    attempts = 12 if totp_secret else 1
    for _ in range(attempts):
        totp_handle = await _first_visible(page, totp_candidates)
        if totp_handle:
            break
        if totp_secret:
            await asyncio.sleep(0.25)

    if totp_handle:
        if not totp_secret:
            result.errors.append(
                "login reached an MFA challenge but no TOTP secret was configured"
            )
            return False
        try:
            from app.services.totp_service import generate_totp

            code = generate_totp(
                str(totp_secret),
                digits=int(login.get("totp_digits") or 6),
                period=int(login.get("totp_period") or 30),
            )
            await totp_handle.fill(code)
        except Exception as e:
            result.errors.append(f"login TOTP: {str(e)[:120]}")
            return False

        otp_submit_sel = login.get("totp_submit_selector")
        otp_submit = (
            await _first_visible(page, [otp_submit_sel])
            if otp_submit_sel
            else await _first_visible(page, _TOTP_SUBMIT_SELECTORS)
        )
        try:
            if otp_submit:
                await otp_submit.click(timeout=5000)
            else:
                await totp_handle.press("Enter")
        except Exception as e:
            result.errors.append(f"login TOTP submit: {str(e)[:120]}")
            return False

        try:
            await page.wait_for_load_state("networkidle", timeout=timeout_ms)
        except Exception:
            await asyncio.sleep(SETTLE_MS / 1000)

    # Verify.
    success_url = str(login.get("success_url") or "").strip()
    success_selector = str(login.get("success_selector") or "").strip()
    ok = True
    if success_selector:
        ok = bool(await page.query_selector(success_selector))
    elif success_url:
        ok = success_url in (page.url or "")
    else:
        remaining_pw = await page.query_selector('input[type="password"]')
        remaining_totp = await _first_visible(page, totp_candidates)
        try:
            ok = not (remaining_pw and await remaining_pw.is_visible()) and not remaining_totp
        except Exception:
            ok = not remaining_totp

    if not ok:
        result.errors.append(
            "login may have failed (credential or MFA field remains / not at success_url) — "
            "check credentials or pass explicit login field and success selectors"
        )
    return ok


async def _drive_page(page, interact: bool, max_clicks: Optional[int] = None,
                      on_action_start=None, on_action_complete=None) -> None:
    """Scroll to trigger lazy loads, expand disclosures, click safe controls."""
    def start(kind: str, label: str = "") -> str:
        return on_action_start(kind, label) if on_action_start else ""

    def complete(ref: str, kind: str, label: str, status: str, before: str) -> None:
        if on_action_complete and ref:
            on_action_complete(ref, kind, label, status, before,
                               urlparse(page.url).path or "/")

    # Move the mouse to a couple of plausible spots first — some anti-bot scripts
    # only "arm" content after they observe pointer movement.
    try:
        for x, y in ((240, 200), (760, 430), (1180, 300)):
            await page.mouse.move(x + random.randint(-40, 40), y + random.randint(-30, 30),
                                  steps=random.randint(4, 9))
            await asyncio.sleep(random.uniform(0.05, 0.18))
    except Exception:
        pass

    # Progressive, irregular scroll to trigger IntersectionObserver / infinite
    # scroll — a human doesn't scroll in perfectly even increments.
    before = urlparse(page.url).path or "/"
    scroll_ref = start("scroll")
    for _ in range(random.randint(5, 8)):
        step = random.randint(280, 620)
        try:
            await page.mouse.wheel(0, step)
        except Exception:
            await page.evaluate(f"window.scrollBy(0, {step})")
        await asyncio.sleep(random.uniform(0.18, 0.5))
    await page.evaluate("window.scrollTo(0, 0)")
    await asyncio.sleep(random.uniform(0.1, 0.3))
    complete(scroll_ref, "scroll", "", "completed", before)

    # Expand all <details> so their content (and any lazy chunks) load.
    before = urlparse(page.url).path or "/"
    details_ref = start("expand_details")
    try:
        opened = await page.evaluate(
            "() => { const items = [...document.querySelectorAll('details:not([open])')]; "
            "items.forEach(d => d.open = true); return items.length; }"
        )
        complete(details_ref, "expand_details", str(opened), "completed", before)
    except Exception:
        complete(details_ref, "expand_details", "", "failed", before)

    if not interact:
        return

    # Click a bounded set of *safe*, visible controls (tabs, menu items, and
    # non-destructive buttons) to surface SPA views without mutating state.
    # Re-query after every click: a tab or menu can reveal another control.
    click_limit = max_clicks if max_clicks is not None else DEFAULT_MAX_CLICKS
    clicked = 0
    seen_controls: Set[str] = set()
    while clicked < click_limit and len(seen_controls) < 120:
        try:
            handles = await page.query_selector_all(
                "[role=tab], [role=menuitem], button, [role=button], nav a, "
                "a[href*='login'], a[href*='demo'], a[href*='product'], a[href*='contact']"
            )
        except Exception:
            break
        clicked_one = False
        for h in handles[:100]:
            try:
                if not await h.is_visible():
                    continue
                label = ((await h.inner_text()) or "").strip()[:60]
                if label and _DESTRUCTIVE_TEXT.search(label):
                    continue
                if ((await h.get_attribute("type")) or "").lower() == "submit":
                    continue
                href = (await h.get_attribute("href")) or ""
                if href and urlparse(urljoin(page.url, href)).netloc != urlparse(page.url).netloc:
                    continue
                key = "|".join((urlparse(page.url).path or "/",
                                (await h.evaluate("e => e.tagName")) or "",
                                (await h.get_attribute("id")) or "",
                                (await h.get_attribute("aria-controls")) or "",
                                href, label))
                if key in seen_controls:
                    continue
                seen_controls.add(key)
                before = urlparse(page.url).path or "/"
                ref = start("click", label)
                try:
                    await h.click(timeout=1500, no_wait_after=True)
                    clicked += 1
                    await asyncio.sleep(random.uniform(0.15, 0.45))
                    complete(ref, "click", label, "completed", before)
                    clicked_one = True
                    break
                except Exception:
                    complete(ref, "click", label, "failed", before)
            except Exception:
                continue
        if not clicked_one:
            break


# -- k2 stubbed harvest ---------------------------------------------------

# Controls that may open or submit a create/edit flow. The stub answers the
# resulting writes, so these are safe to click while it is active.
_WRITE_CONTROL_TEXT = re.compile(
    r"\b(save|submit|create|add|new|update|edit|send|post|apply|publish|"
    r"register|sign\s?up|join|comment|reply|invite|continue|next|change|"
    r"set|rename|share|request)\b",
    re.IGNORECASE,
)
# Never clicked even while stubbing: they end the session the crawl runs as
# or hand off to a third-party payment flow.
_NEVER_CLICK_TEXT = re.compile(
    r"(log\s?out|sign\s?out|log\s?off|pay\b|payment|purchase|checkout|buy\b|"
    r"place\s+order)",
    re.IGNORECASE,
)

_FILL_SCRIPT = r"""
(root, onlyLoose) => {
  const valueFor = (t, name) => {
    const n = (name || '').toLowerCase();
    if (t === 'email' || n.includes('email')) return 'prowl.harvest@example.invalid';
    if (t === 'number' || t === 'range') return '1';
    if (t === 'tel' || n.includes('phone')) return '5550100';
    if (t === 'url' || n.includes('url') || n.includes('website')) return 'https://example.invalid/';
    if (t === 'date') return '2026-01-01';
    if (t === 'datetime-local') return '2026-01-01T10:00';
    if (t === 'time') return '10:00';
    if (t === 'month') return '2026-01';
    if (t === 'week') return '2026-W01';
    if (t === 'color') return '#336699';
    if (t === 'password') return 'Harvest-Placeholder-1';
    return 'prowl-harvest';
  };
  const setVal = (el, v) => {
    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype
      : el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
    const d = Object.getOwnPropertyDescriptor(proto, 'value');
    if (d && d.set) d.set.call(el, v); else el.value = v;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const SKIP = ['hidden', 'submit', 'button', 'reset', 'image', 'file'];
  let n = 0;
  for (const el of root.querySelectorAll('input,textarea,select')) {
    if (n >= 40) break;
    if (onlyLoose && el.closest('form')) continue;
    if (el.disabled || el.readOnly) continue;
    const t = (el.getAttribute('type') || 'text').toLowerCase();
    if (SKIP.includes(t)) continue;
    try {
      if (t === 'checkbox' || t === 'radio') { if (!el.checked) el.checked = true;
        el.dispatchEvent(new Event('change', { bubbles: true })); n++; continue; }
      if (el.tagName === 'SELECT') {
        const opt = [...el.options].find(o => o.value && !o.disabled);
        if (opt) setVal(el, opt.value); n++; continue; }
      if (el.value) { n++; continue; }
      setVal(el, valueFor(t, el.getAttribute('name') || el.id || ''));
      n++;
    } catch (e) {}
  }
  return n;
}
"""

_FORM_SHAPES = r"""
() => Array.from(document.querySelectorAll('form')).slice(0, 30).map((f, i) => {
  const fields = Array.from(f.querySelectorAll('input,textarea,select'));
  const visible = !!(f.offsetWidth || f.offsetHeight || f.getClientRects().length);
  const textish = fields.filter(e => !['hidden','submit','button','reset','image',
    'checkbox','radio','file','password'].includes((e.getAttribute('type') || 'text').toLowerCase()));
  return {
    index: i, visible,
    method: (f.getAttribute('method') || '').toLowerCase(),
    action: f.getAttribute('action') || '',
    names: fields.map(e => e.getAttribute('name') || e.id || '').filter(Boolean).slice(0, 40),
    password: fields.some(e => (e.getAttribute('type') || '').toLowerCase() === 'password'),
    textish: textish.length,
  };
})
"""


def _harvest_socket_route(recorder, result: "CrawlResult", allowed_origin: str):
    """While harvesting, in-scope sockets are mocked: frames could be writes.

    Client frames are recorded as harvested realtime operations (m2); none is
    sent. Before the operator's login finishes, in-scope sockets connect.
    """
    from app.services.agent.stubbed_harvest import harvest_socket_route

    def seen(url: str) -> None:
        if len(result.websockets) < 100:
            result.websockets.add(url)

    return harvest_socket_route(recorder, allowed_origin, connect_when_inactive=True, on_url=seen)


def _route_forcing_enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_ROUTE_FORCING", True))
    except Exception:
        return True


def _route_forcing_setting(name: str, default: float) -> float:
    try:
        from app.core.config import settings

        return max(0.0, float(getattr(settings, name, default)))
    except Exception:
        return default


MAX_ROUTE_BUNDLES = 30


async def _force_routes_phase(page, recorder, result: "CrawlResult", opts: Dict[str, Any], *,
                              seed: str, allowed_origin: str, asset_cache, deadline: float,
                              timeout_ms: int, harvest_seen: Set[str], record_surface,
                              on_action_start=None, on_action_complete=None) -> None:
    """Shape the stub user from bundle auth gates, then force unlinked client routes."""
    from app.services.agent.client_routes import (
        extract_auth_gates, extract_client_routes, force_client_routes, forceable_routes,
        merge_auth_gates,
    )
    from app.services.agent.evidence_store import origin

    try:
        expected = origin(allowed_origin)
    except ValueError:
        return
    sources: List[str] = []
    for url, entry in list((asset_cache or {}).items()):
        if len(sources) >= MAX_ROUTE_BUNDLES:
            break
        try:
            if origin(url) != expected:
                continue
            ctype = str((entry.get("headers") or {}).get("content-type") or "").lower()
            if "css" in ctype or url.split("?", 1)[0].endswith(".css"):
                continue
            sources.append(entry["body"][:2_000_000].decode("utf-8", "replace"))
        except Exception:
            continue
    try:
        inline = await page.evaluate(
            "() => Array.from(document.querySelectorAll('script:not([src])'))"
            ".slice(0, 20).map(s => (s.textContent || '').slice(0, 200000))")
        sources.extend(str(x) for x in (inline or []) if x)
    except Exception:
        pass
    templates: Dict[str, None] = {}
    gates = []
    for text in sources:
        for route in extract_client_routes(text):
            templates.setdefault(route, None)
        if recorder.stub_login:
            gates.append(extract_auth_gates(text))
    result.client_routes = list(templates)[:300]
    recorder.client_routes_found = len(templates)

    # The first page the crawl landed on holds the app shell and its router.
    seed_page = result.pages_visited[0] if result.pages_visited else seed
    reload_needed = False
    if recorder.stub_login and gates:
        merged = merge_auth_gates(*gates)
        if any(merged.values()):
            user = recorder.apply_auth_gates(merged)
            reload_needed = True
            if not recorder.real_identity:
                from app.services.agent.stubbed_harvest import stub_login_local_storage

                keys = stub_login_local_storage(opts, user_override=user)
                try:
                    await page.evaluate(
                        "(d) => { for (const k of ['user', 'currentUser', 'userInfo'])"
                        " { if (k in d) localStorage.setItem(k, d[k]); } }", keys)
                except Exception:
                    pass

    visited = [urlparse(u).path or "/" for u in result.pages_visited]
    limit = int(_route_forcing_setting("AGENT_ROUTE_FORCING_MAX_ROUTES", 15))
    routes = forceable_routes(templates, visited_paths=visited, limit=limit,
                              score=_functionality_score)
    if not routes:
        return
    # Start from the app shell so the router is live (and, after shaping, the
    # bootstrap call returns the shaped user).
    if reload_needed or (page.url or "").split("#")[0] != seed_page.split("#")[0]:
        try:
            await page.goto(seed_page, wait_until="domcontentloaded",
                            timeout=min(timeout_ms, 15000))
            await asyncio.sleep(SETTLE_MS / 1000)
        except Exception as e:
            result.errors.append(f"route forcing shell {seed_page[:80]}: {str(e)[:120]}")
            return
    per_route = _route_forcing_setting("AGENT_ROUTE_FORCING_SECONDS", 6.0) or 6.0

    async def after_route(route: str) -> None:
        try:
            await record_surface(1)
        except Exception:
            pass
        if time.monotonic() < deadline - 5:
            shell = page.url
            await _stub_submit_page(page, recorder, harvest_seen, timeout_ms=timeout_ms,
                                    on_action_start=on_action_start,
                                    on_action_complete=on_action_complete)
            if (page.url or "").split("#")[0] != shell.split("#")[0]:
                await _return_to(page, shell, timeout_ms)
        await _drain_calls(page, result)

    rows = await force_client_routes(
        page, routes, origin_url=allowed_origin, per_route_seconds=per_route,
        deadline=deadline - 3, on_route=after_route,
        on_action_start=on_action_start, on_action_complete=on_action_complete,
        full_load_fallback=(opts.get("force_routes_full_load") is not False
                            and bool(_route_forcing_setting("AGENT_ROUTE_FORCING_FULL_LOAD", True))))
    result.forced_routes = rows
    recorder.routes_forced = sum(1 for r in rows if r.get("status") == "completed")
    recorder.full_load_routes = sum(1 for r in rows if r.get("via") == "full_load")
    recorder.router_routes = sum(1 for r in rows if str(r.get("via") or "").endswith(
        ("_router", "_hash")) and r.get("via") != "hash")
    await _emit_crawl_progress(
        f"deep_crawl: forced {recorder.routes_forced}/{len(routes)} client routes "
        f"({len(templates)} found in bundles)")


def _form_signature(page_url: str, shape: Dict[str, Any]) -> str:
    return "|".join((route_family(page_url)[0] if route_family(page_url) else "",
                     str(shape.get("method") or ""), str(shape.get("action") or ""),
                     ",".join(sorted(shape.get("names") or []))))


async def _return_to(page, url: str, timeout_ms: int) -> None:
    if (page.url or "").split("#")[0] == url.split("#")[0]:
        return
    try:
        await page.go_back(wait_until="domcontentloaded", timeout=min(timeout_ms, 8000))
    except Exception:
        pass
    if (page.url or "").split("#")[0] != url.split("#")[0]:
        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=min(timeout_ms, 10000))
        except Exception:
            pass


async def _stub_submit_page(page, recorder, seen: Set[str], *, timeout_ms: int,
                            on_action_start=None, on_action_complete=None) -> None:
    """Fill and submit forms, then click write controls, under the harvest stub.

    Bounded by the recorder's form cap, MAX_FORMS_PER_PAGE and
    MAX_WRITE_CLICKS_PER_PAGE. The recorder must be active: every non-safe
    request this triggers is answered locally.
    """
    from app.services.agent.stubbed_harvest import (
        MAX_FORMS_PER_PAGE, MAX_WRITE_CLICKS_PER_PAGE,
    )

    if not recorder.active:
        return
    page_url = page.url

    def start(kind: str, label: str) -> str:
        return on_action_start(kind, label) if on_action_start else ""

    def complete(ref: str, kind: str, label: str, status: str, before: str) -> None:
        if on_action_complete and ref:
            on_action_complete(ref, kind, label, status, before, urlparse(page.url).path or "/")

    submitted_here = 0
    for _attempt in range(MAX_FORMS_PER_PAGE * 3):
        if submitted_here >= MAX_FORMS_PER_PAGE:
            break
        if recorder.forms_submitted >= recorder.max_forms:
            recorder.note(f"form cap ({recorder.max_forms}) reached; later forms not submitted")
            break
        try:
            shapes = await page.evaluate(_FORM_SHAPES)
        except Exception:
            break
        target = None
        for shape in shapes or []:
            if not shape.get("visible"):
                continue
            # Plain GET forms are already in the parameter inventory.
            if shape.get("method") == "get":
                continue
            # A login form: the stub would only record placeholder credentials.
            if shape.get("password") and int(shape.get("textish") or 0) <= 1:
                continue
            signature = _form_signature(page_url, shape)
            if signature in seen:
                continue
            seen.add(signature)
            target = shape
            break
        if target is None:
            break
        before = urlparse(page.url).path or "/"
        label = (str(target.get("action") or "") or "form")[:60]
        ref = start("stub_submit", label)
        status = "completed"
        try:
            forms = await page.query_selector_all("form")
            form = forms[int(target["index"])]
            await form.evaluate(_FILL_SCRIPT, False)
            button = await form.query_selector(
                'button[type="submit"], input[type="submit"], button:not([type])')
            text = ""
            if button is not None:
                try:
                    text = ((await button.inner_text()) or (await button.get_attribute("value")) or "")
                except Exception:
                    text = ""
            if button is not None and not _NEVER_CLICK_TEXT.search(text or ""):
                await button.click(timeout=1500, no_wait_after=True)
            else:
                await form.evaluate(
                    "f => { if (f.requestSubmit) f.requestSubmit(); else f.submit(); }")
            recorder.forms_submitted += 1
            submitted_here += 1
            await asyncio.sleep(0.7)
        except Exception as exc:
            status = type(exc).__name__
        complete(ref, "stub_submit", label, status, before)
        await _return_to(page, page_url, timeout_ms)

    # Form-less SPA flows: fill loose inputs, click write-looking controls.
    clicks = 0
    try:
        await page.evaluate("(onlyLoose) => (" + _FILL_SCRIPT.strip() + ")(document, onlyLoose)",
                            True)
    except Exception:
        pass
    handles = []
    try:
        handles = await page.query_selector_all("button, [role=button], input[type=submit]")
    except Exception:
        handles = []
    for handle in handles[:80]:
        if clicks >= MAX_WRITE_CLICKS_PER_PAGE:
            break
        if recorder.write_clicks >= recorder.max_forms * 2:
            recorder.note("write-control click cap reached")
            break
        try:
            if not await handle.is_visible():
                continue
            text = ((await handle.inner_text()) or (await handle.get_attribute("value")) or "").strip()[:60]
            if not text or _NEVER_CLICK_TEXT.search(text) or not _WRITE_CONTROL_TEXT.search(text):
                continue
            inside_form = await handle.evaluate("e => !!e.closest('form')")
            if inside_form:
                continue
            key = "click|" + (route_family(page_url)[0] if route_family(page_url) else "") + "|" + text.lower()
            if key in seen:
                continue
            seen.add(key)
        except Exception:
            continue
        before = urlparse(page.url).path or "/"
        ref = start("stub_click", text)
        status = "completed"
        try:
            await handle.click(timeout=1500, no_wait_after=True)
            clicks += 1
            recorder.write_clicks += 1
            await asyncio.sleep(0.6)
        except Exception as exc:
            status = type(exc).__name__
        complete(ref, "stub_click", text, status, before)
        if (page.url or "").split("#")[0] != page_url.split("#")[0]:
            await _return_to(page, page_url, timeout_ms)
            break


def _format_harvest_section(r: "CrawlResult") -> str:
    h = r.harvest or {}
    lines = [
        "## Stubbed write harvest (recorded, NOT sent)",
        f"Requests recorded: {h.get('requests_recorded', 0)} | stubs served: "
        f"{h.get('stubs_served', 0)} (auth bootstrap {h.get('auth_stubs', 0)}) | forms submitted: "
        f"{h.get('forms_submitted', 0)} | write clicks: {h.get('write_clicks', 0)} | "
        f"aborted over cap: {h.get('aborted_over_cap', 0)} | aborted off-origin: "
        f"{h.get('aborted_out_of_scope', 0)}",
        f"Parameters inferred from real validation errors: {r.inferred_parameters}",
        "These requests were answered by a local stub. They are request shapes for "
        "mass-assignment, write-authorization and stored-XSS tests, never evidence: send "
        "the request for real through scoped tools before any claim.",
    ]
    for rec in r.harvested_requests[:40]:
        fields = ", ".join(rec.get("body_fields") or [])[:160]
        lines.append(f"  {rec.get('method')} {rec.get('path')} [{rec.get('reason')}]"
                     + (f" fields: {fields}" if fields else ""))
    if len(r.harvested_requests) > 40:
        lines.append(f"  ... {len(r.harvested_requests) - 40} more")
    for note in h.get("notes") or []:
        lines.append(f"  note: {note}")
    if r.client_routes:
        lines.append(f"Client-side routes in bundles: {len(r.client_routes)}; forced with "
                     f"router, pushState or full load: "
                     f"{sum(1 for x in r.forced_routes if x.get('status') == 'completed')}")
        for row in r.forced_routes[:20]:
            lines.append(f"  route {row.get('route')} [{row.get('status')}]"
                         + (" view changed" if row.get("view_changed") else "")
                         + (f" via {row['via']}" if row.get("via") else ""))
    if h.get("websocket_frames_recorded"):
        lines.append(f"WebSocket client frames recorded (mocked, not sent): "
                     f"{h.get('websocket_frames_recorded')} shapes of "
                     f"{h.get('websocket_frames_mocked')} frames")
    if h.get("websocket_server_channels"):
        lines.append(f"WebSocket server frames observed (shape only): "
                     f"{h.get('websocket_server_frames_seen')} frames on "
                     f"{h.get('websocket_server_channels')} channels")
    return "\n".join(lines)


async def _drain_calls(page, result: CrawlResult) -> None:
    """Pull the in-page instrumentation ring buffer and fold into the result."""
    try:
        calls = await page.evaluate(
            "(() => { const c = window.__interceptor_calls || []; "
            "window.__interceptor_calls = []; return c; })()"
        )
    except Exception:
        return
    if not isinstance(calls, list):
        return
    seed_apex = result.scope
    for c in calls[:MAX_CAPTURED_CALLS]:
        try:
            kind = c.get("kind")
            url = c.get("url") or ""
            method = c.get("method") or "GET"
            if kind == "websocket":
                result.websockets.add(url)
                continue
            if kind == "sse":
                result.sse.add(url)
            if url.startswith("channel:"):
                continue
            absu = urljoin(page.url, url)
            host = urlparse(absu).netloc
            if _in_scope(host, seed_apex):
                path = urlparse(absu).path or "/"
                q = urlparse(absu).query
                key = f"{method} {path}" + (f"?{q[:120]}" if q else "")
                result.api_calls.setdefault(host, set()).add(key)
            elif host:
                result.third_party.add(host)
        except Exception:
            continue


async def _harvest(page):
    """Return (links, forms) from the current DOM.

    ``forms`` also carries one synthetic ``loose`` entry for interactive inputs
    that are NOT wrapped in a ``<form>`` (JS-submitted search boxes, React
    controlled inputs). The crawl is read-only and never submits them, so the
    input element is the only trace of the sink — without this, the catalog
    "search" class of SQLi/XSS input is invisible to the parameter inventory on
    SPA targets. The loose entry has no action, so collect_parameter_inventory
    binds it to the page URL (set by record_surface) as a GET query input.
    """
    data = await page.evaluate(
        """
        () => {
          const links = Array.from(document.querySelectorAll('a[href]'))
            .map(a => a.getAttribute('href')).filter(Boolean).slice(0, 300);
          const slug = (s) => String(s || '').trim().toLowerCase()
            .replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 40);
          const inputName = (i) => i.getAttribute('name') || i.getAttribute('id')
            || i.getAttribute('data-testid') || slug(i.getAttribute('aria-label'))
            || slug(i.getAttribute('placeholder'));
          const forms = Array.from(document.querySelectorAll('form')).slice(0, 30).map(f => ({
            action: f.getAttribute('action') || '',
            method: (f.getAttribute('method') || 'GET').toUpperCase(),
            inputs: Array.from(f.querySelectorAll('input,select,textarea'))
              .map(inputName).filter(Boolean).slice(0, 40),
            // s7: upload forms by their control type, not their field names.
            enctype: (f.getAttribute('enctype') || '').toLowerCase().slice(0, 60),
            file_inputs: Array.from(f.querySelectorAll('input[type=file]'))
              .map(inputName).filter(Boolean).slice(0, 10)
          }));
          const SKIP = new Set(
            ['hidden', 'submit', 'button', 'reset', 'checkbox', 'radio', 'file', 'image']);
          const looseNames = Array.from(document.querySelectorAll(
            'input,select,textarea,[contenteditable=""],[contenteditable="true"]'))
            .filter(i => !i.closest('form'))
            .filter(i => !SKIP.has((i.getAttribute('type') || '').toLowerCase()))
            .map(inputName).filter(Boolean);
          const looseForms = looseNames.length
            ? [{ action: '', method: 'GET', loose: true,
                 inputs: Array.from(new Set(looseNames)).slice(0, 40) }]
            : [];
          return { links, forms: forms.concat(looseForms) };
        }
        """
    )
    return data.get("links", []), data.get("forms", [])


async def _mine_js(context, result: CrawlResult, deadline: Optional[float] = None,
                   allowed_origin: Optional[str] = None,
                   asset_cache: Optional[Dict[str, Dict[str, Any]]] = None) -> None:
    """Extract endpoints from discovered JS bundles.

    Bundles the crawl already downloaded come from its asset cache; the rest
    are fetched (context.request bypasses routes, so each fetch is counted
    against the run's request ceiling here).
    """
    from app.services.agent.request_budget import RequestBudgetExhausted, acquire

    js_urls = sorted(result.js_files)[:MAX_JS_FETCH]
    for url in js_urls:
        if deadline is not None and time.monotonic() >= deadline:
            result.errors.append("js_mine_budget_exhausted")
            break
        try:
            if allowed_origin:
                from app.services.agent.evidence_store import origin
                if origin(url) != origin(allowed_origin):
                    continue
            cached = (asset_cache or {}).get(url)
            if cached is not None:
                body = cached["body"].decode("utf-8", "replace")
            else:
                acquire("discovery")
                resp = await context.request.get(url, timeout=10000, **({"max_redirects": 0} if allowed_origin else {}))
                if not resp.ok:
                    continue
                body = await resp.text()
        except RequestBudgetExhausted:
            result.errors.append("js_mine_request_ceiling")
            break
        except Exception:
            continue
        if not body:
            continue
        body = body[:MAX_JS_BYTES]

        sm = _SOURCEMAP_PATTERN.search(body)
        if sm:
            rel = sm.group(1).strip()
            result.source_maps.add(rel if rel.startswith("data:") else urljoin(url, rel))

        for m in _ENDPOINT_PATTERN.finditer(body):
            v = m.group(1)
            if not v or len(v) < 4:
                continue
            if any(x in v for x in ("%s", "{{", "${", "<%")):
                continue
            if v.startswith("data:") or v.endswith((".svg", ".png", ".woff", ".css", ".jpg", ".gif")):
                continue
            result.endpoints_from_js.add(v[:300])
            if len(result.js_endpoint_sources) < 800:
                result.js_endpoint_sources.setdefault(v[:300], set()).add(url)
            if len(result.endpoints_from_js) > 800:
                break


def _format_output(r: CrawlResult) -> str:
    lines: List[str] = []
    lines.append("Interceptor-style deep crawl complete.")
    lines.append(f"Target: {r.target}  (scope: {r.scope})")
    if r.authenticated is not None:
        lines.append(f"Authenticated session: {'yes' if r.authenticated else 'FAILED (crawled unauthenticated)'}")
    lines.append(f"Pages visited: {len(r.pages_visited)}")
    lines.append(f"Sibling URLs skipped after route sampling: {r.route_variants_skipped}")
    lines.append(
        f"Browser requests observed: {r.network_requests_total} "
        f"({len(r.network_requests)} metadata rows saved; "
        f"{r.network_requests_dropped} omitted)"
    )
    for p in r.pages_visited[:25]:
        lines.append(f"  - {p}")

    if r.discovered_links:
        lines.append(f"\nSame-origin links observed: {len(r.discovered_links)} ")
        for row in r.discovered_links[:20]:
            names = row.get("query_keys") or []
            suffix = f" parameters={','.join(names)}" if names else ""
            lines.append(f"  - {row['url']}{suffix}")

    total_api = sum(len(v) for v in r.api_calls.values())
    if r.api_calls:
        lines.append(f"\nFirst-party API / XHR endpoints ({total_api} across {len(r.api_calls)} hosts):")
        for host in sorted(r.api_calls):
            lines.append(f"  [{host}]")
            for key in sorted(r.api_calls[host])[:80]:
                lines.append(f"    {key}")
    else:
        lines.append("\nNo first-party API calls captured.")

    if r.websockets:
        lines.append(f"\nWebSocket channels ({len(r.websockets)}):")
        for w in sorted(r.websockets)[:20]:
            lines.append(f"    {w}")
    if r.sse:
        lines.append(f"\nServer-Sent Event streams ({len(r.sse)}):")
        for s in sorted(r.sse)[:20]:
            lines.append(f"    {s}")

    if r.js_files:
        lines.append(f"\nJavaScript files discovered ({len(r.js_files)}):")
        for j in sorted(r.js_files)[:60]:
            lines.append(f"    {j}")
    if r.source_maps:
        lines.append(f"\nSource maps exposed ({len(r.source_maps)}):")
        for s in sorted(r.source_maps)[:20]:
            lines.append(f"    {s}")

    if r.endpoints_from_js:
        lines.append(f"\nEndpoints/routes extracted from JS ({len(r.endpoints_from_js)}):")
        for e in sorted(r.endpoints_from_js)[:120]:
            lines.append(f"    {e}")

    if r.forms:
        lines.append(f"\nForms discovered ({len(r.forms)}):")
        for f in r.forms[:20]:
            inputs = ",".join(f.get("inputs", [])[:12])
            lines.append(f"    {f.get('method')} {f.get('action') or '(self)'}  inputs=[{inputs}]")

    if r.reflection_observations:
        reflected = [item for item in r.reflection_observations if item.get("reflected")]
        lines.append(
            f"\nGET canary checks: {len(r.reflection_observations)} tested, "
            f"{len(reflected)} reflected in HTML source. Reflection is not XSS proof."
        )
        for item in reflected[:8]:
            lines.append(f"    {item['path']} parameter={item['parameter']} — browser execution unverified")

    if r.third_party:
        lines.append(f"\nThird-party / out-of-scope hosts contacted ({len(r.third_party)}):")
        for t in sorted(r.third_party)[:30]:
            lines.append(f"    {t}")

    lines.append(
        "\nNext steps: treat this crawl as your tester walkthrough. Build attacks from "
        "the capability map (forms/APIs/auth), spawn fireteam specialists with "
        "specialists=\"auto\", then probe matched surfaces (arjun/schemathesis/curl, "
        "scan_js_urls_for_secrets, validate_finding → create_finding)."
    )
    return "\n".join(lines)


def _format_capability_map_section(cmap: Dict[str, Any]) -> str:
    """Append a compact capability-map summary for the agent prompt/trace."""
    try:
        from app.services.agent.capability_map import format_capability_map_for_prompt
        return "## Application Capability Map\n" + format_capability_map_for_prompt(cmap)
    except Exception:
        caps = ", ".join(cmap.get("capabilities") or []) or "(none)"
        return (
            f"## Application Capability Map\n"
            f"quality={cmap.get('quality_score')} ready={cmap.get('ready_for_attack')} "
            f"capabilities=[{caps}]"
        )
