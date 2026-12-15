"""The run browser: a persistent, stateful Chromium a David run drives step by step,
and that the operator can watch and take over.

The platform's other browser tools are one-shot: each call starts a fresh
browser, runs a list of actions and throws the session away. That cannot
follow a multi-step flow across worker turns, and a CAPTCHA, an emailed OTP
or a 2FA prompt ends the attempt. ARTEX solved this with one shared browser
the agents drive and the operator can watch live and take over. David does
the same, in its own way:

* one browser per run, created on the first ``browser`` call. Cookies,
  storage and open tabs persist across actions, turns and intents of that
  run, and never cross runs;
* every request the page makes goes through a route check: only hosts in
  the run's scope (exact host, or ``*.`` wildcard entries; IP addresses only
  exactly), and the operator's method policy when one applies. Everything
  else is aborted and listed. WebSockets get the same check;
* one intent drives it at a time (a lease that lapses after
  ``LEASE_IDLE_SECONDS`` without a call). An intent that asked the operator
  keeps the browser held while it waits, so nobody navigates away from the
  page the operator must see;
* after each action the page is checked for a human verification
  (reCAPTCHA, hCaptcha, Turnstile, Arkose, a browser check) or a one-time
  code prompt. The worker is told it cannot solve it and must ask the
  operator, who can take over the same browser from the UI, click and type
  into it, and hand it back. The worker continues on the same page with the
  same cookies. No anti-bot stealth is applied;
* while the operator has control, agent calls are refused. Requests to the
  known human-check providers are allowed then, and only then, so the
  operator's widget can load. Operator control lapses after
  ``AGENT_DAVID_BROWSER_OPERATOR_TIMEOUT`` seconds idle;
* in-scope document and XHR/fetch responses caused by an action come back
  as exchanges. The worker records each as a citable ``probe_exchange``
  activity (the same as the sandboxed shell's traffic).

Page text is target content: callers frame it as untrusted before any model
reads it. Text the operator types is never recorded.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Deque, Dict, List, Optional, Set
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

BROWSER_TOOL = "browser"
READ_ACTIONS = frozenset({
    "navigate", "snapshot", "screenshot", "wait_for", "back", "reload",
    "network", "console", "tabs", "switch_tab",
})
MUTATING_ACTIONS = frozenset({"click", "type", "select", "press", "evaluate", "upload"})
ACTIONS = READ_ACTIONS | MUTATING_ACTIONS
LEASE_IDLE_SECONDS = 90.0
VIEWPORT = {"width": 1280, "height": 800}
PAGE_TIMEOUT_MS = 20_000
ACTION_TIMEOUT_MS = 10_000
SNAPSHOT_TEXT_CHARS = 3_000
EXCHANGES_PER_ACTION = 10
EXCHANGE_BODY_CHARS = 4_000
OPERATOR_TEXT_MAX = 500
# Human verification providers. Reachable only while the operator has control.
HUMAN_CHECK_HOSTS = (
    "google.com", "gstatic.com", "recaptcha.net", "hcaptcha.com",
    "challenges.cloudflare.com", "arkoselabs.com", "funcaptcha.com",
)

TOOL_DOC = """- **browser**: a persistent browser for this run (cookies, storage and tabs
  persist across your calls). One action per call: {"action": "navigate", "url": "..."},
  {"action": "snapshot"} (text, forms, inputs with selectors, links, buttons),
  {"action": "click", "selector": "css" | "text": "visible text"},
  {"action": "type", "selector": "...", "text": "...", "submit": false},
  {"action": "select", "selector": "...", "value": "..."}, {"action": "press", "key": "Enter"},
  {"action": "evaluate", "script": "() => document.title"}, {"action": "wait_for", "text": "..." | "selector": "..."},
  {"action": "upload", "selector": "...", "name": "a.txt", "content": "..."},
  {"action": "back"}, {"action": "reload"}, {"action": "network", "filter": "api"},
  {"action": "console"} (console messages and dialogs, e.g. an alert an injected payload fired),
  {"action": "tabs"}, {"action": "switch_tab", "index": 1}, {"action": "screenshot"} (for the operator).
  Only in-scope hosts load. Navigate (read-only) before clicking or typing on a host.
  Responses an action causes are recorded as citable exchanges. If a human check or a
  one-time code appears, you cannot solve it: ask_operator, and continue on the same page
  once they answer."""

_OTP_NAME = re.compile(r"(?i)(otp|mfa|2fa|totp|one[-_ ]?time|verification[-_ ]?code|security[-_ ]?code|auth[-_ ]?code)")
_HUMAN_TEXT = re.compile(r"(?i)(verify (that )?you are (a )?human|are you a robot|i'?m not a robot|"
                         r"complete the security check|checking (if the site connection is secure|your browser))")

# Reads the page for a snapshot. Plain DOM reads only; selectors are built from
# ids and names so the worker can act on them.
_SNAPSHOT_JS = r"""
() => {
  const esc = (s) => (window.CSS && CSS.escape) ? CSS.escape(s) : String(s).replace(/["\\]/g, '\\$&');
  const sel = (el) => {
    if (el.id) return '#' + esc(el.id);
    const tag = el.tagName.toLowerCase();
    if (el.getAttribute('name')) return tag + '[name="' + el.getAttribute('name').replace(/"/g, '\\"') + '"]';
    const parent = el.parentElement;
    if (!parent) return tag;
    const same = Array.from(parent.children).filter((c) => c.tagName === el.tagName);
    return (parent.id ? '#' + esc(parent.id) + ' > ' : '') + tag + ':nth-of-type(' + (same.indexOf(el) + 1) + ')';
  };
  const vis = (el) => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
  const inputs = (root) => Array.from(root.querySelectorAll('input, textarea, select')).filter(vis).slice(0, 30).map((el) => ({
    tag: el.tagName.toLowerCase(), type: el.getAttribute('type') || '', name: el.getAttribute('name') || '',
    id: el.id || '', placeholder: el.getAttribute('placeholder') || '',
    autocomplete: el.getAttribute('autocomplete') || '', selector: sel(el),
  }));
  const forms = Array.from(document.forms).slice(0, 10).map((f) => ({
    action: f.getAttribute('action') || '', method: (f.getAttribute('method') || 'get').toLowerCase(),
    selector: sel(f), inputs: inputs(f),
  }));
  const loose = inputs(document).filter((i) => !forms.some((f) => f.inputs.some((x) => x.selector === i.selector)));
  const links = Array.from(document.querySelectorAll('a[href]')).filter(vis).slice(0, 40)
    .map((a) => ({ text: (a.innerText || '').trim().slice(0, 80), href: a.href }));
  const buttons = Array.from(document.querySelectorAll('button, input[type=submit], input[type=button], [role=button]'))
    .filter(vis).slice(0, 20).map((b) => ({ text: (b.innerText || b.value || '').trim().slice(0, 60), selector: sel(b) }));
  const frames = Array.from(document.querySelectorAll('iframe')).map((f) => f.getAttribute('src') || '').slice(0, 20);
  const markers = ['g-recaptcha', 'h-captcha', 'cf-turnstile', 'arkose', 'funcaptcha', 'cf-challenge']
    .filter((m) => document.querySelector('.' + m + ', #' + m + ', [data-sitekey], script[src*="' + m.replace('g-', '') + '"]'));
  const scripts = Array.from(document.scripts).map((s) => s.src || '').filter(Boolean).slice(0, 40);
  return { title: document.title, text: (document.body ? document.body.innerText : '').slice(0, %d),
           forms, inputs: loose, links, buttons, frames, markers, scripts };
}
""" % SNAPSHOT_TEXT_CHARS


def is_mutating_action(action: str) -> bool:
    return str(action or "").lower() not in READ_ACTIONS


def enabled() -> bool:
    from app.core.config import settings

    if not bool(getattr(settings, "AGENT_DAVID_BROWSER", True)):
        return False
    import importlib.util

    try:
        return importlib.util.find_spec("playwright.async_api") is not None
    except Exception:
        return False


def operator_timeout() -> float:
    from app.core.config import settings

    return float(getattr(settings, "AGENT_DAVID_BROWSER_OPERATOR_TIMEOUT", 900) or 900)


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _is_ip(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def host_allowed(host: str, scope: Set[str]) -> bool:
    """Exact host, or a ``*.`` wildcard entry; IP addresses only exactly."""
    if not host:
        return False
    if host in scope:
        return True
    if _is_ip(host):
        return False
    return any(s.startswith("*.") and host.endswith(s[1:]) and host != s[2:] for s in scope)


def classify_human_check(snap: Dict[str, Any], url: str = "") -> str:
    """What kind of human check the snapshot shows, or ''."""
    frames = " ".join(str(f) for f in snap.get("frames") or []).lower()
    scripts = " ".join(str(s) for s in snap.get("scripts") or []).lower()
    markers = " ".join(str(m) for m in snap.get("markers") or []).lower()
    blob = " ".join([frames, scripts, markers])
    if "recaptcha" in blob:
        return "recaptcha"
    if "hcaptcha" in blob or "h-captcha" in blob:
        return "hcaptcha"
    if "challenges.cloudflare.com" in blob or "turnstile" in blob:
        return "turnstile"
    if "arkose" in blob or "funcaptcha" in blob:
        return "arkose"
    text = str(snap.get("text") or "")[:2000]
    title = str(snap.get("title") or "")
    if _HUMAN_TEXT.search(text) or _HUMAN_TEXT.search(title) or "cf-challenge" in markers:
        return "human_verification"
    fields = list(snap.get("inputs") or [])
    for f in snap.get("forms") or []:
        fields.extend(f.get("inputs") or [])
    for i in fields:
        if str(i.get("autocomplete") or "").lower() == "one-time-code":
            return "one_time_code"
        if i.get("type", "") in ("", "text", "tel", "number", "password") and (
                _OTP_NAME.search(str(i.get("name") or "")) or _OTP_NAME.search(str(i.get("id") or ""))):
            return "one_time_code"
    return ""


def render_snapshot(snap: Dict[str, Any]) -> str:
    lines = [f"title: {str(snap.get('title') or '')[:200]}"]
    for f in (snap.get("forms") or [])[:10]:
        lines.append(f"form {f.get('selector')} method={f.get('method')} action={str(f.get('action'))[:200]}")
        for i in f.get("inputs") or []:
            lines.append(f"  {i.get('tag')}[{i.get('type') or 'text'}] name={i.get('name')!r} -> {i.get('selector')}")
    for i in (snap.get("inputs") or [])[:20]:
        lines.append(f"input {i.get('tag')}[{i.get('type') or 'text'}] name={i.get('name')!r} -> {i.get('selector')}")
    for b in (snap.get("buttons") or [])[:20]:
        lines.append(f"button {b.get('text')!r} -> {b.get('selector')}")
    for a in (snap.get("links") or [])[:40]:
        lines.append(f"link {a.get('text')!r} -> {str(a.get('href'))[:200]}")
    lines += ["", "text:", str(snap.get("text") or "")]
    return "\n".join(lines)


@dataclass
class ActionResult:
    ok: bool
    text: str
    url: str = ""
    status: Optional[int] = None
    human_check: str = ""
    exchanges: List[Dict[str, Any]] = field(default_factory=list)
    screenshot: bytes = b""


class RunBrowser:
    """One run's browser. All page work happens on the loop that created it."""

    def __init__(self, run_id: str, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.run_id = run_id
        self.clock = clock
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self._pw: Any = None
        self._browser: Any = None
        self._context: Any = None
        self.pages: List[Any] = []
        self.current = 0
        self._lock: Optional[asyncio.Lock] = None
        self.scope: Set[str] = set()
        self.method_check: Optional[Callable[[str, str], str]] = None
        self.holder = ""
        self.holder_label = ""
        self.last = 0.0
        self.hold_until = 0.0
        self.operator = False
        self.operator_last = 0.0
        self.requests: Deque[Dict[str, Any]] = deque(maxlen=300)
        self.console: Deque[str] = deque(maxlen=200)
        self.dialogs: Deque[str] = deque(maxlen=50)
        self.blocked: Deque[str] = deque(maxlen=100)
        self._proxy: Any = None
        self.doc_status: Dict[int, int] = {}
        self._pending: List[Any] = []
        self._capturing = False
        self.human_check = ""
        self.last_screenshot: bytes = b""
        self.closed = False
        self._close_handle: Optional[asyncio.TimerHandle] = None

    # -- lease and operator control (no browser needed) -------------------

    def _operator_active(self) -> bool:
        if self.operator and self.clock() - self.operator_last > operator_timeout():
            self.operator = False
        return self.operator

    def gate(self, intent_id: str, label: str = "") -> str:
        """Why this intent may not drive the browser now ('' if it may); takes the lease."""
        now = self.clock()
        if self._operator_active():
            return ("Refused: the operator has taken over the browser. Do other work, or finish; "
                    "the browser is handed back when they are done.")
        if self.holder and self.holder != intent_id and (
                now - self.last < LEASE_IDLE_SECONDS or now < self.hold_until):
            return (f"Refused: the browser is in use by intent {self.holder} ({self.holder_label[:80]}). "
                    "Do other work; it frees up when that intent stops using it.")
        if self.holder != intent_id:
            self.hold_until = 0.0
        self.holder, self.holder_label, self.last = intent_id, label, now
        return ""

    def note_ask(self, intent_id: str) -> bool:
        """The holding intent asked the operator: keep the browser for it while it waits."""
        if self.holder != intent_id:
            return False
        self.hold_until = self.clock() + operator_timeout()
        return True

    def agent_done(self, intent_id: str) -> None:
        if self.holder == intent_id and self.clock() >= self.hold_until:
            self.holder, self.holder_label = "", ""

    def hold_active(self) -> bool:
        return self.clock() < self.hold_until or self._operator_active()

    def take_over(self) -> None:
        self.operator, self.operator_last = True, self.clock()

    def hand_back(self) -> None:
        self.operator = False

    def status(self) -> Dict[str, Any]:
        page = self._page()
        return {
            "running": self._context is not None and not self.closed,
            "operator_control": self._operator_active(),
            "holder": self.holder,
            "holder_label": self.holder_label[:200],
            "held_for_operator": self.clock() < self.hold_until,
            "url": getattr(page, "url", "") if page is not None else "",
            "tabs": len(self.pages),
            "current_tab": self.current,
            "human_check": self.human_check,
            "blocked_recent": self.blocked_recent()[-10:],
            "viewport": dict(VIEWPORT),
        }

    # -- browser lifecycle ---------------------------------------------------

    def _page(self) -> Any:
        self.pages = [p for p in self.pages if not p.is_closed()]
        if not self.pages:
            return None
        self.current = min(self.current, len(self.pages) - 1)
        return self.pages[self.current]

    async def ensure(self) -> Any:
        if self.closed:
            raise RuntimeError("the run browser was closed")
        if self._lock is None:
            self._lock = asyncio.Lock()
        if self._context is not None:
            page = self._page()
            if page is None:
                page = await self._context.new_page()
            return page
        from playwright.async_api import async_playwright

        from app.services.agent.scoped_assessment.browser_runtime import launch_options

        from app.services.agent import egress_guard

        self.loop = asyncio.get_running_loop()
        opts = dict(launch_options())
        if not opts.get("executable_path") and os.path.isfile("/opt/pw-browsers/chromium"):
            opts["executable_path"] = "/opt/pw-browsers/chromium"
        opts.setdefault("args", ["--disable-dev-shm-usage", "--disable-gpu"])
        # Every connection goes through the scoped forward proxy: redirect hops,
        # subresources, IP literals and WebSockets included (page routing never
        # sees redirect hops). An assessment proxy, if configured, is chained
        # after it. Loopback is not bypassed.
        upstream = opts.pop("proxy", None)
        self._proxy = egress_guard.ScopedForwardProxy(
            self._proxy_host_check,
            allowed_ips=lambda: {h for h in self.scope if _is_ip(h)},
            upstream=egress_guard.parse_upstream(str((upstream or {}).get("server") or "")),
            check_addresses=egress_guard.mode() != "off",
        )
        port = await self._proxy.start()
        opts["proxy"] = {"server": f"http://127.0.0.1:{port}", "bypass": "<-loopback>"}
        self._pw = await async_playwright().start()
        self._browser = await self._pw.chromium.launch(**opts)
        self._context = await self._browser.new_context(
            viewport=dict(VIEWPORT), service_workers="block",
            ignore_https_errors=os.environ.get("AEGIS_ALLOW_INSECURE_TLS", "").lower() in ("1", "true", "yes"),
        )
        await self._context.route("**/*", self._route)
        if hasattr(self._context, "route_web_socket"):
            await self._context.route_web_socket("**/*", self._ws_route)
        self._context.on("page", self._on_page)
        page = await self._context.new_page()
        if page not in self.pages:
            self._on_page(page)
        return page

    async def close(self) -> None:
        self.closed = True
        if self._proxy is not None:
            await self._proxy.close()
            self._proxy = None
        try:
            if self._browser is not None:
                await self._browser.close()
        except Exception:
            logger.debug("david browser: close failed", exc_info=True)
        try:
            if self._pw is not None:
                await self._pw.stop()
        except Exception:
            logger.debug("david browser: playwright stop failed", exc_info=True)
        self._browser = self._context = self._pw = None
        self.pages = []

    # -- request policy --------------------------------------------------------

    def blocked_recent(self) -> List[str]:
        """Requests refused by page routing and connections refused by the proxy."""
        return list(self.blocked) + (list(self._proxy.refused) if self._proxy is not None else [])

    def _proxy_host_check(self, host: str, port: int) -> str:
        if host_allowed(host, self.scope):
            return ""
        if self._operator_active() and any(host == h or host.endswith("." + h) for h in HUMAN_CHECK_HOSTS):
            return ""
        return f"{host} is not in this run's scope"

    def allows(self, url: str, method: str = "GET") -> str:
        """Why the page may not request this URL ('' if it may)."""
        low = (url or "").lower()
        if low.startswith(("data:", "blob:", "about:")):
            return ""
        if not low.startswith(("http://", "https://")):
            return "only http(s) is allowed"
        host = _host_of(url)
        if host_allowed(host, self.scope):
            if self.method_check is not None and method.upper() not in ("GET", "HEAD", "OPTIONS"):
                why = self.method_check(url, method)
                if why:
                    return why
            return ""
        if self._operator_active() and any(host == h or host.endswith("." + h) for h in HUMAN_CHECK_HOSTS):
            return ""
        return f"{host or url[:80]} is not in this run's scope"

    async def _route(self, route: Any) -> None:
        req = route.request
        why = self.allows(req.url, req.method)
        if why:
            self.blocked.append(f"{req.method} {req.url[:200]} ({why})")
            await route.abort()
        else:
            await route.continue_()

    def _ws_route(self, ws: Any) -> None:
        url = str(ws.url).replace("wss://", "https://", 1).replace("ws://", "http://", 1)
        why = self.allows(url, "GET")
        if why:
            self.blocked.append(f"WS {ws.url[:200]} ({why})")
            ws.close()
        else:
            ws.connect_to_server()

    def _on_page(self, page: Any) -> None:
        if page in self.pages:
            return
        self.pages.append(page)
        self.current = len(self.pages) - 1
        page.on("console", lambda msg: self.console.append(f"[{msg.type}] {msg.text}"[:500]))
        page.on("dialog", lambda d: asyncio.ensure_future(self._dialog(d)))
        page.on("response", lambda resp: self._on_response(page, resp))
        page.on("requestfailed", lambda req: self.requests.append(
            {"method": req.method, "url": req.url[:300], "status": None, "failed": True}))

    async def _dialog(self, dialog: Any) -> None:
        self.dialogs.append(f"{dialog.type}: {dialog.message}"[:500])
        try:
            await dialog.dismiss()
        except Exception:
            pass

    def _on_response(self, page: Any, resp: Any) -> None:
        try:
            req = resp.request
            self.requests.append({"method": req.method, "url": req.url[:300], "status": resp.status,
                                  "type": req.resource_type})
            if req.frame == page.main_frame and req.is_navigation_request():
                self.doc_status[id(page)] = int(resp.status)
            if self._capturing and req.resource_type in ("document", "xhr", "fetch") \
                    and host_allowed(_host_of(req.url), self.scope):
                self._pending.append(resp)
        except Exception:
            pass

    # -- agent actions -----------------------------------------------------------

    async def act(self, spec: Dict[str, Any]) -> ActionResult:
        page = await self.ensure()
        assert self._lock is not None
        async with self._lock:
            self._pending, self._capturing = [], True
            try:
                return await self._act(page, spec)
            finally:
                self._capturing = False

    async def _settle(self, page: Any) -> None:
        """Let the page finish loading (subresources, inline handlers) briefly."""
        try:
            await page.wait_for_load_state("load", timeout=3_000)
        except Exception:
            pass
        await asyncio.sleep(0.3)

    def _locator(self, page: Any, spec: Dict[str, Any]) -> Any:
        selector = str(spec.get("selector") or "").strip()
        if selector:
            return page.locator(selector).first
        text = str(spec.get("text") or "").strip()
        if not text:
            raise ValueError("give a selector or the element's visible text")
        return page.get_by_text(text, exact=False).first

    async def _act(self, page: Any, spec: Dict[str, Any]) -> ActionResult:
        action = str(spec.get("action") or "").lower()
        if action not in ACTIONS:
            return ActionResult(False, f"unknown browser action {action!r}; one of: {', '.join(sorted(ACTIONS))}")
        note = ""
        show_page = True
        if action == "navigate":
            url = str(spec.get("url") or "").strip()
            why = self.allows(url, "GET")
            if why:
                return ActionResult(False, f"navigate refused: {why}", url=getattr(page, "url", ""))
            await page.goto(url, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
            await self._settle(page)
        elif action == "click":
            await self._locator(page, spec).click(timeout=ACTION_TIMEOUT_MS)
            await self._settle(page)
            page = self._page() or page
        elif action == "type":
            loc = self._locator(page, {"selector": spec.get("selector")})
            await loc.fill(str(spec.get("text") or ""), timeout=ACTION_TIMEOUT_MS)
            if spec.get("submit"):
                await loc.press("Enter", timeout=ACTION_TIMEOUT_MS)
                await self._settle(page)
        elif action == "select":
            await self._locator(page, {"selector": spec.get("selector")}).select_option(
                str(spec.get("value") or ""), timeout=ACTION_TIMEOUT_MS)
        elif action == "press":
            await page.keyboard.press(str(spec.get("key") or "Enter"))
            await self._settle(page)
        elif action == "evaluate":
            script = str(spec.get("script") or "").strip()
            if not script:
                return ActionResult(False, "evaluate needs a script")
            value = await page.evaluate(script)
            note = "result: " + json.dumps(value, default=str)[:4_000]
            await self._settle(page)
        elif action == "upload":
            await self._locator(page, {"selector": spec.get("selector")}).set_input_files(
                files=[{"name": str(spec.get("name") or "upload.txt")[:100],
                        "mimeType": str(spec.get("mime_type") or "text/plain")[:100],
                        "buffer": str(spec.get("content") or "").encode()[:1_000_000]}],
                timeout=ACTION_TIMEOUT_MS)
        elif action == "wait_for":
            timeout = min(int(spec.get("timeout_ms") or 5_000), ACTION_TIMEOUT_MS)
            if spec.get("selector"):
                await page.wait_for_selector(str(spec["selector"]), timeout=timeout)
            else:
                await page.get_by_text(str(spec.get("text") or ""), exact=False).first.wait_for(timeout=timeout)
        elif action == "back":
            await page.go_back(wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
        elif action == "reload":
            await page.reload(wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
        elif action == "screenshot":
            self.last_screenshot = await page.screenshot(type="jpeg", quality=70)
            note = "screenshot taken; the operator can see it in the live view (you cannot)."
            show_page = False
        elif action == "network":
            flt = str(spec.get("filter") or "").lower()
            rows = [r for r in self.requests if flt in r["url"].lower()][-30:]
            note = "\n".join(f"{r['method']} {r['url']} -> {r.get('status')}" for r in rows) or "no requests"
            if self.blocked_recent():
                note += "\nblocked: " + "; ".join(self.blocked_recent()[-5:])
            show_page = False
        elif action == "console":
            note = ("console:\n" + "\n".join(list(self.console)[-30:])
                    + "\ndialogs:\n" + "\n".join(list(self.dialogs)[-10:]))
            show_page = False
        elif action == "tabs":
            note = "\n".join(f"[{i}]{'*' if i == self.current else ''} {p.url}" for i, p in enumerate(self.pages))
            show_page = False
        elif action == "switch_tab":
            idx = int(spec.get("index") or 0)
            if not 0 <= idx < len(self.pages):
                return ActionResult(False, f"no tab {idx}; there are {len(self.pages)}")
            self.current = idx
            page = self.pages[idx]
        page = self._page() or page
        url = page.url
        status = self.doc_status.get(id(page))
        exchanges = await self._exchanges()
        if not show_page:
            return ActionResult(True, f"browser {action} on {url}\n{note}", url=url, status=status,
                                exchanges=exchanges, screenshot=self.last_screenshot if action == "screenshot" else b"")
        try:
            snap = await page.evaluate(_SNAPSHOT_JS)
        except Exception as exc:
            snap = {"title": "", "text": f"(snapshot unavailable: {type(exc).__name__})"}
        self.human_check = classify_human_check(snap, url)
        dialogs = list(self.dialogs)[-3:]
        text = "\n".join(filter(None, [
            f"browser {action} -> {url}",
            f"HTTP {status if status is not None else '?'}",
            note,
            ("dialogs: " + " | ".join(dialogs)) if dialogs else "",
            render_snapshot(snap),
        ]))
        return ActionResult(True, text, url=url, status=status, human_check=self.human_check,
                            exchanges=exchanges)

    async def _exchanges(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for resp in self._pending[:EXCHANGES_PER_ACTION]:
            try:
                body = (await resp.text())[:EXCHANGE_BODY_CHARS]
            except Exception:
                body = ""
            req = resp.request
            headers = {k: v for k, v in list((resp.headers or {}).items())[:20]
                       if k.lower() not in ("set-cookie", "authorization")}
            out.append({"method": req.method, "url": req.url, "status": int(resp.status), "headers": headers,
                        "body": body, "request_body": (req.post_data or "")[:2_000]})
        self._pending = []
        return out

    # -- operator ----------------------------------------------------------------

    async def screenshot(self) -> bytes:
        page = self._page()
        if page is None:
            return b""
        assert self._lock is not None
        async with self._lock:
            return await page.screenshot(type="jpeg", quality=60)

    async def operator_input(self, events: List[Dict[str, Any]]) -> str:
        if not self._operator_active():
            return "take over the browser first"
        page = await self.ensure()
        assert self._lock is not None
        self.operator_last = self.clock()
        async with self._lock:
            for ev in events[:20]:
                kind = str(ev.get("type") or "")
                if kind == "click":
                    x = max(0.0, min(float(ev.get("x") or 0), VIEWPORT["width"]))
                    y = max(0.0, min(float(ev.get("y") or 0), VIEWPORT["height"]))
                    await page.mouse.click(x, y)
                elif kind == "type":
                    await page.keyboard.type(str(ev.get("text") or "")[:OPERATOR_TEXT_MAX])
                elif kind == "key":
                    key = str(ev.get("key") or "")
                    if key not in ("Enter", "Tab", "Backspace", "Escape", "ArrowUp", "ArrowDown",
                                   "ArrowLeft", "ArrowRight", "Delete", "Space"):
                        return f"key {key!r} is not allowed"
                    await page.keyboard.press(key)
                elif kind == "scroll":
                    await page.mouse.wheel(0, max(-2000.0, min(float(ev.get("dy") or 0), 2000.0)))
                elif kind == "navigate":
                    url = str(ev.get("url") or "")
                    why = self.allows(url, "GET")
                    if why:
                        return f"navigate refused: {why}"
                    await page.goto(url, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
                elif kind == "back":
                    await page.go_back(wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
                elif kind == "reload":
                    await page.reload(wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
                else:
                    return f"unknown input {kind!r}"
                page = self._page() or page
            await asyncio.sleep(0.2)
        return "ok"


# ---------------------------------------------------------------------------
# Registry: one browser per run, in this process
# ---------------------------------------------------------------------------

_BROWSERS: Dict[str, RunBrowser] = {}


def get(run_id: str) -> Optional[RunBrowser]:
    b = _BROWSERS.get(run_id)
    return b if b is not None and not b.closed else None


def for_run(run_id: str) -> RunBrowser:
    b = get(run_id)
    if b is None:
        b = RunBrowser(run_id)
        _BROWSERS[run_id] = b
    if b._close_handle is not None:
        b._close_handle.cancel()
        b._close_handle = None
    return b


async def close(run_id: str) -> None:
    b = _BROWSERS.pop(run_id, None)
    if b is not None:
        await b.close()


async def release_run(run_id: str) -> None:
    """The run's engine stopped: close its browser, unless someone still needs it.

    A worker waiting on the operator (or the operator in control) keeps it
    open until that hold lapses, so a resumed run continues on the same page.
    """
    b = get(run_id)
    if b is None:
        return
    if not b.hold_active():
        await close(run_id)
        return
    delay = max(5.0, max(b.hold_until - b.clock(), operator_timeout() if b._operator_active() else 0.0))
    loop = asyncio.get_running_loop()

    def _later() -> None:
        current = get(run_id)
        if current is b and not b.hold_active():
            loop.create_task(close(run_id))
        elif current is b:
            b._close_handle = loop.call_later(60.0, _later)

    b._close_handle = loop.call_later(delay, _later)


async def on_browser_loop(b: RunBrowser, fn: Callable[[], Awaitable[Any]]) -> Any:
    """Run page work on the loop that owns the browser (API calls may come from another)."""
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if b.loop is None or b.loop is running:
        return await fn()
    fut = asyncio.run_coroutine_threadsafe(fn(), b.loop)  # type: ignore[arg-type]
    return await asyncio.wrap_future(fut)
