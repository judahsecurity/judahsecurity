"""SameSite exposure of a cross-site WebSocket hijack (parity w1).

v3's ``cswsh_handshake`` proves the server-side mechanism: a foreign Origin
with the victim's cookies is upgraded and gets the victim's frames. Whether a
real cross-site page can do that depends on the browser attaching the session
cookie to the handshake, and a WebSocket handshake is a subresource request:

* ``SameSite=None; Secure`` (not Partitioned): sent from any site. The hijack
  works cross-site (``cross_site``, severity cap high).
* ``SameSite=Lax`` or ``Strict``: never sent from another site, only from a
  same-site page (a sibling subdomain the attacker controls, another port on
  the same host). Same-site risk only (``same_site_only``, cap low). The
  Lax "top-level POST within two minutes" allowance is for navigations; it
  does not apply to a WebSocket handshake.
* ``Partitioned`` (CHIPS): keyed to the top-level site that set it, so a page
  on the attacker's site has another partition; treated like Lax/Strict.
* No SameSite attribute: the browser's default decides (Lax in current
  Chromium, not in every browser): ``browser_default``, cap medium.
* No attribute information at all: ``unknown``, cap medium.

The attributes come from what is on record, never from a value:

1. the Set-Cookie that created the session cookie: ``traffic_meta`` keeps a
   keyed hash of ``name=value`` with its flags, and the handshake's own
   ``traffic_meta`` keeps the same hash for each session cookie it sent, so the
   two are matched by hash;
2. otherwise the flags the identity registry holds for that cookie, recorded
   on the handshake exchange (``websocket.session_flags``: hash, name and
   flags, no value).

Two optional handshakes turn the attribute reading into an observation:

* ``cross_site``: the foreign-Origin handshake again, carrying only the
  cookies a cross-site page would make the browser attach. If it still gets
  the victim's frames, the hijack works cross-site whatever else is set.
* ``browser``: a real Chromium page on another loopback host opens the socket
  (``run_browser_check``); its handshake, response and frames are recorded
  from the DevTools protocol. Chromium keeps the Cookie header out of those
  events, so "the cookie was sent" is read from the answer: the victim's
  frames, which the anonymous handshake does not get. A same-host, other-port page is recorded too
  (``browser_same_site``): ports do not make sites, so it shows the same-site
  risk.

``exposure`` re-derives the verdict from the stored exchanges only.
"""

from __future__ import annotations

import asyncio
import json
import logging
import ipaddress
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.services.agent import class_proof_common as common

logger = logging.getLogger(__name__)

CROSS_SITE = "cross_site"
BROWSER_DEFAULT = "browser_default"
SAME_SITE_ONLY = "same_site_only"
UNKNOWN = "unknown"
CAPS = {CROSS_SITE: "high", BROWSER_DEFAULT: "medium", UNKNOWN: "medium", SAME_SITE_ONLY: "low"}
BROWSER_WAIT_MS = 1500
MAX_BROWSER_FRAMES = 16


def browser_check_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_CSWSH_BROWSER_CHECK", False))


# -- attributes --------------------------------------------------------------------------

def _samesite(value: Any) -> Optional[str]:
    """'strict' / 'lax' / 'none', '' when the attribute is absent, None when unknown."""
    if value is None:
        return None
    text = common.text(value).strip().lower()
    return text if text in ("strict", "lax", "none") else ""


def registry_row(cookie: Dict[str, Any], namespace: str) -> Optional[Dict[str, Any]]:
    """Hash, name and flags of one registry cookie; never its value."""
    from app.services.agent.traffic_meta import keyed

    name = common.text(cookie.get("name")).strip()
    if not name:
        return None
    value = common.text(cookie.get("value")).strip().strip('"')
    raw = cookie.get("sameSite", cookie.get("samesite"))
    samesite = _samesite(raw) if raw is not None else (
        "" if cookie.get("sameSite_attr") == "absent" else None)
    return {"h": keyed(f"{name}={value}", namespace, "cookie"), "name": name[:64],
            "samesite": samesite, "secure": bool(cookie.get("secure")),
            "partitioned": bool(cookie.get("partitioned")),
            "httponly": bool(cookie.get("httpOnly")), "source": "identity"}


def cross_site_sendable(attrs: Dict[str, Any]) -> bool:
    return attrs.get("samesite") == "none" and bool(attrs.get("secure")) and not attrs.get("partitioned")


def session_hashes(item: Optional[Dict[str, Any]]) -> List[str]:
    """Keyed hashes of the session cookies a recorded request carried."""
    meta = (item or {}).get("traffic_meta") if isinstance((item or {}).get("traffic_meta"), dict) else {}
    return [c[2:] for c in meta.get("creds") or [] if isinstance(c, str) and c.startswith("c:")]


def set_cookie_attrs(store: Any, digest: str, before: float) -> Optional[Dict[str, Any]]:
    """Flags of the newest recorded Set-Cookie that set this exact cookie before ``before``."""
    best: Optional[Tuple[float, str, Dict[str, Any]]] = None
    try:
        records = list(store.records.values())
    except Exception:
        return None
    for item in records:
        if not isinstance(item, dict) or item.get("kind") != "http_exchange":
            continue
        created = item.get("created_at") or 0
        if not isinstance(created, (int, float)) or created >= before:
            continue
        meta = item.get("traffic_meta") if isinstance(item.get("traffic_meta"), dict) else {}
        for facts in meta.get("set_cookies") or []:
            if isinstance(facts, dict) and facts.get("h") == digest and not facts.get("cleared"):
                if best is None or created > best[0]:
                    best = (created, str(item.get("id") or ""), facts)
    if best is None:
        return None
    _created, evidence_id, facts = best
    return {"h": digest, "name": common.text(facts.get("name"))[:64],
            "samesite": _samesite(facts.get("samesite", "")) or "",
            "secure": bool(facts.get("secure")), "partitioned": bool(facts.get("partitioned")),
            "httponly": bool(facts.get("httponly")), "source": "set_cookie",
            "evidence_id": evidence_id}


def resolve(store: Any, item: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Attributes of each session cookie a recorded handshake carried."""
    if not item:
        return []
    recorded = {row.get("h"): row for row in
                (((item.get("payload") or {}).get("websocket") or {}).get("session_flags") or [])
                if isinstance(row, dict) and row.get("h")}
    out = []
    for digest in session_hashes(item):
        found = set_cookie_attrs(store, digest, item.get("created_at") or time.time())
        if found is None and digest in recorded:
            row = recorded[digest]
            found = {"h": digest, "name": common.text(row.get("name"))[:64],
                     "samesite": _samesite(row.get("samesite")) if row.get("samesite") is not None else None,
                     "secure": bool(row.get("secure")), "partitioned": bool(row.get("partitioned")),
                     "httponly": bool(row.get("httponly")), "source": "identity"}
        out.append(found or {"h": digest, "name": "", "samesite": None, "secure": False,
                             "partitioned": False, "source": "none"})
    return out


def registry_attrs(store: Any, cookies: List[Dict[str, Any]], namespace: str) -> List[Dict[str, Any]]:
    """Registry cookies with the attributes ``resolve`` would use for them now."""
    out = []
    for cookie in cookies or []:
        if not isinstance(cookie, dict):
            continue
        row = registry_row(cookie, namespace)
        if row is None:
            continue
        found = set_cookie_attrs(store, row["h"], time.time() + 1)
        out.append({**row, **(found or {}), "cookie": cookie})
    return out


# -- sites ---------------------------------------------------------------------------------

def site(host: str) -> str:
    """Registrable site of a host (an approximation: IPs and single labels are their own
    site; otherwise the last two labels, or three under a two-letter second-level suffix)."""
    host = (host or "").strip(".").lower()
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if len(labels[-1]) == 2 and labels[-2] in ("co", "com", "net", "org", "gov", "ac", "edu"):
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def cross_site_origin(origin: str, socket_url: str) -> bool:
    a = urlsplit(common.text(origin)).hostname or ""
    b = urlsplit(common.text(socket_url)).hostname or ""
    return bool(a and b) and site(a) != site(b)


# -- the verdict ---------------------------------------------------------------------------

def _frames_quote(item: Optional[Dict[str, Any]], quotes: List[str]) -> bool:
    from app.services.agent.cswsh_proof import _frames_text

    text = _frames_text(item or {})
    return bool(quotes) and all(q in text for q in quotes)


def exposure(store: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Who can carry out the hijack, re-derived from the stored exchanges.

    Only called for a receipt whose ``receipt_check`` holds (the quotes are the
    victim's data in the foreign-Origin frames).
    """
    from app.services.agent.cswsh_proof import _upgraded

    steps = payload.get("steps") if isinstance(payload.get("steps"), dict) else {}
    foreign = common.row(store, steps.get("foreign"))
    quotes = [common.norm(q) for q in payload.get("quotes") or [] if isinstance(q, str)]
    cookies = resolve(store, foreign)
    public = [{k: c.get(k) for k in ("name", "samesite", "secure", "partitioned", "source",
                                     "evidence_id") if c.get(k) is not None} for c in cookies]
    victim = common.text(payload.get("victim"))
    foreign_origin = common.header(common.exchange(foreign)[0].get("headers"), "origin")
    observed: List[str] = []
    notes: List[str] = []
    # The cross-site jar: only cookies a cross-site page makes the browser send.
    cross = common.row(store, steps.get("cross_site"))
    if cross is not None:
        req, _ = common.exchange(cross)
        sent = session_hashes(cross)
        by_hash = {c["h"]: c for c in cookies}
        honest = (cross.get("identity") == victim and bool(sent)
                  and all(h in by_hash and cross_site_sendable(by_hash[h]) for h in sent)
                  and not common.has_header(req.get("headers"), "authorization")
                  and common.header(req.get("headers"), "origin") == foreign_origin)
        if honest and _upgraded(cross) and _frames_quote(cross, quotes):
            observed.append("cross_site_jar")
        elif honest:
            notes.append("the SameSite=None cookies alone did not get the victim's frames")
    browser = common.row(store, steps.get("browser"))
    browser_result = ""
    if browser is not None:
        req, resp = common.exchange(browser)
        origin = common.header(req.get("headers"), "origin")
        if (browser.get("identity") == victim and cross_site_origin(origin, payload.get("url"))
                and ((browser.get("payload") or {}).get("source") == "browser_websocket")):
            if common.status(resp) == 101 and _frames_quote(browser, quotes):
                observed.append("browser")
                browser_result = "sent"
            else:
                browser_result = "blocked"
    same_site_browser = common.row(store, steps.get("browser_same_site"))
    same_site_seen = bool(same_site_browser is not None
                          and common.status(common.exchange(same_site_browser)[1]) == 101
                          and _frames_quote(same_site_browser, quotes))
    if observed:
        verdict = CROSS_SITE
        why = ("a cross-site page gets the victim's frames: "
               + " and ".join({"cross_site_jar": "the handshake with only the cookies a cross-site "
                               "page sends (SameSite=None; Secure) was upgraded",
                               "browser": "Chromium on another site sent the session cookie"}[o]
                              for o in observed))
    elif not cookies:
        verdict, why = UNKNOWN, "no session cookie was recognised on the handshake"
    else:
        rest = [c for c in cookies if not cross_site_sendable(c)]
        if not rest:
            verdict = UNKNOWN
            why = ("every session cookie is SameSite=None; Secure, but no handshake carrying only "
                   "them got the victim's frames")
        elif any(c.get("samesite") is None for c in rest):
            verdict, why = UNKNOWN, "the session cookie's SameSite attribute is not on record"
        elif any(c.get("samesite") == "" or (c.get("samesite") == "none" and not c.get("secure"))
                 for c in rest):
            verdict = BROWSER_DEFAULT
            why = ("the session cookie has no usable SameSite attribute, so the browser's default "
                   "decides (Lax in current Chromium: not sent cross-site; other browsers may send "
                   "it). Lax's two-minute top-level POST allowance does not apply to WebSockets")
        else:
            verdict = SAME_SITE_ONLY
            why = ("the session cookie is " + ", ".join(sorted({
                ("Partitioned" if c.get("partitioned") else f"SameSite={c.get('samesite', '').title()}")
                for c in rest})) + ": a cross-site page cannot send it on the WebSocket handshake, "
                "so only a same-site page (for example a sibling subdomain the attacker controls) "
                "can hijack the socket")
        if browser_result == "blocked":
            notes.append("Chromium on another site did not get the victim's frames")
    if same_site_seen:
        notes.append("a same-site page (same host, another port) did get the victim's frames")
    # "session_flags", not "cookies": artifact redaction blanks any key naming a cookie.
    return {"exposure": verdict, "cap": CAPS[verdict], "why": why, "session_flags": public,
            "observed": observed, "browser": browser_result, "notes": notes}


def stricter(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """The verdict with the lower severity cap of the two."""
    from app.services.agent.independent_verify import SEVERITY_ORDER

    return a if SEVERITY_ORDER.index(a["cap"]) <= SEVERITY_ORDER.index(b["cap"]) else b


def describe(verdict: Dict[str, Any]) -> str:
    label = {CROSS_SITE: "exploitable from any site", BROWSER_DEFAULT: "depends on the browser default",
             SAME_SITE_ONLY: "same-site risk only", UNKNOWN: "cross-site exposure not determined"}
    text = f"SameSite: {label[verdict['exposure']]} ({verdict['why']})"
    if verdict.get("notes"):
        text += "; " + "; ".join(verdict["notes"])
    return text + f". Severity capped at {verdict['cap']}."


# -- the browser check ---------------------------------------------------------------------

_PAGE = ("<!doctype html><meta charset=utf-8><title>prowl cswsh check</title><script>"
         "window.__prowl={frames:[],events:[]};try{const s=new WebSocket(%s);"
         "s.onmessage=m=>{if(window.__prowl.frames.length<16)window.__prowl.frames.push("
         "String(m.data).slice(0,4096))};s.onerror=()=>window.__prowl.events.push('error');"
         "s.onclose=e=>window.__prowl.events.push('close '+e.code)}catch(e){"
         "window.__prowl.events.push('throw')}</script>")


class _PageServer:
    """One loopback HTTP server that serves the fixed check page and nothing else."""

    def __init__(self, html: str):
        body = html.encode()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - http.server API
                if self.path.split("?", 1)[0] != "/cswsh-check.html":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "_PageServer":
        self.thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def attacker_hosts(socket_url: str) -> Tuple[str, str]:
    """(cross-site loopback host, same-site host) for the check pages."""
    host = (urlsplit(socket_url).hostname or "").lower()
    cross = "127.0.0.1" if host == "localhost" else "localhost"
    if site(cross) == site(host):  # e.g. a target on localhost.<x>: fall back to the IP
        cross = "127.0.0.1"
    loopback = host in ("127.0.0.1", "localhost", "::1") or host.startswith("127.")
    return cross, (host if loopback else "")


async def _browser_page(manager: Any, url: str, victim: str, page_host: str,
                        cookies: List[Dict[str, Any]], step: str) -> Dict[str, Any]:
    """Open the check page on ``page_host`` in a fresh context; record the socket."""
    from app.services.agent.cswsh_proof import TEST_TYPE, http_url
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.scoped_assessment.browser_runtime import launch_options, shared_browser

    socket_url = url if urlsplit(url).scheme in ("ws", "wss") else url.replace("http", "ws", 1)
    html = _PAGE % json.dumps(socket_url).replace("<", "\\u003c")
    target_origin = common.http_origin(socket_url)
    events: Dict[str, Any] = {"request": {}, "response": {}, "frames": []}
    started = time.monotonic()
    error = ""
    with _PageServer(html) as pages:
        page_url = f"http://{page_host}:{pages.port}/cswsh-check.html"
        page_origin = common.http_origin(page_url)
        async with shared_browser(launch_options()) as browser:
            context = await browser.new_context(ignore_https_errors=False, service_workers="block")
            if cookies:
                await context.add_cookies(cookies)

            async def scope(route):
                try:
                    allowed = common.http_origin(route.request.url) in (page_origin, target_origin)
                except Exception:
                    allowed = False
                await (route.continue_() if allowed else route.abort())

            await context.route("**/*", scope)
            page = await context.new_page()
            cdp = await context.new_cdp_session(page)
            ws_ids: set = set()

            def on_created(params):
                if common.text(params.get("url")).split("?", 1)[0] == socket_url.split("?", 1)[0]:
                    ws_ids.add(params.get("requestId"))

            def on_request(params):
                if params.get("requestId") in ws_ids:
                    events["request"] = dict((params.get("request") or {}).get("headers") or {})

            def on_response(params):
                if params.get("requestId") in ws_ids:
                    response = params.get("response") or {}
                    events["response"] = {"status": response.get("status"),
                                           "headers": dict(response.get("headers") or {})}
                    if response.get("requestHeaders"):
                        events["request"] = dict(response.get("requestHeaders") or {})

            def on_frame(params):
                if params.get("requestId") in ws_ids and len(events["frames"]) < MAX_BROWSER_FRAMES:
                    data = (params.get("response") or {}).get("payloadData")
                    events["frames"].append({"direction": "received", "opcode": 1,
                                             "size": len(common.text(data)),
                                             "payload": common.text(data)[:4096]})

            cdp.on("Network.webSocketCreated", on_created)
            cdp.on("Network.webSocketWillSendHandshakeRequest", on_request)
            cdp.on("Network.webSocketHandshakeResponseReceived", on_response)
            cdp.on("Network.webSocketFrameReceived", on_frame)
            await cdp.send("Network.enable")
            try:
                await page.goto(page_url, wait_until="load", timeout=10000)
                await page.wait_for_timeout(BROWSER_WAIT_MS)
                state = await page.evaluate("window.__prowl")
            except Exception as exc:
                state = {}
                error = f"{type(exc).__name__}: {str(exc)[:160]}"
    request_headers = {k: v for k, v in events["request"].items() if not k.startswith(":")}
    request_headers.setdefault("Origin", page_origin)
    status = int(events["response"].get("status") or 0)
    exchange = {
        "request": {"method": "GET", "url": http_url(url), "identity": victim, "identity_verified": False, "principal_id": None,
                    "headers": request_headers, "body": "", "body_len": 0},
        "response": {"status": status, "headers": events["response"].get("headers") or {},
                     "body": "", "body_preview": f"{len(events['frames'])} frames",
                     "length": 0, "elapsed_s": round(time.monotonic() - started, 3)},
        "source": "browser_websocket",
        "websocket": {"url": url, "frames": events["frames"], "error": error,
                      "tool": "test_websocket_origin", "origin": "cswsh_browser_check",
                      "page_origin": page_origin, "page_events": (state or {}).get("events") or [],
                      # Chromium keeps the Cookie header out of DevTools' WebSocket
                      # events; whether it was sent shows in what the server answered
                      # (the victim's frames, which the anonymous handshake does not get).
                      "session_header_visible": any(k.lower() == "cookie" for k in events["request"])},
    }
    evidence_id = evidence_store(manager).record(
        "http_exchange", exchange, target=http_url(url), identity=victim, test_type=TEST_TYPE,
        success=status == 101)
    return {"evidence_id": evidence_id, "status": status, "frames": len(events["frames"]),
            "page_origin": page_origin, "step": step, "error": error}


def playwright_cookies(attrs: List[Dict[str, Any]], url: str) -> List[Dict[str, Any]]:
    """The victim's cookies for a browser context, with the attributes on record."""
    host = urlsplit(url).hostname or ""
    out = []
    for row in attrs:
        cookie = row.get("cookie") or {}
        item = {"name": common.text(cookie.get("name")), "value": common.text(cookie.get("value")),
                "domain": host, "path": common.text(cookie.get("path") or "/"),
                "httpOnly": bool(row.get("httponly")), "secure": bool(row.get("secure"))}
        samesite = row.get("samesite")
        if samesite in ("strict", "lax") or (samesite == "none" and item["secure"]):
            item["sameSite"] = samesite.title()
        # samesite '' (absent) or None (unknown): the browser's own default.
        if row.get("partitioned"):
            item["partitionKey"] = f"{'https' if row.get('secure') else 'http'}://{site(host)}"
        out.append(item)
    return out


async def run_browser_check(manager: Any, url: str, victim: str) -> Dict[str, str]:
    """Open the socket from a cross-site (and, on loopback, a same-site) page in Chromium.

    Returns {step: evidence_id}. Raises when Playwright or Chromium is missing;
    the caller records that instead of a step.
    """
    from app.services.agent.assessment_sessions import identity_registry
    from app.services.agent.cswsh_proof import http_url
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.pilot_policy import current_pilot

    if current_pilot() is not None:
        raise ValueError("The browser check is not part of the pilot first pass")
    target = http_url(url)
    session = identity_registry(manager).resolve(victim, target)
    store = evidence_store(manager)
    attrs = await asyncio.to_thread(registry_attrs, store, session.get("cookies") or [],
                                    store.namespace)
    cookies = playwright_cookies(attrs, target)
    cross, same = attacker_hosts(url)
    out: Dict[str, str] = {}
    first = await _browser_page(manager, url, victim, cross, cookies, "browser")
    out["browser"] = first["evidence_id"]
    if same:
        second = await _browser_page(manager, url, victim, same, cookies, "browser_same_site")
        out["browser_same_site"] = second["evidence_id"]
    return out
