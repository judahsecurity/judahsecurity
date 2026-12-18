"""Per-session shared browser with live view and operator take-over (T42, P50).

Off by default (``AGENT_SHARED_BROWSER``). When on, every ``execute_browser``
call an agent session makes runs in one persistent Playwright context for that
session instead of a fresh browser per call. The profile directory is private
to the session (``<AGENT_SHARED_BROWSER_DATA_DIR>/<session>-<random>``, mode
0700) and is deleted when the session's browser closes: conversation delete,
idle reaping, or process shutdown.

Operators can watch the page live (a CDP ``Page.startScreencast`` relayed over
an authenticated WebSocket) and take it over:

* **Operator lock.** One holder per session. While it is held, agent calls
  that act on the browser are refused with a clear message; calls made only of
  read-only actions (``get_source``, ``get_cookies``, ``screenshot``,
  ``wait``) still run, without touching routing or cookies. A take-over that
  lands in the middle of an agent call stops that call before its next action.
  Hand-back releases the lock. An idle lock (no operator input) expires after
  ``AGENT_SHARED_BROWSER_LOCK_TIMEOUT_SECONDS`` (default 15 min).
* **Input relay.** Mouse, wheel, key and text events from the lock holder are
  replayed through the CDP ``Input`` domain, rate-limited per session.
  Operator navigation is limited to the origins this session's agent calls
  were already scoped to. While the operator holds the lock, a route on the
  context aborts every request outside those origins (and every DELETE), so a
  click cannot leave scope either.
* **Human-verification hand-off.** After each agent call the final page is
  checked for a CAPTCHA, an OTP/2FA step or a bot interstitial. When one is
  found, that call reports it and further acting calls are refused, telling
  the agent to call ``ask_operator`` (specialists) or ``ask_user`` (commander).
  A question asked while a challenge is pending carries ``browser_hold``, so
  the UI offers *Take over* on it, and the wait is extended while the operator
  holds the lock. Hand-back clears the challenge and answers those questions.
  No anti-bot stealth flags or user-agent rewriting are applied.

The server owns the browser: Playwright drives Chromium over its own pipe, no
remote-debugging port is opened, and nothing about the CDP session reaches
the agent's tools or shell. State is in memory in the process that owns the
browser. With a shared coordination backend (G1) that process claims
``browser``/<session id>; the REST routes and the live stream of another
process proxy to it (``remote_*`` below): control calls as requests, the
screencast as a relay of the same capped frames to that process only.

Every take-over, hand-back, lock expiry and challenge goes to the platform
audit log (except challenge detection, which has no human actor) and to the
session's run ledger, which is the run timeline in the UI.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import secrets
import shutil
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

READ_ONLY_ACTIONS = frozenset({"get_source", "get_cookies", "screenshot", "wait"})
VIEWPORT = {"width": 1280, "height": 720}
SCREENCAST_QUALITY = 60
MAX_FRAME_BYTES = 600_000
MAX_TEXT_INPUT = 1000
INPUT_RATE_PER_SECOND = 40.0
INPUT_BURST = 80.0
NAVIGATE_MIN_INTERVAL = 1.5
NAVIGATE_TIMEOUT_MS = 20000

_MODIFIER_BITS = {"alt": 1, "ctrl": 2, "meta": 4, "shift": 8}
_KEY_CODES = {
    "Backspace": 8, "Tab": 9, "Enter": 13, "Shift": 16, "Control": 17, "Alt": 18,
    "Escape": 27, " ": 32, "PageUp": 33, "PageDown": 34, "End": 35, "Home": 36,
    "ArrowLeft": 37, "ArrowUp": 38, "ArrowRight": 39, "ArrowDown": 40, "Delete": 46,
    "Meta": 91,
}
_MOUSE_TYPES = {"down": "mousePressed", "up": "mouseReleased", "move": "mouseMoved",
                "wheel": "mouseWheel"}
_BUTTONS = {"left", "middle", "right", "none"}


class SharedBrowserError(Exception):
    """A refused operator action. ``status`` is the HTTP status to answer with."""

    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------- settings


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_SHARED_BROWSER", False))


def _setting(name: str, default: Any) -> Any:
    from app.core.config import settings

    value = getattr(settings, name, default)
    return default if value is None else value


def lock_timeout_seconds() -> float:
    return float(max(30, int(_setting("AGENT_SHARED_BROWSER_LOCK_TIMEOUT_SECONDS", 900))))


def agent_lease_seconds() -> float:
    return max(0.0, float(_setting("AGENT_SHARED_BROWSER_AGENT_LEASE_SECONDS", 90)))


def max_fps() -> float:
    return float(min(10, max(1, int(_setting("AGENT_SHARED_BROWSER_MAX_FPS", 4)))))


def max_viewers() -> int:
    return min(20, max(1, int(_setting("AGENT_SHARED_BROWSER_MAX_VIEWERS", 5))))


def max_sessions() -> int:
    return min(50, max(1, int(_setting("AGENT_SHARED_BROWSER_MAX_SESSIONS", 6))))


def idle_close_seconds() -> float:
    return float(max(300, int(_setting("AGENT_SHARED_BROWSER_IDLE_CLOSE_SECONDS", 3600))))


def data_dir() -> str:
    return str(_setting("AGENT_SHARED_BROWSER_DATA_DIR", "/app/data/browser-profiles"))


# ---------------------------------------------------------------- launcher

Launcher = Callable[[str], Awaitable[Tuple[Any, Callable[[], Awaitable[None]]]]]


async def _playwright_launcher(profile_dir: str):
    """Start Chromium with a persistent profile. Playwright talks to it over a
    pipe, so no CDP port is ever bound."""
    from playwright.async_api import async_playwright

    pw = await async_playwright().start()
    args = ["--disable-dev-shm-usage", "--disable-gpu"]
    if os.environ.get("AEGIS_BROWSER_DISABLE_SANDBOX", "").lower() in ("1", "true", "yes"):
        args.extend(["--no-sandbox", "--disable-setuid-sandbox"])
    try:
        context = await pw.chromium.launch_persistent_context(
            profile_dir, headless=True, args=args, viewport=dict(VIEWPORT),
            ignore_https_errors=os.environ.get("AEGIS_ALLOW_INSECURE_TLS", "").lower()
            in ("1", "true", "yes"),
            service_workers="block", accept_downloads=False,
        )
    except BaseException:
        await pw.stop()
        raise

    async def stop() -> None:
        try:
            await context.close()
        finally:
            await pw.stop()

    return context, stop


_launcher: Launcher = _playwright_launcher


def set_launcher(launcher: Optional[Launcher]) -> None:
    """Tests swap in a fake browser. ``None`` restores Playwright."""
    global _launcher
    _launcher = launcher or _playwright_launcher


# ---------------------------------------------------------------- challenge detection

_INTERSTITIAL = [
    ("Cloudflare challenge", re.compile(
        r"/cdn-cgi/challenge-platform|cf-chl-|<title>\s*just a moment\.\.\.\s*</title>"
        r"|attention required! \| cloudflare", re.I)),
    ("PerimeterX", re.compile(r"px-captcha|_pxCaptcha|perimeterx", re.I)),
    ("DataDome", re.compile(r"captcha-delivery\.com|geo\.captcha-delivery", re.I)),
    ("Imperva", re.compile(r"_Incapsula_Resource|incap_ses_.*?captcha", re.I)),
    ("AWS WAF", re.compile(r"awswaf\.com/.*captcha|aws-waf-token.*challenge", re.I)),
]
_VERIFY_PATH = re.compile(
    r"/(2fa|mfa|otp|totp|two[-_]?factor|verify[-_]?(code|otp|login)|login[-_]?challenge"
    r"|captcha|sms[-_]?code)(/|$)", re.I)
_VERIFY_TEXT = re.compile(
    r"enter the (\d+[- ]digit )?(code|verification code|security code)"
    r"|we (sent|texted|emailed) (you )?a (code|verification code)"
    r"|(verify|confirm) (it'?s|that it is) (really )?you|are you a robot|i'?m not a robot"
    r"|complete the security check", re.I)
_INPUT = re.compile(r"<input\b", re.I)


def detect_challenge(html: str, url: str = "") -> Optional[Dict[str, Any]]:
    """Return ``{kind, provider, url, reason}`` when the page asks for a human.

    ``kind`` is ``captcha``, ``otp`` (OTP, 2FA, emailed/texted code) or
    ``bot_challenge`` (an anti-bot interstitial). A plain username/password
    form is not a challenge: the agent logs in itself with saved identities,
    and the operator can still take over at any time.
    """
    text = str(html or "")[:2_000_000]
    safe_url = _safe_url(url)
    for provider, rx in _INTERSTITIAL:
        if rx.search(text):
            return {"kind": "bot_challenge", "provider": provider, "url": safe_url,
                    "reason": f"{provider} interstitial"}
    try:
        from app.services.login_page_analysis import analyze_page_html

        analysis = analyze_page_html(text, url)
    except Exception:
        analysis = {}
    captcha = (analysis or {}).get("captcha") or None
    if captcha:
        return {"kind": "captcha", "provider": captcha.get("provider"), "url": safe_url,
                "reason": f"{captcha.get('provider')} widget on the page"}
    if (analysis or {}).get("page_type") == "mfa":
        return {"kind": "otp", "provider": None, "url": safe_url,
                "reason": "one-time code form"}
    has_input = bool(_INPUT.search(text))
    path = urlsplit(url).path if url else ""
    if has_input and _VERIFY_PATH.search(path or ""):
        return {"kind": "otp", "provider": None, "url": safe_url,
                "reason": "verification step in the URL"}
    if has_input and _VERIFY_TEXT.search(text):
        return {"kind": "otp", "provider": None, "url": safe_url,
                "reason": "page asks for a verification code or human check"}
    return None


def _safe_url(url: str) -> str:
    """Scheme, host and path only: query values can carry tokens."""
    try:
        parts = urlsplit(str(url or ""))
    except ValueError:
        return ""
    if not parts.scheme or not parts.hostname:
        return ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{parts.hostname}{port}{parts.path or '/'}"[:300]


# ---------------------------------------------------------------- session state


@dataclass
class OperatorLock:
    user_id: Optional[int]
    actor: str
    acquired_at: float
    last_activity: float


@dataclass
class AgentLease:
    """Which agent of the run is driving the shared browser (d4, T42).

    One specialist's multi-step browser work (log in, open a form, submit)
    must not be interleaved with another specialist navigating the same
    page. The agent whose navigating call ran last keeps the browser until
    it has been idle for ``agent_lease_seconds`` or it finished."""

    key: str
    label: str
    acquired_at: float
    last_used: float
    handle: Any = None


@dataclass
class _Viewer:
    id: str
    user_id: Optional[int]
    queue: asyncio.Queue


class _TokenBucket:
    def __init__(self, rate: float, burst: float):
        self.rate, self.burst = rate, burst
        self.tokens, self.updated = burst, time.monotonic()

    def take(self, cost: float = 1.0) -> bool:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.updated) * self.rate)
        self.updated = now
        if self.tokens < cost:
            return False
        self.tokens -= cost
        return True


@dataclass
class SharedBrowserSession:
    session_id: str
    organization_id: Optional[int]
    profile_dir: str
    context: Any = None
    page: Any = None
    stop: Optional[Callable[[], Awaitable[None]]] = None
    loop: Optional[asyncio.AbstractEventLoop] = None
    created_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)
    agent_lock: Optional[asyncio.Lock] = None
    agent_busy: bool = False
    operator: Optional[OperatorLock] = None
    agent_lease: Optional[AgentLease] = None
    challenge: Optional[Dict[str, Any]] = None
    known_origins: Set[Tuple[str, str, int]] = field(default_factory=set)
    current_origin: Optional[Tuple[str, str, int]] = None
    identity: Optional[str] = None
    viewers: Dict[str, _Viewer] = field(default_factory=dict)
    cdp: Any = None
    cdp_page: Any = None
    screencasting: bool = False
    last_frame_at: float = 0.0
    last_frame: Optional[Dict[str, Any]] = None
    frame_meta: Dict[str, Any] = field(default_factory=dict)
    input_bucket: _TokenBucket = field(default_factory=lambda: _TokenBucket(INPUT_RATE_PER_SECOND, INPUT_BURST))
    last_navigate: float = 0.0
    takeovers: int = 0
    closed: bool = False
    history: List[Dict[str, Any]] = field(default_factory=list)

    def view(self) -> Dict[str, Any]:
        lock = self.operator
        now = time.time()
        return {
            "session_id": self.session_id,
            "enabled": True,
            "active": not self.closed and self.context is not None,
            "url": _safe_url(_page_url(self.page)),
            "viewers": len(self.viewers),
            "agent_busy": self.agent_busy,
            "lock": None if lock is None else {
                "held": True,
                "holder": lock.actor,
                "holder_user_id": lock.user_id,
                "acquired_at": lock.acquired_at,
                "idle_seconds": round(max(0.0, now - lock.last_activity), 1),
                "expires_in_seconds": round(max(0.0, lock.last_activity + lock_timeout_seconds() - now), 1),
            },
            "agent_lease": _lease_view(self.agent_lease, now),
            "challenge": dict(self.challenge) if self.challenge else None,
            "allowed_origins": sorted(_origin_text(o) for o in self.known_origins),
            "lock_timeout_seconds": lock_timeout_seconds(),
            "max_fps": max_fps(),
            "viewport": dict(VIEWPORT),
            "history": list(self.history[-20:]),
        }


def _page_url(page: Any) -> str:
    try:
        return str(getattr(page, "url", "") or "")
    except Exception:
        return ""


def _origin_text(o: Tuple[str, str, int]) -> str:
    scheme, host, port = o
    default = 443 if scheme == "https" else 80
    host_text = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host_text}" + ("" if port == default else f":{port}")


def _origin(url: str) -> Tuple[str, str, int]:
    from app.services.agent.evidence_store import origin

    return origin(url)


_sessions: Dict[str, SharedBrowserSession] = {}
_creating: Dict[str, asyncio.Future] = {}


def get(session_id: str) -> Optional[SharedBrowserSession]:
    s = _sessions.get(str(session_id or ""))
    if s is not None and not s.closed:
        _expire_lock(s)
        return s
    return None


def state(session_id: str) -> Dict[str, Any]:
    s = get(session_id)
    if s is None:
        return {"session_id": session_id, "enabled": enabled(), "active": False, "lock": None,
                "challenge": None, "viewers": 0, "allowed_origins": [], "url": "",
                "agent_busy": False, "lock_timeout_seconds": lock_timeout_seconds(),
                "max_fps": max_fps(), "viewport": dict(VIEWPORT), "history": []}
    return s.view()


def operator_active(session_id: str) -> bool:
    s = get(session_id)
    return bool(s is not None and s.operator is not None)


def question_hold(session_id: str) -> Optional[Dict[str, Any]]:
    """What an ``ask_operator`` question should carry while the browser needs a
    human: the pending challenge, or the current operator hold."""
    s = get(session_id)
    if s is None or (s.challenge is None and s.operator is None):
        return None
    return {"challenge": dict(s.challenge) if s.challenge else None,
            "operator_holding": s.operator is not None,
            "url": _safe_url(_page_url(s.page))}


# Commander ``ask_user`` questions asked while the browser needed a human
# (G3). On hand-back with a note, the note answers the paused commander.
# Per process, like the rest of this module's state.
_commander_questions: Dict[str, Dict[str, Any]] = {}


def note_commander_question(session_id: str, question_id: str, question: str) -> Optional[Dict[str, Any]]:
    """Remember a commander question asked during a browser hold. Returns the
    hold (to attach to the question) or None when the browser needs no human."""
    if not enabled() or not session_id:
        return None
    hold = question_hold(session_id)
    if hold is None:
        return None
    _commander_questions[str(session_id)] = {"question_id": str(question_id or ""),
                                             "question": str(question or "")[:500],
                                             "asked_at": time.time()}
    return hold


def commander_question(session_id: str) -> Optional[Dict[str, Any]]:
    return _commander_questions.get(str(session_id or ""))


def clear_commander_question(session_id: str) -> None:
    _commander_questions.pop(str(session_id or ""), None)


async def _answer_commander(session_id: str, organization_id: Optional[int], message: str,
                            by: str) -> bool:
    """Deliver the hand-back message as the answer to a paused commander question."""
    pending = _commander_questions.pop(str(session_id), None)
    if pending is None:
        return False
    from app.api.routes.agent import resume_answer_in_background

    return await resume_answer_in_background(session_id, organization_id, message, by=by)


# ---------------------------------------------------------------- timeline / audit


def _active_run_id(session_id: str) -> Optional[str]:
    try:
        from app.db.database import SessionLocal
        from app.models.agent_run_ledger import AgentRunLedger

        with SessionLocal() as db:
            row = db.query(AgentRunLedger.id).filter(
                AgentRunLedger.session_id == session_id,
                AgentRunLedger.ended_at.is_(None),
            ).order_by(AgentRunLedger.started_at.desc()).first()
            return row[0] if row else None
    except Exception:
        logger.debug("shared browser: no run ledger for %s", session_id, exc_info=True)
        return None


def _record_timeline_sync(session_id: str, event: str, detail: str, target: str = "") -> None:
    run_id = _active_run_id(session_id)
    if not run_id:
        return
    try:
        from app.services.agent.action_ledger import append_action

        append_action(run_id, uuid.uuid4().hex, event, "shared_browser",
                      target=target, phase="operator", detail=detail)
    except Exception:
        logger.debug("shared browser timeline write failed", exc_info=True)


async def _record(s: SharedBrowserSession, event: str, detail: str, *, user: Any = None,
                  audit_action: Optional[str] = None, audit_detail: Optional[Dict[str, Any]] = None,
                  actor: Optional[str] = None) -> None:
    s.history.append({"event": event, "detail": detail[:300], "at": time.time()})
    del s.history[:-50]
    target = _safe_url(_page_url(s.page))
    await asyncio.to_thread(_record_timeline_sync, s.session_id, event, detail, target)
    if audit_action:
        try:
            from app.services.platform_audit import record as audit

            await asyncio.to_thread(
                lambda: audit(audit_action, user=user, organization_id=s.organization_id,
                              target=s.session_id, detail=audit_detail or {}, actor=actor))
        except Exception:
            logger.debug("shared browser audit failed", exc_info=True)
    await _emit_run_event(s, {"type": "shared_browser", "event": event, "detail": detail[:300],
                              "state": s.view()})
    await _broadcast(s, {"type": "state", "state": s.view()})


async def _emit_run_event(s: SharedBrowserSession, payload: Dict[str, Any]) -> None:
    try:
        from app.services.agent import specialist_control

        sink = specialist_control._status_sinks.get(s.session_id)
        if sink is not None:
            await sink(payload)
    except Exception:
        logger.debug("shared browser run event failed", exc_info=True)


def _expire_lock(s: SharedBrowserSession) -> bool:
    lock = s.operator
    if lock is None or time.time() - lock.last_activity < lock_timeout_seconds():
        return False
    s.operator = None
    s.history.append({"event": "operator_lock_expired", "detail": f"{lock.actor} idle",
                      "at": time.time()})
    detail = f"Operator lock held by {lock.actor} expired after {int(lock_timeout_seconds())}s idle"
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    async def _after() -> None:
        await asyncio.to_thread(_record_timeline_sync, s.session_id, "operator_lock_expired", detail)
        try:
            from app.services.platform_audit import record as audit

            await asyncio.to_thread(lambda: audit(
                "agent.browser_lock_expired", organization_id=s.organization_id,
                target=s.session_id, detail={"holder": lock.actor}, actor="system"))
        except Exception:
            pass
        await _broadcast(s, {"type": "state", "state": s.view()})

    if loop is not None:
        loop.create_task(_after())
    else:
        _record_timeline_sync(s.session_id, "operator_lock_expired", detail)
    return True


# ---------------------------------------------------------------- lifecycle


def _profile_path(session_id: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", session_id)[:48] or "session"
    return os.path.join(data_dir(), f"{safe}-{secrets.token_hex(6)}")


async def get_or_create(session_id: str, organization_id: Optional[int]) -> Optional[SharedBrowserSession]:
    """The session's shared browser, launched on first use. ``None`` when the
    per-process cap is reached (the call then uses a private browser)."""
    session_id = str(session_id or "")
    if not session_id:
        return None
    existing = get(session_id)
    if existing is not None:
        if existing.organization_id != organization_id:
            raise SharedBrowserError("session belongs to another organization", 404)
        return existing
    pending = _creating.get(session_id)
    if pending is not None:
        return await asyncio.shield(pending)
    await reap_idle()
    if len([s for s in _sessions.values() if not s.closed]) >= max_sessions():
        logger.warning("shared browser cap reached; session %s uses a private browser", session_id)
        return None
    loop = asyncio.get_running_loop()
    future: asyncio.Future = loop.create_future()
    _creating[session_id] = future
    try:
        profile = _profile_path(session_id)
        await asyncio.to_thread(os.makedirs, profile, 0o700, True)
        try:
            context, stop = await _launcher(profile)
        except BaseException:
            await asyncio.to_thread(shutil.rmtree, profile, True)
            raise
        pages = list(getattr(context, "pages", []) or [])
        page = pages[0] if pages else await context.new_page()
        s = SharedBrowserSession(session_id=session_id, organization_id=organization_id,
                                 profile_dir=profile, context=context, page=page, stop=stop,
                                 loop=loop, agent_lock=asyncio.Lock())
        _sessions[session_id] = s
        _claim(session_id, organization_id)
        future.set_result(s)
        return s
    except BaseException as exc:
        if not future.done():
            future.set_exception(exc)
            future.exception()  # retrieved: no "never retrieved" warning
        raise
    finally:
        _creating.pop(session_id, None)


async def close(session_id: str, *, reason: str = "closed") -> bool:
    s = _sessions.pop(str(session_id or ""), None)
    if s is None:
        return False
    s.closed = True
    _release(s.session_id)
    for viewer in list(s.viewers.values()):
        _offer(viewer.queue, {"type": "closed", "reason": reason})
    s.viewers.clear()
    try:
        if s.stop is not None:
            await s.stop()
        elif s.context is not None:
            await s.context.close()
    except Exception:
        logger.debug("shared browser close failed", exc_info=True)
    if s.context is not None:
        from app.services.agent.stubbed_harvest import forget_socket_route

        forget_socket_route(s.context)
    await asyncio.to_thread(shutil.rmtree, s.profile_dir, True)
    return True


def schedule_close(session_id: str, *, reason: str = "session deleted") -> None:
    """Close from sync code (conversation delete). Runs on the browser's loop."""
    s = _sessions.get(str(session_id or ""))
    if s is None:
        return
    coro = close(session_id, reason=reason)
    loop = s.loop
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if loop is not None and loop.is_running() and running is not loop:
        asyncio.run_coroutine_threadsafe(coro, loop)
    elif running is not None:
        running.create_task(coro)
    else:
        asyncio.run(coro)


async def reap_idle() -> List[str]:
    now = time.time()
    stale = [sid for sid, s in list(_sessions.items())
             if not s.closed and s.operator is None and not s.viewers and not s.agent_busy
             and now - s.last_used > idle_close_seconds()]
    for sid in stale:
        await close(sid, reason="idle")
    return stale


async def close_all() -> None:
    for sid in list(_sessions):
        await close(sid, reason="shutdown")


async def _on_owner_loop(s: SharedBrowserSession, coro):
    """Run ``coro`` on the loop that owns the browser objects."""
    loop = s.loop
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if loop is None or loop is running or not loop.is_running():
        return await coro
    return await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(coro, loop))


async def _ensure_page(s: SharedBrowserSession) -> Any:
    page = s.page
    closed = True
    try:
        closed = page is None or bool(page.is_closed())
    except Exception:
        closed = page is None
    if closed:
        pages = [p for p in list(getattr(s.context, "pages", []) or []) if not _is_closed(p)]
        s.page = pages[0] if pages else await s.context.new_page()
    return s.page


def _is_closed(page: Any) -> bool:
    try:
        return bool(page.is_closed())
    except Exception:
        return True


# ---------------------------------------------------------------- agent side


def _refusal(error: str, output: str, **extra: Any) -> Dict[str, Any]:
    return {"success": False, "output": output, "error": error, "exit_code": 1,
            "shared_browser": True, **extra}


def _lease_view(lease: Optional["AgentLease"], now: float) -> Optional[Dict[str, Any]]:
    if lease is None or not _lease_live(lease, now):
        return None
    return {"holder": lease.label, "acquired_at": lease.acquired_at,
            "idle_seconds": round(max(0.0, now - lease.last_used), 1),
            "expires_in_seconds": round(max(0.0, lease.last_used + agent_lease_seconds() - now), 1)}


def _calling_agent() -> Tuple[str, str, Any]:
    """(key, label, handle) of the agent making this call: a specialist
    instance (its handle id) or the commander."""
    try:
        from app.services.agent.specialist_control import current_handle

        handle = current_handle.get()
    except Exception:
        handle = None
    if handle is not None:
        return f"specialist:{handle.id}", f"{handle.specialist} ({handle.id})", handle
    return "commander", "commander", None


def _lease_live(lease: "AgentLease", now: float) -> bool:
    if now - lease.last_used >= agent_lease_seconds():
        return False
    handle = lease.handle
    if handle is not None:
        status = str(getattr(handle, "status", "") or "")
        if getattr(handle, "killed", False) or status not in ("running", "waiting_operator"):
            return False  # that specialist finished or was stopped
    return True


def agent_lease_refusal(lease: "AgentLease", now: Optional[float] = None) -> Dict[str, Any]:
    now = time.time() if now is None else now
    wait = max(0.0, lease.last_used + agent_lease_seconds() - now)
    return _refusal(
        "shared_browser_agent_lease",
        f"The shared browser is in use by another agent of this run ({lease.label}); it is in the "
        f"middle of its own browser steps. Navigating, clicking, typing and script actions are "
        f"refused until it has been idle for {int(agent_lease_seconds())}s (about {int(wait) + 1}s "
        "from now) or it finishes. Read-only actions (get_source, get_cookies, screenshot, wait) "
        "still work. Do other work first, or use a request-level tool (http_request) for this "
        "check; do not retry the browser in a loop.",
        retryable_after_seconds=round(wait, 1), lease_holder=lease.label,
    )


def _check_agent_lease(s: "SharedBrowserSession") -> Optional[Dict[str, Any]]:
    """None when the caller may drive the browser now (taking or renewing the
    lease), else the refusal. Call with the agent lock held."""
    seconds = agent_lease_seconds()
    if seconds <= 0:
        return None
    key, label, handle = _calling_agent()
    now = time.time()
    lease = s.agent_lease
    if lease is not None and lease.key != key and _lease_live(lease, now):
        return agent_lease_refusal(lease, now)
    if lease is None or lease.key != key:
        s.agent_lease = AgentLease(key=key, label=label, acquired_at=now, last_used=now,
                                   handle=handle)
        s.history.append({"event": "agent_lease", "detail": f"{label} drives the browser",
                          "at": now})
        del s.history[:-200]
    else:
        lease.last_used = now
    return None


def hold_refusal(s: SharedBrowserSession) -> Dict[str, Any]:
    lock = s.operator
    return _refusal(
        "shared_browser_operator_hold",
        f"An operator ({lock.actor if lock else 'operator'}) has taken over this session's "
        "shared browser. Browser actions that navigate, click, type, run scripts or set "
        "cookies are refused until they hand it back. Read-only actions (get_source, "
        "get_cookies, screenshot, wait) still work on the current page. Do other work, or "
        "if you are waiting on the operator, call ask_operator (specialist) or ask_user.",
        retryable_after_handback=True,
    )


def challenge_refusal(challenge: Dict[str, Any], *, fresh: bool = False) -> Dict[str, Any]:
    kind = challenge.get("kind") or "verification"
    what = {"captcha": "a CAPTCHA", "otp": "a one-time code / 2FA step",
            "bot_challenge": "an anti-bot challenge"}.get(kind, "a human-verification step")
    lead = ("The page now shows " if fresh else "The shared browser is stopped on ")
    return _refusal(
        "human_verification_required",
        f"{lead}{what} ({challenge.get('reason') or kind}) at {challenge.get('url') or 'the current page'}. "
        "Do not try to solve or bypass it. Call ask_operator (as a specialist) or ask_user "
        "(as the commander) asking the operator to take over the shared browser and complete "
        "it; continue browser work after they hand it back. Read-only browser actions "
        "(get_source, get_cookies, screenshot, wait) still work meanwhile.",
        human_verification=dict(challenge),
    )


def _read_only(actions: List[Any]) -> bool:
    return bool(actions) and all(
        isinstance(a, dict) and str(a.get("action") or "").lower() in READ_ONLY_ACTIONS
        and not a.get("url") for a in actions)


def _pin_origin(spec: Dict[str, Any], actions: List[Any]) -> Optional[str]:
    """Shared mode always pins a call to one origin. Use the call's scoped
    ``allowed_origin``, else the first URL among its actions."""
    allowed = spec.get("allowed_origin") if isinstance(spec, dict) else None
    if allowed:
        return str(allowed)
    for action in actions:
        if isinstance(action, dict) and action.get("url"):
            return str(action["url"])
    return None


async def session_for_agent_call() -> Optional[SharedBrowserSession]:
    """The shared browser for the calling agent session, or ``None`` when
    shared mode does not apply (flag off, no session, bounded pilot)."""
    if not enabled():
        return None
    from app.services.agent.pilot_policy import current_pilot
    from app.services.agent.tools import current_organization_id, current_session_id

    if current_pilot() is not None:
        return None
    session_id = current_session_id.get()
    if not session_id:
        return None
    return await get_or_create(session_id, current_organization_id.get())


class _ListenerTracker:
    """Forward to a Playwright object and remember ``on`` registrations so a
    call's listeners can be removed from the long-lived context afterwards."""

    def __init__(self, target: Any, registry: List[Tuple[Any, str, Any]]):
        self._target = target
        self._registry = registry

    def on(self, event: str, handler: Any) -> Any:
        self._registry.append((self._target, event, handler))
        return self._target.on(event, handler)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._target, name)


def _remove_listeners(registry: List[Tuple[Any, str, Any]]) -> None:
    for target, event, handler in registry:
        remover = getattr(target, "remove_listener", None)
        if callable(remover):
            try:
                remover(event, handler)
            except Exception:
                pass
    registry.clear()


async def _clear_routes(context: Any) -> None:
    from app.services.agent.stubbed_harvest import clear_socket_route

    # WebSocket routes cannot be removed; the call's socket handler is
    # dropped instead (s5), so no earlier harvest keeps mocking sockets.
    clear_socket_route(context)
    unroute_all = getattr(context, "unroute_all", None)
    try:
        if callable(unroute_all):
            await unroute_all(behavior="ignoreErrors")
        else:
            await context.unroute("**/*")
    except TypeError:
        await unroute_all()
    except Exception:
        logger.debug("shared browser unroute failed", exc_info=True)


ChainRunner = Callable[..., Awaitable[Dict[str, Any]]]


async def run_agent_call(s: SharedBrowserSession, spec: Dict[str, Any], actions: List[Any],
                         chain: ChainRunner) -> Dict[str, Any]:
    """Run one ``execute_browser`` call in the shared context.

    ``chain(context, page, spec, actions, *, configure_scope, listen, interrupted)``
    runs the action chain (browser_automation_service) and returns its result.
    """
    _expire_lock(s)
    read_only = _read_only(actions)
    if s.operator is not None and not read_only:
        return hold_refusal(s)
    if s.challenge is not None and not read_only:
        return challenge_refusal(s.challenge)
    lease = s.agent_lease
    if (not read_only and lease is not None and agent_lease_seconds() > 0
            and lease.key != _calling_agent()[0] and _lease_live(lease, time.time())):
        return agent_lease_refusal(lease)  # without queueing behind its running call
    assert s.agent_lock is not None
    async with s.agent_lock:
        _expire_lock(s)
        if s.operator is not None and not read_only:
            return hold_refusal(s)
        if not read_only:
            refusal = _check_agent_lease(s)
            if refusal is not None:
                return refusal
        s.agent_busy = True
        s.last_used = time.time()
        registry: List[Tuple[Any, str, Any]] = []
        try:
            page = await _ensure_page(s)
            context = s.context
            configure_scope = not read_only
            if configure_scope:
                pinned = _pin_origin(spec, actions)
                if not pinned:
                    return _refusal("shared_browser_missing_origin",
                                    "Shared-browser calls need a target URL (allowed_origin or an "
                                    "action url) to pin the call to one origin.")
                try:
                    pinned_origin = _origin(pinned)
                except ValueError as exc:
                    return _refusal("assessment_scope_denied", str(exc))
                spec = dict(spec)
                spec["allowed_origin"] = pinned
                await _clear_routes(context)
                headers = spec.get("extra_headers") if isinstance(spec.get("extra_headers"), dict) else {}
                try:
                    await context.set_extra_http_headers({str(k): str(v) for k, v in headers.items()})
                except Exception:
                    logger.debug("shared browser extra headers failed", exc_info=True)
                storage = spec.get("storage_state")
                if isinstance(storage, dict) and storage.get("cookies") and not spec.get("cookies"):
                    spec["cookies"] = list(storage.get("cookies") or [])
                # Identities never share cookies: an explicit auth hand-off or a
                # different identity starts from an empty cookie jar.
                identity = str(spec.get("identity") or "anonymous")
                if spec.get("cookies") or (s.identity is not None and identity != s.identity):
                    try:
                        await context.clear_cookies()
                    except Exception:
                        logger.debug("shared browser clear_cookies failed", exc_info=True)
                s.identity = identity
                s.known_origins.add(pinned_origin)
                s.current_origin = pinned_origin

            def listen(target: Any) -> Any:
                return _ListenerTracker(target, registry)

            result = await chain(
                context, page, spec, actions, configure_scope=configure_scope, listen=listen,
                interrupted=lambda: s.operator is not None,
            )
        finally:
            _remove_listeners(registry)
            s.agent_busy = False
            s.last_used = time.time()
            if not read_only and s.agent_lease is not None:
                # The idle window starts when the call ends, not when it began.
                key = _calling_agent()[0]
                if s.agent_lease.key == key:
                    s.agent_lease.last_used = s.last_used
        try:
            await refresh_frame(s)
        except Exception:
            logger.debug("screencast refresh failed", exc_info=True)
        if s.operator is not None and not read_only:
            result = dict(result)
            result["operator_took_over"] = True
            result["output"] = (str(result.get("output") or "") + "\n\nAn operator took over the "
                                "shared browser during this call; the remaining actions were not run.")
        if not read_only and s.operator is None:
            challenge = await _detect_on_page(s)
            if challenge is not None:
                s.challenge = {**challenge, "detected_at": time.time()}
                await _record(s, "human_verification_required",
                              f"{challenge['kind']}: {challenge.get('reason') or ''}"[:300])
                refusal = challenge_refusal(challenge, fresh=True)
                result = dict(result)
                result["success"] = False
                result["error"] = "human_verification_required"
                result["human_verification"] = refusal["human_verification"]
                result["output"] = refusal["output"] + "\n\n" + str(result.get("output") or "")
        return result


async def _detect_on_page(s: SharedBrowserSession) -> Optional[Dict[str, Any]]:
    page = s.page
    if page is None or _is_closed(page):
        return None
    try:
        html = await page.content()
    except Exception:
        return None
    return detect_challenge(html, _page_url(page))


# ---------------------------------------------------------------- operator scope route


async def _install_operator_scope(s: SharedBrowserSession) -> None:
    """While an operator drives, allow only the session's known origins and
    never DELETE. Replaces whatever route the last agent call installed."""
    context = s.context
    origins = set(s.known_origins)

    async def operator_route(route):
        try:
            permitted = _origin(route.request.url) in origins
        except ValueError:
            permitted = False
        if permitted and str(route.request.method).upper() == "DELETE":
            permitted = False
        await route.continue_() if permitted else await route.abort()

    def operator_socket(socket):
        try:
            url = socket.url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
            permitted = _origin(url) in origins
        except ValueError:
            permitted = False
        socket.connect_to_server() if permitted else socket.close()

    await _clear_routes(context)
    await context.route("**/*", operator_route)
    route_ws = getattr(context, "route_web_socket", None)
    if callable(route_ws):
        await route_ws("**/*", operator_socket)


# ---------------------------------------------------------------- operator actions


def _actor(user: Any) -> str:
    return (getattr(user, "email", None) or getattr(user, "username", None)
            or f"user:{getattr(user, 'id', '?')}")


def _require(session_id: str, organization_id: Optional[int]) -> SharedBrowserSession:
    s = get(session_id)
    if s is None:
        raise SharedBrowserError("this session has no shared browser yet (the agent has not "
                                 "opened one)", 404)
    if organization_id is not None and s.organization_id != organization_id:
        raise SharedBrowserError("session not found", 404)
    return s


def _require_holder(s: SharedBrowserSession, user: Any) -> OperatorLock:
    lock = s.operator
    if lock is None:
        raise SharedBrowserError("take over the browser before sending input", 409)
    if lock.user_id != getattr(user, "id", None):
        raise SharedBrowserError(f"the browser is held by {lock.actor}", 423)
    return lock


async def take_over(session_id: str, organization_id: Optional[int], user: Any) -> Dict[str, Any]:
    s = _require(session_id, organization_id)
    lock = s.operator
    now = time.time()
    if lock is not None:
        if lock.user_id != getattr(user, "id", None):
            raise SharedBrowserError(f"the browser is already held by {lock.actor}", 423)
        lock.last_activity = now
        return s.view()
    if not s.known_origins:
        raise SharedBrowserError("the agent has not scoped this browser to a target yet", 409)
    s.operator = OperatorLock(user_id=getattr(user, "id", None), actor=_actor(user),
                              acquired_at=now, last_activity=now)
    s.takeovers += 1
    await _on_owner_loop(s, _install_operator_scope(s))
    await _record(s, "operator_takeover", f"{_actor(user)} took over the shared browser",
                  user=user, audit_action="agent.browser_takeover",
                  audit_detail={"url": _safe_url(_page_url(s.page)),
                                "challenge": (s.challenge or {}).get("kind")})
    return s.view()


async def hand_back(session_id: str, organization_id: Optional[int], user: Any, *,
                    note: str = "", force: bool = False) -> Dict[str, Any]:
    s = _require(session_id, organization_id)
    lock = s.operator
    if lock is None:
        raise SharedBrowserError("the browser is not held", 409)
    if lock.user_id != getattr(user, "id", None) and not force:
        raise SharedBrowserError(f"the browser is held by {lock.actor}", 423)
    s.operator = None
    challenge = s.challenge
    s.challenge = None
    note = (note or "").strip()[:1000]
    answered = 0
    message = "The operator handed the shared browser back"
    if challenge:
        message += f" after handling the {challenge.get('kind')} step"
    try:
        message += f". Page: {_safe_url(_page_url(s.page)) or 'unknown'}."
    except Exception:
        message += "."
    if note:
        message += f" Operator note: {note}"
    try:
        from app.services.agent import specialist_control

        answered = specialist_control.answer_browser_holds(session_id, message, by=_actor(user))
    except Exception:
        logger.debug("shared browser: answering held questions failed", exc_info=True)
    # A paused commander ask_user about this hold is answered only when the
    # operator left a note: the note is the answer (G3).
    answered_commander = False
    if note:
        try:
            answered_commander = await _answer_commander(session_id, s.organization_id, message,
                                                         _actor(user))
        except Exception:
            logger.debug("shared browser: answering the commander failed", exc_info=True)
    detail = f"{_actor(user)} handed the shared browser back" + (" (forced)" if force and
                                                                 lock.user_id != getattr(user, "id", None) else "")
    await _record(s, "operator_handback", detail, user=user, audit_action="agent.browser_handback",
                  audit_detail={"held_seconds": round(time.time() - lock.acquired_at, 1),
                                "holder": lock.actor, "forced": bool(force and lock.user_id != getattr(user, "id", None)),
                                "cleared_challenge": (challenge or {}).get("kind"),
                                "answered_questions": answered,
                                "answered_commander": answered_commander})
    view = s.view()
    view["answered_questions"] = answered
    view["answered_commander"] = answered_commander
    return view


def _clamp(value: Any, low: float, high: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise SharedBrowserError("coordinates must be numbers", 422) from None
    if number != number:  # NaN
        raise SharedBrowserError("coordinates must be numbers", 422)
    return min(high, max(low, number))


def _modifiers(event: Dict[str, Any]) -> int:
    mods = event.get("modifiers") or []
    if isinstance(mods, int):
        return max(0, min(15, mods))
    return sum(bit for name, bit in _MODIFIER_BITS.items() if name in mods)


def build_input_commands(event: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    """Validate one operator input event and translate it to CDP commands."""
    if not isinstance(event, dict):
        raise SharedBrowserError("input event must be an object", 422)
    kind = str(event.get("kind") or "")
    if kind == "mouse":
        mtype = str(event.get("type") or "")
        x = _clamp(event.get("x"), 0, VIEWPORT["width"])
        y = _clamp(event.get("y"), 0, VIEWPORT["height"])
        button = str(event.get("button") or "left")
        if button not in _BUTTONS:
            raise SharedBrowserError("unknown mouse button", 422)
        mods = _modifiers(event)
        clicks = int(_clamp(event.get("click_count", 1), 1, 3))
        if mtype == "click":
            base = {"x": x, "y": y, "button": button, "clickCount": clicks, "modifiers": mods}
            return [("Input.dispatchMouseEvent", {"type": "mousePressed", **base}),
                    ("Input.dispatchMouseEvent", {"type": "mouseReleased", **base})]
        if mtype not in _MOUSE_TYPES:
            raise SharedBrowserError("unknown mouse event type", 422)
        params: Dict[str, Any] = {"type": _MOUSE_TYPES[mtype], "x": x, "y": y, "modifiers": mods}
        if mtype in ("down", "up"):
            params.update(button=button, clickCount=clicks)
        if mtype == "wheel":
            params.update(deltaX=_clamp(event.get("delta_x", 0), -5000, 5000),
                          deltaY=_clamp(event.get("delta_y", 0), -5000, 5000))
        return [("Input.dispatchMouseEvent", params)]
    if kind == "key":
        ktype = str(event.get("type") or "press")
        key = str(event.get("key") or "")
        if not key or len(key) > 32:
            raise SharedBrowserError("key must be 1-32 characters", 422)
        mods = _modifiers(event)
        base = {"key": key, "code": str(event.get("code") or "")[:32], "modifiers": mods}
        vk = _KEY_CODES.get(key)
        if vk is None and len(key) == 1:
            vk = ord(key.upper())
        if vk is not None:
            base["windowsVirtualKeyCode"] = vk
        printable = len(key) == 1 and not (mods & (2 | 4))
        text = key if printable else ("\r" if key == "Enter" else "")
        down = {"type": "keyDown" if text else "rawKeyDown", **base}
        if text:
            down["text"] = text
        up = {"type": "keyUp", **base}
        if ktype == "down":
            return [("Input.dispatchKeyEvent", down)]
        if ktype == "up":
            return [("Input.dispatchKeyEvent", up)]
        if ktype == "press":
            return [("Input.dispatchKeyEvent", down), ("Input.dispatchKeyEvent", up)]
        raise SharedBrowserError("unknown key event type", 422)
    if kind == "text":
        text = str(event.get("text") or "")
        if not text or len(text) > MAX_TEXT_INPUT:
            raise SharedBrowserError(f"text must be 1-{MAX_TEXT_INPUT} characters", 422)
        return [("Input.insertText", {"text": text})]
    raise SharedBrowserError("unknown input kind", 422)


async def _cdp_for_page(s: SharedBrowserSession) -> Any:
    page = await _ensure_page(s)
    if s.cdp is not None and s.cdp_page is page:
        return s.cdp
    if s.cdp is not None:
        try:
            await s.cdp.detach()
        except Exception:
            pass
    s.cdp = await s.context.new_cdp_session(page)
    s.cdp_page = page
    s.screencasting = False
    s.cdp.on("Page.screencastFrame", lambda params: _on_frame(s, params))
    return s.cdp


async def send_input(session_id: str, organization_id: Optional[int], user: Any,
                     event: Dict[str, Any]) -> Dict[str, Any]:
    s = _require(session_id, organization_id)
    lock = _require_holder(s, user)
    commands = build_input_commands(event)
    if not s.input_bucket.take(float(len(commands))):
        raise SharedBrowserError("input rate limit exceeded; slow down", 429)
    lock.last_activity = time.time()

    async def _send() -> None:
        cdp = await _cdp_for_page(s)
        for method, params in commands:
            await cdp.send(method, params)

    await _on_owner_loop(s, _send())
    return {"ok": True, "sent": len(commands)}


async def navigate(session_id: str, organization_id: Optional[int], user: Any, url: str) -> Dict[str, Any]:
    s = _require(session_id, organization_id)
    lock = _require_holder(s, user)
    url = str(url or "").strip()
    if len(url) > 4000:
        raise SharedBrowserError("URL too long", 422)
    try:
        target = _origin(url)
    except ValueError as exc:
        raise SharedBrowserError(str(exc), 422) from None
    if target not in s.known_origins:
        raise SharedBrowserError(
            f"{_origin_text(target)} is outside this session's browser scope "
            f"(allowed: {', '.join(sorted(_origin_text(o) for o in s.known_origins)) or 'none'})", 403)
    from app.services.agent.tool_guard import check_tool_call

    guard = check_tool_call("execute_browser", {"args": json.dumps(
        {"actions": [{"action": "navigate", "url": url}]})})
    if getattr(guard, "blocked", False):
        raise SharedBrowserError("this destination is blocked by the tool guard", 403)
    now = time.monotonic()
    if now - s.last_navigate < NAVIGATE_MIN_INTERVAL:
        raise SharedBrowserError("navigation rate limit exceeded; wait a moment", 429)
    s.last_navigate = now
    lock.last_activity = time.time()

    async def _go() -> None:
        page = await _ensure_page(s)
        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=NAVIGATE_TIMEOUT_MS)
        except Exception as exc:  # a slow page still navigated; report and move on
            logger.debug("operator navigate: %s", exc)

    await _on_owner_loop(s, _go())
    await _record(s, "operator_navigate", f"{_actor(user)} navigated to {_safe_url(url)}")
    return s.view()


# ---------------------------------------------------------------- live view


def _offer(queue: asyncio.Queue, item: Dict[str, Any]) -> None:
    """Keep the newest frames: drop the oldest when a slow viewer lags."""
    try:
        queue.put_nowait(item)
    except asyncio.QueueFull:
        try:
            queue.get_nowait()
        except asyncio.QueueEmpty:
            pass
        try:
            queue.put_nowait(item)
        except asyncio.QueueFull:
            pass


async def _broadcast(s: SharedBrowserSession, item: Dict[str, Any]) -> None:
    for viewer in list(s.viewers.values()):
        _offer(viewer.queue, item)


def _on_frame(s: SharedBrowserSession, params: Dict[str, Any]) -> None:
    cdp = s.cdp
    frame_session = params.get("sessionId")
    if cdp is not None and frame_session is not None:
        async def _ack() -> None:
            try:
                await cdp.send("Page.screencastFrameAck", {"sessionId": frame_session})
            except Exception:
                pass
        try:
            asyncio.get_running_loop().create_task(_ack())
        except RuntimeError:
            pass
    now = time.monotonic()
    if now - s.last_frame_at < 1.0 / max_fps():
        return
    data = params.get("data") or ""
    if not isinstance(data, str) or not data or len(data) * 3 // 4 > MAX_FRAME_BYTES:
        return
    s.last_frame_at = now
    meta = params.get("metadata") or {}
    frame = {"type": "frame", "data": data, "format": "jpeg",
             "width": meta.get("deviceWidth") or VIEWPORT["width"],
             "height": meta.get("deviceHeight") or VIEWPORT["height"],
             "ts": meta.get("timestamp")}
    s.last_frame = frame
    for viewer in list(s.viewers.values()):
        _offer(viewer.queue, frame)


async def _start_screencast(s: SharedBrowserSession) -> None:
    if s.screencasting:
        return
    cdp = await _cdp_for_page(s)
    await cdp.send("Page.startScreencast", {
        "format": "jpeg", "quality": SCREENCAST_QUALITY,
        "maxWidth": VIEWPORT["width"], "maxHeight": VIEWPORT["height"], "everyNthFrame": 1,
    })
    s.screencasting = True


async def _stop_screencast(s: SharedBrowserSession) -> None:
    if not s.screencasting or s.cdp is None:
        return
    s.screencasting = False
    try:
        await s.cdp.send("Page.stopScreencast", {})
    except Exception:
        pass


async def add_viewer(session_id: str, organization_id: Optional[int], user: Any) -> _Viewer:
    s = _require(session_id, organization_id)
    if len(s.viewers) >= max_viewers():
        raise SharedBrowserError("too many viewers for this browser", 429)
    viewer = _Viewer(id=uuid.uuid4().hex[:12], user_id=getattr(user, "id", None),
                     queue=asyncio.Queue(maxsize=3))
    s.viewers[viewer.id] = viewer
    try:
        await _on_owner_loop(s, _start_screencast(s))
    except Exception:
        logger.debug("screencast start failed", exc_info=True)
    if s.last_frame:
        _offer(viewer.queue, s.last_frame)
    await _broadcast(s, {"type": "state", "state": s.view()})
    return viewer


async def remove_viewer(session_id: str, viewer_id: str) -> None:
    s = _sessions.get(str(session_id or ""))
    if s is None:
        return
    s.viewers.pop(viewer_id, None)
    if not s.viewers:
        await _on_owner_loop(s, _stop_screencast(s))
    else:
        await _broadcast(s, {"type": "state", "state": s.view()})


async def refresh_frame(s: SharedBrowserSession) -> None:
    """Restart the screencast after the page object changed."""
    if s.viewers and s.cdp_page is not s.page:
        s.screencasting = False
        await _on_owner_loop(s, _start_screencast(s))


# ---------------------------------------------------------------- cross-process (G1)
#
# The process that launched the browser owns it. Another process (another API
# replica, or the API while the autonomy worker runs the session) proxies:
# state and operator actions are requests to the owner; a live viewer is a
# viewer on the owner whose queue is forwarded as relay messages to the
# requesting process, at the same frame rate and size caps as a local viewer.

REMOTE_VIEWER_STALE_SECONDS = 30.0
REMOTE_VIEWER_PING_SECONDS = 10.0

_remote_viewers: Dict[str, Dict[str, Any]] = {}


def _coordination():
    from app.services import coordination

    return coordination


def _claim(session_id: str, organization_id: Optional[int]) -> None:
    try:
        _coordination().get().claim("browser", session_id, organization_id=organization_id)
    except Exception:
        logger.debug("shared browser ownership claim failed", exc_info=True)


def _release(session_id: str) -> None:
    try:
        _coordination().get().release("browser", session_id)
    except Exception:
        logger.debug("shared browser ownership release failed", exc_info=True)


def remote_owner(session_id: str) -> Optional[str]:
    """The process owning this session's browser when it is not this one."""
    if get(session_id) is not None:
        return None
    try:
        return _coordination().remote_owner("browser", session_id)
    except Exception:
        return None


def user_payload(user: Any) -> Dict[str, Any]:
    role = getattr(user, "role", None)
    return {"id": getattr(user, "id", None), "email": getattr(user, "email", None),
            "username": getattr(user, "username", None),
            "organization_id": getattr(user, "organization_id", None),
            "role": getattr(role, "value", role), "is_superuser": bool(getattr(user, "is_superuser", False))}


def _user_from(payload: Dict[str, Any]) -> Any:
    from types import SimpleNamespace

    return SimpleNamespace(**{k: payload.get(k) for k in
                              ("id", "email", "username", "organization_id", "role", "is_superuser")})


async def remote_call(owner: str, op: str, payload: Dict[str, Any],
                      timeout: Optional[float] = None) -> Any:
    """Run a browser operation in the owning process; errors keep their status."""
    coordination = _coordination()
    try:
        return await coordination.get().arequest(owner, op, payload, timeout)
    except coordination.RemoteError as exc:
        raise SharedBrowserError(str(exc), int(exc.status or 409)) from None
    except coordination.CoordinationError as exc:
        raise SharedBrowserError(f"the process that owns this browser did not answer ({exc})", 503) from None


async def remote_state(owner: str, session_id: str, organization_id: Optional[int]) -> Dict[str, Any]:
    return await remote_call(owner, "browser.state", {"session_id": session_id,
                                                      "organization_id": organization_id})


async def remote_action(owner: str, op: str, session_id: str, organization_id: Optional[int],
                        user: Any, **extra: Any) -> Dict[str, Any]:
    return await remote_call(owner, f"browser.{op}", {
        "session_id": session_id, "organization_id": organization_id,
        "user": user_payload(user), **extra})


class RemoteViewer:
    """A viewer in this process fed by a relay from the owning process."""

    def __init__(self, owner: str, session_id: str):
        self.owner = owner
        self.session_id = session_id
        self.relay_id = uuid.uuid4().hex
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=3)
        self.id = ""
        self._loop = asyncio.get_running_loop()
        self._pinger: Optional[asyncio.Task] = None

    def _deliver(self, item: Dict[str, Any]) -> None:
        self._loop.call_soon_threadsafe(_offer, self.queue, item)

    async def open(self, organization_id: Optional[int], user: Any) -> Dict[str, Any]:
        coordinator = _coordination().get()
        coordinator.add_relay(self.relay_id, self._deliver)
        try:
            result = await remote_call(self.owner, "browser.viewer_add", {
                "session_id": self.session_id, "organization_id": organization_id,
                "user": user_payload(user), "relay_id": self.relay_id,
                "reply_to": coordinator.process_id})
        except BaseException:
            coordinator.remove_relay(self.relay_id)
            raise
        self.id = str(result.get("viewer_id") or "")
        self._pinger = asyncio.create_task(self._ping())
        return result.get("state") or {}

    async def _ping(self) -> None:
        while True:
            await asyncio.sleep(REMOTE_VIEWER_PING_SECONDS)
            try:
                alive = await remote_call(self.owner, "browser.viewer_ping", {"relay_id": self.relay_id})
            except SharedBrowserError:
                alive = False
            if not alive:
                _offer(self.queue, {"type": "closed", "reason": "owner unavailable"})
                return

    async def close(self) -> None:
        if self._pinger is not None:
            self._pinger.cancel()
        coordinator = _coordination().get()
        coordinator.remove_relay(self.relay_id)
        await asyncio.to_thread(coordinator.send, self.owner, "browser.viewer_remove",
                                {"relay_id": self.relay_id})


def _drop_remote_viewer(relay_id: str) -> Optional[Dict[str, Any]]:
    entry = _remote_viewers.pop(relay_id, None)
    if entry is not None and entry.get("task") is not None:
        entry["task"].cancel()
    return entry


async def _forward(relay_id: str, session_id: str, viewer: _Viewer, reply_to: str) -> None:
    coordinator = _coordination().get()
    try:
        while True:
            entry = _remote_viewers.get(relay_id)
            if entry is None:
                return
            if time.monotonic() - entry["last_ping"] > REMOTE_VIEWER_STALE_SECONDS:
                logger.info("shared browser: remote viewer %s went stale", relay_id[:8])
                return
            try:
                item = await asyncio.wait_for(viewer.queue.get(), timeout=5.0)
            except asyncio.TimeoutError:
                continue
            delivered = await asyncio.to_thread(coordinator.send_relay, reply_to, relay_id, item)
            if not delivered or item.get("type") == "closed":
                return
    finally:
        _remote_viewers.pop(relay_id, None)
        await remove_viewer(session_id, viewer.id)


def _register_handlers() -> None:
    from app.services.coordination import handler

    def _org(payload: Dict[str, Any]) -> Optional[int]:
        org = payload.get("organization_id")
        return int(org) if org is not None else None

    @handler("browser.state", is_async=True)
    async def _on_state(payload: Dict[str, Any]) -> Dict[str, Any]:
        session_id = str(payload.get("session_id") or "")
        s = get(session_id)
        org = _org(payload)
        if s is not None and org is not None and s.organization_id != org:
            raise SharedBrowserError("session not found", 404)
        return state(session_id)

    @handler("browser.takeover", is_async=True)
    async def _on_takeover(payload: Dict[str, Any]) -> Dict[str, Any]:
        return await take_over(str(payload["session_id"]), _org(payload), _user_from(payload["user"]))

    @handler("browser.handback", is_async=True)
    async def _on_handback(payload: Dict[str, Any]) -> Dict[str, Any]:
        return await hand_back(str(payload["session_id"]), _org(payload), _user_from(payload["user"]),
                               note=str(payload.get("note") or ""), force=bool(payload.get("force")))

    @handler("browser.navigate", is_async=True)
    async def _on_navigate(payload: Dict[str, Any]) -> Dict[str, Any]:
        return await navigate(str(payload["session_id"]), _org(payload), _user_from(payload["user"]),
                              str(payload.get("url") or ""))

    @handler("browser.input", is_async=True)
    async def _on_input(payload: Dict[str, Any]) -> Dict[str, Any]:
        event = payload.get("event")
        return await send_input(str(payload["session_id"]), _org(payload), _user_from(payload["user"]),
                                event if isinstance(event, dict) else {})

    @handler("browser.viewer_add", is_async=True)
    async def _on_viewer_add(payload: Dict[str, Any]) -> Dict[str, Any]:
        session_id = str(payload["session_id"])
        relay_id = str(payload.get("relay_id") or "")
        reply_to = str(payload.get("reply_to") or "")
        if not relay_id or not reply_to:
            raise ValueError("relay_id and reply_to are required")
        viewer = await add_viewer(session_id, _org(payload), _user_from(payload["user"]))
        _remote_viewers[relay_id] = {"session_id": session_id, "viewer_id": viewer.id,
                                     "last_ping": time.monotonic(), "task": None}
        _remote_viewers[relay_id]["task"] = asyncio.create_task(
            _forward(relay_id, session_id, viewer, reply_to))
        return {"viewer_id": viewer.id, "state": state(session_id)}

    @handler("browser.viewer_ping")
    def _on_viewer_ping(payload: Dict[str, Any]) -> bool:
        entry = _remote_viewers.get(str(payload.get("relay_id") or ""))
        if entry is None:
            return False
        entry["last_ping"] = time.monotonic()
        return True

    @handler("browser.viewer_remove", is_async=True)
    async def _on_viewer_remove(payload: Dict[str, Any]) -> bool:
        return _drop_remote_viewer(str(payload.get("relay_id") or "")) is not None


_register_handlers()
