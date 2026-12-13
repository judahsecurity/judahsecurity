"""P10 shared browser: lock semantics, scope, challenge hand-off, tenant checks.

Playwright and CDP are faked; no browser is needed.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.models.user import UserRole
from app.services.agent import shared_browser as sb
from app.services.agent import specialist_control

CAPTCHA_HTML = ('<html><body><form><input name="q"><div class="g-recaptcha" '
                'data-sitekey="6LdAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"></div></form></body></html>')


# ---------------------------------------------------------------- fakes


class FakeResponse:
    status = 200
    headers: dict = {}


class FakePage:
    def __init__(self):
        self.url = "about:blank"
        self.html = "<html><body>ok</body></html>"
        self.closed = False
        self.listeners: list = []
        self.gotos: list = []

    def on(self, event, handler):
        self.listeners.append((event, handler))

    def remove_listener(self, event, handler):
        self.listeners.remove((event, handler))

    async def goto(self, url, **_):
        self.gotos.append(url)
        self.url = url
        return FakeResponse()

    async def content(self):
        return self.html

    async def title(self):
        return "t"

    def is_closed(self):
        return self.closed


class FakeCDP:
    def __init__(self):
        self.sent: list = []
        self.handlers: dict = {}

    def on(self, event, handler):
        self.handlers[event] = handler

    async def send(self, method, params=None):
        self.sent.append((method, params or {}))
        return {}

    async def detach(self):
        pass


class FakeContext:
    def __init__(self):
        self.pages = [FakePage()]
        self.routes: list = []
        self.ws_routes: list = []
        self.listeners: list = []
        self.cookie_jar: list = []
        self.headers: dict = {}
        self.cleared = 0
        self.cdp = FakeCDP()
        self.closed = False

    async def route(self, pattern, handler):
        self.routes.append(handler)

    async def unroute_all(self, behavior=None):
        self.routes.clear()
        self.ws_routes.clear()

    async def route_web_socket(self, pattern, handler):
        self.ws_routes.append(handler)

    def on(self, event, handler):
        self.listeners.append((event, handler))

    def remove_listener(self, event, handler):
        self.listeners.remove((event, handler))

    async def set_extra_http_headers(self, headers):
        self.headers = dict(headers)

    async def add_cookies(self, cookies):
        self.cookie_jar.extend(cookies)

    async def clear_cookies(self):
        self.cleared += 1
        self.cookie_jar.clear()

    async def cookies(self):
        return [{"name": c.get("name", ""), "value": c.get("value", "")} for c in self.cookie_jar]

    async def storage_state(self):
        return {"cookies": list(self.cookie_jar), "origins": []}

    async def new_page(self):
        page = FakePage()
        self.pages.append(page)
        return page

    async def new_cdp_session(self, page):
        return self.cdp

    async def close(self):
        self.closed = True


class FakeRoute:
    def __init__(self, url, method="GET"):
        self.request = SimpleNamespace(url=url, method=method)
        self.outcome = None

    async def continue_(self):
        self.outcome = "continue"

    async def abort(self):
        self.outcome = "abort"


def user(uid=1, role=UserRole.ANALYST, org=7):
    return SimpleNamespace(id=uid, email=f"u{uid}@example.test", username=f"u{uid}",
                           organization_id=org, is_superuser=False, role=role,
                           is_active=True, must_change_password=False)


@pytest.fixture
def env(monkeypatch, tmp_path):
    contexts: list = []

    async def launcher(profile_dir):
        ctx = FakeContext()
        contexts.append(ctx)

        async def stop():
            await ctx.close()
        return ctx, stop

    sb.set_launcher(launcher)
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER_DATA_DIR", str(tmp_path), raising=False)
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER_LOCK_TIMEOUT_SECONDS", 900, raising=False)
    timeline: list = []
    monkeypatch.setattr(sb, "_record_timeline_sync",
                        lambda sid, event, detail, target="": timeline.append((sid, event, detail)))
    audits: list = []
    import app.services.platform_audit as platform_audit
    monkeypatch.setattr(platform_audit, "record", lambda action, **kw: audits.append((action, kw)))
    sb._sessions.clear()
    yield SimpleNamespace(contexts=contexts, timeline=timeline, audits=audits, tmp=tmp_path)
    sb._sessions.clear()
    sb.set_launcher(None)


def ok_chain(calls):
    async def chain(context, page, spec, actions, *, configure_scope, listen, interrupted):
        calls.append({"spec": spec, "actions": actions, "configure_scope": configure_scope})
        listen(page).on("request", lambda r: None)
        listen(context).on("response", lambda r: None)
        return {"success": True, "output": "ran", "error": None}
    return chain


NAV = [{"action": "navigate", "url": "https://app.example.test/login"}]
SPEC = {"actions": NAV, "allowed_origin": "https://app.example.test/"}


async def _session(org=7):
    s = await sb.get_or_create("sess-1", org)
    calls: list = []
    result = await sb.run_agent_call(s, SPEC, NAV, ok_chain(calls))
    assert result["success"] is True
    return s, calls


# ---------------------------------------------------------------- lifecycle and scope


def test_one_persistent_context_per_session_and_profile_removed(env):
    async def run():
        s, calls = await _session()
        again = await sb.get_or_create("sess-1", 7)
        assert again is s and len(env.contexts) == 1
        assert os.path.isdir(s.profile_dir) and s.profile_dir.startswith(str(env.tmp))
        assert oct(os.stat(s.profile_dir).st_mode & 0o777) == "0o700"
        # The call was pinned to its origin, its listeners were removed afterwards.
        assert calls[0]["spec"]["allowed_origin"] == "https://app.example.test/"
        assert calls[0]["configure_scope"] is True
        ctx = env.contexts[0]
        assert ctx.listeners == [] and ctx.pages[0].listeners == []
        with pytest.raises(sb.SharedBrowserError):
            await sb.get_or_create("sess-1", 8)  # another org
        profile = s.profile_dir
        assert await sb.close("sess-1") is True
        assert ctx.closed and not os.path.exists(profile)
        assert sb.get("sess-1") is None
    asyncio.run(run())


def test_identity_change_clears_cookie_jar(env):
    async def run():
        s, _ = await _session()
        ctx = env.contexts[0]
        await sb.run_agent_call(s, {**SPEC, "identity": "alice"}, NAV, ok_chain([]))
        before = ctx.cleared
        await sb.run_agent_call(s, {**SPEC, "identity": "alice"}, NAV, ok_chain([]))
        assert ctx.cleared == before
        await sb.run_agent_call(s, {**SPEC, "identity": "bob"}, NAV, ok_chain([]))
        assert ctx.cleared == before + 1
    asyncio.run(run())


def test_shared_mode_off_without_flag_or_in_pilot(env, monkeypatch):
    from app.services.agent.tools import current_session_id

    async def run():
        token = current_session_id.set("sess-x")
        try:
            monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", False, raising=False)
            assert await sb.session_for_agent_call() is None
            monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", True, raising=False)
            import app.services.agent.pilot_policy as pilot_policy
            monkeypatch.setattr(pilot_policy, "current_pilot", lambda: object())
            assert await sb.session_for_agent_call() is None
        finally:
            current_session_id.reset(token)
    asyncio.run(run())


# ---------------------------------------------------------------- lock semantics


def test_agent_refused_while_operator_holds_lock_and_allowed_after_handback(env):
    async def run():
        s, _ = await _session()
        alice, bob = user(1), user(2)
        view = await sb.take_over("sess-1", 7, alice)
        assert view["lock"]["holder"] == alice.email
        calls: list = []
        refused = await sb.run_agent_call(s, SPEC, NAV, ok_chain(calls))
        assert refused["error"] == "shared_browser_operator_hold" and not calls
        assert "Read-only actions" in refused["output"]
        # read-only actions still run, without re-scoping the context
        ro = [{"action": "get_source"}, {"action": "screenshot"}]
        result = await sb.run_agent_call(s, {"actions": ro}, ro, ok_chain(calls))
        assert result["success"] and calls[-1]["configure_scope"] is False
        # a second operator can neither take over nor hand back
        with pytest.raises(sb.SharedBrowserError) as exc:
            await sb.take_over("sess-1", 7, bob)
        assert exc.value.status == 423
        with pytest.raises(sb.SharedBrowserError) as exc:
            await sb.hand_back("sess-1", 7, bob)
        assert exc.value.status == 423
        # another tenant cannot see the session at all
        with pytest.raises(sb.SharedBrowserError) as exc:
            await sb.hand_back("sess-1", 8, alice)
        assert exc.value.status == 404
        await sb.hand_back("sess-1", 7, alice, note="done")
        assert s.operator is None
        allowed = await sb.run_agent_call(s, SPEC, NAV, ok_chain(calls))
        assert allowed["success"] is True
        events = [e for _, e, _ in env.timeline]
        assert events.count("operator_takeover") == 1 and events.count("operator_handback") == 1
        actions = [a for a, _ in env.audits]
        assert "agent.browser_takeover" in actions and "agent.browser_handback" in actions
    asyncio.run(run())


def test_forced_handback_by_admin(env):
    async def run():
        await _session()
        await sb.take_over("sess-1", 7, user(1))
        view = await sb.hand_back("sess-1", 7, user(2, UserRole.ADMIN), force=True)
        assert view["lock"] is None
        assert any(kw["detail"].get("forced") for a, kw in env.audits if a == "agent.browser_handback")
    asyncio.run(run())


def test_idle_lock_expires(env, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER_LOCK_TIMEOUT_SECONDS", 60, raising=False)

    async def run():
        s, _ = await _session()
        await sb.take_over("sess-1", 7, user(1))
        s.operator.last_activity = time.time() - 61
        result = await sb.run_agent_call(s, SPEC, NAV, ok_chain([]))
        assert result["success"] is True and s.operator is None
        await asyncio.sleep(0.05)  # the expiry record is written in the background
        assert any(e == "operator_lock_expired" for _, e, _ in env.timeline)
    asyncio.run(run())


def test_input_keeps_lock_alive(env, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER_LOCK_TIMEOUT_SECONDS", 60, raising=False)

    async def run():
        s, _ = await _session()
        alice = user(1)
        await sb.take_over("sess-1", 7, alice)
        s.operator.last_activity = time.time() - 50
        await sb.send_input("sess-1", 7, alice, {"kind": "mouse", "type": "move", "x": 5, "y": 5})
        assert sb.get("sess-1").operator is not None
    asyncio.run(run())


def test_takeover_mid_call_stops_remaining_actions(env):
    async def run():
        s, _ = await _session()
        seen: list = []

        async def chain(context, page, spec, actions, *, configure_scope, listen, interrupted):
            seen.append(interrupted())
            await sb.take_over("sess-1", 7, user(1))
            seen.append(interrupted())
            return {"success": True, "output": "partial"}

        result = await sb.run_agent_call(s, SPEC, NAV, chain)
        assert seen == [False, True]
        assert result["operator_took_over"] is True
    asyncio.run(run())


# ---------------------------------------------------------------- operator scope


def test_operator_navigation_is_scope_checked(env):
    async def run():
        s, _ = await _session()
        alice = user(1)
        with pytest.raises(sb.SharedBrowserError) as exc:
            await sb.navigate("sess-1", 7, alice, "https://app.example.test/home")
        assert exc.value.status == 409  # must hold the lock first
        await sb.take_over("sess-1", 7, alice)
        with pytest.raises(sb.SharedBrowserError) as exc:
            await sb.navigate("sess-1", 7, alice, "https://evil.example.org/")
        assert exc.value.status == 403
        with pytest.raises(sb.SharedBrowserError) as exc:
            await sb.navigate("sess-1", 7, alice, "https://user:pw@app.example.test/")
        assert exc.value.status == 422
        with pytest.raises(sb.SharedBrowserError) as exc:
            await sb.navigate("sess-1", 7, alice, "javascript:alert(1)")
        assert exc.value.status == 422
        await sb.navigate("sess-1", 7, alice, "https://app.example.test/home")
        assert s.page.gotos[-1] == "https://app.example.test/home"
        with pytest.raises(sb.SharedBrowserError) as exc:
            await sb.navigate("sess-1", 7, alice, "https://app.example.test/again")
        assert exc.value.status == 429
        with pytest.raises(sb.SharedBrowserError) as exc:
            await sb.navigate("sess-1", 7, user(2), "https://app.example.test/x")
        assert exc.value.status == 423
    asyncio.run(run())


def test_operator_route_blocks_out_of_scope_and_delete(env):
    async def run():
        await _session()
        await sb.take_over("sess-1", 7, user(1))
        ctx = env.contexts[0]
        assert len(ctx.routes) == 1
        handler = ctx.routes[0]
        cases = [("https://app.example.test/a", "GET", "continue"),
                 ("https://app.example.test/a", "POST", "continue"),
                 ("https://app.example.test/a", "DELETE", "abort"),
                 ("https://cdn.other.test/x.js", "GET", "abort"),
                 ("http://app.example.test/a", "GET", "abort")]
        for url, method, expected in cases:
            route = FakeRoute(url, method)
            await handler(route)
            assert route.outcome == expected, (url, method)
    asyncio.run(run())


def test_input_relay_and_rate_limit(env):
    async def run():
        s, _ = await _session()
        alice = user(1)
        with pytest.raises(sb.SharedBrowserError):
            await sb.send_input("sess-1", 7, alice, {"kind": "mouse", "type": "click", "x": 1, "y": 1})
        await sb.take_over("sess-1", 7, alice)
        await sb.send_input("sess-1", 7, alice, {"kind": "mouse", "type": "click", "x": 9999, "y": 10})
        sent = env.contexts[0].cdp.sent
        assert [m for m, _ in sent[-2:]] == ["Input.dispatchMouseEvent"] * 2
        assert sent[-2][1]["type"] == "mousePressed" and sent[-2][1]["x"] == sb.VIEWPORT["width"]
        await sb.send_input("sess-1", 7, alice, {"kind": "text", "text": "123456"})
        assert sent[-1] == ("Input.insertText", {"text": "123456"})
        await sb.send_input("sess-1", 7, alice, {"kind": "key", "type": "press", "key": "Enter"})
        assert sent[-2][1]["windowsVirtualKeyCode"] == 13 and sent[-2][1]["text"] == "\r"
        for bad in ({"kind": "eval", "script": "x"}, {"kind": "text", "text": ""},
                    {"kind": "mouse", "type": "click", "x": "nan", "y": 1},
                    {"kind": "key", "key": "x" * 40}):
            with pytest.raises(sb.SharedBrowserError) as exc:
                await sb.send_input("sess-1", 7, alice, bad)
            assert exc.value.status == 422
        s.input_bucket.tokens = 0
        with pytest.raises(sb.SharedBrowserError) as exc:
            await sb.send_input("sess-1", 7, alice, {"kind": "mouse", "type": "move", "x": 1, "y": 1})
        assert exc.value.status == 429
    asyncio.run(run())


# ---------------------------------------------------------------- live view


def test_screencast_viewers_and_frame_caps(env, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER_MAX_VIEWERS", 1, raising=False)

    async def run():
        s, _ = await _session()
        viewer = await sb.add_viewer("sess-1", 7, user(1))
        cdp = env.contexts[0].cdp
        assert ("Page.startScreencast" in [m for m, _ in cdp.sent])
        assert s.view()["viewers"] == 1
        with pytest.raises(sb.SharedBrowserError) as exc:
            await sb.add_viewer("sess-1", 7, user(2))
        assert exc.value.status == 429
        with pytest.raises(sb.SharedBrowserError):
            await sb.add_viewer("sess-1", 8, user(3))
        handler = cdp.handlers["Page.screencastFrame"]
        handler({"data": "QUJD", "sessionId": 1, "metadata": {"deviceWidth": 1280, "deviceHeight": 720}})
        handler({"data": "QUJD", "sessionId": 2, "metadata": {}})  # within 1/fps: dropped
        handler({"data": "A" * (sb.MAX_FRAME_BYTES * 2), "sessionId": 3})  # too big
        await asyncio.sleep(0)
        frames = []
        while not viewer.queue.empty():
            item = viewer.queue.get_nowait()
            if item["type"] == "frame":
                frames.append(item)
        assert len(frames) == 1 and frames[0]["width"] == 1280
        acks = [p["sessionId"] for m, p in cdp.sent if m == "Page.screencastFrameAck"]
        assert acks == [1, 2, 3]  # every frame is acked, even dropped ones
        await sb.remove_viewer("sess-1", viewer.id)
        assert "Page.stopScreencast" in [m for m, _ in cdp.sent] and s.view()["viewers"] == 0
    asyncio.run(run())


# ---------------------------------------------------------------- challenge hand-off


def test_detect_challenge_heuristics():
    assert sb.detect_challenge(CAPTCHA_HTML, "https://a.test/login")["kind"] == "captcha"
    otp = '<form><label for="c">Verification code</label><input id="c" name="otp_code"></form>'
    assert sb.detect_challenge(otp, "https://a.test/x")["kind"] == "otp"
    cf = "<html><head><title>Just a moment...</title></head><script src='/cdn-cgi/challenge-platform/x'></script>"
    assert sb.detect_challenge(cf, "https://a.test/")["kind"] == "bot_challenge"
    assert sb.detect_challenge('<form><input name="code"></form>', "https://a.test/2fa")["kind"] == "otp"
    login = '<form><input name="username"><input type="password" name="password"></form>'
    assert sb.detect_challenge(login, "https://a.test/login") is None
    assert sb.detect_challenge("<p>hello</p>", "https://a.test/") is None
    found = sb.detect_challenge(CAPTCHA_HTML, "https://a.test/login?token=secret")
    assert "secret" not in found["url"]


def test_challenge_refuses_acting_calls_and_handback_answers_question(env, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER_LOCK_TIMEOUT_SECONDS", 900, raising=False)

    async def run():
        s, _ = await _session()

        async def captcha_chain(context, page, spec, actions, *, configure_scope, listen, interrupted):
            page.html = CAPTCHA_HTML
            page.url = "https://app.example.test/login"
            return {"success": True, "output": "navigated"}

        result = await sb.run_agent_call(s, SPEC, NAV, captcha_chain)
        assert result["success"] is False and result["error"] == "human_verification_required"
        assert "ask_operator" in result["output"] and "ask_user" in result["output"]
        assert result["human_verification"]["kind"] == "captcha"
        calls: list = []
        refused = await sb.run_agent_call(s, SPEC, NAV, ok_chain(calls))
        assert refused["error"] == "human_verification_required" and not calls
        assert any(e == "human_verification_required" for _, e, _ in env.timeline)

        # The specialist's question carries browser_hold and waits for hand-back.
        handle = specialist_control.register(session_id="sess-1", organization_id=7,
                                             specialist="auth")
        try:
            ask = asyncio.create_task(specialist_control.ask(handle, "Please solve the CAPTCHA",
                                                             timeout=5))
            await asyncio.sleep(0.01)
            pending = specialist_control.pending_questions("sess-1")
            assert pending and pending[0]["browser_hold"]["challenge"]["kind"] == "captcha"
            assert pending[0]["timeout_seconds"] >= 900
            alice = user(1)
            await sb.take_over("sess-1", 7, alice)
            view = await sb.hand_back("sess-1", 7, alice, note="solved it")
            assert view["answered_questions"] == 1 and view["challenge"] is None
            reply = await asyncio.wait_for(ask, 1)
            assert "handed the shared browser back" in reply["answer"]
            assert "solved it" in reply["answer"]
        finally:
            specialist_control.unregister(handle)
        s.page.html = "<html><body>Welcome back</body></html>"  # the operator solved it
        assert (await sb.run_agent_call(s, SPEC, NAV, ok_chain(calls)))["success"] is True
    asyncio.run(run())


def test_ask_keeps_waiting_while_operator_holds(env, monkeypatch):
    async def run():
        await _session()
        await sb.take_over("sess-1", 7, user(1))
        monkeypatch.setattr(specialist_control, "_HOLD_POLL_SECONDS", 0.05)
        monkeypatch.setattr(sb, "lock_timeout_seconds", lambda: 0.05)
        handle = specialist_control.register(session_id="sess-1", organization_id=7, specialist="x")
        # keep the lock fresh for a while, then let it expire
        s = sb.get("sess-1")

        async def keepalive():
            for _ in range(4):
                s.operator.last_activity = time.time()
                await asyncio.sleep(0.03)
        try:
            started = time.monotonic()
            keeper = asyncio.create_task(keepalive())
            reply = await specialist_control.ask(handle, "hold?", timeout=0.01)
            await keeper
            assert reply is None  # lock expired: the question times out
            assert time.monotonic() - started >= 0.1
        finally:
            specialist_control.unregister(handle)
    asyncio.run(run())


# ---------------------------------------------------------------- execute_browser wiring


def test_execute_browser_actions_uses_shared_context(env, monkeypatch):
    from app.services import browser_automation_service as bas
    from app.services.agent.tools import current_organization_id, current_session_id

    monkeypatch.setattr(bas, "_check_playwright", lambda: True)

    async def run():
        t1 = current_session_id.set("sess-1")
        t2 = current_organization_id.set(7)
        try:
            spec = {"actions": [{"action": "navigate", "url": "https://app.example.test/a"}],
                    "allowed_origin": "https://app.example.test/"}
            first = await bas.execute_browser_actions(json.dumps(spec))
            second = await bas.execute_browser_actions(json.dumps(spec))
            assert first["success"] and second["success"], (first, second)
            assert len(env.contexts) == 1
            ctx = env.contexts[0]
            assert ctx.pages[0].gotos == ["https://app.example.test/a"] * 2
            # one scope route at a time; per-call listeners removed
            assert len(ctx.routes) == 1 and ctx.listeners == [] and ctx.pages[0].listeners == []
            route = FakeRoute("https://other.test/")
            await ctx.routes[0](route)
            assert route.outcome == "abort"
            await sb.take_over("sess-1", 7, user(1))
            held = await bas.execute_browser_actions(json.dumps(spec))
            assert held["error"] == "shared_browser_operator_hold"
        finally:
            current_session_id.reset(t1)
            current_organization_id.reset(t2)
    asyncio.run(run())


# ---------------------------------------------------------------- routes / tenant check


@pytest.fixture
def api(env, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.api.deps import get_db, require_analyst, require_viewer
    from app.api.routes import agent_shared_browser as routes
    from app.models.agent_conversation import AgentConversation

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    AgentConversation.__table__.create(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(AgentConversation(session_id="sess-1", user_id=1, organization_id=7))
        db.add(AgentConversation(session_id="sess-other", user_id=9, organization_id=8))
        db.commit()
    current = {"user": user(1)}
    monkeypatch.setattr(routes, "_session_org", lambda db, u, sid: u.organization_id)
    app = FastAPI()
    app.include_router(routes.router)
    app.include_router(routes.ws_router)

    def db_dep():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = db_dep
    app.dependency_overrides[require_analyst] = lambda: current["user"]
    app.dependency_overrides[require_viewer] = lambda: current["user"]
    return SimpleNamespace(client=TestClient(app), factory=factory, current=current, routes=routes)


def test_authorize_stream_tenant_and_role(api):
    authorize = api.routes.authorize_stream
    assert authorize(user(1), 7, "sess-1", api.factory) == 7
    with pytest.raises(PermissionError):
        authorize(user(1), 7, "sess-other", api.factory)  # another org's session
    with pytest.raises(PermissionError):
        authorize(user(1, UserRole.VIEWER), 7, "sess-1", api.factory)
    with pytest.raises(PermissionError):
        authorize(None, None, "sess-1", api.factory)
    inactive = user(1)
    inactive.must_change_password = True
    with pytest.raises(PermissionError):
        authorize(inactive, 7, "sess-1", api.factory)


def test_stream_websocket_requires_auth_and_org(api, monkeypatch):
    from starlette.websockets import WebSocketDisconnect

    asyncio.run(_session())
    tokens = {"good": (user(1), 7), "viewer": (user(1, UserRole.VIEWER), 7),
              "other-org": (user(5, org=8), 8)}
    monkeypatch.setattr(api.routes, "_authenticate", lambda token: tokens.get(token, (None, None)))
    import app.db.database as database
    monkeypatch.setattr(database, "SessionLocal", api.factory)

    for token in ("bad", "viewer"):
        with api.client.websocket_connect("/agent/ws/browser/sess-1") as ws:
            ws.send_json({"type": "init", "token": token})
            assert ws.receive_json()["type"] == "error"
            with pytest.raises(WebSocketDisconnect):
                ws.receive_json()
    # org 8 user on an org 7 session: the shared browser refuses it as unknown
    with api.client.websocket_connect("/agent/ws/browser/sess-1") as ws:
        ws.send_json({"type": "init", "token": "other-org"})
        assert ws.receive_json()["type"] == "error"
    with api.client.websocket_connect("/agent/ws/browser/sess-1") as ws:
        ws.send_json({"type": "init", "token": "good"})
        ready = ws.receive_json()
        assert ready["type"] == "ready" and ready["state"]["active"] is True
        ws.send_json({"type": "ping"})
        msg = ws.receive_json()
        while msg["type"] != "pong":
            msg = ws.receive_json()
        ws.send_json({"type": "input", "event": {"kind": "text", "text": "x"}})
        msg = ws.receive_json()
        while msg["type"] != "error":
            msg = ws.receive_json()
        assert "take over" in msg["message"]


def test_rest_takeover_handback_navigate(api):
    asyncio.run(_session())
    client = api.client
    state = client.get("/agent/sessions/sess-1/browser").json()
    assert state["active"] and state["lock"] is None
    assert state["allowed_origins"] == ["https://app.example.test"]
    taken = client.post("/agent/sessions/sess-1/browser/takeover")
    assert taken.status_code == 200 and taken.json()["lock"]["holder"] == "u1@example.test"
    bad = client.post("/agent/sessions/sess-1/browser/navigate", json={"url": "https://evil.test/"})
    assert bad.status_code == 403
    good = client.post("/agent/sessions/sess-1/browser/navigate", json={"url": "https://app.example.test/p"})
    assert good.status_code == 200
    api.current["user"] = user(2)
    assert client.post("/agent/sessions/sess-1/browser/handback", json={}).status_code == 423
    assert client.post("/agent/sessions/sess-1/browser/handback",
                       json={"force": True}).status_code == 403
    api.current["user"] = user(1)
    back = client.post("/agent/sessions/sess-1/browser/handback", json={"note": "ok"})
    assert back.status_code == 200 and back.json()["lock"] is None
    # another org sees nothing
    api.current["user"] = user(3, org=8)
    assert client.get("/agent/sessions/sess-1/browser").status_code == 404
    assert client.post("/agent/sessions/sess-1/browser/takeover").status_code == 404


def test_routes_404_when_flag_off(api, monkeypatch):
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", False, raising=False)
    assert api.client.post("/agent/sessions/sess-1/browser/takeover").status_code == 404
    assert api.client.get("/agent/sessions/sess-1/browser").json()["enabled"] is False


# ---------------------------------------------------------------- opt-in real Chromium


@pytest.mark.skipif(os.environ.get("SHARED_BROWSER_CHROMIUM_IT") != "1",
                    reason="set SHARED_BROWSER_CHROMIUM_IT=1 with Playwright + Chromium installed")
def test_real_chromium_screencast_and_input(monkeypatch, tmp_path):  # pragma: no cover - opt-in
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER", True, raising=False)
    monkeypatch.setattr(settings, "AGENT_SHARED_BROWSER_DATA_DIR", str(tmp_path), raising=False)
    monkeypatch.setattr(sb, "_record_timeline_sync", lambda *a, **k: None)
    sb.set_launcher(None)
    sb._sessions.clear()

    async def run():
        s = await sb.get_or_create("it-1", 1)
        try:
            await s.page.set_content("<input id=q autofocus>")
            s.known_origins.add(("https", "example.test", 443))
            viewer = await sb.add_viewer("it-1", 1, user(1, org=1))
            frame = None
            for _ in range(50):
                item = await asyncio.wait_for(viewer.queue.get(), 5)
                if item.get("type") == "frame":
                    frame = item
                    break
            assert frame and frame["data"]
            await sb.take_over("it-1", 1, user(1, org=1))
            await sb.send_input("it-1", 1, user(1, org=1), {"kind": "mouse", "type": "click", "x": 20, "y": 10})
            await sb.send_input("it-1", 1, user(1, org=1), {"kind": "text", "text": "hello"})
            assert await s.page.eval_on_selector("#q", "e => e.value") == "hello"
        finally:
            await sb.close("it-1")
    asyncio.run(run())
