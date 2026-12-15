"""David gap batch 4: the run's persistent browser and live operator takeover."""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.david_exploration import DAVID_MODELS
from app.services.agent.david import activity as act
from app.services.agent.david import agent_worker as aw
from app.services.agent.david import browser as br
from app.services.agent.david import graph_store as gs
from app.services.agent.david import hostlock
from app.services.agent.david import state as S


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


# --- lease and operator control (no browser) ----------------------------------------


def test_one_intent_drives_and_an_asking_intent_keeps_it():
    clock = Clock()
    b = br.RunBrowser("run", clock=clock)
    assert b.gate("i1", "login flow") == ""
    assert "in use by intent i1" in b.gate("i2")
    clock.t += br.LEASE_IDLE_SECONDS + 1
    assert b.gate("i2") == ""            # an idle lease lapses
    assert b.note_ask("i2") and not b.note_ask("i1")
    clock.t += br.LEASE_IDLE_SECONDS + 1
    assert "in use by intent i2" in b.gate("i1")   # held while i2 waits on the operator
    assert b.hold_active()
    b.agent_done("i2")
    assert b.holder == "i2"               # done does not drop a hold
    clock.t += br.operator_timeout() + 1
    assert b.gate("i1") == ""


def test_operator_control_refuses_agents_and_lapses():
    clock = Clock()
    b = br.RunBrowser("run", clock=clock)
    b.take_over()
    assert "operator has taken over" in b.gate("i1")
    assert b.status()["operator_control"]
    clock.t += br.operator_timeout() + 1
    assert b.gate("i1") == "" and not b.status()["operator_control"]
    b.take_over()
    b.hand_back()
    assert b.gate("i1") == ""


def test_request_policy():
    b = br.RunBrowser("run")
    b.scope = {"127.0.0.1", "app.shop.test", "*.cdn.shop.test"}
    assert b.allows("http://127.0.0.1:8080/x") == ""
    assert b.allows("https://a.cdn.shop.test/x.js") == ""
    assert "not in this run's scope" in b.allows("https://evil.test/")
    assert "not in this run's scope" in b.allows("https://127.0.0.2/")
    assert b.allows("data:text/html,hi") == ""
    assert "http(s)" in b.allows("file:///etc/passwd")
    # Human-check providers load only while the operator has control.
    assert b.allows("https://www.google.com/recaptcha/api.js")
    b.take_over()
    assert b.allows("https://www.google.com/recaptcha/api.js") == ""
    assert b.allows("https://evil.test/")
    b.hand_back()
    b.method_check = lambda url, method: "POST /x requires an exact operator-approved path"
    assert "operator-approved" in b.allows("http://127.0.0.1:8080/x", "POST")
    assert b.allows("http://127.0.0.1:8080/x", "GET") == ""


def test_classify_human_check():
    assert br.classify_human_check({"markers": ["g-recaptcha"]}) == "recaptcha"
    assert br.classify_human_check({"frames": ["https://newassets.hcaptcha.com/x"]}) == "hcaptcha"
    assert br.classify_human_check({"scripts": ["https://challenges.cloudflare.com/turnstile/v0/api.js"]}) == "turnstile"
    assert br.classify_human_check({"text": "Please verify you are human to continue"}) == "human_verification"
    assert br.classify_human_check({"forms": [{"inputs": [{"name": "otp_code", "type": "text"}]}]}) == "one_time_code"
    assert br.classify_human_check({"inputs": [{"name": "q", "autocomplete": "one-time-code"}]}) == "one_time_code"
    assert br.classify_human_check({"text": "Welcome", "inputs": [{"name": "email", "type": "email"}]}) == ""


def test_browser_actions_count_as_mutating_by_kind():
    assert act.is_mutating("browser", {"action": "click"})
    assert act.is_mutating("browser", {"action": "evaluate"})
    assert not act.is_mutating("browser", {"action": "navigate"})
    assert not act.is_mutating("browser", {"action": "snapshot"})


# --- the real browser against a local app -------------------------------------------

PAGES = {
    "/login": """<html><head><title>Sign in</title></head><body>
      <form method="post" action="/login"><input id="user" name="username">
      <input id="pw" name="password" type="password"><button id="go" type="submit">Sign in</button></form></body></html>""",
    "/dom": """<html><body><div id="out"></div>
      <script>document.getElementById('out').innerHTML = decodeURIComponent(location.hash.slice(1));</script></body></html>""",
    "/app": """<html><body><div id="d">loading</div>
      <script>fetch('/api/data').then(r => r.json()).then(j => { document.getElementById('d').textContent = 'owner ' + j.owner; });</script>
      <img src="http://other.invalid/pixel.gif"></body></html>""",
    "/captcha": """<html><body><form><div class="g-recaptcha" data-sitekey="k"></div></form>
      <script src="https://www.google.com/recaptcha/api.js"></script></body></html>""",
    "/otp": """<html><body><p>Enter the code we emailed you</p>
      <form method="post" action="/otp"><input name="otp_code" autocomplete="one-time-code"></form></body></html>""",
}


class _Handler(BaseHTTPRequestHandler):
    hits: list = []

    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="text/html", headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        _Handler.hits.append((self.headers.get("Host"), path))
        port = self.server.server_address[1]
        hops = {"/a": "/b", "/b": f"http://localhost:{port}/secret"}
        if path in hops:
            return self._send(302, "", headers={"Location": hops[path]})
        if path == "/home":
            who = "alice" if "sid=alice" in (self.headers.get("Cookie") or "") else "nobody"
            return self._send(200, f"<html><body><h1>Welcome {who}</h1></body></html>")
        if path == "/api/data":
            return self._send(200, json.dumps({"owner": "alice-secret-record"}), "application/json")
        if path in PAGES:
            return self._send(200, PAGES[path])
        return self._send(404, "<html><body>nope</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode()
        if self.path == "/login" and "username=alice" in body:
            return self._send(302, "", headers={"Location": "/home", "Set-Cookie": "sid=alice; Path=/"})
        return self._send(400, "<html><body>bad</body></html>")


@pytest.fixture
def app_url():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def factory():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    for model in DAVID_MODELS:
        model.__table__.create(engine)
    return sessionmaker(bind=engine)


def _chromium_ok() -> bool:
    if not br.enabled():
        return False
    return bool(os.environ.get("AEGIS_CHROMIUM_PATH")) or os.path.isfile("/opt/pw-browsers/chromium")


@pytest.mark.asyncio
@pytest.mark.skipif(not _chromium_ok(), reason="no Chromium for Playwright here")
async def test_run_browser_end_to_end(app_url, factory):
    db = factory()
    run = gs.create_run(db, session_id="s", organization_id=1, user_id=1, objective="x")
    gs.save_run_context(db, run.id, scope_targets=[app_url + "/login"], proof_bar=S.PROOF_BOUND_TRAFFIC)
    it = gs.add_node(db, run.id, kind=S.KIND_INTENT, state=S.INTENT_RUNNING,
                     payload={"summary": "multi-step login and DOM XSS"})

    class TM:
        async def execute(self, tool, args):
            return {"success": True, "output": "{}"}

    tm = TM()
    hostlock.MutationGuard.install(tm, factory, run.id)
    r = aw._Run(db=db, run_id=run.id, intent=it, tools_manager=tm)
    kit = list(aw.WORKER_TOOLS)

    async def call(args):
        return await aw._call_tool(r, "browser", args, kit)

    try:
        # State-changing actions need a read-only baseline on the host first.
        out = await call({"action": "click", "selector": "#go"})
        assert "ok=False" in out
        out = await call({"action": "navigate", "url": app_url + "/login"})
        assert "HTTP 200" in out and "#user" in out and "button 'Sign in' -> #go" in out
        # Multi-step flow across calls: the session persists.
        await call({"action": "type", "selector": "#user", "text": "alice"})
        await call({"action": "type", "selector": "#pw", "text": "pw"})
        out = await call({"action": "click", "selector": "#go"})
        assert "Welcome alice" in out
        out = await call({"action": "navigate", "url": app_url + "/home"})
        assert "Welcome alice" in out
        # DOM XSS: the injected handler fires a dialog the worker can quote.
        out = await call({"action": "navigate",
                          "url": app_url + "/dom#%3Cimg%20src%3Dx%20onerror%3Dalert(document.domain)%3E"})
        out = await call({"action": "console"})
        assert "alert: 127.0.0.1" in out
        # XHR traffic is recorded as citable exchanges; out-of-scope loads are blocked.
        out = await call({"action": "navigate", "url": app_url + "/app"})
        out2 = await call({"action": "wait_for", "text": "owner alice"})
        assert "Recorded exchanges" in out + out2
        rows = db.query(act.DavidActivity).filter_by(run_id=run.id, tool=act.PROBE_EXCHANGE_TOOL).all()
        api = [x for x in rows if x.path == "/api/data"]
        assert api and api[0].status == 200 and "alice-secret-record" in api[0].output
        b = br.get(run.id)
        assert b is not None and any("other.invalid" in x for x in b.blocked)
        out = await call({"action": "navigate", "url": "http://other.invalid/"})
        assert "not in this run's scope" in out
        # A browser activity is citable proof (host and document status).
        nav = [x for x in db.query(act.DavidActivity).filter_by(run_id=run.id, tool="browser").all()
               if x.path == "/home" and x.ok]
        ok, why, _ = aw.verify_bound_finding(db, run.id, it.id, {
            "target": app_url + "/home", "poe_level": 3, "quotes": ["Welcome alice"],
            "traffic": [{"activity_id": nav[0].id, "role": "proof"}]})
        assert ok, why
        # Human checks are detected and handed to the operator.
        out = await call({"action": "navigate", "url": app_url + "/captcha"})
        assert "HUMAN CHECK" in out and "recaptcha" in out
        assert any("google.com" in x for x in b.blocked)
        out = await call({"action": "navigate", "url": app_url + "/otp"})
        assert "one time code" in out
        await aw._apply_reply(r, {"actions": [{"ask_operator": {"question": "Please enter the emailed code"}}]},
                              kit, aw.GenericWorkerConfig())
        p = gs.get_node(db, run.id, it.id).payload
        assert p["browser_handoff"] == "one_time_code" and p["browser_url"].endswith("/otp")
        assert b.hold_active()
        # The operator takes over, types into the page, and hands back.
        b.take_over()
        assert "operator has taken over" in await call({"action": "snapshot"})
        assert await b.operator_input([{"type": "navigate", "url": "http://other.invalid/"}]) != "ok"
        assert await b.operator_input([{"type": "click", "x": 60, "y": 60}, {"type": "type", "text": "123456"}]) == "ok"
        assert await b.operator_input([{"type": "key", "key": "F12"}]) != "ok"
        shot = await b.screenshot()
        assert shot[:2] == b"\xff\xd8"
        b.hand_back()
        out = await call({"action": "evaluate", "script": "() => document.querySelector('[name=otp_code]').value"})
        assert '"123456"' in out
        # Typed operator text is not in any recorded activity's args.
        assert all("123456" not in json.dumps(x.args) for x in db.query(act.DavidActivity).all())
        # The run ends while a worker waits: the browser is kept; otherwise it closes.
        await br.release_run(run.id)
        assert br.get(run.id) is b
        b.hold_until = 0
        await br.release_run(run.id)
        assert br.get(run.id) is None
    finally:
        await br.close(run.id)
        db.close()


@pytest.mark.asyncio
@pytest.mark.skipif(not _chromium_ok(), reason="no Chromium for Playwright here")
async def test_browser_redirect_hops_and_dns_are_checked(app_url, monkeypatch):
    from app.services.agent import egress_guard as EG

    port = int(app_url.rsplit(":", 1)[1])

    async def fake_resolve(host, p):
        return {"lab.shop.test": ["127.0.0.1"], "meta.shop.test": ["169.254.169.254"]}.get(host, [host])

    monkeypatch.setattr(EG, "resolve", fake_resolve)
    from app.core.config import settings

    monkeypatch.setattr(settings, "AGENT_DNS_GUARD_PRIVATE_HOSTS", "lab.shop.test")
    _Handler.hits = []
    b = br.RunBrowser("redir-run")
    b.scope = {"127.0.0.1", "lab.shop.test", "meta.shop.test"}
    try:
        # in scope -> in scope -> localhost: the last hop never leaves.
        res = await b.act({"action": "navigate", "url": app_url + "/a"})
        assert ("127.0.0.1:%d" % port, "/b") in _Handler.hits
        assert not any(h[1] == "/secret" for h in _Handler.hits)
        assert any("localhost is not in" in x for x in b.blocked_recent())
        # A scoped name is connected at its checked (pinned) address.
        res = await b.act({"action": "navigate", "url": f"http://lab.shop.test:{port}/home"})
        assert "Welcome" in res.text
        # A scoped name that resolves to a metadata address is refused.
        res = await b.act({"action": "navigate", "url": f"http://meta.shop.test:{port}/home"})
        assert "Welcome" not in res.text
        assert any("metadata" in x for x in b.blocked_recent())
    finally:
        await b.close()
