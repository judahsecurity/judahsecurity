"""David's browser script (david/crates/david/src/browser.py) in the real
sandbox: relay, recording proxy, runner and Chromium, against a small app."""

import importlib.util
import json
import os
import shutil
import tempfile
import threading
import time
import urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    path = ROOT / "backend/probe_sandbox" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"david_browser_{name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


egress, runner = load("egress"), load("runner")
SCRIPT = (ROOT / "david/crates/david/src/browser.py").read_text()
SANDBOX = str(ROOT / "backend/probe_sandbox")
CHROMIUM = "/opt/pw-browsers/chromium"

pytest.importorskip("playwright")
pytestmark = pytest.mark.skipif(
    not (os.path.exists(CHROMIUM) or os.environ.get("RUN_ASSESSMENT_BROWSER_TESTS") == "1"),
    reason="needs a local Chromium",
)

# A page built by script: two-step login, token kept in localStorage.
SPA = """<!doctype html><title>Shop</title><div id=app></div><script>
const app = document.getElementById('app');
async function home() {
  const r = await fetch('/api/me', {headers: {Authorization: 'Bearer ' + localStorage.getItem('jwt')}});
  app.innerHTML = r.ok ? '<h1>Hello ' + (await r.json()).email + '</h1>' : '<p>Please log in</p>';
}
function form() {
  app.innerHTML = '<form><input name=user type=email><button>Next</button></form>';
  app.querySelector('form').onsubmit = (e) => { e.preventDefault();
    const user = app.querySelector('[name=user]').value;
    app.innerHTML = '<form><input name=pw type=password><button>Sign in</button></form>';
    app.querySelector('form').onsubmit = async (e) => { e.preventDefault();
      const r = await fetch('/api/login', {method: 'POST', body: JSON.stringify({user, pw: app.querySelector('[name=pw]').value})});
      if (!r.ok) { app.insertAdjacentHTML('beforeend', '<p>Wrong password</p>'); return; }
      const j = await r.json();
      if (j.otp) { app.innerHTML = '<form><input name=otp><button>Verify</button></form>';
        app.querySelector('form').onsubmit = async (e) => { e.preventDefault();
          const r = await fetch('/api/login/otp', {method: 'POST', body: app.querySelector('[name=otp]').value});
          if (r.ok) { localStorage.setItem('jwt', (await r.json()).token); location.href = '/'; } }; return; }
      localStorage.setItem('jwt', j.token); location.href = '/'; }; };
}
location.pathname === '/login' ? form() : home();
</script>"""


class App(BaseHTTPRequestHandler):
    otp = None
    posts: list = []

    def log_message(self, *_):
        pass

    def answer(self, status, body, kind="text/html", headers=()):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for h in headers:
            self.send_header(*h)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/api/me":
            ok = self.headers.get("Authorization") == "Bearer jwt-alice-123456789012"
            return self.answer(200 if ok else 401, json.dumps({"email": "alice@example.com"}), "application/json")
        if parts.path == "/search":
            q = parse_qs(parts.query).get("q", [""])[0]
            return self.answer(200, f"<title>s</title><p>Results for {q}</p>")
        if parts.path == "/who":
            c = SimpleCookie(self.headers.get("Cookie", ""))
            return self.answer(200, "sid is " + (c["sid"].value if "sid" in c else "none"))
        return self.answer(200, SPA)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        type(self).posts.append((self.path, body))
        if self.path == "/api/login":
            if json.loads(body) != {"user": "alice@example.com", "pw": 'p"w <1>'}:
                return self.answer(401, "{}")
            if self.otp:
                return self.answer(200, '{"otp": true}')
        elif self.path == "/api/login/otp" and body != self.otp:
            return self.answer(401, "{}")
        return self.answer(200, json.dumps({"token": "jwt-alice-123456789012"}), "application/json")


@pytest.fixture
def sandbox(monkeypatch):
    monkeypatch.setattr(App, "otp", None)
    monkeypatch.setattr(App, "posts", [])
    monkeypatch.setattr(egress, "ALLOW_PRIVATE", True)
    if os.path.exists(CHROMIUM):
        monkeypatch.setenv("PROWL_CHROMIUM_PATH", CHROMIUM)
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", "/opt/pw-browsers")
    elif not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        # A job has its own home, where Playwright would look for its browser.
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(Path.home() / ".cache/ms-playwright"))
    # The job stays the test's own user, which can reach this Python wherever
    # it is installed. test_probe_sandbox covers the unprivileged user.
    monkeypatch.setattr(runner, "_give", lambda *_: None)
    monkeypatch.setattr(runner, "_drop_privileges",
                        lambda *_, cwd="", **__: (os.setsid(), os.chdir(cwd or "/")))
    ws = tempfile.mkdtemp(prefix="david-ws-", dir="/tmp")
    os.chmod(ws, 0o755)
    monkeypatch.setattr(runner, "WORKSPACE_ROOT", os.path.join(ws, "ws"))
    servers = [ThreadingHTTPServer(("127.0.0.1", 0), h)
               for h in (App, egress.ProxyHandler, runner.Handler, egress.RelayHandler)]
    for s in servers:
        s.daemon_threads = True
        threading.Thread(target=s.serve_forever, daemon=True).start()
    app, proxy, run, relay = (s.server_address[1] for s in servers)
    monkeypatch.setattr(egress, "PROXY_HOST", "127.0.0.1")
    monkeypatch.setattr(egress, "PROXY_PORT", proxy)
    monkeypatch.setattr(egress, "RUNNER_URL", f"http://127.0.0.1:{run}")
    monkeypatch.setattr(egress, "RUNNER_TOKEN", "r" * 24)
    monkeypatch.setattr(runner, "RUNNER_TOKEN", "r" * 24)
    monkeypatch.setattr(egress, "RELAY_TOKEN", "t" * 24)
    base = f"http://127.0.0.1:{app}"

    def job(path, post_paths=(), writes=False, **spec):
        spec = {"url": base + path, "user_agent": "test", "seconds": 40, **spec}
        script = (f"import sys, json; sys.path.insert(0, {SANDBOX!r})\n"
                  f"SPEC = json.loads({json.dumps(json.dumps(spec))})\n{SCRIPT}")
        body = {"script": script, "browser": True, "allowed_hosts": ["127.0.0.1"],
                "scope_rules": {"exact": ["127.0.0.1"]}, "timeout_sec": 60, "workspace": "dvb-test0001",
                "method_policy": {"allow_writes": writes, "allow_options": True,
                                  "approved_post_paths": list(post_paths)}}
        req = urllib.request.Request(f"http://127.0.0.1:{relay}/run", json.dumps(body).encode(),
                                     {"Authorization": "Bearer " + "t" * 24})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=80) as r:
            res = json.loads(r.read())
        lines = [x for x in res["stdout"].splitlines() if x.startswith("DAVID-RESULT ")]
        assert lines, res
        return json.loads(lines[0].removeprefix("DAVID-RESULT ")), res

    job.base = base
    yield job
    for s in servers:
        s.shutdown()
    shutil.rmtree(ws, ignore_errors=True)


def login(base, **more):
    return {"username": "alice@example.com", "password": 'p"w <1>', "check_url": base + "/",
            "check_text": "Hello alice@example.com", **more}


def test_script_logs_in_and_the_session_can_be_used_again(sandbox):
    page, res = sandbox("/login", ["/api/login"], login=login(sandbox.base), keep_session=True)
    assert "error" not in page, page
    assert page["submitted"] and page["session_changed"] and page["check_found"]
    assert not page["form_left"]
    assert len(App.posts) == 1  # one attempt, never two
    stored = page["session"]["storage"]
    assert stored[sandbox.base]["local"]["jwt"] == "jwt-alice-123456789012"
    sent = [e["request"]["headers"].get("Authorization") for e in res["exchanges"]
            if e["request"]["url"].endswith("/api/me")]
    assert sent[-1] == "Bearer jwt-alice-123456789012"

    page, _ = sandbox("/", storage=stored)
    assert "Hello alice@example.com" in page["text"]
    page, _ = sandbox("/")
    assert "Please log in" in page["text"]


def test_one_time_code_and_wrong_password(sandbox):
    App.otp = "123456"
    now = int(time.time()) // 30
    codes = {str(now + i): "123456" for i in range(4)}
    paths = ["/api/login", "/api/login/otp"]
    page, _ = sandbox("/login", paths, login=login(sandbox.base, codes=codes))
    assert "error" not in page and page["check_found"], page
    page, _ = sandbox("/login", paths, login=login(sandbox.base))
    assert "totp_secret" in page["error"]
    App.posts.clear()
    page, _ = sandbox("/login", paths, login={**login(sandbox.base), "password": "wrong"})
    assert page["form_left"] and len(App.posts) == 1


def test_a_denied_login_post_is_named(sandbox):
    page, res = sandbox("/login", login=login(sandbox.base))
    assert page["form_left"] and App.posts == []
    # David reads the path out of exactly this wording.
    reasons = [e.get("reason") for e in res["egress"] if e.get("allowed") is False]
    assert "POST /api/login requires an exact operator-approved path" in reasons


def test_steps_dialogs_and_session(sandbox):
    page, _ = sandbox("/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert(%27david-1%27)%3E")
    assert page["dialogs"] == ["alert: david-1"] and page["status"] == 200
    page, _ = sandbox("/search?q=david-1")
    assert page["dialogs"] == [] and "david-1" in page["text"]

    page, _ = sandbox("/login", steps=[
        {"action": "fill", "selector": '[name="user"]', "value": "a@b.c"},
        {"action": "click", "selector": "text=Next"},
        {"action": "wait_for", "selector": "[type=password]"},
        {"action": "click", "selector": "#nothing"}])
    assert "step 4 (click) failed" in page["step_error"]
    assert any(e.startswith('input[name="pw"] type=password') for e in page["elements"])

    page, _ = sandbox("/who", cookies=[{"name": "sid", "value": "s1", "url": sandbox.base + "/"}],
                      keep_session=True)
    assert "sid is s1" in page["text"]
    assert page["session"]["cookies"][0]["value"] == "s1"


def test_a_long_page_still_gives_a_result(sandbox):
    page, _ = sandbox("/search?q=" + "long%20" * 1200, storage={})
    assert page["status"] == 200 and len(page["text"]) > 4000
