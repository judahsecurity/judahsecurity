"""Drives headless Chromium for David inside Judah's probe sandbox.

David puts a line `SPEC = json.loads(...)` in front of this file and sends it
as a browser job. The model never writes any of this: it only names steps, so
an account's session can be used here without the model seeing it. The answer
is one line on stdout.
"""
import json
import re
import time

from prowl_browser import open_browser

MARK = "DAVID-RESULT "
# The runner keeps 20,000 characters of output.
OUTPUT_MAX = 19000
STEP_TIMEOUT = 8000
END = time.monotonic() + float(SPEC.get("seconds") or 60)  # noqa: F821

ELEMENTS = """() => {
  const out = [], seen = new Set();
  const q = (s) => JSON.stringify(String(s));
  for (const e of document.querySelectorAll('input,textarea,select,button,a[href],[role=button],[onclick]')) {
    if (out.length >= 60) break;
    const r = e.getBoundingClientRect();
    if (e.type === 'hidden' || !r.width || !r.height) continue;
    const tag = e.tagName.toLowerCase();
    const text = (e.innerText || e.placeholder || e.getAttribute('aria-label') || '').trim().replace(/\\s+/g, ' ').slice(0, 60);
    let sel = e.id ? '[id=' + q(e.id) + ']' : e.name ? tag + '[name=' + q(e.name) + ']' : text ? tag + ':has-text(' + q(text) + ')' : tag;
    if (seen.has(sel)) continue;
    seen.add(sel);
    const type = tag === 'input' ? ' type=' + e.type : '';
    const href = tag === 'a' ? ' -> ' + e.getAttribute('href').slice(0, 120) : '';
    out.push(sel + type + href + (text && !sel.includes(q(text)) ? ' "' + text + '"' : ''));
  }
  return out;
}"""

SESSION_STORAGE = """() => { const o = {};
  for (let i = 0; i < sessionStorage.length; i++) { const k = sessionStorage.key(i); o[k] = sessionStorage.getItem(k); }
  return o; }"""

# Puts back what the account's app had stored, without undoing later changes.
RESTORE = """(() => { try {
  const all = %s, mine = all[location.origin];
  if (!mine) return;
  for (const [kind, area] of [['local', localStorage], ['session', sessionStorage]])
    for (const [k, v] of Object.entries(mine[kind] || {}))
      if (area.getItem(k) === null) area.setItem(k, v);
} catch (e) {} })()"""


class Stop(Exception):
    """A reason written here, safe to show; never text from the page."""


def left(most):
    ms = (END - time.monotonic()) * 1000
    if ms < 300:
        raise Stop("ran out of time")
    return min(most, ms)


def one_line(text, limit):
    return re.sub(r"\s+", " ", str(text)).strip()[:limit]


def settle(page):
    try:
        page.wait_for_load_state("networkidle", timeout=left(3000))
    except Stop:
        raise
    except Exception:
        pass
    page.wait_for_timeout(300)


def short(exc):
    """The first line of a Playwright error."""
    return one_line(str(exc).split("\n")[0], 200)


def storage(context, page):
    out = {}
    for origin in context.storage_state().get("origins", []):
        out[origin["origin"]] = {"local": {i["name"]: i["value"] for i in origin["localStorage"]}}
    try:
        kept = page.evaluate(SESSION_STORAGE)
        if kept:
            out.setdefault(page.evaluate("location.origin"), {})["session"] = kept
    except Exception:
        pass
    return out


def session(context, page):
    cookies = [{k: c[k] for k in ("name", "value", "domain")} for c in context.cookies()]
    return {"cookies": cookies, "storage": storage(context, page)}


def goto(page, url):
    try:
        return page.goto(url, wait_until="load", timeout=left(20000))
    except Stop:
        raise
    except Exception as exc:
        raise Stop("the page did not load: " + short(exc)) from None


def do_step(page, step):
    action, sel, value = step["action"], step.get("selector") or "", step.get("value") or ""
    timeout = left(STEP_TIMEOUT)
    if action == "goto":
        goto(page, value)
    elif action == "wait":
        page.wait_for_timeout(min(float(value or 1000), timeout))
    elif action == "press" and not sel:
        page.keyboard.press(value)
    else:
        target = page.locator(sel).first
        if action == "click":
            target.click(timeout=timeout)
        elif action == "fill":
            target.fill(value, timeout=timeout)
        elif action == "press":
            target.press(value, timeout=timeout)
        elif action == "select":
            target.select_option(value, timeout=timeout)
        elif action == "wait_for":
            target.wait_for(timeout=timeout)
    settle(page)


def visit(context, page, out):
    response = goto(page, SPEC["url"])  # noqa: F821
    out["status"] = response.status if response else None
    settle(page)
    for n, step in enumerate(SPEC.get("steps") or [], 1):  # noqa: F821
        try:
            do_step(page, step)
        except Stop as exc:
            out["step_error"] = f"step {n} ({step['action']}): {exc}"
            break
        except Exception as exc:
            out["step_error"] = f"step {n} ({step['action']}) failed: {short(exc)}"
            break


def first_visible(page, selectors):
    for sel in selectors:
        for loc in page.locator(sel).all()[:10]:
            try:
                if loc.is_visible() and loc.is_editable():
                    return loc
            except Exception:
                continue
    return None


def wait_visible(page, selectors, ms):
    until = time.monotonic() + left(ms) / 1000
    while time.monotonic() < until:
        found = first_visible(page, selectors)
        if found:
            return found
        page.wait_for_timeout(250)
    return None


PASSWORD = ["input[type=password]"]
USERNAME = [
    "input[autocomplete=username]", "input[type=email]", "input[name*=user i]",
    "input[name*=email i]", "input[name*=login i]", "input[id*=user i]",
    "input[id*=email i]", "input[type=text]", "input:not([type])",
]
CODE = [
    "input[autocomplete=one-time-code]", "input[name*=otp i]", "input[name*=totp i]",
    "input[name*=2fa i]", "input[name*=mfa i]", "input[name*=code i]", "input[id*=otp i]",
    "input[id*=code i]",
]
SUBMIT = re.compile(r"^\s*(log ?in|sign ?in|log ?on|continue|next|submit|verify|confirm)\s*$", re.I)


def submit(page, field):
    """Sends the form `field` is in, once: a second try could lock the account."""
    form = field.locator("xpath=ancestor::form[1]")
    for loc in (form.locator("button[type=submit], input[type=submit], button:not([type])"),
                page.get_by_role("button", name=SUBMIT)):
        for button in loc.all()[:5]:
            if button.is_visible() and button.is_enabled():
                button.click(timeout=left(STEP_TIMEOUT))
                return
    field.press("Enter", timeout=left(STEP_TIMEOUT))


def code_now(codes):
    now = int(time.time()) // 30
    code = codes.get(str(now))
    if not code:
        raise Stop("no one-time code for the current time; check the clocks")
    return code


def login(context, page, out):
    how = SPEC["login"]  # noqa: F821
    named = lambda key: ['input[name=%s]' % json.dumps(how[key])] if how.get(key) else None  # noqa: E731
    user_sel, pass_sel = named("username_field") or USERNAME, named("password_field") or PASSWORD
    goto(page, SPEC["url"])  # noqa: F821
    settle(page)
    user = wait_visible(page, user_sel + pass_sel, 10000)
    if not user:
        raise Stop("no login form appeared on the page")
    user = first_visible(page, user_sel)
    password = first_visible(page, pass_sel)
    if user:
        user.fill(how["username"], timeout=left(STEP_TIMEOUT))
    if not password:
        submit(page, user)
        password = wait_visible(page, pass_sel, 10000)
        if not password:
            raise Stop("no password field appeared after the username")
    password.fill(how["password"], timeout=left(STEP_TIMEOUT))
    before = session(context, page)
    submit(page, password)
    out["submitted"] = True
    codes = how.get("codes") or {}
    code_used = False
    until = time.monotonic() + left(12000) / 1000
    while time.monotonic() < until:
        page.wait_for_timeout(300)
        try:
            if first_visible(page, pass_sel):
                continue
            # A page that is still loading shows neither field.
            settle(page)
            if first_visible(page, pass_sel):
                continue
            field = first_visible(page, named("totp_field") or CODE) if not code_used else None
        except Stop:
            raise
        except Exception:
            continue  # the page is changing
        if not field:
            break
        if not codes:
            raise Stop("the site asks for a one-time code; give the account's totp_secret")
        field.fill(code_now(codes), timeout=left(STEP_TIMEOUT))
        submit(page, field)
        code_used = True
    settle(page)
    out["form_left"] = bool(first_visible(page, pass_sel))
    out["session_changed"] = session(context, page) != before
    if how.get("check_url") and not out["form_left"]:
        response = goto(page, how["check_url"])
        settle(page)
        out["check_status"] = response.status if response else None
        out["check_form"] = bool(first_visible(page, pass_sel))
        if how.get("check_text"):
            out["check_found"] = how["check_text"] in page.content() or how["check_text"] in page.inner_text("body")


def describe(page, out):
    out["url"] = page.url
    out["title"] = one_line(page.title(), 200)
    try:
        out["text"] = page.inner_text("body", timeout=3000)[:8000]
        out["elements"] = page.evaluate(ELEMENTS)
    except Exception:
        out.setdefault("text", "")


def fit(out):
    """The answer as one line the runner will not cut."""
    while True:
        line = json.dumps(out, ensure_ascii=False)
        if len(line) <= OUTPUT_MAX:
            return line
        if out.get("elements"):
            out["elements"] = out["elements"][: len(out["elements"]) // 2]
        elif len(out.get("text") or "") > 500:
            out["text"] = out["text"][: len(out["text"]) // 2]
            out["text_cut"] = True
        elif out.get("session", {}).get("storage"):
            out["session"]["storage"] = {}
            out["storage_dropped"] = True
        elif out.get("console"):
            out["console"] = []
        else:
            return json.dumps({"error": "the page's session is too large to read back"})


def main():
    out = {"dialogs": [], "console": [], "tabs": []}
    options = {"user_agent": SPEC["user_agent"], "extra_http_headers": SPEC.get("headers") or {}}  # noqa: F821
    with open_browser(**options) as context:
        if SPEC.get("cookies"):  # noqa: F821
            context.add_cookies(SPEC["cookies"])  # noqa: F821
        if SPEC.get("storage"):  # noqa: F821
            context.add_init_script(RESTORE % json.dumps(SPEC["storage"]))  # noqa: F821
        page = context.new_page()

        def on_dialog(dialog):
            if len(out["dialogs"]) < 10:
                out["dialogs"].append(f"{dialog.type}: {one_line(dialog.message, 300)}")
            dialog.dismiss()

        def on_console(message):
            if len(out["console"]) < 10:
                out["console"].append(f"{message.type}: {one_line(message.text, 200)}")

        page.on("dialog", on_dialog)
        page.on("console", on_console)
        page.on("pageerror", lambda e: out["console"].append("exception: " + one_line(e, 200))
                if len(out["console"]) < 10 else None)
        page.on("popup", lambda p: out["tabs"].append(p.url[:300]) if len(out["tabs"]) < 5 else None)
        try:
            (login if SPEC.get("login") else visit)(context, page, out)  # noqa: F821
        except Stop as exc:
            out["error"] = str(exc)
        except Exception as exc:
            out["error"] = short(exc)
        try:
            describe(page, out)
            if SPEC.get("keep_session"):  # noqa: F821
                out["session"] = session(context, page)
        except Exception as exc:
            out.setdefault("error", short(exc))
    print(MARK + fit(out))


main()
