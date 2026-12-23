import json, os, sys
from prowl_browser import open_browser

JOB = json.loads("@JOB@")
STATE, LAST = "browser-state.json", "browser-last.json"
STEP_MS = 8000

ELEMENTS = """() => {
  const out = [];
  const q = 'a[href],button,input,select,textarea,summary,[role=button],[role=link],[role=tab],[contenteditable=true],[onclick]';
  for (const e of document.querySelectorAll(q)) {
    if (out.length >= 60) break;
    const r = e.getBoundingClientRect();
    if (e.type !== 'hidden' && (!r.width || !r.height)) continue;
    const tag = e.tagName.toLowerCase();
    const text = (e.innerText || e.getAttribute('aria-label') || e.placeholder || '').trim().slice(0, 60);
    let sel = tag;
    if (e.id) sel = '#' + CSS.escape(e.id);
    else if (e.getAttribute('name')) sel = tag + '[name=' + JSON.stringify(e.getAttribute('name')) + ']';
    else if (text) sel = tag + ':has-text(' + JSON.stringify(text.split('\\n')[0]) + ')';
    out.push([tag, e.type || '', sel, text, (e.getAttribute('href') || '').slice(0, 200)]);
  }
  return out;
}"""


def load(name):
    try:
        with open(name, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def act(page, step):
    a, sel, val = step["action"], step.get("selector") or "", step.get("value") or ""
    if a == "goto":
        r = page.goto(step["url"], wait_until="domcontentloaded", timeout=20000)
        return "status %s" % (r.status if r else "none")
    if a == "wait":
        if sel:
            page.wait_for_selector(sel, timeout=STEP_MS)
        else:
            page.wait_for_timeout(min(int(val or 1000), 15000))
        return "ok"
    if a == "evaluate":
        return json.dumps(page.evaluate(val), default=str, ensure_ascii=False)[:2000]
    if a == "back":
        page.go_back(timeout=STEP_MS)
        return "ok"
    if a == "press" and not sel:
        page.keyboard.press(val)
        return "ok"
    t = page.locator(sel).first
    if a == "click":
        t.click(timeout=STEP_MS)
    elif a == "fill":
        t.fill(val, timeout=STEP_MS)
    elif a == "press":
        t.press(val, timeout=STEP_MS)
    elif a == "select":
        t.select_option(val, timeout=STEP_MS)
    elif a == "check":
        t.check(timeout=STEP_MS)
    elif a == "hover":
        t.hover(timeout=STEP_MS)
    elif a == "text":
        return t.inner_text(timeout=STEP_MS)[:3000]
    else:
        raise ValueError("unknown action " + a)
    return "ok"


def main():
    state, last = load(STATE), load(LAST)
    options = {}
    if state:
        options["storage_state"] = state
    if JOB["headers"]:
        options["extra_http_headers"] = JOB["headers"]
    out = {"steps": [], "dialogs": [], "console": [], "error": None}
    with open_browser(**options) as context:
        if JOB["cookies"]:
            context.add_cookies(JOB["cookies"])
        page = context.new_page()

        def on_dialog(d):
            out["dialogs"].append(("%s: %s" % (d.type, d.message))[:300])
            d.accept(JOB["prompt_text"]) if d.type == "prompt" else d.accept()

        page.on("dialog", on_dialog)
        page.on("console", lambda m: out["console"].append(("%s: %s" % (m.type, m.text))[:300]))
        page.on("pageerror", lambda e: out["console"].append(("uncaught: %s" % e)[:300]))
        steps = JOB["steps"]
        if last and not (steps and steps[0]["action"] == "goto"):
            steps = [{"action": "goto", "url": last["url"]}] + steps
        for step in steps:
            try:
                out["steps"].append([step["action"], True, act(page, step)])
            except Exception as e:
                out["steps"].append([step["action"], False, str(e).split("\n")[0][:300]])
                break
        # A moment for scripts and navigation that the last step set off.
        try:
            page.wait_for_load_state("networkidle", timeout=3000)
        except Exception:
            pass
        try:
            out["url"], out["title"] = page.url, page.title()[:200]
            out["elements"] = page.evaluate(ELEMENTS)
            out["text"] = page.evaluate("() => document.body ? document.body.innerText : ''")
            if page.url.startswith("http"):
                with open(LAST, "w", encoding="utf-8") as f:
                    json.dump({"url": page.url}, f)
            context.storage_state(path=STATE)
        except Exception as e:
            out["error"] = str(e).split("\n")[0][:300]
    # The runner keeps only the first part of the output, which must stay JSON.
    out["dialogs"], out["console"] = out["dialogs"][:20], out["console"][:20]
    room = 6000
    text = out.get("text") or ""
    while True:
        out["text"] = text[:room]
        out["text_length"] = len(text)
        s = json.dumps(out, ensure_ascii=False)
        if len(s) < 18000 or (room == 0 and not out.get("elements")):
            break
        if room:
            room //= 2
        else:
            out["elements"] = out["elements"][: len(out["elements"]) // 2]
    print(s)


main()
