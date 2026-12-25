# Opens a page in the sandbox's browser for David's open_in_browser. The job is
# filled in by David; nothing in it is run as Python. Prints one JSON object.
import base64
import json
from urllib.parse import urlsplit

from prowl_browser import open_browser

JOB = json.loads(base64.b64decode("@JOB@"))
OUTPUT_MAX = 19_000
FIELDS = """() => {
  const seen = [], out = [];
  for (const e of document.querySelectorAll(
      'input,textarea,select,button,a[href],[role=button],[contenteditable=true]')) {
    const box = e.getBoundingClientRect();
    if (!box.width || !box.height || e.type === 'hidden') continue;
    const tag = e.tagName.toLowerCase();
    const label = (e.innerText || e.getAttribute('aria-label') || e.placeholder || '')
      .trim().replace(/\\s+/g, ' ').slice(0, 50);
    let css = '';
    for (const [a, v] of [['id', e.id], ['name', e.getAttribute('name')],
        ['aria-label', e.getAttribute('aria-label')], ['placeholder', e.placeholder]])
      if (!css && v) css = `${tag}[${a}=${JSON.stringify(v)}]`;
    if (!css && label) css = 'text=' + label;
    const line = css + (label && !css.includes(label) ? ' (' + label + ')' : '')
      + (tag === 'a' ? ' -> ' + (e.getAttribute('href') || '').slice(0, 100) : '');
    if (css && !seen.includes(line)) { seen.push(line); out.push(line); }
    if (out.length >= 40) break;
  }
  return out;
}"""


def origin(url):
    p = urlsplit(url)
    return (p.scheme, p.hostname, p.port or {"http": 80, "https": 443}.get(p.scheme))


def main():
    out = {"status": None, "url": "", "title": "", "text": "", "html": [], "fields": [],
           "alerts": [], "errors": [], "steps_done": 0, "error": None}
    home = origin(JOB["url"])
    with open_browser() as context:
        context.set_default_timeout(8000)
        context.set_default_navigation_timeout(40000)
        if JOB["cookies"]:
            context.add_cookies([{"name": n, "value": v, "url": JOB["url"]}
                                 for n, v in JOB["cookies"]])
        if JOB["headers"]:
            extra = {n.lower(): v for n, v in JOB["headers"]}

            def add(route):
                if origin(route.request.url) == home:
                    route.continue_(headers={**route.request.headers, **extra})
                else:
                    route.continue_()

            context.route("**/*", add)
        if JOB["local_storage"]:
            context.add_init_script(
                "if (window === window.top && location.origin === %s) "
                "for (const [k, v] of %s) localStorage.setItem(k, v);"
                % (json.dumps(JOB["origin"]), json.dumps(JOB["local_storage"])))

        def dialog(d):
            at = d.page.url if d.page else ""
            if len(out["alerts"]) < 10:
                out["alerts"].append({"kind": d.type, "message": d.message[:300], "url": at[:500]})
            d.dismiss()

        def note(kind, text):
            line = f"{kind}: {text}"[:250]
            # Requests that failed are listed by David with the reason.
            if len(out["errors"]) < 6 and line not in out["errors"] and "Failed to load" not in line \
                    and "WebSocket connection" not in line:
                out["errors"].append(line)

        def loaded(response):
            r = response.request
            if r.is_navigation_request() and response.frame == page.main_frame:
                out["status"] = response.status

        context.on("dialog", dialog)
        page = context.new_page()
        page.on("response", loaded)
        page.on("pageerror", lambda e: note("script error", e))
        page.on("console", lambda m: note("console", m.text) if m.type == "error" else None)

        def settle(ms=1500):
            # An app that keeps polling is never idle; that is not a failure.
            try:
                page.wait_for_load_state("networkidle", timeout=ms)
            except Exception:
                pass

        doing = "opening the page"
        try:
            page.goto(JOB["url"], wait_until="domcontentloaded")
            settle(4000)
            for i, step in enumerate(JOB["steps"], 1):
                kind, on, value = step["action"], step["selector"], step["value"]
                doing = f"step {i} ({kind})"
                if kind == "goto":
                    page.goto(value, wait_until="domcontentloaded")
                elif kind == "wait":
                    page.wait_for_timeout(int(value))
                elif kind == "fill":
                    page.locator(on).first.fill(value)
                elif kind == "press":
                    page.locator(on or "body").first.press(value)
                elif kind == "select":
                    page.locator(on).first.select_option(value)
                else:
                    page.locator(on).first.click()
                settle()
                out["steps_done"] = i
            doing = "waiting at the end"
            page.wait_for_timeout(JOB["wait_ms"])
        except Exception as e:
            out["error"] = f"{doing} failed: {str(e).splitlines()[0]}"[:300]
        try:
            out["url"] = page.url[:1500]
            out["title"] = page.title()[:200]
            out["text"] = page.evaluate("() => document.body ? document.body.innerText : ''")[:6000]
            out["fields"] = page.evaluate(FIELDS)
            find = JOB["find"]
            if find:
                html = page.content()
                at = html.find(find)
                while at >= 0 and len(out["html"]) < 3:
                    out["html"].append(html[max(0, at - 200):at + len(find) + 200])
                    at = html.find(find, at + 200 + len(find))
        except Exception as e:
            out["error"] = out["error"] or f"reading the page failed: {str(e).splitlines()[0]}"[:300]
    return out


result = main()
# The sandbox keeps the first 20,000 characters of what is printed.
while len(line := json.dumps(result, ensure_ascii=False)) > OUTPUT_MAX:
    if len(result["text"]) > 500:
        result["text"] = result["text"][:len(result["text"]) // 2]
        result["cut"] = True
    else:
        result["fields"], result["html"] = result["fields"][:10], [h[:300] for h in result["html"][:1]]
        result["errors"], result["alerts"] = [], result["alerts"][:3]
        if len(json.dumps(result, ensure_ascii=False)) > OUTPUT_MAX:
            result["text"], result["html"], result["fields"] = "", [], []
            break
print(json.dumps(result, ensure_ascii=False))
