# A browser a person drives, for David's takeover. The runner passes one JSON
# object per line in, and one back. The job is filled in by David.
import base64
import json
import sys
from urllib.parse import urlsplit

from prowl_browser import open_browser

JOB = json.loads(base64.b64decode("@JOB@"))
WIDTH, HEIGHT = 1200, 760
KEYS = {"Enter", "Tab", "Backspace", "Delete", "Escape", "ArrowLeft", "ArrowRight", "ArrowUp",
        "ArrowDown", "Home", "End", "PageUp", "PageDown", "Control+a"}


def origin(url):
    p = urlsplit(url)
    port = f":{p.port}" if p.port and p.port != {"http": 80, "https": 443}.get(p.scheme) else ""
    return f"{p.scheme}://{p.hostname}{port}"


def act(page, e):
    kind = e.get("type")
    x, y = float(e.get("x") or 0), float(e.get("y") or 0)
    if kind == "click":
        page.mouse.click(x, y, click_count=2 if e.get("double") else 1)
    elif kind == "down":
        page.mouse.move(x, y)
        page.mouse.down()
    elif kind == "move":
        page.mouse.move(x, y)
    elif kind == "up":
        page.mouse.move(x, y)
        page.mouse.up()
    elif kind == "scroll":
        page.mouse.move(x, y)
        page.mouse.wheel(0, float(e.get("dy") or 0))
    elif kind == "text":
        page.keyboard.type(str(e.get("text") or "")[:2000])
    elif kind == "key" and e.get("key") in KEYS:
        page.keyboard.press(e["key"])
    elif kind == "back":
        page.go_back(wait_until="commit")
    elif kind == "goto":
        page.goto(str(e.get("url") or ""), wait_until="commit")


def main():
    home = origin(JOB["url"])
    tokens = {}
    with open_browser(viewport={"width": WIDTH, "height": HEIGHT}) as context:
        context.set_default_timeout(8000)
        context.set_default_navigation_timeout(30000)

        def sent(request):
            # The token an app puts on its own requests.
            value = request.headers.get("authorization")
            if value:
                tokens[origin(request.url)] = value

        context.on("request", sent)
        first = context.new_page()
        note = ""
        try:
            first.goto(JOB["url"], wait_until="commit")
        except Exception as e:
            note = str(e).splitlines()[0][:300]
        for line in sys.stdin:
            ask = json.loads(line)
            # A sign-in window opens on top and closes by itself.
            pages = [p for p in context.pages if not p.is_closed()] or [context.new_page()]
            page = pages[-1]
            if ask.get("do") == "end":
                break
            for e in (ask.get("events") or [])[:50]:
                try:
                    act(page, e)
                    note = ""
                except Exception as error:
                    note = str(error).splitlines()[0][:300]
            out = {"note": note, "width": WIDTH, "height": HEIGHT}
            try:
                # Also lets the browser's own events be handled.
                page.wait_for_timeout(120)
                page = [p for p in context.pages if not p.is_closed()][-1]
                shot = page.screenshot(type="jpeg", quality=55, timeout=8000)
                out.update(image=base64.b64encode(shot).decode(), url=page.url[:500],
                           title=page.title()[:200])
            except Exception as error:
                out["note"] = str(error).splitlines()[0][:300]
            print(json.dumps(out), flush=True)
        # David keeps what belongs to sites in scope.
        out = {"sites": [], "tokens": []}
        if ask.get("save"):
            out["tokens"] = [[k, v] for k, v in tokens.items()]
            urls = [JOB["url"]] + [p.url for p in context.pages if not p.is_closed()]
            for url in urls:
                if not url.startswith("http") or origin(url) in [s["origin"] for s in out["sites"]]:
                    continue
                site = {"origin": origin(url), "storage": [],
                        "cookies": [[c["name"], c["value"]] for c in context.cookies([url])]}
                for page in context.pages:
                    if not page.is_closed() and origin(page.url) == site["origin"]:
                        site["storage"] = page.evaluate("() => Object.entries(localStorage)")[:200]
                        break
                out["sites"].append(site)
        print(json.dumps(out), flush=True)


main()
