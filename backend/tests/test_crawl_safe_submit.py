"""The deep crawl submits read-only forms once, so JavaScript-built requests
(an XML stock check, a search) are observed; it never submits writes."""
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.services.deep_crawl_service import safe_form_submit_allowed


def _form(method="POST", action="https://shop.test/x", label="", types=("text",), **extra):
    return {"method": method, "action": action, "submit_label": label,
            "input_types": list(types), **extra}


@pytest.mark.parametrize("form,allowed", [
    (_form(action="https://shop.test/catalog/product/stock", label="CHECK STOCK",
           types=("hidden", "select-one", "submit")), True),
    (_form("GET", "https://shop.test/catalog", "Search"), True),
    (_form("GET", "https://shop.test/blog/", ""), True),
    (_form(action="https://shop.test/search", label="Go"), True),
    (_form(action="https://shop.test/catalog/cart", label="ADD TO CART"), False),
    (_form(action="https://shop.test/login", label="Log in", types=("text", "password")), False),
    (_form("GET", "https://shop.test/find", "Find", types=("text", "password")), False),
    (_form(action="https://shop.test/blog/post/comment", label="Post Comment"), False),
    (_form(action="https://shop.test/catalog/subscribe", label="Check it out"), False),
    (_form(action="https://shop.test/upload", label="View", types=("file",)), False),
    (_form(action="https://shop.test/report", label="Submit"), False),
    (_form(action="https://shop.test/report", label="Check", form_id="deleteForm"), False),
    (_form("DELETE", "https://shop.test/items", "View"), False),
])
def test_safe_submit_rules(form, allowed):
    assert safe_form_submit_allowed(form) is allowed


PRODUCT = b"""<!doctype html><html><body>
<form id="stockCheckForm" action="/product/stock" method="POST">
  <input type="hidden" name="productId" value="1">
  <select name="storeId"><option value="1">London</option></select>
  <button type="submit">Check stock</button>
</form>
<form id="addToCartForm" action="/cart" method="POST">
  <input type="hidden" name="productId" value="1"><button type="submit">Add to cart</button>
</form>
<div id="out"></div>
<script>
document.getElementById('stockCheckForm').addEventListener('submit', e => {
  e.preventDefault();
  const xml = '<?xml version="1.0"?><stockCheck><productId>1</productId><storeId>1</storeId></stockCheck>';
  fetch('/product/stock', {method: 'POST', headers: {'Content-Type': 'application/xml'}, body: xml})
    .then(r => r.text()).then(t => { document.getElementById('out').textContent = t; });
});
</script></body></html>"""


def _server(posts):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, body, ctype="text/html"):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            self._send(PRODUCT)

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            posts.append((self.path, self.headers.get("Content-Type"), self.rfile.read(length)))
            self._send(b"12", "text/plain")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.mark.skipif(os.environ.get("RUN_ASSESSMENT_BROWSER_TESTS") != "1",
                    reason="Opt-in local Chromium fixture")
@pytest.mark.asyncio
@pytest.mark.parametrize("safe_submit", [True, False])
async def test_crawl_captures_js_xml_stock_check_but_not_cart(monkeypatch, safe_submit):
    pytest.importorskip("playwright")
    from app.services.deep_crawl_service import run_deep_crawl

    monkeypatch.setattr("app.services.agent.assessment_proxy.assessment_proxy_url", lambda: None)
    posts = []
    server = _server(posts)
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        result = await run_deep_crawl({"url": base + "/product", "max_pages": 1, "depth": 0,
                                       "allowed_origin": base, "safe_submit": safe_submit})
    finally:
        server.shutdown()
    assert not [p for p in posts if p[0] == "/cart"]
    stock = [p for p in posts if p[0] == "/product/stock"]
    if not safe_submit:
        assert stock == []
        return
    assert len(stock) == 1
    assert stock[0][1] == "application/xml" and b"<stockCheck>" in stock[0][2]
    ops = [o for o in result["application_operations"] if o.get("path") == "/product/stock"]
    assert ops and ops[0]["method"] == "POST"
