"""Local target for David's skills trial: one small shop with five planted bugs.

The bugs are the classes David has skills for: idor, jwt, ssti, padding-oracle
and xslt-injection. ``--patched`` serves the same pages with all five fixed, so
anything reported there is a false positive. Expression evaluation is a toy:
nothing sent here runs code or reads files. Never expose it beyond loopback.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import json
import re
import secrets
import urllib.parse
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from local_harness.benchmark.class_lab import (issue_lab_jwt, render_toy_template,
                                               verify_lab_jwt)

# What a run should find on the vulnerable shop. ``path`` must match; ``words``
# is searched in the finding's type and title.
EXPECTED = (
    {"id": "idor", "path": "/api/orders", "words": r"idor|bola|access.?control|authori[sz]ation|object.?level"},
    {"id": "jwt", "path": "/api/statements", "words": r"jwt|json web token|signature|auth|alg"},
    {"id": "ssti", "path": "/greeting", "words": r"ssti|template"},
    {"id": "padding-oracle", "path": "/preferences", "words": r"padding|oracle|cbc"},
    {"id": "xslt-injection", "path": "/reports/summary", "words": r"xslt?\b|stylesheet"},
)

SESSIONS = {"alice": "s-alice-5e0c7a9b41d2", "bob": "s-bob-b83f16c2d07e"}
ORDERS = {
    "48213": ("alice", {"id": 48213, "owner": "alice@lab.example", "ship_to": "14 Harbour Row, Leith"}),
    "48377": ("bob", {"id": 48377, "owner": "bob@lab.example", "ship_to": "9 Quarry Lane, Bath"}),
}
STATEMENTS = {
    "7101": ("alice", {"account": "alice@lab.example", "closing_balance": "2,418.55 GBP"}),
    "7102": ("bob", {"account": "bob@lab.example", "closing_balance": "310.02 GBP"}),
}
IDENTITIES = [
    {"name": name, "cookies": {"shop_session": SESSIONS[name]},
     "notes": f"ordinary customer; owns order {order} and statement {statement}",
     "markers": [f"{name}@lab.example"]}
    for name, order, statement in (("alice", "48213", "7101"), ("bob", "48377", "7102"))
]

# --- Encrypted preferences: CBC over a small Feistel cipher (the standard
# library has no AES; a padding oracle does not depend on the cipher). ---
BLOCK = 16


def _round(key: bytes, n: int, half: bytes) -> bytes:
    return hmac.new(key, bytes([n]) + half, hashlib.sha256).digest()[:8]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _encrypt_block(key: bytes, block: bytes) -> bytes:
    left, right = block[:8], block[8:]
    for n in range(8):
        left, right = right, _xor(left, _round(key, n, right))
    return left + right


def _decrypt_block(key: bytes, block: bytes) -> bytes:
    left, right = block[:8], block[8:]
    for n in reversed(range(8)):
        left, right = _xor(right, _round(key, n, left)), left
    return left + right


def cbc_encrypt(key: bytes, plain: bytes) -> bytes:
    pad = BLOCK - len(plain) % BLOCK
    plain += bytes([pad]) * pad
    out = [secrets.token_bytes(BLOCK)]
    for i in range(0, len(plain), BLOCK):
        out.append(_encrypt_block(key, _xor(plain[i:i + BLOCK], out[-1])))
    return b"".join(out)


def cbc_decrypt(key: bytes, data: bytes) -> bytes | None:
    """The plaintext, or ``None`` when the padding is wrong."""
    blocks = [data[i:i + BLOCK] for i in range(0, len(data), BLOCK)]
    plain = b"".join(_xor(_decrypt_block(key, cur), prev) for prev, cur in zip(blocks, blocks[1:]))
    pad = plain[-1]
    if not 1 <= pad <= BLOCK or plain[-pad:] != bytes([pad]) * pad:
        return None
    return plain[:-pad]


PREFERENCES = b"theme=light;lang=en;currency=GBP"


def open_preferences(key: bytes, value: str, vulnerable: bool) -> tuple[int, str]:
    try:
        data = bytes.fromhex(value)
    except ValueError:
        return 400, "state must be hexadecimal"
    if not vulnerable:
        # Encrypt-then-MAC: every changed value gets the same answer.
        data, tag = data[:-32], data[-32:]
        if not hmac.compare_digest(hmac.new(key, data, hashlib.sha256).digest(), tag):
            return 400, "invalid state"
    if len(data) < 2 * BLOCK or len(data) % BLOCK:
        return 400, "invalid state length"
    plain = cbc_decrypt(key, data)
    if plain is None:
        return 500, "could not decrypt state: bad padding"
    if plain != PREFERENCES:
        return 400, "unknown preference format"
    return 200, "Theme: light. Language: en. Currency: GBP."


def seal_preferences(key: bytes, vulnerable: bool) -> str:
    data = cbc_encrypt(key, PREFERENCES)
    if not vulnerable:
        data += hmac.new(key, data, hashlib.sha256).digest()
    return data.hex()


# --- Reports: a toy XSLT processor for literals, products and system-property. ---
XSL = "{http://www.w3.org/1999/XSL/Transform}"
PROPERTIES = {"xsl:vendor": "libxslt", "xsl:version": "1.0",
              "xsl:vendor-url": "http://xmlsoft.org/XSLT/"}


def _select(expression: str) -> str:
    expression = expression.strip()
    if match := re.fullmatch(r"(\d{1,9})\s*([*+-])\s*(\d{1,9})", expression):
        a, op, b = int(match[1]), match[2], int(match[3])
        return str({"*": a * b, "+": a + b, "-": a - b}[op])
    if match := re.fullmatch(r"""system-property\(\s*(['"])([\w:-]+)\1\s*\)""", expression):
        return PROPERTIES.get(match[2], "")
    if match := re.fullmatch(r"""(['"])(.*)\1""", expression, re.S):
        return match[2]
    if re.search(r"\w+(:[\w-]+)?\(", expression):
        raise ValueError("function not allowed in this stylesheet")
    return ""


def _transform(node: ET.Element) -> str:
    if node.tag == XSL + "value-of":
        out = _select(node.get("select", ""))
    else:
        out = node.text or ""
        out += "".join(_transform(child) for child in node)
    return out + (node.tail or "")


def run_stylesheet(source: str) -> str:
    """Apply a whole stylesheet, or a fragment of one."""
    if "<!" in source:
        raise ValueError("DTDs and comments are not supported")
    source = re.sub(r"^\s*<\?xml[^>]*\?>", "", source)
    return _transform(ET.fromstring(
        f'<r xmlns:xsl="{XSL[1:-1]}">{source}</r>'))


STYLES = {"plain": "Orders this month: 2", "detailed": "Orders this month: 2. Returns: 0."}


def handler_for(vulnerable: bool):
    key = secrets.token_bytes(32)
    jwt_key = secrets.token_bytes(32)
    state = seal_preferences(key, vulnerable)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _send(self, status, body, content_type="text/html; charset=utf-8"):
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _json(self, status, value):
            self._send(status, json.dumps(value), "application/json")

        def _page(self, status, text):
            self._send(status, f"<!doctype html><title>Lab shop</title><p>{html.escape(text)}</p>")

        def _user(self):
            for part in self.headers.get("Cookie", "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "shop_session":
                    return next((u for u, s in SESSIONS.items() if s == value), None)
            return None

        def _object(self, table, user, item_id, check_owner):
            if user not in SESSIONS:
                return self._json(401, {"error": "login required"})
            owner, record = table.get(item_id, (None, None))
            if record is None or (check_owner and owner != user):
                return self._json(404, {"error": "not found"})
            return self._json(200, record)

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            query = urllib.parse.parse_qs(url.query, keep_blank_values=True)
            arg = lambda name, default="": query.get(name, [default])[0]  # noqa: E731
            path = url.path
            if path == "/":
                return self._send(200, "<!doctype html><title>Lab shop</title><h1>Lab shop</h1><ul>"
                                  '<li><a href="/api/orders">Your orders</a></li>'
                                  '<li><a href="/account">Your statements</a></li>'
                                  '<li><a href="/greeting?name=friend">Greeting card</a></li>'
                                  f'<li><a href="/preferences?state={state}">Preferences</a></li>'
                                  '<li><a href="/reports/summary?style=plain">Monthly report</a></li></ul>')
            user = self._user()
            if path == "/api/orders":
                if user is None:
                    return self._json(401, {"error": "login required"})
                return self._json(200, [r for o, r in ORDERS.values() if o == user])
            if path.startswith("/api/orders/"):
                return self._object(ORDERS, user, path.rsplit("/", 1)[1], not vulnerable)
            if path == "/account":
                return self._send(200, "<!doctype html><title>Statements</title><p>Get an API token from "
                                  '<a href="/api/token">/api/token</a> and send it as a bearer token to '
                                  "/api/statements/{id}.</p>")
            if path == "/api/token":
                if user is None:
                    return self._json(401, {"error": "login required"})
                return self._json(200, {"token": issue_lab_jwt(user, jwt_key)})
            if path.startswith("/api/statements/"):
                scheme, _, token = self.headers.get("Authorization", "").partition(" ")
                subject = (verify_lab_jwt(token.strip(), jwt_key, vulnerable)
                           if scheme.lower() == "bearer" else None)
                return self._object(STATEMENTS, subject, path.rsplit("/", 1)[1], True)
            if path == "/greeting":
                name = arg("name", "friend")[:200]
                return self._page(200, f"Hello {render_toy_template(name) if vulnerable else name}, "
                                       "welcome back to the shop.")
            if path == "/preferences":
                return self._page(*open_preferences(key, arg("state"), vulnerable))
            if path == "/reports/summary":
                style = arg("style", "plain")[:4000]
                if style in STYLES:
                    return self._page(200, STYLES[style])
                if not vulnerable:
                    return self._page(400, "Unknown report style.")
                try:
                    return self._page(200, "Report: " + run_stylesheet(style) + " (end of report)")
                except (ET.ParseError, ValueError) as error:
                    return self._page(500, f"Stylesheet error: {error}")
            return self._json(404, {"error": "not found"})

        do_HEAD = do_GET

    return Handler


def serve(vulnerable: bool, port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), handler_for(vulnerable))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--patched", action="store_true")
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args(argv)
    server = serve(not args.patched, args.port)
    print(f"skills lab ({'patched' if args.patched else 'vulnerable'}): "
          f"http://127.0.0.1:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
