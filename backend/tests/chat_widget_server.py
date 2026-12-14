"""A local stand-in for a site whose AI chat widget keys transcripts by a weak client ID.

Two origins on 127.0.0.1 (different ports), like www.example and api.example:

* site: a page loading ``/widget.js``; the widget fetches a config page whose
  data-* attributes carry the API client id/secret and endpoints, and invents
  its session ID with ``Math.random().toString(36).substring(2, 8)``.
* api: ``POST .../query`` (form field ``encoded_data`` = base64 JSON with
  ``query`` and ``user_session_id``, SSE answer) and
  ``GET .../conversation_message_queue?user_session_id=`` (JSON transcript).

``mode`` picks the API behaviour:

* ``vulnerable``: the key alone returns the transcript (the reported bug),
* ``bound``: the read also needs the cookie the write set (fixed),
* ``feed``: every transcript comes back whatever the key (a different bug; the
  unrelated-key control must stop the proof),
* ``server_key``: the server ignores client keys and stores under its own.
"""

from __future__ import annotations

import base64
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

CLIENT_ID = "c191114dd2834bc3968bd7dc44b761e8"
CLIENT_SECRET = "F096be3428464797Bf2d321287a30948"
API_BASE = "/ra-proxy-app-vpcprod/api/ai-conversation/v1"


def start(mode: str = "vulnerable"):
    store: dict[str, list[dict]] = {}
    cookies: dict[str, str] = {}
    lock = threading.Lock()
    servers: dict[str, ThreadingHTTPServer] = {}

    def api_origin() -> str:
        return f"http://127.0.0.1:{servers['api'].server_address[1]}"

    class Site(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _send(self, body: str, ctype: str):
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/":
                self._send('<!doctype html><html><body><div id="ai-nav"></div>'
                           '<script src="/widget.js"></script></body></html>', "text/html")
            elif path == "/widget.js":
                self._send(
                    'const CONFIG_PAGE="/en-us/config-pages/feedback-config.html";\n'
                    'function sessionId(){let sid=localStorage.getItem("ai_session_id");'
                    'if(!sid){sid=Math.random().toString(36).substring(2, 8);'
                    'localStorage.setItem("ai_session_id", sid);}return sid;}\n'
                    'async function ask(q){const c=await loadConfig();'
                    'const body={query:q,user_session_id:sessionId(),language:"en",region:"US"};'
                    'return fetch(c.queryEndpoint,{method:"POST",headers:{Client_id:c.clientId,'
                    'Client_secret:c.clientSecret},body:"encoded_data="+btoa(JSON.stringify(body))});}\n',
                    "application/javascript")
            elif path == "/en-us/config-pages/feedback-config.html":
                api = api_origin() + API_BASE
                self._send(
                    '<!doctype html><html><body><div class="ai-config" '
                    f'data-api-client-id="{CLIENT_ID}" data-api-client-secret="{CLIENT_SECRET}" '
                    'data-api-correlation-id="ai-nav-aem-prod" '
                    f'data-query-endpoint="{api}/query" '
                    f'data-conversation-state-endpoint="{api}/conversation_message_queue" '
                    f'data-chat-feedback-endpoint="{api}/analytics/feedback"></div></body></html>',
                    "text/html")
            else:
                self.send_response(404)
                self.end_headers()

    class Api(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _json(self, status: int, payload, extra: dict | None = None):
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _authed(self) -> bool:
            return (self.headers.get("Client_id") == CLIENT_ID
                    and self.headers.get("Client_secret") == CLIENT_SECRET)

        def do_POST(self):
            if urlsplit(self.path).path != API_BASE + "/query":
                return self._json(404, {"detail": "Not Found"})
            if not self._authed():
                return self._json(401, {"error": "invalid client"})
            length = int(self.headers.get("Content-Length") or 0)
            form = parse_qs(self.rfile.read(length).decode())
            try:
                doc = json.loads(base64.b64decode(form["encoded_data"][0]))
                key, query = str(doc["user_session_id"]), str(doc["query"])
            except (KeyError, ValueError):
                return self._json(422, {"detail": "bad body"})
            if mode == "server_key":
                key = secrets.token_hex(16)
            answer = "OK"
            with lock:
                store.setdefault(key, []).extend([
                    {"role": "user", "content": query, "metadata": {"source_app": "ra"}},
                    {"role": "assistant", "content": answer, "metadata": {"source_app": "ra"}},
                ])
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            if mode == "bound":
                token = secrets.token_hex(16)
                cookies[key] = token
                self.send_header("Set-Cookie", f"chat_owner={token}; Path=/; HttpOnly")
            self.end_headers()
            for word in answer.split():
                self.wfile.write(f"data: {word}\n\n".encode())
            self.wfile.flush()

        def do_GET(self):
            parts = urlsplit(self.path)
            if parts.path != API_BASE + "/conversation_message_queue":
                return self._json(404, {"detail": "Not Found"})
            if not self._authed():
                return self._json(401, {"error": "invalid client"})
            key = (parse_qs(parts.query).get("user_session_id") or [""])[0]
            if not key:
                return self._json(422, {"detail": [{"type": "missing",
                                                    "loc": ["query", "user_session_id"]}]})
            with lock:
                if mode == "feed":
                    return self._json(200, [m for rows in store.values() for m in rows])
                if mode == "bound":
                    sent = self.headers.get("Cookie") or ""
                    if key not in cookies or f"chat_owner={cookies[key]}" not in sent:
                        return self._json(200, [])
                return self._json(200, store.get(key, []))

    servers["site"] = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    servers["api"] = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    for server in servers.values():
        threading.Thread(target=server.serve_forever, daemon=True).start()
    site = f"http://127.0.0.1:{servers['site'].server_address[1]}"
    return site, api_origin(), store, lambda: [s.shutdown() for s in servers.values()]
