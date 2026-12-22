"""HTTP scorer for the Prowl world model (stdlib server, numpy model).

POST /score   {"pairs": [{"context": {...}, "target": {...}}, ...]}  (max 500)
              -> {"untrained": bool, "results": [{surprise, p_refused, p_no_change}]}
GET  /health  -> {"ok": true, "trained": bool, "samples": int}

Every request needs ``Authorization: Bearer $JEPA_TOKEN``. The checkpoint is
read from $JEPA_MODEL_PATH at start-up and again whenever its file changes,
so a training run takes effect without a restart. Without a checkpoint the
server answers "untrained" with neutral values.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from model import WorldModel

logger = logging.getLogger("jepa")
MAX_PAIRS = 500
MAX_BODY = 4 * 1024 * 1024


class State:
    def __init__(self, path: str) -> None:
        self.path = path
        self.model = WorldModel()
        self.mtime = None
        self.lock = threading.Lock()

    def current(self) -> WorldModel:
        try:
            mtime = os.stat(self.path).st_mtime
        except OSError:
            return self.model
        if mtime != self.mtime:
            with self.lock:
                if mtime != self.mtime:
                    try:
                        self.model = WorldModel.load(self.path)
                        logger.info("loaded checkpoint (%d samples)", self.model.samples)
                    except Exception as exc:  # keep serving the previous model
                        logger.warning("checkpoint not loaded: %s", exc)
                    self.mtime = mtime
        return self.model


def make_handler(state: State, token: str):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _reply(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            got = self.headers.get("Authorization", "")
            return bool(token) and hmac.compare_digest(got, f"Bearer {token}")

        def do_GET(self):
            if self.path != "/health":
                return self._reply(404, {"error": "not found"})
            model = state.current()
            return self._reply(200, {"ok": True, "trained": model.trained, "samples": model.samples})

        def do_POST(self):
            if self.path != "/score":
                return self._reply(404, {"error": "not found"})
            if not self._authorized():
                return self._reply(401, {"error": "unauthorized"})
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._reply(413, {"error": "body size"})
            try:
                data = json.loads(self.rfile.read(length))
                pairs = [p for p in data.get("pairs") or [] if isinstance(p, dict)][:MAX_PAIRS]
            except (ValueError, AttributeError):
                return self._reply(400, {"error": "bad json"})
            model = state.current()
            results = [model.score(p.get("context") or {}, p.get("target") or {}) for p in pairs]
            return self._reply(200, {"untrained": not model.trained, "results": results})

    return Handler


def serve(host: str = "0.0.0.0", port: int = 8790) -> None:
    token = os.environ.get("JEPA_TOKEN", "")
    if not token:
        raise SystemExit("JEPA_TOKEN is required")
    state = State(os.environ.get("JEPA_MODEL_PATH", "/data/jepa/model.npz"))
    server = ThreadingHTTPServer((host, port), make_handler(state, token))
    logger.info("jepa scorer on %s:%d", host, port)
    server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    serve(port=int(os.environ.get("JEPA_PORT", "8790")))
