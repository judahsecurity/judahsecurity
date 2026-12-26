"""Ghidra runner sidecar: POST /analyze (raw binary body) -> ProwlExport JSON,
POST /decompile ({"sha256", "addresses"}) -> functions of a file analysed before.

Optional service (docker-compose.ghidra.yml). It runs on an internal-only
network with no egress; the backend reaches it with AGENT_GHIDRA_URL and a
shared bearer token (GHIDRA_RUNNER_TOKEN / AGENT_GHIDRA_TOKEN). One analysis
runs at a time, and its project is kept for a day for /decompile; uploads above
GHIDRA_RUNNER_MAX_BYTES are refused.

Reuses backend/app/services/agent/ghidra_headless.run_local unchanged.
Modelled on ARTEX's ghidra-headless-rest sidecar overlay (independent code).
"""

from __future__ import annotations

import hmac
import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import ghidra_headless

TOKEN = os.environ.get("GHIDRA_RUNNER_TOKEN", "")
MAX_BYTES = int(os.environ.get("GHIDRA_RUNNER_MAX_BYTES", str(300 * 1024 * 1024)))
HEADLESS = os.environ.get("GHIDRA_HEADLESS", "/opt/ghidra/support/analyzeHeadless")
MAX_CPU = int(os.environ.get("GHIDRA_RUNNER_MAX_CPU", "2"))
_LOCK = threading.Semaphore(1)


class Handler(BaseHTTPRequestHandler):
    server_version = "prowl-ghidra-runner/1"

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        if not TOKEN:
            return False
        supplied = self.headers.get("Authorization", "")
        return hmac.compare_digest(supplied, f"Bearer {TOKEN}")

    def do_GET(self):  # noqa: N802
        if self.path == "/health":
            self._send(200, {"ok": os.path.isfile(HEADLESS), "busy": not _LOCK._value})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if self.path == "/decompile":
            return self._decompile()
        if self.path != "/analyze":
            return self._send(404, {"error": "not found"})
        if not self._authorized():
            return self._send(401, {"error": "unauthorized"})
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BYTES:
            return self._send(413, {"error": "missing or oversized body"})
        try:
            timeout = int(self.headers.get("X-Timeout") or ghidra_headless.DEFAULT_TIMEOUT)
        except ValueError:
            timeout = ghidra_headless.DEFAULT_TIMEOUT
        name = "".join(c if c.isalnum() or c in "._-" else "_" for c in
                       (self.headers.get("X-Filename") or "binary"))[:80] or "binary"
        if not _LOCK.acquire(timeout=5):
            return self._send(429, {"error": "an analysis is already running"})
        try:
            with tempfile.TemporaryDirectory(prefix="upload-") as work:
                path = Path(work) / name
                remaining = length
                with open(path, "wb") as out:
                    while remaining:
                        chunk = self.rfile.read(min(1 << 20, remaining))
                        if not chunk:
                            break
                        out.write(chunk)
                        remaining -= len(chunk)
                result = ghidra_headless.run_local(path, headless=HEADLESS, timeout=timeout,
                                                   max_cpu=MAX_CPU)
        finally:
            _LOCK.release()
        self._send(200, result)

    def _decompile(self) -> None:
        if not self._authorized():
            return self._send(401, {"error": "unauthorized"})
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= 4096:
            return self._send(413, {"error": "missing or oversized body"})
        try:
            asked = json.loads(self.rfile.read(length))
            sha256, addresses = str(asked["sha256"]), list(asked["addresses"])
        except (ValueError, KeyError, TypeError):
            return self._send(422, {"error": "sha256 and addresses are needed"})
        if not _LOCK.acquire(timeout=60):
            return self._send(429, {"error": "an analysis is already running"})
        try:
            result = ghidra_headless.decompile_local(sha256, addresses, headless=HEADLESS,
                                                     max_cpu=MAX_CPU)
        except ValueError as exc:
            result = {"ok": False, "error": str(exc)}
        finally:
            _LOCK.release()
        self._send(200, result)

    def log_message(self, fmt, *args):  # keep uploads' names out of logs
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "9090"))), Handler).serve_forever()
