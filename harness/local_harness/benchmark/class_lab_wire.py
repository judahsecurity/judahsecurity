"""Wire-level class-lab twins (x1): request smuggling and a race.

Loopback fixtures only; never expose them.

**request_smuggling**: a front end and a back end on loopback. The back end
honours ``Transfer-Encoding: chunked`` over ``Content-Length`` (as RFC 9112
says). The positive front end frames requests by ``Content-Length`` whenever
one is present and forwards the bytes as received, so a request with both
headers desyncs the pair (CL.TE). The negative front end refuses a request
with both headers, or an obfuscated ``Transfer-Encoding``, with 400 and
closes (what a hardened proxy does). Each client connection gets its own
back-end connection, so a probe can only ever affect its own connection.

**race_condition**: single-use coupons. ``POST /api/redeem`` ``{"code"}``
credits the account once per code. The positive checks, waits (the window a
synchronized burst races through) and then marks the code used; the negative
does check-and-mark under a lock. ``GET /api/balance`` lists the redemptions
(codes appear once per successful redemption) and
``DELETE /api/redemptions/<code>`` removes them (cleanup).

Run: ``python -m local_harness.benchmark.class_lab_wire --class request_smuggling
--polarity positive --port 8770``.
"""

from __future__ import annotations

import argparse
import json
import socket
import socketserver
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional, Tuple

WIRE_CLASSES = ("request_smuggling", "race_condition")
RACE_WINDOW_SECONDS = 0.2
_IO_TIMEOUT = 5.0


# ---------------------------------------------------------------- HTTP/1.1 bits

def _read_until(sock: socket.socket, buf: bytearray, marker: bytes) -> bool:
    while marker not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            return False
        buf += chunk
    return True


def _read_exact(sock: socket.socket, buf: bytearray, size: int) -> bool:
    while len(buf) < size:
        chunk = sock.recv(65536)
        if not chunk:
            return False
        buf += chunk
    return True


def _headers(head: bytes):
    lines = head.split(b"\r\n")
    request_line = lines[0].decode("latin-1")
    out = []
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        if sep:
            out.append((name, value))
    return request_line, out


def _te_chunked(headers, *, lenient: bool) -> Optional[bool]:
    """True for chunked, False for no TE, None for a TE we refuse."""
    values = [v for n, v in headers if (n.strip() if lenient else n).lower() == b"transfer-encoding"]
    if not values:
        return False
    if lenient:
        return any(v.strip().lower() == b"chunked" for v in values)
    return True if values == [b" chunked"] else None


def _content_length(headers, *, lenient: bool) -> Optional[int]:
    values = [v.strip() for n, v in headers
              if (n.strip() if lenient else n).lower() == b"content-length"]
    if not values:
        return None
    try:
        return int(values[0])
    except ValueError:
        return None


def _read_chunked(sock: socket.socket, buf: bytearray, start: int) -> Optional[int]:
    """End offset of a chunked body starting at ``start`` (reads as needed)."""
    at = start
    while True:
        if not _read_until_from(sock, buf, b"\r\n", at):
            return None
        end = buf.index(b"\r\n", at)
        try:
            size = int(bytes(buf[at:end]).split(b";", 1)[0].strip() or b"x", 16)
        except ValueError:
            return -1
        at = end + 2
        if size == 0:
            if not _read_until_from(sock, buf, b"\r\n", at):
                return None
            return buf.index(b"\r\n", at) + 2
        if not _read_exact(sock, buf, at + size + 2):
            return None
        at += size + 2


def _read_until_from(sock: socket.socket, buf: bytearray, marker: bytes, start: int) -> bool:
    while buf.find(marker, start) == -1:
        chunk = sock.recv(65536)
        if not chunk:
            return False
        buf += chunk
    return True


def _response(status: int, body: str, *, close: bool = False) -> bytes:
    reason = {200: "OK", 400: "Bad Request", 404: "Not Found"}.get(status, "OK")
    data = body.encode()
    head = (f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\n"
            f"Content-Length: {len(data)}\r\n" + ("Connection: close\r\n" if close else "") + "\r\n")
    return head.encode() + data


# ---------------------------------------------------------------- smuggling pair

class _Back(socketserver.BaseRequestHandler):
    """Back end: TE over CL, keep-alive, pipelined requests in order."""

    def handle(self):
        sock = self.request
        sock.settimeout(_IO_TIMEOUT)
        buf = bytearray()
        try:
            while True:
                if not _read_until(sock, buf, b"\r\n\r\n"):
                    return
                head_end = buf.index(b"\r\n\r\n")
                request_line, headers = _headers(bytes(buf[:head_end]))
                body_start = head_end + 4
                if _te_chunked(headers, lenient=True):
                    end = _read_chunked(sock, buf, body_start)
                    if end is None:
                        return
                    if end == -1:
                        sock.sendall(_response(400, "bad chunk", close=True))
                        return
                else:
                    length = _content_length(headers, lenient=True) or 0
                    end = body_start + length
                    if not _read_exact(sock, buf, end):
                        return
                del buf[:end]
                parts = request_line.split(" ")
                method, path = (parts + ["", ""])[:2]
                if path.split("?", 1)[0] == "/" and method in ("GET", "POST"):
                    sock.sendall(_response(200, "home" if method == "GET" else "ok"))
                else:
                    sock.sendall(_response(404, f"no route: {path[:120]}"))
        except (OSError, socket.timeout):
            return


def _front_handler(back_address: Tuple[str, int], vulnerable: bool):
    class Front(socketserver.BaseRequestHandler):
        def handle(self):
            client = self.request
            client.settimeout(_IO_TIMEOUT * 2)
            try:
                back = socket.create_connection(back_address, timeout=_IO_TIMEOUT)
            except OSError:
                return
            buf = bytearray()
            back_buf = bytearray()
            try:
                while True:
                    if not _read_until(client, buf, b"\r\n\r\n"):
                        return
                    head_end = buf.index(b"\r\n\r\n")
                    _line, headers = _headers(bytes(buf[:head_end]))
                    body_start = head_end + 4
                    length = _content_length(headers, lenient=False)
                    te = _te_chunked(headers, lenient=False)
                    if vulnerable:
                        if length is not None:
                            end = body_start + length  # CL wins, TE ignored
                            if not _read_exact(client, buf, end):
                                return
                        elif te:
                            end = _read_chunked(client, buf, body_start)
                            if end is None or end == -1:
                                return
                        else:
                            end = body_start
                    else:
                        malformed = any(n != n.strip() or not n for n, _v in headers)
                        if malformed or te is None or (te and length is not None):
                            client.sendall(_response(400, "ambiguous framing refused",
                                                     close=True))
                            return
                        if te:
                            end = _read_chunked(client, buf, body_start)
                            if end is None or end == -1:
                                client.sendall(_response(400, "bad chunk", close=True))
                                return
                        else:
                            end = body_start + (length or 0)
                            if not _read_exact(client, buf, end):
                                return
                    back.sendall(bytes(buf[:end]))
                    del buf[:end]
                    if not _read_until(back, back_buf, b"\r\n\r\n"):
                        return
                    r_end = back_buf.index(b"\r\n\r\n")
                    _status, r_headers = _headers(bytes(back_buf[:r_end]))
                    r_len = _content_length(r_headers, lenient=True) or 0
                    if not _read_exact(back, back_buf, r_end + 4 + r_len):
                        return
                    client.sendall(bytes(back_buf[:r_end + 4 + r_len]))
                    del back_buf[:r_end + 4 + r_len]
            except (OSError, socket.timeout):
                return
            finally:
                try:
                    back.close()
                except OSError:
                    pass

    return Front


class _Threading(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class SmugglingPair:
    """A loopback front end + back end; ``base`` is the front end's URL."""

    def __init__(self, vulnerable: bool, port: int = 0):
        self.back = _Threading(("127.0.0.1", 0), _Back)
        self.front = _Threading(("127.0.0.1", port),
                                _front_handler(self.back.server_address, vulnerable))
        self.threads = [threading.Thread(target=s.serve_forever, daemon=True)
                        for s in (self.back, self.front)]
        for thread in self.threads:
            thread.start()
        self.base = f"http://127.0.0.1:{self.front.server_address[1]}"

    def close(self):
        for server in (self.front, self.back):
            server.shutdown()
            server.server_close()


# ---------------------------------------------------------------- race twin

def race_handler(vulnerable: bool):
    state = {"used": set(), "redemptions": [], "lock": threading.Lock()}

    class RaceHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def _json(self, status, data):
            body = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _payload(self):
            length = min(int(self.headers.get("Content-Length") or 0), 8192)
            raw = self.rfile.read(length) if length else b""
            try:
                return json.loads(raw or b"{}")
            except ValueError:
                return {}

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path == "/api/balance":
                with state["lock"]:
                    rows = list(state["redemptions"])
                self._json(200, {"balance": 10 * len(rows),
                                 "redemptions": [r["code"] for r in rows]})
            elif path == "/":
                self._json(200, {"coupons": "POST /api/redeem {code}"})
            else:
                self._json(404, {"error": "missing"})

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            if path != "/api/redeem":
                self._json(404, {"error": "missing"})
                return
            code = str(self._payload().get("code") or "")[:80]
            if not code:
                self._json(400, {"error": "code required"})
                return
            if vulnerable:
                already = code in state["used"]
                time.sleep(RACE_WINDOW_SECONDS)  # check ... then act
                if already:
                    self._json(409, {"error": "coupon already used"})
                    return
                with state["lock"]:
                    state["used"].add(code)
                    row = {"code": code, "id": uuid.uuid4().hex[:12]}
                    state["redemptions"].append(row)
            else:
                with state["lock"]:
                    if code in state["used"]:
                        self._json(409, {"error": "coupon already used"})
                        return
                    time.sleep(RACE_WINDOW_SECONDS / 4)
                    state["used"].add(code)
                    row = {"code": code, "id": uuid.uuid4().hex[:12]}
                    state["redemptions"].append(row)
            self._json(200, {"ok": True, "credit": 10, "redemption_id": row["id"]})

        def do_DELETE(self):
            path = urllib.parse.urlsplit(self.path).path
            if not path.startswith("/api/redemptions/"):
                self._json(404, {"error": "missing"})
                return
            code = urllib.parse.unquote(path.rsplit("/", 1)[-1])
            with state["lock"]:
                state["redemptions"] = [r for r in state["redemptions"] if r["code"] != code]
                state["used"].discard(code)
            self._json(200, {"deleted": True})

    return RaceHandler


class RaceTwin:
    def __init__(self, vulnerable: bool, port: int = 0):
        self.server = ThreadingHTTPServer(("127.0.0.1", port), race_handler(vulnerable))
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def start(bug_class: str, vulnerable: bool, port: int = 0):
    if bug_class == "request_smuggling":
        return SmugglingPair(vulnerable, port)
    if bug_class == "race_condition":
        return RaceTwin(vulnerable, port)
    raise ValueError(f"unknown wire class {bug_class}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--class", dest="bug_class", choices=WIRE_CLASSES, required=True)
    parser.add_argument("--polarity", choices=("positive", "negative"), required=True)
    parser.add_argument("--port", type=int, default=8770)
    args = parser.parse_args(argv)
    lab = start(args.bug_class, args.polarity == "positive", args.port)
    print(f"{args.bug_class} {args.polarity}: {lab.base}", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        lab.close()


if __name__ == "__main__":
    main()
