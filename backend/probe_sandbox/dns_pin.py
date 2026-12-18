"""Scope-checked, pinned DNS for sandbox tools that resolve names themselves (n2).

CLI scanners (nmap, nuclei, httpx, dnsx, Go and Rust tools, anything linked
against libc) ask the resolver in ``/etc/resolv.conf`` before they connect.
On the internal probe network Docker's embedded DNS either cannot answer
external names or, worse, forwards them to the host's resolvers past the
scope. With ``PROBE_DNS_PIN=1`` the runner (shared runner or per-session
worker) instead points ``/etc/resolv.conf`` at this stub (the deployment
bind-mounts ``resolv-pinned.conf``: ``nameserver 127.0.0.1``):

1. a query arrives on 127.0.0.1:53 (UDP or TCP);
2. the stub finds the job that sent it: the socket's uid (``/proc/net``),
   mapped to the job that runs as that uid; in a per-session worker every
   job shares the worker's uid and its session, so the most recent running
   job is used;
3. the query goes through that job's SOCKS5 UDP lane to probe-egress's
   scope-checking resolver (``PROBE_DNS_RESOLVER=true``), which answers
   only for names in the job's scope (or an operator host mapping), with
   addresses that pass the never-list, and pins each address it hands out to
   the name (egress.py ``record_pins``);
4. the tool connects to the address through proxychains, the HTTP proxy or
   transparent capture; probe-egress admits an address only as the name it
   was pinned to, re-checks the name against the job's scope, and connects
   to exactly that address.

Fails closed: no job for the socket, more than one job on a shared uid, an
unreachable egress or a resolver refusal all answer SERVFAIL/REFUSED, and
the runner refuses jobs while pinning is on but the stub is not serving or
``/etc/resolv.conf`` does not point at it.

Only infrastructure names (``PROBE_DNS_PASSTHROUGH``, default the egress
host) are passed to the container's own resolver, so the runner and the
jobs' proxy URLs keep finding probe-egress.
"""

from __future__ import annotations

import socket
import socketserver
import struct
import threading
from typing import Any, Callable, Dict, Iterable, Optional, Tuple

RESOLVER_NAME = "dns.prowl-egress.internal"
DEFAULT_LISTEN = ("127.0.0.1", 53)
MAX_TCP_QUERY = 4096


def qname(message: bytes) -> str:
    labels, pos = [], 12
    try:
        while message[pos]:
            length = message[pos]
            if length & 0xC0:
                return ""
            labels.append(message[pos + 1:pos + 1 + length].decode("ascii"))
            pos += 1 + length
    except (IndexError, UnicodeDecodeError):
        return ""
    return ".".join(labels).lower().rstrip(".")


def refused(query: bytes, rcode: int = 5) -> bytes:
    """REFUSED (or another rcode) with the question echoed; b"" if unparsable."""
    if len(query) < 12:
        return b""
    try:
        flags = 0x8000 | (struct.unpack("!H", query[2:4])[0] & 0x7900) | 0x0080 | rcode
        pos = 12
        if query[4:6] == b"\x00\x01":
            while query[pos]:
                pos += 1 + query[pos]
            pos += 5
            return query[:2] + struct.pack("!HHHHH", flags, 1, 0, 0, 0) + query[12:pos]
        return query[:2] + struct.pack("!HHHHH", flags, 0, 0, 0, 0)
    except (IndexError, struct.error):
        return b""


def resolv_conf_points_at(listen_ip: str, text: Optional[str] = None,
                          path: str = "/etc/resolv.conf") -> bool:
    """True when the first nameserver of resolv.conf is the stub's address."""
    if text is None:
        try:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        except OSError:
            return False
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            return parts[1] == listen_ip
    return False


def forward_plain(upstream: Tuple[str, int], query: bytes, timeout: float = 3.0) -> bytes:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(query, upstream)
        data, _ = sock.recvfrom(65535)
        return data
    finally:
        sock.close()


class PinStub:
    """Answers one query: passthrough for infrastructure names, else the job's lane."""

    def __init__(self, creds_for_uid: Callable[[Optional[int]], Optional[Dict[str, Any]]],
                 passthrough: Iterable[str], upstream: Tuple[str, int],
                 query: Optional[Callable[..., bytes]] = None,
                 forward: Optional[Callable[..., bytes]] = None,
                 uid_for: Optional[Callable[[str, int, str], Optional[int]]] = None) -> None:
        self.creds_for_uid = creds_for_uid
        self.passthrough = {str(n).strip().lower().rstrip(".") for n in passthrough if str(n).strip()}
        self.upstream = upstream
        self.query = query
        self.forward = forward or forward_plain
        self.uid_for = uid_for
        self.stats = {"answered": 0, "refused": 0, "passthrough": 0}
        self._lock = threading.Lock()

    def _count(self, key: str) -> None:
        with self._lock:
            self.stats[key] += 1

    def answer(self, data: bytes, uid: Optional[int]) -> bytes:
        name = qname(data)
        if not name:
            self._count("refused")
            return refused(data, 1)  # FORMERR
        if name in self.passthrough:
            try:
                reply = self.forward(self.upstream, data)
            except OSError:
                self._count("refused")
                return refused(data, 2)
            self._count("passthrough")
            return reply
        creds = self.creds_for_uid(uid)
        if not creds or not creds.get("socks_token"):
            self._count("refused")
            return refused(data, 5)
        try:
            reply = self.query((creds["socks_host"], int(creds["socks_port"])), "job",
                               creds["socks_token"], RESOLVER_NAME, 53, data)
        except OSError:
            self._count("refused")
            return refused(data, 2)
        self._count("answered")
        return reply or refused(data, 2)

    # -- servers -----------------------------------------------------------------
    def serve(self, listen: Tuple[str, int] = DEFAULT_LISTEN) -> Tuple[Any, Any]:
        """Bind UDP and TCP on ``listen`` and serve in daemon threads; raises OSError."""
        stub = self

        class Udp(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                data, sock = self.request
                uid = stub.uid_for(self.client_address[0], self.client_address[1], "udp") \
                    if stub.uid_for else None
                reply = stub.answer(data, uid)
                if reply:
                    sock.sendto(reply, self.client_address)

        class Tcp(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                conn = self.request
                conn.settimeout(10)
                uid = stub.uid_for(self.client_address[0], self.client_address[1], "tcp") \
                    if stub.uid_for else None
                try:
                    while True:
                        head = _recv_exact(conn, 2)
                        if not head:
                            return
                        size = struct.unpack("!H", head)[0]
                        if not 12 <= size <= MAX_TCP_QUERY:
                            return
                        data = _recv_exact(conn, size)
                        if not data:
                            return
                        reply = stub.answer(data, uid)
                        if not reply:
                            return
                        conn.sendall(struct.pack("!H", len(reply)) + reply)
                except OSError:
                    return

        class UdpServer(socketserver.ThreadingUDPServer):
            daemon_threads = True
            allow_reuse_address = True

        class TcpServer(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        # With port 0 (tests), the UDP port the kernel picks may already be
        # taken for TCP; pick again rather than fail (r1: a flaky test).
        attempts = 20 if int(listen[1]) == 0 else 1
        for attempt in range(attempts):
            udp = UdpServer(listen, Udp)
            try:
                tcp = TcpServer((listen[0], udp.server_address[1]), Tcp)
                break
            except OSError:
                udp.server_close()
                if attempt == attempts - 1:
                    raise
        for server, name in ((udp, "dns-pin-udp"), (tcp, "dns-pin-tcp")):
            threading.Thread(target=server.serve_forever, daemon=True, name=name).start()
        return udp, tcp


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return b""
        data += chunk
    return data
