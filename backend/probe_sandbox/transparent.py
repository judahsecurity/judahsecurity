"""Transparent capture for tools that ignore proxy settings (PROBE_TRANSPARENT=1).

Opt-in and experimental (docs/parity/p12-sandbox.md, "T13"). probe-runner,
started with NET_ADMIN, installs nat OUTPUT rules that REDIRECT TCP from job
uids to a local listener. For each redirected connection the listener:

1. reads the original destination (``SO_ORIGINAL_DST``);
2. finds the job: the connecting socket's uid (``/proc/net/tcp``), mapped to
   the job that runs as that uid (with transparent capture on, every job gets
   its own uid, so the mapping is unambiguous);
3. peeks the first bytes for a TLS SNI or an HTTP ``Host`` header, so the
   scope check sees a host name and not only an address;
4. opens a SOCKS5 CONNECT to probe-egress with the job's credential (domain
   name when one was found, else the IP literal, which needs an exact scope
   entry), so scope, ceiling, counts and stream evidence apply exactly as for
   proxychains.

DNS: jobs keep using the container resolver (no route out), so tools that
resolve names themselves fail before connecting; tools given IPs, or names in
``/etc/hosts``, work. UDP is not captured.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
from typing import Callable, Dict, List, Optional, Tuple

SO_ORIGINAL_DST = 80
LISTEN_PORT = 15001
TRANSPARENT_UID_BASE, TRANSPARENT_UID_RANGE = 63000, 1000


def parse_original_dst(raw: bytes) -> Tuple[str, int]:
    """sockaddr_in from getsockopt(SOL_IP, SO_ORIGINAL_DST, 16)."""
    port = struct.unpack("!H", raw[2:4])[0]
    return socket.inet_ntoa(raw[4:8]), port


def original_dst(sock: socket.socket) -> Tuple[str, int]:
    return parse_original_dst(sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16))


def _hex_endpoint(ip: str, port: int) -> str:
    # /proc/net/tcp stores IPv4 addresses as little-endian hex.
    return "%08X:%04X" % (struct.unpack("<I", socket.inet_aton(ip))[0], port)


def uid_for_local_endpoint(ip: str, port: int, proc_text: Optional[str] = None) -> Optional[int]:
    """uid owning the TCP socket whose local endpoint is ip:port."""
    if proc_text is None:
        try:
            with open("/proc/net/tcp", encoding="ascii") as handle:
                proc_text = handle.read()
        except OSError:
            return None
    wanted = _hex_endpoint(ip, port)
    for line in proc_text.splitlines()[1:]:
        fields = line.split()
        if len(fields) > 7 and fields[1].upper() == wanted:
            try:
                return int(fields[7])
            except ValueError:
                return None
    return None


def sniff_host(data: bytes) -> str:
    """TLS SNI or HTTP Host from the first bytes of a stream ("" if none)."""
    if data[:1] == b"\x16" and len(data) > 43:
        try:
            pos = 43
            pos += 1 + data[pos]                                   # session id
            pos += 2 + struct.unpack("!H", data[pos:pos + 2])[0]   # cipher suites
            pos += 1 + data[pos]                                   # compression
            end = pos + 2 + struct.unpack("!H", data[pos:pos + 2])[0]
            pos += 2
            while pos + 4 <= min(end, len(data)):
                kind, length = struct.unpack("!HH", data[pos:pos + 4])
                if kind == 0:
                    name_len = struct.unpack("!H", data[pos + 7:pos + 9])[0]
                    return data[pos + 9:pos + 9 + name_len].decode("ascii").lower()
                pos += 4 + length
        except (IndexError, struct.error, UnicodeDecodeError):
            return ""
        return ""
    head = data.split(b"\r\n\r\n", 1)[0]
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"host":
            host = value.strip().decode("latin-1").lower()
            if host.startswith("["):
                return host[1:host.find("]")]
            return host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return ""


def iptables_rules(egress_ip: str, uid_ranges: List[Tuple[int, int]], port: int = LISTEN_PORT,
                   chain: str = "PROWL_TRANSPARENT") -> List[List[str]]:
    """argv lists that send job-uid TCP (except to probe-egress) to the listener."""
    rules = [["iptables", "-t", "nat", "-N", chain],
             ["iptables", "-t", "nat", "-F", chain],
             ["iptables", "-t", "nat", "-A", chain, "-d", f"{ipaddress.ip_address(egress_ip)}/32", "-j", "RETURN"],
             ["iptables", "-t", "nat", "-A", chain, "-d", "127.0.0.0/8", "-j", "RETURN"]]
    for low, high in uid_ranges:
        rules.append(["iptables", "-t", "nat", "-A", chain, "-p", "tcp", "-m", "owner",
                      "--uid-owner", f"{low}-{high}", "-j", "REDIRECT", "--to-ports", str(port)])
    rules.append(["iptables", "-t", "nat", "-A", "OUTPUT", "-j", chain])
    return rules


def socks_connect(proxy: Tuple[str, int], user: str, password: str, host: str, port: int,
                  timeout: float = 10.0) -> socket.socket:
    """RFC 1928/1929 CONNECT through probe-egress; raises OSError on refusal."""
    sock = socket.create_connection(proxy, timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x02")
        if sock.recv(2) != b"\x05\x02":
            raise OSError("SOCKS auth method refused")
        sock.sendall(b"\x01" + bytes([len(user)]) + user.encode() + bytes([len(password)]) + password.encode())
        if sock.recv(2) != b"\x01\x00":
            raise OSError("SOCKS credential refused")
        try:
            address = b"\x01" + socket.inet_aton(host)
        except OSError:
            address = b"\x03" + bytes([len(host)]) + host.encode("ascii")
        sock.sendall(b"\x05\x01\x00" + address + port.to_bytes(2, "big"))
        reply = sock.recv(10)
        if len(reply) < 2 or reply[1] != 0:
            raise OSError(f"SOCKS connect refused (code {reply[1] if len(reply) > 1 else '?'})")
        return sock
    except Exception:
        sock.close()
        raise


class TransparentListener:
    """Accepts redirected connections and relays them via the job's SOCKS lane."""

    def __init__(self, job_for_uid: Callable[[int], Optional[Dict[str, str]]],
                 port: int = LISTEN_PORT, relay: Optional[Callable] = None) -> None:
        self.job_for_uid = job_for_uid
        self.port = port
        self.relay = relay
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", port))
        self.server.listen(128)

    def serve_forever(self) -> None:
        while True:
            conn, peer = self.server.accept()
            threading.Thread(target=self._handle, args=(conn, peer), daemon=True).start()

    def _handle(self, conn: socket.socket, peer: Tuple[str, int]) -> None:
        upstream = None
        try:
            dst_ip, dst_port = original_dst(conn)
            uid = uid_for_local_endpoint(peer[0], peer[1])
            job = self.job_for_uid(uid) if uid is not None else None
            if not job:
                return
            conn.settimeout(3)
            try:
                first = conn.recv(4096, socket.MSG_PEEK)
            except OSError:
                first = b""
            conn.settimeout(None)
            host = sniff_host(first) or dst_ip
            upstream = socks_connect((job["socks_host"], int(job["socks_port"])), "job",
                                     job["socks_token"], host, dst_port)
            if self.relay is not None:
                self.relay(conn, upstream)
        except OSError:
            return
        finally:
            for item in (upstream, conn):
                if item is not None:
                    try:
                        item.close()
                    except OSError:
                        pass
