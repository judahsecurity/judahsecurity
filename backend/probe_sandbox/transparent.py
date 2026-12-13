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

Routing: probe_net is an internal network with no default route, so a
connect() to an outside address fails (ENETUNREACH) before the nat OUTPUT
hook could redirect it. The runner adds an on-link default route on the probe
interface (never via probe-egress, which forwards packets): a redirected
connection is rewritten to the local listener; anything else only ARPs on the
probe network and fails.

DNS (``PROBE_TRANSPARENT_DNS``, on with transparent capture): UDP/53 from job
uids is redirected to a local stub (``DnsStub``). The stub maps the query to its
job the same way and sends it through the job's SOCKS5 UDP lane to probe-egress's
scope-checking resolver (``PROBE_DNS_RESOLVER=true`` on probe-egress), which
answers A/AAAA only for in-scope names and REFUSED for everything else. The
answers are remembered per job, so a later connection to one of those
addresses carries the name to the scope check even without SNI or Host.
DNS over TCP and other UDP are not captured (TCP/53 to the container resolver
reaches only Docker's embedded DNS, which on an internal network does not
forward).
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

SO_ORIGINAL_DST = 80
LISTEN_PORT = 15001
DNS_PORT = 15053
TRANSPARENT_UID_BASE, TRANSPARENT_UID_RANGE = 63000, 1000
# The name probe-egress's scope-checking resolver answers on (SOCKS UDP lane).
RESOLVER_NAME = "dns.prowl-egress.internal"
MAX_RESOLVED_PER_JOB = 512


def parse_original_dst(raw: bytes) -> Tuple[str, int]:
    """sockaddr_in from getsockopt(SOL_IP, SO_ORIGINAL_DST, 16)."""
    port = struct.unpack("!H", raw[2:4])[0]
    return socket.inet_ntoa(raw[4:8]), port


def original_dst(sock: socket.socket) -> Tuple[str, int]:
    return parse_original_dst(sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16))


def _hex_endpoint(ip: str, port: int) -> str:
    # /proc/net/tcp stores IPv4 addresses as little-endian hex.
    return "%08X:%04X" % (struct.unpack("<I", socket.inet_aton(ip))[0], port)


def uid_for_local_endpoint(ip: str, port: int, proc_text: Optional[str] = None,
                           table: str = "tcp") -> Optional[int]:
    """uid owning the socket whose local endpoint is ip:port.

    ``table`` is ``tcp`` or ``udp``. An unconnected UDP socket is listed with
    the wildcard address, so for UDP 0.0.0.0:port matches too.
    """
    if proc_text is None:
        try:
            with open(f"/proc/net/{table}", encoding="ascii") as handle:
                proc_text = handle.read()
        except OSError:
            return None
    wanted = {_hex_endpoint(ip, port)}
    if table == "udp":
        wanted.add(_hex_endpoint("0.0.0.0", port))
    for line in proc_text.splitlines()[1:]:
        fields = line.split()
        if len(fields) > 7 and fields[1].upper() in wanted:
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
                   chain: str = "PROWL_TRANSPARENT", dns_port: Optional[int] = None) -> List[List[str]]:
    """argv lists that send job-uid TCP (except to probe-egress) to the listener.

    With ``dns_port``, job-uid UDP/53 goes to the DNS stub. That rule comes
    before the loopback exception and the chain is hooked first in OUTPUT, so
    it wins over Docker's own DNAT of 127.0.0.11. The first rule (unhook) may
    fail when the chain is not hooked yet, ``-N`` when it exists; the caller
    ignores those two.
    """
    rules = [["iptables", "-t", "nat", "-D", "OUTPUT", "-j", chain],
             ["iptables", "-t", "nat", "-N", chain],
             ["iptables", "-t", "nat", "-F", chain]]
    if dns_port:
        for low, high in uid_ranges:
            rules.append(["iptables", "-t", "nat", "-A", chain, "-p", "udp", "--dport", "53",
                          "-m", "owner", "--uid-owner", f"{low}-{high}",
                          "-j", "REDIRECT", "--to-ports", str(dns_port)])
    rules += [["iptables", "-t", "nat", "-A", chain, "-d", f"{ipaddress.ip_address(egress_ip)}/32", "-j", "RETURN"],
              ["iptables", "-t", "nat", "-A", chain, "-d", "127.0.0.0/8", "-j", "RETURN"]]
    for low, high in uid_ranges:
        rules.append(["iptables", "-t", "nat", "-A", chain, "-p", "tcp", "-m", "owner",
                      "--uid-owner", f"{low}-{high}", "-j", "REDIRECT", "--to-ports", str(port)])
    rules.append(["iptables", "-t", "nat", "-I", "OUTPUT", "1", "-j", chain])
    return rules


def rule_may_fail(argv: List[str]) -> bool:
    return "-N" in argv or "-D" in argv


def interface_for(ip: str, route_text: Optional[str] = None) -> str:
    """The interface whose connected route covers ip (from /proc/net/route)."""
    if route_text is None:
        with open("/proc/net/route", encoding="ascii") as handle:
            route_text = handle.read()
    target = struct.unpack("<I", socket.inet_aton(ip))[0]
    for line in route_text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8:
            continue
        try:
            dest, mask = int(fields[1], 16), int(fields[7], 16)
        except ValueError:
            continue
        if mask and target & mask == dest:
            return fields[0]
    raise OSError(f"no interface routes to {ip}")


def has_default_route(route_text: Optional[str] = None) -> bool:
    if route_text is None:
        with open("/proc/net/route", encoding="ascii") as handle:
            route_text = handle.read()
    return any(len(f) > 7 and f[1] == "00000000" and f[7] == "00000000"
               for f in (line.split() for line in route_text.splitlines()[1:]))


def onlink_default_route_message(ifindex: int, seq: int = 1) -> bytes:
    """RTM_NEWROUTE: 0.0.0.0/0 on-link (scope link, no gateway) via ifindex."""
    rtmsg = struct.pack("=BBBBBBBBI", socket.AF_INET, 0, 0, 0,
                        254,   # RT_TABLE_MAIN
                        4,     # RTPROT_STATIC
                        253,   # RT_SCOPE_LINK
                        1,     # RTN_UNICAST
                        0)
    attr = struct.pack("=HHI", 8, 4, ifindex)  # RTA_OIF
    body = rtmsg + attr
    flags = 0x1 | 0x4 | 0x400 | 0x200  # REQUEST | ACK | CREATE | EXCL
    return struct.pack("=IHHII", 16 + len(body), 24, flags, seq, 0) + body  # RTM_NEWROUTE


def add_onlink_default_route(ifname: str) -> None:
    """Add the on-link default route (needs NET_ADMIN); an existing one is kept."""
    import errno
    import os

    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    try:
        sock.bind((0, 0))
        sock.send(onlink_default_route_message(socket.if_nametoindex(ifname)))
        reply = sock.recv(4096)
    finally:
        sock.close()
    if len(reply) >= 20 and struct.unpack("=H", reply[4:6])[0] == 2:  # NLMSG_ERROR
        code = -struct.unpack("=i", reply[16:20])[0]
        if code not in (0, errno.EEXIST):
            raise OSError(code, os.strerror(code))


def _socks_auth(sock: socket.socket, user: str, password: str) -> None:
    sock.sendall(b"\x05\x01\x02")
    if sock.recv(2) != b"\x05\x02":
        raise OSError("SOCKS auth method refused")
    sock.sendall(b"\x01" + bytes([len(user)]) + user.encode() + bytes([len(password)]) + password.encode())
    if sock.recv(2) != b"\x01\x00":
        raise OSError("SOCKS credential refused")


def socks_connect(proxy: Tuple[str, int], user: str, password: str, host: str, port: int,
                  timeout: float = 10.0) -> socket.socket:
    """RFC 1928/1929 CONNECT through probe-egress; raises OSError on refusal."""
    sock = socket.create_connection(proxy, timeout=timeout)
    try:
        _socks_auth(sock, user, password)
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


def socks_udp_query(proxy: Tuple[str, int], user: str, password: str, host: str, port: int,
                    payload: bytes, timeout: float = 5.0) -> bytes:
    """One datagram out and its answer back through a SOCKS5 UDP association."""
    control = socket.create_connection(proxy, timeout=timeout)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        _socks_auth(control, user, password)
        control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = control.recv(10)
        if len(reply) < 10 or reply[1] != 0 or reply[3] != 1:
            raise OSError(f"SOCKS UDP associate refused (code {reply[1] if len(reply) > 1 else '?'})")
        relay = (socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:10], "big"))
        if relay[0] == "0.0.0.0":
            relay = (proxy[0], relay[1])
        name = host.encode("ascii")
        udp.settimeout(timeout)
        udp.sendto(b"\x00\x00\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big") + payload,
                   relay)
        data, _ = udp.recvfrom(65535)
    finally:
        udp.close()
        control.close()
    if len(data) < 10 or data[2] != 0:
        raise OSError("bad SOCKS UDP reply")
    atyp = data[3]
    offset = {1: 10, 4: 22}.get(atyp)
    if atyp == 3:
        offset = 7 + data[4]
    if offset is None or len(data) < offset:
        raise OSError("bad SOCKS UDP reply")
    return data[offset:]


def _skip_name(message: bytes, pos: int) -> int:
    while True:
        length = message[pos]
        if length & 0xC0 == 0xC0:
            return pos + 2
        if length == 0:
            return pos + 1
        pos += 1 + length


def dns_qname(message: bytes) -> str:
    labels, pos = [], 12
    while message[pos]:
        length = message[pos]
        labels.append(message[pos + 1:pos + 1 + length].decode("ascii", "replace"))
        pos += 1 + length
    return ".".join(labels).lower()


def dns_answer_addresses(message: bytes) -> Tuple[str, List[str]]:
    """(qname, A/AAAA addresses) of a DNS response; ("", []) if unparsable."""
    try:
        qdcount, ancount = struct.unpack("!HH", message[4:8])
        if qdcount != 1:
            return "", []
        qname = dns_qname(message)
        pos = _skip_name(message, 12) + 4
        addresses = []
        for _ in range(min(ancount, 64)):
            pos = _skip_name(message, pos)
            rtype, _rclass, _ttl, length = struct.unpack("!HHIH", message[pos:pos + 10])
            pos += 10
            rdata = message[pos:pos + length]
            pos += length
            if rtype == 1 and length == 4:
                addresses.append(socket.inet_ntoa(rdata))
            elif rtype == 28 and length == 16:
                addresses.append(socket.inet_ntop(socket.AF_INET6, rdata))
        return qname, addresses
    except (IndexError, struct.error, OSError):
        return "", []


def servfail(query: bytes) -> bytes:
    """SERVFAIL for a query (same id and question, nothing else)."""
    try:
        flags = 0x8000 | (struct.unpack("!H", query[2:4])[0] & 0x7900) | 0x0080 | 2
        if query[4:6] == b"\x00\x01":
            question = query[12:_skip_name(query, 12) + 4]
            return query[:2] + struct.pack("!HHHHH", flags, 1, 0, 0, 0) + question
        return query[:2] + struct.pack("!HHHHH", flags, 0, 0, 0, 0)
    except (IndexError, struct.error):
        return b""


class DnsStub:
    """Answers job DNS queries via probe-egress's scope-checking resolver."""

    def __init__(self, job_for_uid: Callable[[int], Optional[Dict[str, Any]]],
                 port: int = DNS_PORT, query: Optional[Callable[..., bytes]] = None) -> None:
        self.job_for_uid = job_for_uid
        self.query = query or socks_udp_query
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", port))

    def serve_forever(self) -> None:
        while True:
            data, peer = self.sock.recvfrom(65535)
            threading.Thread(target=self.handle, args=(data, peer), daemon=True).start()

    def answer(self, data: bytes, uid: Optional[int]) -> bytes:
        job = self.job_for_uid(uid) if uid is not None else None
        if not job or not job.get("socks_token"):
            return servfail(data)
        try:
            reply = self.query((job["socks_host"], int(job["socks_port"])), "job", job["socks_token"],
                               RESOLVER_NAME, 53, data)
        except OSError:
            return servfail(data)
        qname, addresses = dns_answer_addresses(reply)
        if qname and addresses:
            resolved = job.setdefault("resolved", {})
            if len(resolved) < MAX_RESOLVED_PER_JOB:
                for address in addresses:
                    resolved[address] = qname
        return reply

    def handle(self, data: bytes, peer: Tuple[str, int]) -> None:
        uid = uid_for_local_endpoint(peer[0], peer[1], table="udp")
        reply = self.answer(data, uid)
        if reply:
            try:
                self.sock.sendto(reply, peer)
            except OSError:
                pass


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
            # Name for the scope check: SNI / Host, else the name the job's
            # captured DNS answered this address for, else the bare address.
            host = sniff_host(first) or (job.get("resolved") or {}).get(dst_ip) or dst_ip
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
