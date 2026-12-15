"""Connect-time egress checks for assessment traffic: DNS and every redirect hop.

Scope checks elsewhere compare host *names*. Two gaps remain without this
module:

* a host name in scope can resolve (or be rebound) to an internal,
  loopback or cloud-metadata address. The name passes; the connection
  reaches our own infrastructure;
* clients that follow redirects themselves check only the first URL, and
  the browser's request routing never sees redirect hops. An in-scope page
  can bounce the client to any host.

This module closes both, for the traffic it is activated for:

* ``address_refusal``: every address a name resolves to must be public,
  unless the operator scoped that exact IP or listed the host in
  ``AGENT_DNS_GUARD_PRIVATE_HOSTS``. Cloud metadata addresses are refused
  always. IP literals pass only through the exact-entry scope rule, which
  the callers already apply;
* ``GuardedBackend``: an httpcore network backend that resolves, checks
  and connects to the checked address (pinned, so a second lookup cannot
  change the answer). TLS still verifies the original host name;
* ``client_kwargs``: for httpx clients that follow redirects, a request
  hook that applies the scope check and the address check to every hop;
* ``ScopedForwardProxy``: a local forward proxy for the browser. Chromium
  sends every connection through it (CONNECT for TLS and WebSockets,
  absolute-form for plain HTTP), so each redirect hop, subresource, IP
  literal and WebSocket is checked, resolved and pinned. Plain HTTP is
  forced to one request per connection so a kept-alive connection cannot
  carry a request for another host. An upstream assessment proxy is chained
  after the checks.

Activation: ``AGENT_DNS_GUARD`` is ``david`` (default: David runs, which call
``activate``), ``all`` (all assessment traffic) or ``off``.
"""

from __future__ import annotations

import asyncio
import contextvars
import ipaddress
import logging
import socket
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

# Never reachable, whatever the scope says.
METADATA_ADDRESSES = frozenset({
    "169.254.169.254", "169.254.170.2", "169.254.169.253", "100.100.100.200",
    "168.63.129.16", "192.0.0.192", "fd00:ec2::254",
})

_manager: contextvars.ContextVar[Optional[Any]] = contextvars.ContextVar("egress_guard_manager", default=None)


class EgressBlocked(ValueError):
    """A connection the egress guard refused."""


def mode() -> str:
    from app.core.config import settings

    m = str(getattr(settings, "AGENT_DNS_GUARD", "david") or "david").strip().lower()
    return m if m in ("off", "david", "all") else "david"


def activate(manager: Any) -> contextvars.Token:
    """Turn the guard on for this task tree (David runs), scoped by ``manager``."""
    return _manager.set(manager)


def deactivate(token: contextvars.Token) -> None:
    _manager.reset(token)


def is_active() -> bool:
    m = mode()
    return m == "all" or (m == "david" and _manager.get() is not None)


def _private_hosts() -> Set[str]:
    from app.core.config import settings

    raw = str(getattr(settings, "AGENT_DNS_GUARD_PRIVATE_HOSTS", "") or "")
    return {h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip()}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def scope_ips(manager: Any = None) -> Set[str]:
    """IP addresses the operator put in scope exactly."""
    m = manager if manager is not None else _manager.get()
    if m is None:
        return set()
    try:
        from app.services.agent.assessment_scope import allowed_hosts

        return {h for h in allowed_hosts(m) if _is_ip(h)}
    except Exception:
        return set()


def address_refusal(host: str, addresses: Iterable[str], allowed_ips: Set[str]) -> str:
    """Why connecting ``host`` at these addresses is refused ('' if it is not)."""
    host = (host or "").lower().rstrip(".").strip("[]")
    addrs = [str(a).split("%", 1)[0] for a in addresses]
    if not addrs:
        return f"{host} did not resolve"
    private_ok = host in _private_hosts()
    for a in addrs:
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            return f"{host} resolved to an unparseable address"
        canon = str(ip)
        mapped = getattr(ip, "ipv4_mapped", None)
        if canon in METADATA_ADDRESSES or (mapped is not None and str(mapped) in METADATA_ADDRESSES):
            return f"{host} resolves to a cloud metadata address ({canon})"
        if _is_ip(host):
            # An IP literal reaches here only after the exact-entry scope check.
            continue
        if not ip.is_global and canon not in allowed_ips and not private_ok:
            return (f"{host} resolves to a non-public address ({canon}); scope that exact IP or list the "
                    f"host in AGENT_DNS_GUARD_PRIVATE_HOSTS to allow it")
    return ""


async def resolve(host: str, port: int) -> List[str]:
    host = host.strip("[]")
    if _is_ip(host):
        return [host]
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    out: List[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in out:
            out.append(addr)
    return out


async def checked_address(host: str, port: int, allowed_ips: Optional[Set[str]] = None) -> str:
    """Resolve ``host`` and return an address to connect to, or raise EgressBlocked."""
    addrs = await resolve(host, port)
    why = address_refusal(host, addrs, scope_ips() if allowed_ips is None else allowed_ips)
    if why:
        raise EgressBlocked(f"Egress guard: {why}")
    return addrs[0]


# ---------------------------------------------------------------------------
# httpx / httpcore
# ---------------------------------------------------------------------------

class GuardedBackend:
    """httpcore network backend that connects only to checked, pinned addresses."""

    def __init__(self, inner: Any, *, always: bool = False) -> None:
        self._inner = inner
        self._always = always

    async def connect_tcp(self, host: str, port: int, timeout: Optional[float] = None,
                          local_address: Optional[str] = None, socket_options: Any = None) -> Any:
        if not self._always and not is_active():
            return await self._inner.connect_tcp(host, port, timeout=timeout, local_address=local_address,
                                                 socket_options=socket_options)
        address = await checked_address(host, port, set() if self._always and not is_active() else None)
        return await self._inner.connect_tcp(address, port, timeout=timeout, local_address=local_address,
                                             socket_options=socket_options)

    async def connect_unix_socket(self, path: str, timeout: Optional[float] = None,
                                  socket_options: Any = None) -> Any:
        raise EgressBlocked("Egress guard: unix sockets are not assessment traffic")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def guard_transport(transport: Any, *, always: bool = False) -> Any:
    """Install the guarded backend on an httpx transport's direct connection pool."""
    pool = getattr(transport, "_pool", None)
    backend = getattr(pool, "_network_backend", None)
    if pool is None or backend is None or isinstance(backend, GuardedBackend):
        return transport
    if type(pool).__name__ != "AsyncConnectionPool":
        # Through a proxy the pool connects to the proxy, not the target; the
        # request hook pre-checks the target instead.
        return transport
    pool._network_backend = GuardedBackend(backend, always=always)
    return transport


def client_kwargs(manager: Any, *, verify: Any = True) -> Dict[str, Any]:
    """Extra ``httpx.AsyncClient`` arguments: per-hop scope and address checks.

    Empty when the guard is not active, so callers behave exactly as before.
    """
    if not is_active():
        return {}
    import httpx

    from app.services.agent.assessment_scope import assert_url_in_scope

    async def check(request: Any) -> None:
        url = str(request.url)
        try:
            host = assert_url_in_scope(manager, url) if manager is not None else (urlsplit(url).hostname or "")
        except ValueError as exc:
            raise EgressBlocked(f"Egress guard: {exc}") from exc
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        await checked_address(host, port, scope_ips(manager))

    transport = guard_transport(httpx.AsyncHTTPTransport(verify=verify, trust_env=False))
    return {"event_hooks": {"request": [check]}, "transport": transport}


# ---------------------------------------------------------------------------
# Scoped forward proxy (browser)
# ---------------------------------------------------------------------------

HostCheck = Callable[[str, int], str]
_MAX_HEAD = 64 * 1024
_HOP_HEADERS = {"proxy-connection", "connection", "keep-alive", "proxy-authorization", "te", "upgrade"}


class ScopedForwardProxy:
    """A local HTTP proxy that admits only checked, pinned connections."""

    def __init__(self, host_check: HostCheck, *, allowed_ips: Callable[[], Set[str]] = set,
                 upstream: Optional[Tuple[str, int]] = None, check_addresses: bool = True) -> None:
        self.host_check = host_check
        self.check_addresses = check_addresses
        self.allowed_ips = allowed_ips
        self.upstream = upstream
        self.server: Optional[asyncio.AbstractServer] = None
        self.port = 0
        self.refused: List[str] = []

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self.server.sockets[0].getsockname()[1])
        return self.port

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
            try:
                await self.server.wait_closed()
            except Exception:
                pass
            self.server = None

    def _refuse(self, what: str, why: str) -> None:
        self.refused.append(f"{what} ({why})"[:300])
        del self.refused[:-100]

    async def _check(self, host: str, port: int) -> str:
        """The address to connect to (direct mode), '' for upstream mode; raises on refusal."""
        why = self.host_check(host, port)
        if why:
            raise EgressBlocked(why)
        if not self.check_addresses:
            return "" if self.upstream else host
        address = await checked_address(host, port, self.allowed_ips())
        return "" if self.upstream else address

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=30)
        except Exception:
            writer.close()
            return
        if len(head) > _MAX_HEAD:
            writer.close()
            return
        try:
            first, _, rest = head.decode("latin-1").partition("\r\n")
            method, target, version = first.split(" ", 2)
        except ValueError:
            await self._reply(writer, 400, "bad request")
            return
        if method.upper() == "CONNECT":
            await self._connect(reader, writer, target, version)
        else:
            await self._forward(reader, writer, method, target, version, rest)

    async def _reply(self, writer: asyncio.StreamWriter, code: int, text: str) -> None:
        body = text.encode()
        try:
            writer.write(f"HTTP/1.1 {code} {text[:60]}\r\nContent-Type: text/plain\r\n"
                         f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
            await writer.drain()
        except Exception:
            pass
        writer.close()

    async def _open(self, host: str, port: int, address: str) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self.upstream:
            return await asyncio.open_connection(*self.upstream)
        return await asyncio.open_connection(address, port)

    async def _connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                       target: str, version: str) -> None:
        host, _, port_s = target.rpartition(":")
        host = host.strip("[]").lower()
        try:
            port = int(port_s)
            address = await self._check(host, port)
            up_r, up_w = await self._open(host, port, address)
        except EgressBlocked as exc:
            self._refuse(f"CONNECT {target}", str(exc))
            await self._reply(writer, 403, "blocked by the egress guard")
            return
        except Exception as exc:
            await self._reply(writer, 502, f"upstream unreachable: {type(exc).__name__}")
            return
        if self.upstream:
            up_w.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            await up_w.drain()
            try:
                answer = await asyncio.wait_for(up_r.readuntil(b"\r\n\r\n"), timeout=30)
            except Exception:
                up_w.close()
                await self._reply(writer, 502, "upstream proxy did not answer")
                return
            if b" 200" not in answer.split(b"\r\n", 1)[0]:
                up_w.close()
                await self._reply(writer, 502, "upstream proxy refused")
                return
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        await self._pipe(reader, writer, up_r, up_w)

    async def _forward(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                       method: str, target: str, version: str, rest: str) -> None:
        parts = urlsplit(target)
        if parts.scheme != "http" or not parts.hostname:
            await self._reply(writer, 400, "only absolute http:// requests or CONNECT")
            return
        host = parts.hostname.lower()
        port = parts.port or 80
        try:
            address = await self._check(host, port)
            up_r, up_w = await self._open(host, port, address)
        except EgressBlocked as exc:
            self._refuse(f"{method} {target[:200]}", str(exc))
            await self._reply(writer, 403, "blocked by the egress guard")
            return
        except Exception as exc:
            await self._reply(writer, 502, f"upstream unreachable: {type(exc).__name__}")
            return
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        line_target = target if self.upstream else path
        headers = [h for h in rest.split("\r\n") if h and h.split(":", 1)[0].strip().lower() not in _HOP_HEADERS]
        # One request per connection: a kept-alive connection cannot carry a
        # second request for another host.
        out = f"{method} {line_target} {version}\r\n" + "".join(h + "\r\n" for h in headers) + "Connection: close\r\n\r\n"
        up_w.write(out.encode("latin-1"))
        await up_w.drain()
        await self._pipe(reader, writer, up_r, up_w, close_after_response=True)

    async def _pipe(self, c_r: asyncio.StreamReader, c_w: asyncio.StreamWriter,
                    u_r: asyncio.StreamReader, u_w: asyncio.StreamWriter, *,
                    close_after_response: bool = False) -> None:
        async def copy(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    data = await src.read(65536)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    dst.close()
                except Exception:
                    pass

        down = asyncio.ensure_future(copy(u_r, c_w))
        up = asyncio.ensure_future(copy(c_r, u_w))
        if close_after_response:
            await down
            up.cancel()
        else:
            await asyncio.wait([down, up], return_when=asyncio.FIRST_COMPLETED)
            for t in (down, up):
                t.cancel()
        for w in (c_w, u_w):
            try:
                w.close()
            except Exception:
                pass


def parse_upstream(url: Optional[str]) -> Optional[Tuple[str, int]]:
    if not url:
        return None
    p = urlsplit(url)
    if not p.hostname or not p.port:
        return None
    return p.hostname, p.port


def scope_host_check(hosts: Callable[[], Sequence[str]], extra: Callable[[str], bool] = lambda h: False) -> HostCheck:
    """A host check for the proxy: exact/wildcard scope (IPs exact only), or ``extra``."""

    def check(host: str, port: int) -> str:
        from app.services.agent.david.browser import host_allowed

        h = host.lower().rstrip(".")
        if host_allowed(h, {s.lower() for s in hosts()}) or extra(h):
            return ""
        return f"{h} is not in scope"

    return check
