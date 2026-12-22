"""Per-run local governed forward proxy for traffic Prowl does not send itself.

The egress governor (``egress_governor.py``) lives in this process, so
external CLIs (nuclei, katana, ffuf, ...) and the Playwright browser, which
open their own connections, never reached it. Modeled on ARTEX's per-task
egress proxy, this module gives each run its own HTTP/HTTPS forward proxy:

* bound to ``127.0.0.1`` on an ephemeral port, started lazily per governor
  key (profile, organization, session, run) and shut down when that run's
  governor is dropped (idle eviction, ``drop_governor`` or ``reset``);
* each proxy requires its own random ``Proxy-Authorization`` credential, so
  another run (or any other local process) cannot borrow its scope;
* every destination passes the session's assessment scope rule
  (``assessment_scope.host_in_scope``) before anything is sent; a hostname
  that resolves to a loopback, link-local, unspecified, multicast or cloud
  metadata address is refused unless that exact host is in scope, and the connection is
  pinned to the address that was checked;
* the same governor as in-process traffic paces it:
  - plain HTTP is governed per request (token bucket, concurrency slot until
    the response headers arrive, 429/503 cooldown from the status and
    ``Retry-After``);
  - a ``CONNECT`` tunnel is governed per connection: opening it takes a token
    and a concurrency slot for that host, held until the tunnel closes (idle
    tunnels are closed after ``TUNNEL_IDLE_SECONDS`` so a keep-alive
    connection cannot sit on a slot). The proxy cannot see status codes
    inside TLS, so a tunnel never starts a cooldown itself, but it waits out
    one started by any other traffic to that host;
* traffic is chained to the assessment proxy (``AEGIS_ASSESSMENT_PROXY_URL``)
  when one is configured, otherwise sent directly.

It exists only when ``AGENT_EGRESS_PROFILE`` is not ``passthrough`` and the
caller is inside an agent run (some of organization / session / run is set),
so default behaviour is unchanged. Raw-TCP scanners (naabu, masscan, nmap,
testssl, sslyze, hydra) cannot use an HTTP proxy and are not covered.
"""

from __future__ import annotations

import asyncio
import base64
import contextvars
import hmac
import ipaddress
import logging
import os
import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.services.agent import egress_governor

logger = logging.getLogger(__name__)

HEAD_LIMIT = 64 * 1024
CONNECT_TIMEOUT_SECONDS = 15.0
RESPONSE_HEAD_TIMEOUT_SECONDS = 120.0
TUNNEL_IDLE_SECONDS = 15.0
BODY_IDLE_SECONDS = 60.0
_CHUNK = 65536
_REALM = "prowl-egress"
_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-connection", "proxy-authorization",
    "proxy-authenticate", "te", "trailer", "upgrade",
}
# Out-of-band interaction hosts (interactsh / collaborator) scanners register
# with; the same suffixes the probe sandbox allows (custom_probe.OOB_HOST_SUFFIXES).
_OOB_HOST_SUFFIXES = (
    "interact.sh", "oast.fun", "oast.pro", "oast.live", "oast.site", "oast.online",
    "oast.me", "oastify.com", "burpcollaborator.net",
)
_METADATA_ADDRESSES = {"169.254.169.254", "100.100.100.200", "fd00:ec2::254"}


# -- scope published by assessment_scope.register_scope -----------------------
_published_scope: dict[tuple, set[str]] = {}
_published_lock = threading.Lock()


def _session_key() -> tuple:
    org, session, _run = egress_governor.current_scope()
    return (org, session)


def publish_scope(hosts) -> None:
    """Share the session's registered assessment hosts with its forward proxy."""
    key = _session_key()
    if key == (None, None):
        return
    with _published_lock:
        _published_scope.setdefault(key, set()).update(
            str(h).strip().lower().rstrip(".") for h in hosts if str(h or "").strip())


def published_scope(key: tuple) -> set[str]:
    with _published_lock:
        return set(_published_scope.get(key, ()))


def _host_of(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urlsplit(text if "://" in text else f"https://{text}")
    return (parsed.hostname or "").strip().lower().rstrip(".")


def _context_scope_hosts() -> tuple[set[str], frozenset[str] | None]:
    """(extra hosts, autonomy limit hosts or None) from the caller's context."""
    extra: set[str] = set()
    seed = egress_governor._context_value("app.services.agent.tools", "current_seed_target")
    if _host_of(seed or ""):
        extra.add(_host_of(seed))
    limits = egress_governor._context_value("app.services.agent.autonomy_limits",
                                            "current_autonomy_limits")
    limit_hosts = None
    if limits is not None and getattr(limits, "allowed_hosts", None):
        limit_hosts = frozenset(_host_of(h) or str(h).lower() for h in limits.allowed_hosts)
    return extra, limit_hosts


# -- the proxy -----------------------------------------------------------------
class _Refused(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass
class ForwardProxy:
    key: tuple
    governor: egress_governor.EgressGovernor
    upstream: str | None = None
    context: contextvars.Context | None = None
    extra_hosts: set = field(default_factory=set)
    limit_hosts: frozenset | None = None
    username: str = field(default_factory=lambda: "prowl")
    password: str = field(default_factory=lambda: secrets.token_urlsafe(18))
    stats: dict = field(default_factory=lambda: {"connections": 0, "requests": 0, "tunnels": 0,
                                                 "refused": 0, "upstream_errors": 0})

    def __post_init__(self) -> None:
        self.port = 0
        self.closed = False
        self._server: asyncio.base_events.Server | None = None
        self._writers: set[asyncio.StreamWriter] = set()
        self._expected_auth = "Basic " + base64.b64encode(
            f"{self.username}:{self.password}".encode()).decode()

    # -- addresses --------------------------------------------------------
    @property
    def address(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def url(self) -> str:
        """Proxy URL with the credential, for HTTP(S)_PROXY and -proxy flags."""
        return f"http://{self.username}:{self.password}@127.0.0.1:{self.port}"

    def browser_option(self) -> dict:
        return {"server": self.address, "username": self.username, "password": self.password}

    @property
    def live(self) -> bool:
        return not self.closed and self._server is not None

    # -- scope ------------------------------------------------------------
    def scope_hosts(self) -> set[str]:
        if self.limit_hosts:
            return set(self.limit_hosts)
        return published_scope((self.key[1], self.key[2])) | set(self.extra_hosts)

    def has_scope(self) -> bool:
        return bool(self.scope_hosts())

    def check_host(self, host: str) -> set[str]:
        from app.services.agent.assessment_scope import host_in_scope

        host = str(host or "").strip().lower().rstrip(".")
        scope = self.scope_hosts()
        if not scope:
            raise _Refused(403, "no assessment network scope is registered for this run")
        if host_in_scope(host, scope):
            return scope
        if not self.limit_hosts and any(host == s or host.endswith("." + s)
                                        for s in _OOB_HOST_SUFFIXES):
            return scope
        raise _Refused(403, f"out-of-scope network destination blocked: {host}")

    async def _resolve_checked(self, host: str, port: int, scope: set[str]) -> str:
        """Resolve once, refuse special-use addresses not explicitly in scope,
        and return the address to connect to (pinned against rebinding)."""
        bare = host[1:-1] if host.startswith("[") else host
        try:
            literal = ipaddress.ip_address(bare)
        except ValueError:
            literal = None
        if literal is not None:
            addresses = [str(literal)]
        else:
            loop = asyncio.get_running_loop()
            try:
                infos = await loop.getaddrinfo(bare, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise _Refused(502, f"cannot resolve {bare}: {exc.strerror or exc}") from exc
            addresses = list(dict.fromkeys(info[4][0] for info in infos))
        exact = bare in scope
        for address in addresses:
            ip = ipaddress.ip_address(address.split("%", 1)[0])
            # Unwrap IPv4-mapped / NAT64 / 6to4 so ::ffff:169.254.169.254 or
            # 64:ff9b::7f00:1 cannot reach metadata or loopback.
            inner = ip.ipv4_mapped if ip.version == 6 else None
            if ip.version == 6 and inner is None:
                if ip in ipaddress.ip_network("64:ff9b::/96"):
                    inner = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
                elif ip.sixtofour is not None:
                    inner = ip.sixtofour
            special = any(
                str(x) in _METADATA_ADDRESSES or x.is_loopback or x.is_link_local
                or x.is_unspecified or x.is_multicast or x.is_reserved
                for x in (ip, inner) if x is not None)
            if special and not exact:
                raise _Refused(403, f"{bare} resolves to a special-use address ({ip}); "
                                    "only an exact scope entry admits it")
        if not addresses:
            raise _Refused(502, f"cannot resolve {bare}")
        return addresses[0]

    # -- lifecycle ----------------------------------------------------------
    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0, limit=HEAD_LIMIT)
        self.port = self._server.sockets[0].getsockname()[1]
        logger.info("egress forward proxy for %s listening on 127.0.0.1:%s (upstream=%s)",
                    self.key, self.port, "assessment proxy" if self.upstream else "direct")

    async def aclose(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self._server is not None:
            self._server.close()
        for writer in list(self._writers):
            writer.close()
        self._writers.clear()
        logger.info("egress forward proxy for %s closed (%s)", self.key, self.stats)

    # -- connection handling -----------------------------------------------
    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._writers.add(writer)
        self.stats["connections"] += 1
        try:
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
            except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
                return
            method, target, version, headers = _parse_head(head)
            if not method:
                await _respond(writer, 400, "bad request")
                return
            if not self._authorized(headers):
                await _respond(writer, 407, "proxy authentication required",
                               extra=[("Proxy-Authenticate", f'Basic realm="{_REALM}"')])
                return
            try:
                if method == "CONNECT":
                    await self._tunnel(target, reader, writer)
                else:
                    await self._forward(method, target, version, headers, reader, writer)
            except _Refused as refused:
                self.stats["refused" if refused.status == 403 else "upstream_errors"] += 1
                if refused.status == 403:
                    logger.warning("egress forward proxy %s refused: %s", self.key, refused.reason)
                    host, port = _decision_host(method, target)
                    self._audit(host, port, method, False, refused.reason)
                await _respond(writer, refused.status, refused.reason)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        except Exception:
            logger.debug("egress forward proxy connection failed", exc_info=True)
        finally:
            self._writers.discard(writer)
            writer.close()

    def _audit(self, host: str, port: int | str, method: str, allowed: bool, reason: str = "") -> None:
        from app.services.agent import egress_audit

        run_id = self.key[3] if isinstance(self.key, tuple) and len(self.key) > 3 else None
        try:
            egress_audit.record(source="forward_proxy", host=host, port=port, method=method,
                                allowed=allowed, reason=reason, run_id=run_id)
        except Exception:
            logger.debug("egress audit record failed", exc_info=True)

    def _authorized(self, headers: list[tuple[str, str]]) -> bool:
        supplied = next((v for k, v in headers if k.lower() == "proxy-authorization"), "")
        return hmac.compare_digest(supplied.strip().encode(), self._expected_auth.encode())

    def _record(self, event: dict | None) -> None:
        if not event:
            return
        context = self.context or contextvars.copy_context()
        threading.Thread(target=context.copy().run, args=(egress_governor.record_backoff, event),
                         daemon=True).start()

    async def _open_upstream(self, host: str, port: int, scope: set[str], *, tunnel: bool):
        """Connection to the target (pinned) or through the assessment proxy."""
        if self.upstream:
            parts = urlsplit(self.upstream)
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(parts.hostname, parts.port), CONNECT_TIMEOUT_SECONDS)
            except (TimeoutError, OSError) as exc:
                raise _Refused(502, f"assessment proxy unreachable: {type(exc).__name__}") from exc
            if tunnel:
                authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
                writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                await writer.drain()
                try:
                    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),
                                                  CONNECT_TIMEOUT_SECONDS)
                except (TimeoutError, asyncio.IncompleteReadError, ConnectionError) as exc:
                    writer.close()
                    raise _Refused(502, "assessment proxy closed the tunnel") from exc
                status = _status_of(head)
                if status != 200:
                    writer.close()
                    raise _Refused(502, f"assessment proxy refused CONNECT ({status})")
            return reader, writer
        address = await self._resolve_checked(host, port, scope)
        try:
            return await asyncio.wait_for(asyncio.open_connection(address, port),
                                          CONNECT_TIMEOUT_SECONDS)
        except (TimeoutError, OSError) as exc:
            raise _Refused(502, f"cannot connect to {host}:{port}: {type(exc).__name__}") from exc

    async def _tunnel(self, target: str, reader, writer) -> None:
        host, port = _split_authority(target, default_port=443)
        if not host:
            raise _Refused(400, "bad CONNECT target")
        scope = self.check_host(host)
        url = f"{'http' if port == 80 else 'https'}://{_bracket(host)}:{port}"
        await self.governor.acquire_async(url)
        try:
            up_reader, up_writer = await self._open_upstream(host, port, scope, tunnel=True)
            self.stats["tunnels"] += 1
            self._audit(host, port, "CONNECT", True)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            self._writers.add(up_writer)
            try:
                await _splice(reader, writer, up_reader, up_writer, TUNNEL_IDLE_SECONDS)
            finally:
                self._writers.discard(up_writer)
                up_writer.close()
        finally:
            # Status inside TLS is invisible: free the slot, start no cooldown.
            self._record(self.governor.release(url, None))

    async def _forward(self, method, target, version, headers, reader, writer) -> None:
        parts = urlsplit(target)
        if parts.scheme != "http" or not parts.hostname:
            raise _Refused(400, "only absolute http:// URLs or CONNECT are proxied")
        if parts.username or parts.password:
            raise _Refused(403, "embedded URL credentials are not allowed")
        host = parts.hostname.lower().rstrip(".")
        try:
            port = parts.port or 80
        except ValueError as exc:
            raise _Refused(400, "bad port") from exc
        scope = self.check_host(host)
        url = f"http://{_bracket(host)}:{port}"
        expects_continue = any(k.lower() == "expect" and v.lower() == "100-continue"
                               for k, v in headers)
        # 100-continue is answered here (the body is relayed before the
        # upstream's response is read), so the upstream never sees Expect.
        out_headers = [(k, v) for k, v in headers
                       if k.lower() not in _HOP_BY_HOP and k.lower() != "expect"]
        if not any(k.lower() == "host" for k, _ in out_headers):
            out_headers.insert(0, ("Host", parts.netloc))
        out_headers.append(("Connection", "close"))
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        line = f"{method} {target if self.upstream else path} {version or 'HTTP/1.1'}"
        waited = await self.governor.acquire_async(url)
        status = None
        retry_after = None
        released = False
        try:
            up_reader, up_writer = await self._open_upstream(host, port, scope, tunnel=False)
            self._audit(host, port, method, True)
            self._writers.add(up_writer)
            try:
                self.stats["requests"] += 1
                up_writer.write(_serialize(line, out_headers))
                if expects_continue:
                    writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                    await writer.drain()
                await _relay_body(reader, up_writer, headers, request=True)
                await up_writer.drain()
                while True:
                    try:
                        head = await asyncio.wait_for(up_reader.readuntil(b"\r\n\r\n"),
                                                      RESPONSE_HEAD_TIMEOUT_SECONDS)
                    except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
                        raise _Refused(502, "no response from upstream") from exc
                    r_version, status, reason, r_headers = _parse_response_head(head)
                    if status is None:
                        raise _Refused(502, "bad response from upstream")
                    if 100 <= status < 200 and status != 101:
                        writer.write(head)
                        await writer.drain()
                        status = None
                        continue
                    break
                retry_after = next((v for k, v in r_headers if k.lower() == "retry-after"), None)
                # Concurrency counts until response headers, as for in-process traffic.
                self._record(self.governor.release(url, status, retry_after))
                released = True
                client_headers = [(k, v) for k, v in r_headers if k.lower() not in _HOP_BY_HOP]
                client_headers.append(("Connection", "close"))
                if waited:
                    client_headers.append(("X-Prowl-Egress-Wait", f"{waited:.3f}"))
                writer.write(_serialize(f"{r_version} {status} {reason}".rstrip(), client_headers))
                no_body = method == "HEAD" or status in (204, 304)
                if not no_body:
                    await _relay_body(up_reader, writer, r_headers, request=False)
                await writer.drain()
            finally:
                self._writers.discard(up_writer)
                up_writer.close()
        finally:
            if not released:
                self._record(self.governor.release(url, status, retry_after))


# -- HTTP helpers --------------------------------------------------------------
def _decision_host(method: str, target: str) -> tuple:
    """(host, port) a refused request was for, for the egress audit."""
    try:
        if method == "CONNECT":
            return _split_authority(target, default_port=443)
        parts = urlsplit(target)
        return (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else 80)
    except Exception:
        return "", ""


def _bracket(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _split_authority(target: str, *, default_port: int) -> tuple[str, int]:
    target = str(target or "").strip()
    if target.startswith("["):
        end = target.find("]")
        host = target[1:end] if end > 0 else ""
        rest = target[end + 1:] if end > 0 else ""
        port_text = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port_text = target.rpartition(":")
        if not host:
            host, port_text = target, ""
    try:
        port = int(port_text) if port_text else default_port
    except ValueError:
        return "", 0
    if not 0 < port < 65536:
        return "", 0
    return host.lower().rstrip("."), port


def _parse_head(head: bytes):
    lines = head.decode("latin-1").split("\r\n")
    request_line = lines[0].split(" ")
    if len(request_line) != 3:
        return "", "", "", []
    method, target, version = request_line
    return method.upper(), target, version, _parse_header_lines(lines[1:])


def _parse_header_lines(lines) -> list[tuple[str, str]]:
    headers = []
    for line in lines:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if sep:
            headers.append((name.strip(), value.strip()))
    return headers


def _status_of(head: bytes) -> int | None:
    return _parse_response_head(head)[1]


def _parse_response_head(head: bytes):
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ", 2)
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        return "HTTP/1.1", None, "", []
    return parts[0], status, parts[2] if len(parts) > 2 else "", _parse_header_lines(lines[1:])


def _serialize(first_line: str, headers: list[tuple[str, str]]) -> bytes:
    return (first_line + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers)
            + "\r\n").encode("latin-1")


async def _respond(writer, status: int, reason: str, *, extra=()) -> None:
    phrase = {400: "Bad Request", 403: "Forbidden", 407: "Proxy Authentication Required",
              502: "Bad Gateway"}.get(status, "Error")
    body = f"prowl egress proxy: {reason}\n".encode("utf-8", "replace")
    headers = [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body))),
               ("X-Prowl-Egress", "refused" if status == 403 else "error"), *extra,
               ("Connection", "close")]
    try:
        writer.write(_serialize(f"HTTP/1.1 {status} {phrase}", headers) + body)
        await writer.drain()
    except (ConnectionError, RuntimeError):
        pass


async def _relay_body(source, sink, headers, *, request: bool) -> None:
    """Copy one message body: Content-Length, chunked, or (responses) to EOF."""
    lowered = {k.lower(): v for k, v in headers}
    if "chunked" in lowered.get("transfer-encoding", "").lower():
        while True:
            size_line = await asyncio.wait_for(source.readuntil(b"\r\n"), BODY_IDLE_SECONDS)
            sink.write(size_line)
            try:
                size = int(size_line.split(b";", 1)[0].strip() or b"0", 16)
            except ValueError as exc:
                raise _Refused(400, "bad chunked body") from exc
            if size == 0:
                while True:  # trailers, then the blank line
                    trailer = await asyncio.wait_for(source.readuntil(b"\r\n"), BODY_IDLE_SECONDS)
                    sink.write(trailer)
                    if trailer == b"\r\n":
                        return
            remaining = size + 2
            while remaining:
                data = await asyncio.wait_for(source.read(min(_CHUNK, remaining)),
                                              BODY_IDLE_SECONDS)
                if not data:
                    raise ConnectionError("chunked body ended early")
                sink.write(data)
                remaining -= len(data)
            await sink.drain()
    length = lowered.get("content-length", "")
    if length.strip().isdigit():
        remaining = int(length)
        while remaining:
            data = await asyncio.wait_for(source.read(min(_CHUNK, remaining)), BODY_IDLE_SECONDS)
            if not data:
                raise ConnectionError("body ended early")
            sink.write(data)
            remaining -= len(data)
            await sink.drain()
        return
    if request:
        return  # a request without length framing has no body
    while True:
        data = await asyncio.wait_for(source.read(_CHUNK), BODY_IDLE_SECONDS)
        if not data:
            return
        sink.write(data)
        await sink.drain()


async def _splice(c_reader, c_writer, u_reader, u_writer, idle: float) -> None:
    """Pipe both directions until either side closes or both are idle for ``idle``."""
    last = [time.monotonic()]

    async def pump(src, dst):
        try:
            while True:
                data = await src.read(_CHUNK)
                if not data:
                    break
                last[0] = time.monotonic()
                dst.write(data)
                await dst.drain()
        except (ConnectionError, asyncio.CancelledError, OSError):
            pass
        finally:
            try:
                if dst.can_write_eof():
                    dst.write_eof()
            except (OSError, RuntimeError):
                pass

    tasks = [asyncio.ensure_future(pump(c_reader, u_writer)),
             asyncio.ensure_future(pump(u_reader, c_writer))]
    try:
        while True:
            done, _ = await asyncio.wait(tasks, timeout=min(1.0, idle),
                                         return_when=asyncio.FIRST_COMPLETED)
            if done and all(t.done() for t in tasks):
                return
            if done:
                # One side finished; give the other a short grace to drain.
                await asyncio.wait(tasks, timeout=min(5.0, idle))
                return
            if time.monotonic() - last[0] > idle:
                return
    finally:
        for task in tasks:
            task.cancel()


# -- background loop and registry ----------------------------------------------
_loop: asyncio.AbstractEventLoop | None = None
_loop_lock = threading.Lock()
_proxies: dict[tuple, ForwardProxy] = {}
_proxies_lock = threading.Lock()


def _background_loop() -> asyncio.AbstractEventLoop:
    """One daemon thread runs every forward proxy, independent of callers' loops."""
    global _loop
    with _loop_lock:
        if _loop is not None and _loop.is_running() and not _loop.is_closed():
            return _loop
        loop = asyncio.new_event_loop()
        ready = threading.Event()

        def run() -> None:
            asyncio.set_event_loop(loop)
            loop.call_soon(ready.set)
            loop.run_forever()

        threading.Thread(target=run, name="prowl-egress-proxy", daemon=True).start()
        ready.wait(5)
        _loop = loop
        return loop


def enabled_for_current_run() -> bool:
    profile = egress_governor.active_profile()
    return profile.enabled and any(v is not None for v in egress_governor.current_scope())


def _prepare() -> tuple[tuple, egress_governor.EgressGovernor, set, frozenset | None] | None:
    if not enabled_for_current_run():
        return None
    governor = egress_governor.current_governor()
    if governor is None:
        return None
    key = egress_governor.governor_key(scope=governor.scope)
    extra, limit_hosts = _context_scope_hosts()
    return key, governor, extra, limit_hosts


def _upstream_url() -> str | None:
    from app.services.agent.assessment_proxy import (
        assessment_ca_bundle,
        assessment_proxy_url,
    )

    upstream = assessment_proxy_url()
    if upstream:
        assessment_ca_bundle(upstream)  # same configuration checks as in-process traffic
    return upstream


def _existing(key, governor, extra, limit_hosts) -> ForwardProxy | None:
    with _proxies_lock:
        proxy = _proxies.get(key)
        if proxy is not None and proxy.live and proxy.governor is governor:
            proxy.extra_hosts.update(extra)
            if limit_hosts:
                proxy.limit_hosts = limit_hosts
            return proxy
    return None


async def _create(key, governor, extra, limit_hosts, context) -> ForwardProxy:
    proxy = ForwardProxy(key=key, governor=governor, upstream=_upstream_url(),
                         context=context, extra_hosts=set(extra), limit_hosts=limit_hosts)
    await proxy.start()
    return proxy


def _install(proxy: ForwardProxy) -> ForwardProxy | None:
    """Register a started proxy unless another caller won the race."""
    with _proxies_lock:
        current = _proxies.get(proxy.key)
        if current is not None and current.live and current.governor is proxy.governor:
            winner = current
        else:
            _proxies[proxy.key] = winner = proxy
            if current is not None:
                _close_soon(current)
    if winner is not proxy:
        _close_soon(proxy)
    elif not egress_governor.is_registered(proxy.key, proxy.governor):
        # The governor was dropped while this proxy started.
        drop_proxy(proxy.key)
        return None
    return winner


def _close_soon(proxy: ForwardProxy) -> None:
    loop = _loop
    if loop is None or loop.is_closed():
        proxy.closed = True
        return
    try:
        asyncio.run_coroutine_threadsafe(proxy.aclose(), loop)
    except RuntimeError:
        proxy.closed = True


def ensure_forward_proxy() -> ForwardProxy | None:
    """The current run's forward proxy, started on first use (blocking, < 1 s)."""
    prepared = _prepare()
    if prepared is None:
        return None
    existing = _existing(*prepared)
    if existing is not None:
        return existing
    loop = _background_loop()
    future = asyncio.run_coroutine_threadsafe(
        _create(*prepared, contextvars.copy_context()), loop)
    return _install(future.result(timeout=10))


async def ensure_forward_proxy_async() -> ForwardProxy | None:
    prepared = _prepare()
    if prepared is None:
        return None
    existing = _existing(*prepared)
    if existing is not None:
        return existing
    loop = _background_loop()
    future = asyncio.run_coroutine_threadsafe(
        _create(*prepared, contextvars.copy_context()), loop)
    return _install(await asyncio.wait_for(asyncio.wrap_future(future), 10))


def drop_proxy(key: tuple) -> bool:
    with _proxies_lock:
        proxy = _proxies.pop(key, None)
    if proxy is None:
        return False
    _close_soon(proxy)
    return True


def _on_governor_dropped(key: tuple, governor) -> None:
    with _proxies_lock:
        proxy = _proxies.get(key)
        if proxy is None or proxy.governor is not governor:
            return
        _proxies.pop(key, None)
    _close_soon(proxy)


egress_governor.add_drop_listener(_on_governor_dropped)


def is_live_address(server: str) -> bool:
    """True when ``server`` (http://127.0.0.1:port) is a live forward proxy."""
    with _proxies_lock:
        return any(p.live and p.address == server for p in _proxies.values())


def reset() -> None:
    """Close every forward proxy and forget published scope (tests)."""
    with _proxies_lock:
        proxies = list(_proxies.values())
        _proxies.clear()
    for proxy in proxies:
        _close_soon(proxy)
    with _published_lock:
        _published_scope.clear()


# -- callers: browser and CLI scanners -----------------------------------------
def browser_proxy_for_current_run() -> dict | None:
    """Playwright proxy option for the run's forward proxy, or None."""
    if not enabled_for_current_run():
        return None
    try:
        proxy = ensure_forward_proxy()
    except Exception:
        logger.warning("egress forward proxy unavailable for the browser", exc_info=True)
        return None
    if proxy is None or not proxy.has_scope():
        return None
    return proxy.browser_option()


# Target-HTTP scanners: flag to add (None = environment only) and the flags
# that mean the agent already chose a proxy.
SCANNER_PROXY_FLAGS: dict[str, tuple[str | None, tuple[str, ...]]] = {
    "nuclei": ("-proxy", ("-proxy", "-p")),
    "katana": ("-proxy", ("-proxy",)),
    "httpx": ("-http-proxy", ("-http-proxy", "-proxy")),
    "pd-httpx": ("-http-proxy", ("-http-proxy", "-proxy")),
    "ffuf": ("-x", ("-x",)),
    "sqlmap": ("--proxy", ("--proxy",)),
    "dalfox": ("--proxy", ("--proxy",)),
    "feroxbuster": ("--proxy", ("--proxy", "-p")),
    "wpscan": ("--proxy", ("--proxy",)),
    "curl": (None, ("-x", "--proxy")),
    "whatweb": (None, ("--proxy",)),
    "nikto": (None, ("-useproxy",)),
    "wafw00f": (None, ("-p", "--proxy")),
    "arjun": (None, ()),
    "xsstrike": (None, ("--proxy",)),
    "commix": (None, ("--proxy",)),
    "cmseek": (None, ()),
    "kiterunner": (None, ()),
    "kr": (None, ()),
    "schemathesis": (None, ()),
    "jwt_tool": (None, ()),
}
# Raw TCP / UDP: an HTTP proxy cannot carry them. RAW_TCP_RATE_FLAGS caps them.
RAW_TCP_SCANNERS = frozenset({"naabu", "masscan", "nmap", "testssl", "testssl.sh",
                              "sslyze", "hydra"})
_HELP_ARGS = frozenset({"-h", "--help", "-help", "help", "-version", "--version"})

# Raw-TCP scanners cannot use the proxy, so the profile caps them with their
# own flags instead, unless the agent already chose a rate. Packets per second
# are not HTTP requests: a port scan sends many cheap SYNs, so the packet cap
# is the profile's request rate times PACKETS_PER_REQUEST.
PACKETS_PER_REQUEST = 25
# scanner -> (flag to add, value kind, flags meaning the agent already chose)
RAW_TCP_RATE_FLAGS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "nmap": ("--max-rate", "packets", ("--max-rate", "--min-rate")),
    "naabu": ("-rate", "packets", ("-rate",)),
    "masscan": ("--rate", "packets", ("--rate", "--max-rate")),
    "hydra": ("-t", "tasks", ("-t",)),
}


def rate_limited_command(command: list[str], profile: egress_governor.EgressProfile
                         ) -> tuple[list[str], str]:
    """``command`` with the profile's rate cap added for a raw-TCP scanner.

    testssl and sslyze open a handful of connections and are left alone.
    """
    name = scanner_name(command)
    spec = RAW_TCP_RATE_FLAGS.get(name)
    args = [str(a) for a in command[1:]]
    if spec is None or not profile.enabled or any(a in _HELP_ARGS for a in args):
        return command, ""
    flag, kind, existing = spec
    if _has_flag(args, existing):
        return command, f"{name}: kept the agent's own {'/'.join(existing)}"
    if kind == "tasks":
        if not profile.max_concurrent:
            return command, ""
        value = int(profile.max_concurrent)
    else:
        if not profile.rate_per_second:
            return command, ""
        value = max(1, int(profile.rate_per_second * PACKETS_PER_REQUEST))
    return list(command) + [flag, str(value)], f"{name}: {flag} {value} ({profile.name})"
# Flags that take a URL value as the inline form ``--proxy=URL``.
_INLINE_VALUE_FLAGS = frozenset({"--proxy"})


def scanner_name(command: list[str]) -> str:
    if not command:
        return ""
    name = os.path.basename(str(command[0]))
    if name in ("python", "python3") and len(command) > 2 and command[1] == "-m":
        name = command[2]
    return name


def _has_flag(args: list[str], flags: tuple[str, ...]) -> bool:
    return any(arg == flag or arg.startswith(flag + "=") for arg in args for flag in flags)


def proxied_command(command: list[str], env: dict | None, proxy_url: str,
                    *, ca_bundle: str | None = None) -> tuple[list[str], dict | None, str]:
    """``command`` and ``env`` routed through ``proxy_url`` when the tool is a
    target-HTTP scanner. Returns (command, env, note); note says what was done."""
    name = scanner_name(command)
    args = [str(a) for a in command[1:]]
    if name in RAW_TCP_SCANNERS:
        return command, env, f"{name}: raw TCP, not covered by the egress proxy"
    spec = SCANNER_PROXY_FLAGS.get(name)
    if spec is None:
        return command, env, ""
    if any(a in _HELP_ARGS for a in args):
        return command, env, ""
    flag, existing = spec
    new_command = list(command)
    note = f"{name}: proxy env"
    if flag and not _has_flag(args, existing):
        if flag in _INLINE_VALUE_FLAGS and name == "sqlmap":
            new_command += [f"{flag}={proxy_url}"]
        else:
            new_command += [flag, proxy_url]
        note += f" + {flag}"
    elif flag:
        note += f" (kept the agent's own {'/'.join(existing)})"
    merged = dict(os.environ if env is None else env)
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        merged[var] = proxy_url
    for var in ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy"):
        merged.pop(var, None)
    if ca_bundle:
        # Chained to the assessment proxy, which re-signs TLS with its own CA.
        for var in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
            merged[var] = ca_bundle
    return new_command, merged, note


async def govern_scanner_command(command: list[str], env: dict | None
                                 ) -> tuple[list[str], dict | None]:
    """Route a spawned scanner through the run's forward proxy, if active.

    A no-op under ``passthrough``, outside an agent run, for tools that do
    not send target HTTP, and when the session has no registered scope.
    """
    name = scanner_name(command)
    if name in RAW_TCP_RATE_FLAGS and enabled_for_current_run():
        new_command, note = rate_limited_command(command, egress_governor.active_profile())
        if note:
            logger.info("egress rate cap %s", note)
        return new_command, env
    if name not in SCANNER_PROXY_FLAGS or not enabled_for_current_run():
        return command, env
    if any(str(a) in _HELP_ARGS for a in command[1:]):
        return command, env
    try:
        proxy = await ensure_forward_proxy_async()
    except Exception:
        logger.warning("egress forward proxy unavailable; %s runs ungoverned", name,
                       exc_info=True)
        return command, env
    if proxy is None:
        return command, env
    if not proxy.has_scope():
        logger.info("no assessment scope registered; %s runs without the egress proxy", name)
        return command, env
    ca_bundle = None
    if proxy.upstream:
        from app.services.agent.assessment_proxy import assessment_ca_bundle

        bundle = assessment_ca_bundle(proxy.upstream)
        ca_bundle = bundle if isinstance(bundle, str) else None
    new_command, new_env, note = proxied_command(command, env, proxy.url, ca_bundle=ca_bundle)
    if note:
        logger.info("egress forward proxy %s: %s", proxy.key, note)
    return new_command, new_env
