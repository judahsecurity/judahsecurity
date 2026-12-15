"""Connect-time DNS pinning for outbound requests to configured or agent-chosen hosts.

The SSRF guards (``net_guard.check_url``, ``llm_profiles.check_base_url``,
the proxy check, the P11 scope-request pins) resolve a host name, judge the
addresses, and then let the HTTP client resolve the name again. Between the
two lookups a hostile DNS server can change its answer (DNS rebinding) and
send the request to ``127.0.0.1`` or a metadata address.

This module closes that window. A :class:`Pinner` resolves a host once,
judges **every** address with a policy (a *validator*), and hands back only
addresses that passed. The transports below then open the TCP connection to
one of those addresses while TLS SNI, certificate checks and the ``Host``
header keep using the original name:

* httpx (sync and async): :func:`pinned_transport` / :func:`pinned_client`
  swap the httpcore *network backend* of a normal ``HTTPTransport``, so
  connection pooling, HTTP/1.1, TLS and timeouts are httpx's own. Every new
  connection, including one for a redirect hop to another host, goes through
  the pinner, so a redirect to a private address is refused at connect time.
* urllib: :func:`pinned_urllib_handlers` (``HTTPHandler`` / ``HTTPSHandler``
  whose connections connect to the pinned address; ``HTTPSConnection`` still
  wraps the socket with ``server_hostname`` = the URL's host).
* OpenAI / Anthropic SDKs: :func:`pinned_sdk_clients` builds the SDK's
  ``DefaultHttpxClient`` on a pinned transport.
* SMTP: :func:`pinned_smtp` (``smtplib.SMTP`` / ``SMTP_SSL`` whose socket
  goes to the pinned address; STARTTLS / implicit TLS verify the host name).

A caller that already checked a URL passes the addresses its check saw
(``seed``), so the connection goes to exactly the addresses that were judged:
a resolver that answers differently the second time is never consulted.

With an explicit or environment proxy the proxy resolves the target name;
the pin then applies to the proxy host only when the caller asks for it
(``pin_proxy=True``, the proxy health check). ``EGRESS_PINNING=false``
turns pinning off everywhere (pre-check only, as before) for an emergency.
"""

from __future__ import annotations

import asyncio
import http.client
import ipaddress
import socket
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

import httpcore
import httpx

from app.services import never_list

Validator = Callable[[str, "ipaddress._BaseAddress"], Optional[str]]
Resolver = Callable[[str, int], Iterable[str]]

NAT64 = ipaddress.ip_network("64:ff9b::/96")
# Cloud instance metadata services and the rest of the never-list live in
# ``never_list`` (shared byte-for-byte with the sandbox relay, f1): AWS / GCP /
# Azure / OCI 169.254.169.254, ECS 169.254.170.2, AWS IPv6 fd00:ec2::254,
# Alibaba 100.100.100.200, Azure wireserver 168.63.129.16, OCI 192.0.0.192 ...
METADATA_ADDRESSES = never_list.METADATA_ADDRESSES


class EgressRefused(httpx.ConnectError, OSError):
    """The pinned transport refused to connect (address failed the policy).

    An ``httpx.ConnectError`` for httpx callers and an ``OSError`` for urllib
    (which wraps it in ``URLError``) and smtplib callers."""

    def __init__(self, message: str):
        httpx.ConnectError.__init__(self, message)


def enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "EGRESS_PINNING", True))
    except Exception:
        return True


# ---------------------------------------------------------------------------
# Address policy helpers
# ---------------------------------------------------------------------------


def parse_ip(value: Any) -> Optional["ipaddress._BaseAddress"]:
    try:
        return ipaddress.ip_address(str(value).split("%", 1)[0].strip("[]"))
    except ValueError:
        return None


def effective_ips(ip: "ipaddress._BaseAddress") -> List["ipaddress._BaseAddress"]:
    """The address plus the IPv4 address an IPv4-mapped, NAT64, 6to4, Teredo or
    IPv4-compatible one reaches (``never_list.effective_ips``)."""
    return never_list.effective_ips(ip)


def is_public(ip: "ipaddress._BaseAddress") -> bool:
    return never_list.is_public(ip)


def is_metadata(ip: "ipaddress._BaseAddress") -> bool:
    return any(i in METADATA_ADDRESSES for i in effective_ips(ip))


def hard_refusal(ip: "ipaddress._BaseAddress") -> Optional[str]:
    """The never-list minus loopback: refused by every pinner, whatever its
    validator, allowlists or ``allow_private`` say (f1)."""
    return never_list.never_reason(ip, loopback=False)


def public_only(*, allow_private: bool = False, allow_hosts: Iterable[str] = (),
                allow_nets: Sequence[Any] = ()) -> Validator:
    """Validator: public addresses only.

    ``allow_private`` admits loopback / private / reserved addresses, but
    never link-local (cloud metadata), multicast or unspecified ones. A host
    in ``allow_hosts`` or an address in ``allow_nets`` is admitted as well
    (operator allowlists, e.g. ``LLM_PRIVATE_BASE_URL_ALLOWLIST``)."""
    hosts = {h.lower().rstrip(".") for h in allow_hosts}
    nets = list(allow_nets)

    def validate(host: str, ip: "ipaddress._BaseAddress") -> Optional[str]:
        # The embedded IPv4 address first: it is where the packet goes.
        candidates = list(reversed(effective_ips(ip)))
        # f1: the never-list beats every allowlist.
        why = hard_refusal(ip)
        if why == "cloud metadata address" or why == "link-local address":
            return "link-local address (cloud metadata) is not allowed"
        if why:
            return "unspecified or multicast address is not allowed"
        if host in hosts or any(any(c in net for net in nets) for c in candidates):
            return None
        if allow_private:
            return None
        for c in candidates:
            if c.is_loopback:
                return "loopback address is not allowed"
            if not c.is_global or c.is_reserved:
                return "private or reserved address is not allowed"
        return None

    return validate


# ---------------------------------------------------------------------------
# Pinner
# ---------------------------------------------------------------------------


def default_resolver(host: str, port: int) -> List[str]:
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    return list(dict.fromkeys(info[4][0] for info in infos))


def _norm(host: Any) -> str:
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    return str(host or "").strip().strip("[]").lower().rstrip(".")


class Pinner:
    """Resolve once, validate every address, hand out only validated ones.

    ``pins`` maps host -> addresses that are used *instead of* resolving
    (addresses a caller's own check already judged, or P11 approval pins).
    Fresh lookups are cached for ``ttl`` seconds per host; every address,
    pinned or resolved, passes the validator before it is used.
    """

    def __init__(self, validator: Validator, *, resolver: Optional[Resolver] = None,
                 pins: Optional[Dict[str, Iterable[str]]] = None, ttl: float = 60.0,
                 label: str = "egress"):
        self.validator = validator
        self.resolver = resolver
        self.ttl = float(ttl)
        self.label = label
        self._lock = threading.Lock()
        self._pins: Dict[str, List[str]] = {}
        self._cache: Dict[str, tuple] = {}
        self.connected: List[tuple] = []  # (host, address) of the last connections (bounded)
        for host, addresses in (pins or {}).items():
            self.seed(host, addresses)

    def seed(self, host: str, addresses: Iterable[str]) -> "Pinner":
        clean = [str(a).split("%", 1)[0] for a in addresses or [] if parse_ip(a) is not None]
        if clean:
            with self._lock:
                self._pins[_norm(host)] = list(dict.fromkeys(clean))
        return self

    def _judge(self, host: str, addresses: Iterable[str]) -> List[str]:
        out = []
        for address in addresses:
            ip = parse_ip(address)
            if ip is None:
                raise EgressRefused(f"{self.label}: {host} resolved to an invalid address")
            # f1: metadata, link-local, unspecified and multicast addresses
            # are refused before any validator runs (loopback is the
            # validator's call: local LLMs and labs).
            hard = hard_refusal(ip)
            if hard:
                raise EgressRefused(f"{self.label}: {host} ({ip}) refused: {hard} is never reachable")
            why = self.validator(host, ip)
            if why:
                raise EgressRefused(f"{self.label}: {host} ({ip}) refused: {why}")
            out.append(str(ip))
        if not out:
            raise EgressRefused(f"{self.label}: {host} does not resolve")
        return out

    def _known(self, host: str) -> Optional[List[str]]:
        literal = parse_ip(host)
        if literal is not None:
            return [str(literal)]
        with self._lock:
            pinned = self._pins.get(host)
            if pinned:
                return list(pinned)
            cached = self._cache.get(host)
            if cached and time.monotonic() - cached[0] < self.ttl:
                return list(cached[1])
        return None

    def _remember(self, host: str, addresses: List[str]) -> None:
        with self._lock:
            if len(self._cache) > 512:
                self._cache.clear()
            self._cache[host] = (time.monotonic(), list(addresses))

    def _refuse_metadata_name(self, host: str) -> None:
        if never_list.is_metadata_name(host):
            raise EgressRefused(f"{self.label}: {host} is a cloud metadata name and is never reachable")

    def addresses(self, host: Any, port: int) -> List[str]:
        host = _norm(host)
        self._refuse_metadata_name(host)
        known = self._known(host)
        if known is None:
            try:
                found = list((self.resolver or default_resolver)(host, int(port)))
            except (OSError, UnicodeError) as exc:
                raise EgressRefused(f"{self.label}: {host} does not resolve "
                                    f"({type(exc).__name__})") from None
            known = self._judge(host, found)
            self._remember(host, known)
            return known
        return self._judge(host, known)

    async def addresses_async(self, host: Any, port: int) -> List[str]:
        host = _norm(host)
        self._refuse_metadata_name(host)
        if self._known(host) is not None or self.resolver is not None:
            return self.addresses(host, port)
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                host, int(port), proto=socket.IPPROTO_TCP)
        except (OSError, UnicodeError) as exc:
            raise EgressRefused(f"{self.label}: {host} does not resolve "
                                f"({type(exc).__name__})") from None
        known = self._judge(host, list(dict.fromkeys(info[4][0] for info in infos)))
        self._remember(host, known)
        return known

    def note(self, host: Any, address: str) -> None:
        with self._lock:
            self.connected.append((_norm(host), address))
            del self.connected[:-32]


# ---------------------------------------------------------------------------
# httpcore network backends
# ---------------------------------------------------------------------------


class PinnedBackend(httpcore.NetworkBackend):
    """Sync backend: connect to a validated address of the requested host."""

    def __init__(self, pinner: Pinner, inner: Optional[httpcore.NetworkBackend] = None):
        self.pinner = pinner
        self.inner = inner or httpcore.SyncBackend()

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        last: Optional[BaseException] = None
        for address in self.pinner.addresses(host, port):
            try:
                stream = self.inner.connect_tcp(address, port, timeout=timeout,
                                                local_address=local_address,
                                                socket_options=socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc
                continue
            self.pinner.note(host, address)
            return stream
        raise last or EgressRefused(f"{self.pinner.label}: no address to connect to")

    def connect_unix_socket(self, path, timeout=None, socket_options=None):  # pragma: no cover
        raise EgressRefused(f"{self.pinner.label}: unix sockets are not allowed")

    def sleep(self, seconds: float) -> None:
        self.inner.sleep(seconds)


class AsyncPinnedBackend(httpcore.AsyncNetworkBackend):
    """Async backend: connect to a validated address of the requested host."""

    def __init__(self, pinner: Pinner, inner: Optional[httpcore.AsyncNetworkBackend] = None):
        from httpcore._backends.auto import AutoBackend

        self.pinner = pinner
        self.inner = inner or AutoBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        last: Optional[BaseException] = None
        for address in await self.pinner.addresses_async(host, port):
            try:
                stream = await self.inner.connect_tcp(address, port, timeout=timeout,
                                                      local_address=local_address,
                                                      socket_options=socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc
                continue
            self.pinner.note(host, address)
            return stream
        raise last or EgressRefused(f"{self.pinner.label}: no address to connect to")

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):  # pragma: no cover
        raise EgressRefused(f"{self.pinner.label}: unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self.inner.sleep(seconds)


def _install(transport: Any, backend: Any) -> None:
    pool = getattr(transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        # Fail closed: an httpx/httpcore layout we do not know.
        raise RuntimeError("pinned transport: this httpx version has no network backend to pin")
    pool._network_backend = backend


def _proxy(value: Any) -> Optional[httpx.Proxy]:
    if not value:
        return None
    return value if isinstance(value, httpx.Proxy) else httpx.Proxy(str(value))


def pinned_transport(pinner: Pinner, *, asynchronous: bool = False, proxy: Any = None,
                     pin_proxy: bool = False, backend: Any = None, **kwargs: Any):
    """An ``httpx.(Async)HTTPTransport`` whose connections go to pinned addresses.

    With ``proxy`` the connection is to the proxy: the target name is resolved
    by the proxy and nothing is pinned, unless ``pin_proxy`` (then the proxy
    host itself is pinned and judged). ``backend`` replaces the inner network
    backend (tests)."""
    cls = httpx.AsyncHTTPTransport if asynchronous else httpx.HTTPTransport
    transport = cls(proxy=_proxy(proxy), **kwargs)
    if not enabled() or (proxy and not pin_proxy):
        return transport
    if asynchronous:
        _install(transport, AsyncPinnedBackend(pinner, backend))
    else:
        _install(transport, PinnedBackend(pinner, backend))
    return transport


def pinned_client(pinner: Pinner, *, asynchronous: bool = False, proxy: Any = None,
                  pin_proxy: bool = False, verify: Any = True, trust_env: bool = True,
                  backend: Any = None, **client_kwargs: Any):
    """``httpx.Client`` / ``AsyncClient`` on :func:`pinned_transport`.

    ``trust_env`` keeps httpx's environment-proxy behaviour (when an
    environment proxy applies, the proxy resolves the name, as with
    ``proxy``)."""
    transport = pinned_transport(pinner, asynchronous=asynchronous, proxy=proxy,
                                 pin_proxy=pin_proxy, verify=verify, trust_env=trust_env,
                                 backend=backend)
    cls = httpx.AsyncClient if asynchronous else httpx.Client
    return cls(transport=transport, verify=verify, trust_env=trust_env, **client_kwargs)


def pinned_sdk_clients(sdk: str, pinner: Pinner) -> tuple:
    """(sync, async) ``DefaultHttpxClient`` of the ``openai`` / ``anthropic`` SDK on
    pinned transports. Redirects the SDK follows are pinned per hop."""
    if sdk == "anthropic":
        import anthropic as module
    else:
        import openai as module
    sync = module.DefaultHttpxClient(transport=pinned_transport(pinner))
    asynchronous = module.DefaultAsyncHttpxClient(
        transport=pinned_transport(pinner, asynchronous=True))
    return sync, asynchronous


# ---------------------------------------------------------------------------
# Socket level (urllib, smtplib)
# ---------------------------------------------------------------------------


def connect_pinned(pinner: Pinner, host: str, port: int, timeout: Any = None,
                   source_address: Any = None) -> socket.socket:
    """``socket.create_connection`` to a validated address of ``host``."""
    last: Optional[BaseException] = None
    for address in pinner.addresses(host, port):
        try:
            kwargs = {"source_address": source_address}
            if timeout is not None and timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                kwargs["timeout"] = timeout
            sock = socket.create_connection((address, port), **kwargs)
        except OSError as exc:
            last = exc
            continue
        pinner.note(host, address)
        return sock
    raise last or EgressRefused(f"{pinner.label}: no address to connect to")


def pinned_connection_class(base: type, pinner: Pinner) -> type:
    """A ``http.client`` connection class that connects to pinned addresses.

    ``HTTPSConnection`` wraps the socket with ``server_hostname=self.host``,
    so SNI and certificate checks keep the original name."""

    class PinnedConnection(base):
        def __init__(self, *args: Any, **kwargs: Any):
            super().__init__(*args, **kwargs)

            def create(address, timeout=None, source_address=None):
                return connect_pinned(pinner, address[0], address[1], timeout, source_address)

            self._create_connection = create

    PinnedConnection.__name__ = f"Pinned{base.__name__}"
    return PinnedConnection


def _uses_proxy(request: Any) -> bool:
    return bool(getattr(request, "_tunnel_host", None)) or request.has_proxy()


def pinned_urllib_handlers(pinner: Pinner, context: Any = None) -> list:
    """``[HTTPHandler, HTTPSHandler]`` replacements for ``build_opener``.

    A request that goes through a proxy is sent unpinned (the proxy resolves).
    Redirects open new connections, each judged again."""
    from urllib.request import HTTPHandler, HTTPSHandler

    http_class = pinned_connection_class(http.client.HTTPConnection, pinner)
    https_class = pinned_connection_class(http.client.HTTPSConnection, pinner)

    class PinnedHTTPHandler(HTTPHandler):
        def http_open(self, req):
            if not enabled() or _uses_proxy(req):
                return super().http_open(req)
            return self.do_open(http_class, req)

    class PinnedHTTPSHandler(HTTPSHandler):
        def https_open(self, req):
            if not enabled() or _uses_proxy(req):
                return super().https_open(req)
            return self.do_open(https_class, req, context=self._context)

    http_handler, https_handler = PinnedHTTPHandler(), PinnedHTTPSHandler(context=context)
    http_handler.pinner = https_handler.pinner = pinner
    return [http_handler, https_handler]


def pinned_smtp(pinner: Pinner, host: str, port: int, *, ssl_context: Any = None,
                implicit_tls: bool = False, timeout: float = 15.0):
    """``smtplib.SMTP`` (or ``SMTP_SSL``) connected to a pinned address of ``host``.

    ``starttls`` / implicit TLS still check the certificate for ``host``."""
    import smtplib

    base = smtplib.SMTP_SSL if implicit_tls else smtplib.SMTP

    class PinnedSMTP(base):
        def _get_socket(self, host, port, timeout):
            if not enabled():
                return super()._get_socket(host, port, timeout)
            sock = connect_pinned(pinner, host, port, timeout, self.source_address)
            if implicit_tls:
                sock = self.context.wrap_socket(sock, server_hostname=self._host)
            return sock

    if implicit_tls:
        return PinnedSMTP(host, port, timeout=timeout, context=ssl_context)
    return PinnedSMTP(host, port, timeout=timeout)
