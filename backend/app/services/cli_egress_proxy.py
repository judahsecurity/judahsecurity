"""Local pinning forward proxy for network CLIs the backend launches (r2).

Scanners started by the backend or the scanner worker (nuclei, httpx, katana,
ffuf, curl, ...) resolve names and follow redirects themselves. A target can
redirect them, or DNS-rebind a name they look up, to cloud metadata, loopback
or an internal service. Sandbox jobs already go through probe-egress; this
proxy gives backend-launched CLIs the same kind of chokepoint.

One :class:`PinningProxy` serves one job:

* it listens on ``127.0.0.1`` on an ephemeral port and speaks HTTP (CONNECT
  tunnels and absolute-URI ``http://`` requests) and SOCKS5 (CONNECT), told
  apart by the first byte;
* every request carries the job's random credential (``Proxy-Authorization:
  Basic`` or SOCKS5 user/password); anything else is refused;
* a destination is admitted only when its host passes the job's
  :class:`EgressPolicy` (scope and never-list). The name is then resolved
  **once** for the life of the job through ``pinned_transport.Pinner`` with
  the m3 scope validator (``target_scope.scope_validator``: never-list,
  loopback, private addresses only where the organization's scope covers
  them), every address is judged, and the socket is opened to exactly one of
  those checked addresses. Nothing is looked up a second time, so a DNS
  answer that changes later (rebinding) has no effect;
* a bare IP destination is admitted when the scope covers that address
  itself, or when this proxy handed it out for an admitted name (a tool that
  resolves first and then connects by address through SOCKS);
* CONNECT is tunnelled as is: no TLS interception, the tool still verifies
  the target's certificate as it always did;
* connections are bounded (``max_connections``), idle tunnels are closed, and
  the whole proxy has a lifetime; :meth:`close` closes the listener and every
  open socket when the job ends.

s4: **upstream proxy chaining.** A deployment that must leave through a
corporate (or the assessment) proxy sets ``CLI_EGRESS_UPSTREAM_PROXY``. The
pinning proxy still checks the scope and the never-list, resolves the name
once and judges every address exactly as above; it then opens the
connection with ``CONNECT <checked-ip>:<port>`` through the upstream proxy
instead of a direct socket. The tool's own TLS (SNI and certificate check on
the original name) runs end to end through that tunnel, so the upstream
never chooses the address. Only with ``CLI_EGRESS_UPSTREAM_RESOLVE`` (an
explicit opt-in, for networks where the backend cannot resolve public names)
does the proxy send ``CONNECT <name>:<port>`` and let the upstream resolve:
the name is still checked against the scope and the never-list, but the
address the upstream picks is not judged (no rebinding or private-address
protection for names in that mode).

The address policy is the backend's own (``target_scope`` / ``Pinner``), the
same decisions m3 and q5 use for in-process clients; probe-egress's
admission (``probe_sandbox/egress.py``) is the model for the order of checks
(scope first, metadata names, pinned addresses before fresh lookups, connect
only to checked addresses).
"""

from __future__ import annotations

import base64
import hmac
import ipaddress
import logging
import os
import secrets
import socket
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

MAX_HEAD_BYTES = 64 * 1024
CONNECT_TIMEOUT = 10.0
REALM = "prowl-cli-egress"


class Refused(Exception):
    """A destination the job may not reach."""


# ---------------------------------------------------------------------------
# policy
# ---------------------------------------------------------------------------


def _norm(host: str) -> str:
    return str(host or "").strip().strip("[]").lower().rstrip(".")


def _literal(host: str) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(_norm(host).split("%", 1)[0])
    except ValueError:
        return None


@dataclass
class EgressPolicy:
    """What one job may reach.

    ``refusal(host)`` answers for a name or an address literal (scope,
    never-list): a reason, or None. ``validator(host, ip)`` judges each
    resolved address (``pinned_transport`` validator signature). ``resolver``
    is for tests (``Pinner`` uses ``getaddrinfo`` without one).
    """

    refusal: Callable[[str], Optional[str]]
    validator: Callable[[str, "ipaddress._BaseAddress"], Optional[str]]
    resolver: Optional[Callable[[str, int], Iterable[str]]] = None
    label: str = "cli egress"


def scope_policy(scope, *, extra_hosts: Iterable[str] = (), run_hosts: Optional[Iterable[str]] = None,
                 label: str = "cli egress") -> EgressPolicy:
    """The policy of a job held to an organization's ``OrgTargetScope``.

    ``extra_hosts`` are hosts a person approved for an agent run (scope
    requests) or that the agent gate passed for this call; the never-list
    still applies to them. ``run_hosts`` (agent calls) also holds names to the
    run's scope, as the agent gate does (``tool_target_scope._check_one``):
    an address literal needs only the organization's scope.
    """
    from app.services import target_scope

    extra = {_norm(h) for h in extra_hosts if h}
    run = None if run_hosts is None else [str(h) for h in run_hosts if h]

    def refusal(host: str) -> Optional[str]:
        name = _norm(host)
        never = target_scope.never_refusal(name)
        if never:
            return never
        if name in extra:
            return None
        ok, why = scope.check(name)
        if not ok:
            return f"outside the organization's approved scope ({why})"
        if run is not None and _literal(name) is None:
            from app.services.agent.tool_target_scope import _in_run_scope

            if not run:
                return "this run has no target scope yet"
            if not _in_run_scope(name, run):
                return "not in this run's scope"
        return None

    return EgressPolicy(refusal=refusal, validator=target_scope.scope_validator(scope), label=label)


# ---------------------------------------------------------------------------
# proxy
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Upstream:
    """An HTTP proxy the pinning proxy reaches checked destinations through
    (s4). ``resolve``: CONNECT by name and let the upstream resolve (weaker:
    the upstream's address choice is not judged)."""

    host: str
    port: int
    authorization: Optional[str] = None  # "Basic ..." or None
    resolve: bool = False

    @classmethod
    def parse(cls, url: str, *, resolve: bool = False) -> "Upstream":
        from urllib.parse import unquote, urlsplit

        text = str(url or "").strip()
        if not text or any(c.isspace() for c in text):
            raise ValueError("the upstream proxy URL is empty or contains whitespace")
        parts = urlsplit(text)
        if parts.scheme.lower() != "http":
            raise ValueError("the upstream proxy must be an http:// proxy URL")
        if not parts.hostname or parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ValueError("the upstream proxy URL must be http://[user:pass@]host:port")
        try:
            port = parts.port or 8080
        except ValueError:
            raise ValueError("the upstream proxy URL has a bad port") from None
        auth = None
        if parts.username is not None:
            token = f"{unquote(parts.username)}:{unquote(parts.password or '')}".encode()
            auth = "Basic " + base64.b64encode(token).decode()
        return cls(host=parts.hostname, port=port, authorization=auth, resolve=bool(resolve))

    @property
    def label(self) -> str:
        return f"{self.host}:{self.port}"


def upstream_from_settings() -> Optional[Upstream]:
    """The configured upstream, or None for direct egress. Raises
    ``ValueError`` for a setting that names no usable proxy (the job then
    refuses every connection rather than going direct).

    ``CLI_EGRESS_UPSTREAM_PROXY``: empty (direct), an ``http://`` proxy URL,
    ``env`` (the backend's own ``HTTPS_PROXY`` / ``HTTP_PROXY``), or
    ``assessment`` (``AEGIS_ASSESSMENT_PROXY_URL``)."""
    from app.core.config import settings

    raw = str(getattr(settings, "CLI_EGRESS_UPSTREAM_PROXY", "") or "").strip()
    resolve = bool(getattr(settings, "CLI_EGRESS_UPSTREAM_RESOLVE", False))
    if not raw:
        return None
    if raw.lower() == "env":
        for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            value = os.environ.get(name, "").strip()
            if value:
                return Upstream.parse(value, resolve=resolve)
        raise ValueError("CLI_EGRESS_UPSTREAM_PROXY=env but no HTTP(S)_PROXY variable is set")
    if raw.lower() == "assessment":
        from app.services.agent.assessment_proxy import assessment_proxy_url

        value = assessment_proxy_url()
        if not value:
            raise ValueError("CLI_EGRESS_UPSTREAM_PROXY=assessment but "
                             "AEGIS_ASSESSMENT_PROXY_URL is not set")
        return Upstream.parse(value, resolve=resolve)
    return Upstream.parse(raw, resolve=resolve)


class PinningProxy:
    """A per-job HTTP CONNECT / absolute-URI / SOCKS5 proxy on 127.0.0.1."""

    def __init__(self, policy: EgressPolicy, *, max_connections: int = 64,
                 idle_timeout: float = 120.0, lifetime: float = 6 * 3600.0,
                 connect_timeout: float = CONNECT_TIMEOUT,
                 upstream: Optional[Upstream] = None, upstream_error: str = ""):
        from app.services.pinned_transport import Pinner

        self.policy = policy
        # s4: checked destinations are reached through this HTTP proxy; a
        # setting that could not be used refuses every connection.
        self.upstream = upstream
        self.upstream_error = str(upstream_error or "")
        self.username = "cli"
        self.password = secrets.token_hex(16)
        self.max_connections = max(1, int(max_connections))
        self.idle_timeout = max(1.0, float(idle_timeout))
        self.lifetime = max(1.0, float(lifetime))
        self.connect_timeout = float(connect_timeout)
        # One lookup per name for the whole job (ttl = lifetime): a later DNS
        # answer, rebinding or not, is never consulted.
        self.pinner = Pinner(policy.validator, resolver=policy.resolver, ttl=self.lifetime,
                             label=policy.label)
        self._lock = threading.Lock()
        self._handed_out: Dict[str, str] = {}  # address -> name it was resolved for
        self._open: set = set()
        self._slots = threading.BoundedSemaphore(self.max_connections)
        self._closed = threading.Event()
        self._listener: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._deadline = 0.0
        self.port = 0
        self.refusals: List[Tuple[str, int, str]] = []  # bounded (host, port, reason)
        self.connections: List[Tuple[str, int, str]] = []  # bounded (host, port, address)

    # -- lifecycle --------------------------------------------------------------

    def start(self) -> "PinningProxy":
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        listener.settimeout(0.2)
        self._listener = listener
        self.port = listener.getsockname()[1]
        self._deadline = time.monotonic() + self.lifetime
        self._thread = threading.Thread(target=self._serve, name=f"cli-egress-{self.port}",
                                        daemon=True)
        self._thread.start()
        return self

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        if self._listener is not None:
            _close(self._listener)  # shutdown wakes a blocked accept() and stops listening
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=1.0)
        with self._lock:
            sockets = list(self._open)
            self._open.clear()
        for sock in sockets:
            _close(sock)

    def __enter__(self) -> "PinningProxy":
        return self.start() if self._listener is None else self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- addresses for tools ----------------------------------------------------

    @property
    def credential(self) -> str:
        return f"{self.username}:{self.password}"

    def http_url(self) -> str:
        return f"http://{self.credential}@127.0.0.1:{self.port}"

    def socks_url(self, *, remote_dns: bool = True) -> str:
        return f"socks5{'h' if remote_dns else ''}://{self.credential}@127.0.0.1:{self.port}"

    def env(self) -> Dict[str, str]:
        """Proxy variables for a child process. ``NO_PROXY`` is emptied so a
        deployment exclusion (``localhost``, ``127.0.0.1``, ``.internal``)
        cannot send a redirect around the proxy."""
        http = self.http_url()
        out = {}
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            out[name] = http
        for name in ("ALL_PROXY", "all_proxy"):
            out[name] = self.socks_url()
        out["NO_PROXY"] = out["no_proxy"] = ""
        return out

    def seed(self, hosts: Iterable[str]) -> List[str]:
        """Resolve and pin in-scope ``hosts`` now (blocking). Refused hosts are
        returned; their addresses are not handed out."""
        refused = []
        for host in hosts:
            try:
                self.admit(host, 443)
            except Refused as exc:
                refused.append(f"{host}: {exc}")
        return refused

    def vouch(self, address: str, name: str) -> bool:
        """Admit ``address`` as ``name`` (a stored address of an in-scope asset)
        when the address passes the address policy."""
        from app.services.pinned_transport import EgressRefused

        try:
            self.pinner.addresses(address, 1)
        except EgressRefused:
            return False
        with self._lock:
            self._handed_out.setdefault(str(ipaddress.ip_address(address)), _norm(name))
        return True

    # -- admission --------------------------------------------------------------

    def admit(self, host: str, port: int) -> Tuple[List[str], str]:
        """``(addresses, name)`` to connect to, or :class:`Refused`."""
        from app.services.pinned_transport import EgressRefused

        name = _norm(host)
        if not name:
            raise Refused("no destination host")
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise Refused("bad port") from None
        if not 0 < port < 65536:
            raise Refused("bad port")
        literal = _literal(name)
        if literal is not None:
            with self._lock:
                pinned_for = self._handed_out.get(str(literal))
            if pinned_for is not None:
                why = self.policy.refusal(pinned_for)
                if why:
                    raise Refused(f"{literal} (resolved for {pinned_for}): {why}")
            else:
                why = self.policy.refusal(str(literal))
                if why:
                    raise Refused(f"{literal}: {why}; an address must be covered by the scope "
                                  "itself or have been resolved through this proxy")
            try:
                return self.pinner.addresses(str(literal), port), pinned_for or name
            except EgressRefused as exc:
                raise Refused(str(exc)) from None
        why = self.policy.refusal(name)
        if why:
            raise Refused(f"{name}: {why}")
        try:
            addresses = self.pinner.addresses(name, port)
        except EgressRefused as exc:
            raise Refused(str(exc)) from None
        # Pinned for the rest of the job (the lookup cache is bounded; pins are not).
        self.pinner.seed(name, addresses)
        with self._lock:
            if len(self._handed_out) > 65536:
                self._handed_out.clear()
            for address in addresses:
                self._handed_out.setdefault(address, name)
        return addresses, name

    def _refused(self, host: str, port: int, reason: str) -> None:
        logger.info("cli egress refused %s:%s (%s)", host, port, reason)
        with self._lock:
            self.refusals.append((str(host)[:255], int(port or 0), reason[:300]))
            del self.refusals[:-200]

    def _connect(self, host: str, port: int) -> socket.socket:
        if self.upstream_error:
            raise Refused(f"upstream proxy unusable: {self.upstream_error}")
        upstream = self.upstream
        if upstream is not None and upstream.resolve and _literal(_norm(host)) is None:
            return self._connect_by_name(host, port)
        addresses, name = self.admit(host, port)
        error: Optional[OSError] = None
        for address in addresses:
            try:
                if upstream is not None:
                    sock = self._via_upstream(address, port)
                else:
                    sock = socket.create_connection((address, port), timeout=self.connect_timeout)
            except OSError as exc:
                error = exc
                continue
            with self._lock:
                self.connections.append((name, port, address))
                del self.connections[:-200]
            return sock
        raise error or OSError("no checked address to connect to")

    def _connect_by_name(self, host: str, port: int) -> socket.socket:
        """``CLI_EGRESS_UPSTREAM_RESOLVE``: the name passes the scope and the
        never-list, then the upstream resolves it (its address is not judged)."""
        from app.services.target_scope import never_refusal

        name = _norm(host)
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise Refused("bad port") from None
        if not name or not 0 < port < 65536:
            raise Refused("no destination host" if not name else "bad port")
        never = never_refusal(name)
        if never:
            raise Refused(f"{name}: {never}")
        why = self.policy.refusal(name)
        if why:
            raise Refused(f"{name}: {why}")
        sock = self._via_upstream(name, port)
        with self._lock:
            self.connections.append((name, port, f"via {self.upstream.label} (resolved upstream)"))
            del self.connections[:-200]
        return sock

    def _via_upstream(self, destination: str, port: int) -> socket.socket:
        """A tunnel to ``destination:port`` through the upstream proxy
        (``CONNECT``). The status line and headers are read byte by byte, so
        nothing the destination sends first is consumed here."""
        upstream = self.upstream
        sock = socket.create_connection((upstream.host, upstream.port),
                                        timeout=self.connect_timeout)
        try:
            authority = f"[{destination}]:{port}" if ":" in destination else f"{destination}:{port}"
            head = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}"]
            if upstream.authorization:
                head.append(f"Proxy-Authorization: {upstream.authorization}")
            sock.sendall(("\r\n".join(head) + "\r\n\r\n").encode("latin-1"))
            data = b""
            while not data.endswith(b"\r\n\r\n"):
                if len(data) > MAX_HEAD_BYTES:
                    raise OSError("upstream proxy answer too long")
                chunk = sock.recv(1)
                if not chunk:
                    raise OSError("upstream proxy closed the connection")
                data += chunk
            status = data.split(b"\r\n", 1)[0].split(b" ")
            code = status[1] if len(status) > 1 else b""
            if not code.startswith(b"2"):
                raise OSError(f"upstream proxy refused CONNECT {authority}: "
                              f"{code.decode('latin-1', 'replace')[:3] or 'no status'}")
            sock.settimeout(None)
            return sock
        except BaseException:
            _close(sock)
            raise

    # -- serving ----------------------------------------------------------------

    def _track(self, sock: socket.socket) -> bool:
        with self._lock:
            if self._closed.is_set():
                return False
            self._open.add(sock)
            return True

    def _untrack(self, sock: socket.socket) -> None:
        with self._lock:
            self._open.discard(sock)
        _close(sock)

    def _serve(self) -> None:
        while not self._closed.is_set():
            if time.monotonic() > self._deadline:
                logger.warning("cli egress proxy %s reached its lifetime; closing", self.port)
                self.close()
                return
            try:
                client, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self._slots.acquire(blocking=False):
                _close(client)  # bounded: no slot, no connection
                continue
            if not self._track(client):
                self._slots.release()
                _close(client)
                return
            threading.Thread(target=self._handle, args=(client,), daemon=True,
                             name=f"cli-egress-{self.port}-conn").start()

    def _handle(self, client: socket.socket) -> None:
        upstream = None
        try:
            client.settimeout(self.idle_timeout)
            first = client.recv(1, socket.MSG_PEEK)
            if not first:
                return
            if first == b"\x05":
                upstream = self._socks(client)
            else:
                upstream = self._http(client)
            if upstream is not None:
                self._relay(client, upstream)
        except Exception as exc:  # a broken client never takes the proxy down
            logger.debug("cli egress connection error: %s", exc)
        finally:
            if upstream is not None:
                self._untrack(upstream)
            self._untrack(client)
            self._slots.release()

    def _relay(self, a: socket.socket, b: socket.socket) -> None:
        a.setblocking(True)
        b.setblocking(True)
        pair = {a: b, b: a}
        last = time.monotonic()
        while not self._closed.is_set():
            try:
                ready, _ = _poll_ready([a, b], min(1.0, self.idle_timeout))
            except (OSError, ValueError):
                return
            if not ready:
                if time.monotonic() - last > self.idle_timeout:
                    return
                continue
            for sock in ready:
                try:
                    data = sock.recv(65536)
                except OSError:
                    return
                if not data:
                    return
                try:
                    pair[sock].sendall(data)
                except OSError:
                    return
            last = time.monotonic()

    # -- HTTP -------------------------------------------------------------------

    def _authorized_http(self, headers: List[Tuple[str, str]]) -> bool:
        for name, value in headers:
            if name.lower() != "proxy-authorization":
                continue
            scheme, _, token = value.strip().partition(" ")
            if scheme.lower() != "basic":
                return False
            try:
                given = base64.b64decode(token.strip(), validate=True)
            except (ValueError, TypeError):
                return False
            return hmac.compare_digest(given, self.credential.encode())
        return False

    def _http(self, client: socket.socket) -> Optional[socket.socket]:
        head, rest = _read_head(client)
        if head is None:
            _send(client, 400, "Bad Request")
            return None
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3:
            _send(client, 400, "Bad Request")
            return None
        method, target, version = parts
        headers = []
        for line in lines[1:]:
            if not line:
                continue
            name, _, value = line.partition(":")
            headers.append((name.strip(), value.strip()))
        if not self._authorized_http(headers):
            _send(client, 407, "Proxy Authentication Required",
                  extra=f'Proxy-Authenticate: Basic realm="{REALM}"\r\n')
            return None
        if method.upper() == "CONNECT":
            host, port = _split_hostport(target, None)
            if not host or port is None:
                _send(client, 400, "Bad Request")
                return None
            try:
                upstream = self._connect(host, port)
            except Refused as exc:
                self._refused(host, port, str(exc))
                _send(client, 403, "Forbidden", body=f"cli egress refused: {exc}\n")
                return None
            except OSError as exc:
                _send(client, 502, "Bad Gateway", body=f"connect failed: {type(exc).__name__}\n")
                return None
            if not self._track(upstream):
                _close(upstream)
                return None
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
            return upstream
        # Absolute-URI forwarding (plain http only; https goes through CONNECT).
        if not target.lower().startswith("http://"):
            _send(client, 400, "Bad Request", body="only CONNECT and absolute http:// URIs\n")
            return None
        authority, slash, path = target[7:].partition("/")
        authority = authority.rsplit("@", 1)[-1]  # never forward userinfo
        host, port = _split_hostport(authority, 80)
        if not host or port is None:
            _send(client, 400, "Bad Request")
            return None
        try:
            upstream = self._connect(host, port)
        except Refused as exc:
            self._refused(host, port, str(exc))
            _send(client, 403, "Forbidden", body=f"cli egress refused: {exc}\n")
            return None
        except OSError as exc:
            _send(client, 502, "Bad Gateway", body=f"connect failed: {type(exc).__name__}\n")
            return None
        if not self._track(upstream):
            _close(upstream)
            return None
        out = [f"{method} {slash}{path} {version}"]
        for name, value in headers:
            low = name.lower()
            if low.startswith("proxy-") or low in ("connection", "keep-alive"):
                continue
            out.append(f"{name}: {value}")
        # One request per upstream connection: a following request on this
        # client connection would otherwise reach this host unchecked.
        out.append("Connection: close")
        upstream.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin-1") + rest)
        return upstream

    # -- SOCKS5 -----------------------------------------------------------------

    def _socks(self, client: socket.socket) -> Optional[socket.socket]:
        ver, count = _recv_exact(client, 2)
        methods = _recv_exact(client, count)
        if 0x02 not in methods:  # username / password only
            client.sendall(b"\x05\xff")
            return None
        client.sendall(b"\x05\x02")
        if _recv_exact(client, 1) != b"\x01":
            return None
        user = _recv_exact(client, _recv_exact(client, 1)[0])
        password = _recv_exact(client, _recv_exact(client, 1)[0])
        if not (hmac.compare_digest(user, self.username.encode())
                and hmac.compare_digest(password, self.password.encode())):
            client.sendall(b"\x01\x01")
            return None
        client.sendall(b"\x01\x00")
        ver, cmd, _rsv, atyp = _recv_exact(client, 4)
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, _recv_exact(client, 4))
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, _recv_exact(client, 16))
        elif atyp == 3:
            raw = _recv_exact(client, _recv_exact(client, 1)[0])
            try:
                host = raw.decode("ascii") if raw.isascii() else raw.decode("idna")
            except UnicodeError:
                client.sendall(_socks_reply(8))
                return None
        else:
            client.sendall(_socks_reply(8))
            return None
        port = int.from_bytes(_recv_exact(client, 2), "big")
        if cmd != 1:  # CONNECT only: no BIND, no UDP ASSOCIATE
            client.sendall(_socks_reply(7))
            return None
        try:
            upstream = self._connect(host, port)
        except Refused as exc:
            self._refused(host, port, str(exc))
            client.sendall(_socks_reply(2))
            return None
        except OSError:
            client.sendall(_socks_reply(5))
            return None
        if not self._track(upstream):
            _close(upstream)
            return None
        client.sendall(_socks_reply(0))
        return upstream


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _poll_ready(items, timeout, writable=False):
    """``select.select`` for a few descriptors, without select's FD_SETSIZE
    limit (s4): in a long-lived process a descriptor numbered 1024 or more
    made ``select`` raise ``ValueError``, which ended the loop as if the peer
    had gone. ``(ready, errored)`` in input order; ``timeout`` in seconds
    (None blocks). A closed descriptor raises as ``select`` would."""
    import errno as _errno
    import select as _select

    poller = _select.poll()
    mask = _select.POLLOUT if writable else (_select.POLLIN | _select.POLLPRI)
    fds = []
    for item in items:
        fd = item if isinstance(item, int) else item.fileno()
        if fd < 0:
            raise ValueError("file descriptor cannot be a negative integer")
        fds.append(fd)
        poller.register(fd, mask)
    wait = None if timeout is None else max(0, int(timeout * 1000 + 0.999))
    events = dict(poller.poll(wait))
    ready, errored = [], []
    for item, fd in zip(items, fds):
        ev = events.get(fd, 0)
        if ev & _select.POLLNVAL:
            raise OSError(_errno.EBADF, "bad file descriptor")
        if ev & _select.POLLERR:
            errored.append(item)
        if ev & (mask | _select.POLLHUP | _select.POLLERR):
            ready.append(item)
    return ready, errored


def _close(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("short read")
        data += chunk
    return data


def _read_head(sock: socket.socket) -> Tuple[Optional[bytes], bytes]:
    data = b""
    while b"\r\n\r\n" not in data:
        if len(data) > MAX_HEAD_BYTES:
            return None, b""
        chunk = sock.recv(8192)
        if not chunk:
            return None, b""
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


def _split_hostport(value: str, default: Optional[int]) -> Tuple[str, Optional[int]]:
    value = value.strip()
    if value.startswith("["):
        host, _, tail = value[1:].partition("]")
        port_text = tail[1:] if tail.startswith(":") else ""
    elif value.count(":") == 1:
        host, _, port_text = value.partition(":")
    else:
        host, port_text = value, ""
    if not port_text:
        return host, default
    try:
        return host, int(port_text)
    except ValueError:
        return host, None


def _send(sock: socket.socket, status: int, text: str, *, body: str = "", extra: str = "") -> None:
    payload = body.encode()
    try:
        sock.sendall((f"HTTP/1.1 {status} {text}\r\n{extra}Content-Type: text/plain\r\n"
                      f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n").encode()
                     + payload)
    except OSError:
        pass


def _socks_reply(code: int) -> bytes:
    return bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0])


__all__ = ["EgressPolicy", "PinningProxy", "Refused", "Upstream", "scope_policy",
           "upstream_from_settings"]
