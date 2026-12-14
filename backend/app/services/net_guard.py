"""SSRF guard for URLs an organization configures (webhooks, chat APIs, MCP).

``check_url`` resolves the host and refuses loopback, private, link-local
(cloud metadata), multicast, reserved and unspecified addresses unless the
caller allows private networks. Link-local and metadata addresses are always
refused. Callers must also send with redirects disabled, so a public URL
cannot bounce the request to an internal one.

Connect-time pinning (g2): :func:`pinner_for` runs the same check and
returns a ``pinned_transport.Pinner`` seeded with the addresses it judged.
Clients built on it (``pinned_transport.pinned_client``) connect to exactly
those addresses, with TLS SNI and ``Host`` kept as the URL's name, so a DNS
answer that changes after the check (rebinding) is never used. Any other
host the connection reaches (a redirect hop) is resolved once and judged by
the same policy before the connection is opened.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Callable, Iterable, List, Optional
from urllib.parse import urlparse

Resolver = Callable[[str, int], Iterable[str]]


class UnsafeURL(ValueError):
    pass


_ALWAYS_BLOCKED_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}


def _default_resolver(host: str, port: int) -> List[str]:
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    return [info[4][0] for info in infos]


def _ip_is_blocked(ip: ipaddress._BaseAddress, allow_private: bool) -> Optional[str]:
    """Why ``ip`` is refused, or None. IPv4-mapped, NAT64 and 6to4 addresses
    are judged by the IPv4 address they reach (same policy as the pinned
    transport, which re-applies it at connect time)."""
    from app.services.pinned_transport import public_only

    return public_only(allow_private=allow_private)("", ip)


def check_url(url: str, *, allow_private: bool = False, require_https: bool = False,
              resolver: Optional[Resolver] = None) -> str:
    """Return the URL if it is safe to send to; raise ``UnsafeURL`` otherwise."""
    return _check(url, allow_private=allow_private, require_https=require_https,
                  resolver=resolver)[0]


def pinner_for(url: str, *, allow_private: bool = False, require_https: bool = False,
               resolver: Optional[Resolver] = None):
    """Check ``url`` and return a ``Pinner`` seeded with the addresses that passed.

    Raises ``UnsafeURL`` like :func:`check_url`."""
    from app.services.pinned_transport import Pinner, public_only

    _url, host, addresses = _check(url, allow_private=allow_private,
                                   require_https=require_https, resolver=resolver)
    # Hosts other than the checked one (redirect hops) resolve through the
    # same resolver and are judged by the same policy at connect time.
    pinner = Pinner(public_only(allow_private=allow_private),
                    resolver=resolver or (lambda h, p: _default_resolver(h, p)),
                    label="net_guard")
    return pinner.seed(host, addresses)


def _check(url: str, *, allow_private: bool, require_https: bool,
           resolver: Optional[Resolver]) -> tuple:
    url = (url or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise UnsafeURL("URL must be http(s)")
    if require_https and parsed.scheme != "https" and not allow_private:
        raise UnsafeURL("URL must use https")
    if parsed.username or parsed.password:
        raise UnsafeURL("credentials in the URL are not allowed; use headers")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise UnsafeURL("URL has no host")
    if host in _ALWAYS_BLOCKED_HOSTS:
        raise UnsafeURL("cloud metadata host is not allowed")
    if not allow_private and (host == "localhost" or host.endswith(".localhost")
                              or host.endswith(".internal") or host.endswith(".local")):
        raise UnsafeURL("internal host names are not allowed")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        try:
            addresses = list((resolver or _default_resolver)(host, port))
        except (OSError, UnicodeError) as exc:
            raise UnsafeURL(f"host does not resolve ({type(exc).__name__})") from None
    if not addresses:
        raise UnsafeURL("host does not resolve")
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError:
            raise UnsafeURL("host resolved to an invalid address") from None
        why = _ip_is_blocked(ip, allow_private)
        if why:
            raise UnsafeURL(why)
    return url, host, addresses


def allow_private_targets() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "NOTIFY_ALLOW_PRIVATE_TARGETS", False))
