"""SSRF guard for URLs an organization configures (webhooks, chat APIs, MCP).

``check_url`` resolves the host and refuses loopback, private, link-local
(cloud metadata), multicast, reserved and unspecified addresses unless the
caller allows private networks. Link-local and metadata addresses are always
refused. Callers must also send with redirects disabled, so a public URL
cannot bounce the request to an internal one.

Known limit: the address is checked at send time but the HTTP client resolves
again (DNS rebinding window of milliseconds). Deployments that need a hard
guarantee should also route egress through a proxy that enforces the same
policy.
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
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_link_local:
        return "link-local address (cloud metadata) is not allowed"
    if ip.is_unspecified or ip.is_multicast:
        return "unspecified or multicast address is not allowed"
    if allow_private:
        return None
    if ip.is_loopback:
        return "loopback address is not allowed"
    if ip.is_private or ip.is_reserved or not ip.is_global:
        return "private or reserved address is not allowed"
    return None


def check_url(url: str, *, allow_private: bool = False, require_https: bool = False,
              resolver: Optional[Resolver] = None) -> str:
    """Return the URL if it is safe to send to; raise ``UnsafeURL`` otherwise."""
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
    return url


def allow_private_targets() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "NOTIFY_ALLOW_PRIVATE_TARGETS", False))
