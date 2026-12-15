"""Destinations no egress path may reach, whatever the scope (f1).

One implementation for the sandbox relay (``probe_sandbox/egress.py``, loaded
by path: the relay runs ``python -I`` with only the standard library) and the
platform's connect-time pinning (``app/services/never_list.py`` is a byte
copy of this file; ``backend/tests/test_f1_never_list.py`` fails when the two
differ).

Two tiers:

* **never** (``never_reason``): cloud metadata services, link-local,
  loopback, unspecified, multicast / broadcast. Refused even when private
  targets are allowed (``PROBE_ALLOW_PRIVATE_TARGETS``) and even when the
  address is written literally in the scope. Callers that must keep loopback
  reachable for a documented reason (the platform's assessment transport for
  local labs) pass ``loopback=False`` and apply their own rule.
* **non-public** (``is_public``): RFC 1918, ULA, CGNAT ``100.64.0.0/10``,
  benchmarking ``198.18.0.0/15``, documentation and other reserved ranges.
  Reachable only where the caller allows private targets.

Every check looks through the IPv6 forms that carry an IPv4 destination:
IPv4-mapped ``::ffff:a.b.c.d``, IPv4-compatible ``::a.b.c.d``, NAT64
``64:ff9b::/96`` and ``64:ff9b:1::/48``, 6to4 ``2002::/16`` and Teredo.
"""

from __future__ import annotations

import ipaddress
from typing import List, Optional, Union

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

# Instance metadata / platform agents of the common clouds.
METADATA_ADDRESSES = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254",   # AWS, GCP, Azure IMDS, OpenStack, DigitalOcean, Oracle
    "169.254.170.2",     # AWS ECS task metadata / credentials
    "169.254.170.23",    # AWS EKS Pod Identity agent
    "fd00:ec2::254",     # AWS IMDS over IPv6
    "fd00:ec2::23",      # AWS EKS Pod Identity agent over IPv6
    "fd20:ce::254",      # GCP metadata over IPv6
    "100.100.100.200",   # Alibaba Cloud
    "168.63.129.16",     # Azure wireserver / host agent
    "192.0.0.192",       # Oracle Cloud (OCI) metadata
))

METADATA_NAMES = frozenset({
    "metadata", "metadata.google.internal", "metadata.goog", "metadata.azure.com",
    "metadata.azure.internal", "instance-data", "instance-data.ec2.internal",
    "metadata.tencentyun.com", "metadata.platformequinix.com", "metadata.packet.net",
})

# Never reachable (besides METADATA_ADDRESSES). Loopback is listed separately
# so a caller can opt out of that one tier.
_NEVER_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
    "::/128", "fe80::/10", "ff00::/8",
))
_LOOPBACK_NETWORKS = tuple(ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128"))

# Not public, though Python's ``is_global`` / ``is_private`` disagree on some.
NON_PUBLIC_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "240.0.0.0/4",
))

_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
_V4_COMPAT = ipaddress.ip_network("::/96")

# For exports and docs (egress-guard, Helm): the never ranges as CIDR text.
NEVER_CIDRS = tuple(str(n) for n in _NEVER_NETWORKS + _LOOPBACK_NETWORKS) + tuple(
    f"{a}/{a.max_prefixlen}" for a in sorted(METADATA_ADDRESSES, key=lambda a: (a.version, int(a))))
NON_PUBLIC_CIDRS = tuple(str(n) for n in NON_PUBLIC_NETWORKS)


def parse_ip(value) -> Optional[IPAddress]:
    """An address from text (brackets and a zone id are dropped), else None."""
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return value
    try:
        return ipaddress.ip_address(str(value).strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return None


def effective_ips(ip: IPAddress) -> List[IPAddress]:
    """The address, then every IPv4 address its IPv6 form delivers to."""
    out: List[IPAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        low = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if ip.ipv4_mapped is not None:
            out.append(ip.ipv4_mapped)
        elif any(ip in net for net in _NAT64):
            out.append(low)
        elif ip.sixtofour is not None:
            out.append(ip.sixtofour)
        elif ip.teredo is not None:
            out.extend(ip.teredo)
        elif ip in _V4_COMPAT and int(ip) > 1:
            out.append(low)
    return out


def never_reason(ip, *, loopback: bool = True) -> Optional[str]:
    """Why ``ip`` is never reachable, or None. ``loopback=False`` skips that tier."""
    ip = parse_ip(ip)
    if ip is None:
        return "not an IP address"
    for c in effective_ips(ip):
        if c in METADATA_ADDRESSES:
            return "cloud metadata address"
        if c.is_link_local:
            return "link-local address"
        if loopback and any(c in n for n in _LOOPBACK_NETWORKS):
            return "loopback address"
        if c.is_unspecified or c.is_multicast or any(c in n for n in _NEVER_NETWORKS):
            return "unspecified, multicast or broadcast address"
    return None


def is_public(ip) -> bool:
    """Globally routable unicast, through every embedded IPv4 form."""
    ip = parse_ip(ip)
    if ip is None:
        return False
    candidates = effective_ips(ip)
    # An IPv6 form that carries an IPv4 destination is judged by that
    # destination (the translation prefixes themselves are not "global").
    for c in candidates[1:] or candidates:
        if (not c.is_global or c.is_multicast or c.is_unspecified or c.is_reserved
                or c in METADATA_ADDRESSES
                or any(c in n for n in NON_PUBLIC_NETWORKS)):
            return False
    return True


def is_metadata_name(host: str) -> bool:
    """A host name that names a metadata service (checked before resolving)."""
    name = str(host or "").strip().strip("[]").lower().rstrip(".")
    if name in METADATA_NAMES:
        return True
    return name.startswith("metadata.") and name.endswith(".internal")


def refusal(ip, *, allow_private: bool, loopback: bool = True) -> Optional[str]:
    """The relay's address policy in one call: never-list, then non-public."""
    why = never_reason(ip, loopback=loopback)
    if why:
        return f"{why} is never reachable"
    if not allow_private and not is_public(ip):
        return "non-public address blocked"
    return None
