"""Export the approved scope as a host-firewall allowlist (egress-guard overlay).

Prowl never changes host firewall rules itself. This module turns the scope a
session (or every live session of an organization) is allowed to reach into:

* JSON: ``{"hosts": {host: [ip, ...]}, "unresolved": [...], ...}``;
* an nftables script (own table, sets of IPv4/IPv6 addresses, a forward-hook
  chain matching traffic from the sandbox subnet);
* an iptables + ipset script for Docker's ``DOCKER-USER`` chain.

An operator reviews the script and applies it (see
``deploy/egress-guard/README.md``). Addresses are resolved at export time, so
the export must be refreshed when scope or DNS changes; wildcard scope entries
cannot be listed and are reported as ``unresolved``.
"""

from __future__ import annotations

import ipaddress
import socket
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional

MAX_HOSTS = 500
DEFAULT_TABLE = "prowl_egress"
DEFAULT_SET = "prowl_allow"


def collect_scope(organization_id: Optional[int], session_id: Optional[str] = None,
                  extra_hosts: Iterable[str] = ()) -> List[str]:
    from app.services.agent import egress_ledger

    hosts: set = set()
    if session_id:
        hosts.update(egress_ledger.snapshot(session_id)["allowlist"])
    elif organization_id is not None:
        with egress_ledger._lock:
            items = list(egress_ledger._sessions.items())
        for sid, ledger in items:
            if ledger.organization_id == organization_id:
                hosts.update(ledger.allowlist)
    hosts.update(h.strip().lower().rstrip(".") for h in extra_hosts if h and h.strip())
    return sorted(h for h in hosts if h)[:MAX_HOSTS]


def _public(ip: ipaddress._BaseAddress) -> bool:
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified)


def resolve(hosts: Iterable[str], *, allow_private: bool = False,
            resolver: Callable[..., Any] = socket.getaddrinfo) -> Dict[str, Any]:
    out: Dict[str, List[str]] = {}
    unresolved: List[Dict[str, str]] = []
    for host in hosts:
        if host.startswith("*."):
            unresolved.append({"host": host, "reason": "wildcard entries need a DNS-driven guard"})
            continue
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        addresses: List[str] = []
        if literal is not None:
            candidates = [literal]
        else:
            try:
                candidates = [ipaddress.ip_address(info[4][0])
                              for info in resolver(host, None, type=socket.SOCK_STREAM)]
            except (OSError, ValueError):
                unresolved.append({"host": host, "reason": "DNS resolution failed"})
                continue
        for ip in candidates:
            if (allow_private or _public(ip)) and str(ip) not in addresses:
                addresses.append(str(ip))
        if addresses:
            out[host] = addresses
        else:
            unresolved.append({"host": host, "reason": "resolves only to non-public addresses"})
    return {"hosts": out, "unresolved": unresolved,
            "generated_at": datetime.utcnow().isoformat() + "Z"}


def _split(allowlist: Dict[str, Any]) -> tuple:
    v4, v6 = set(), set()
    for addresses in allowlist.get("hosts", {}).values():
        for address in addresses:
            (v6 if ":" in address else v4).add(address)
    return sorted(v4), sorted(v6)


def _cidr(value: str) -> str:
    return str(ipaddress.ip_network(value, strict=False))


def nft_script(allowlist: Dict[str, Any], *, source_cidr: str = "172.30.0.0/16",
               mode: str = "enforce", table: str = DEFAULT_TABLE) -> str:
    """nftables ruleset: only allowlisted destinations from the sandbox subnet."""
    src = _cidr(source_cidr)
    family = "ip6" if ":" in src else "ip"
    v4, v6 = _split(allowlist)
    verdict = "drop" if mode == "enforce" else "accept"
    lines = [
        "#!/usr/sbin/nft -f",
        f"# Prowl egress-guard allowlist, generated {allowlist.get('generated_at', '')}.",
        "# Review before applying. Re-export when the scope or DNS changes.",
        f"# Hosts: {', '.join(sorted(allowlist.get('hosts', {}))) or '(none)'}",
    ]
    for item in allowlist.get("unresolved", []):
        lines.append(f"# NOT INCLUDED: {item['host']} ({item['reason']})")
    lines += [
        f"table inet {table}",
        f"delete table inet {table}",
        f"table inet {table} {{",
        "  set allow4 { type ipv4_addr; flags interval;" + (f" elements = {{ {', '.join(v4)} }};" if v4 else "") + " }",
        "  set allow6 { type ipv6_addr; flags interval;" + (f" elements = {{ {', '.join(v6)} }};" if v6 else "") + " }",
        "  chain forward {",
        "    type filter hook forward priority -10; policy accept;",
        f"    {family} saddr {src} ct state established,related accept",
        f"    {family} saddr {src} ip daddr @allow4 accept",
        f"    {family} saddr {src} ip6 daddr @allow6 accept",
        f'    {family} saddr {src} log prefix "PROWL-EGRESS-DENY " {verdict}',
        "  }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def ipset_script(allowlist: Dict[str, Any], *, source_cidr: str = "172.30.0.0/16",
                 mode: str = "enforce", set_name: str = DEFAULT_SET) -> str:
    """iptables + ipset for Docker's DOCKER-USER chain (IPv4)."""
    src = _cidr(source_cidr)
    v4, _v6 = _split(allowlist)
    target = "REJECT" if mode == "enforce" else "RETURN"
    lines = [
        "#!/bin/sh",
        f"# Prowl egress-guard allowlist (iptables/ipset), generated {allowlist.get('generated_at', '')}.",
        "# Review before running as root. IPv4 only; IPv6 needs ip6tables or the nftables export.",
        "set -eu",
        f"ipset create {set_name}-new hash:ip -exist",
        f"ipset flush {set_name}-new",
    ]
    lines += [f"ipset add {set_name}-new {ip} -exist" for ip in v4]
    lines += [
        f"ipset create {set_name} hash:ip -exist",
        f"ipset swap {set_name}-new {set_name}",
        f"ipset destroy {set_name}-new",
        "# Idempotent: drop our rules, then add them again at the top of DOCKER-USER.",
        f"while iptables -D DOCKER-USER -s {src} -m comment --comment prowl-egress -j PROWL_EGRESS 2>/dev/null; do :; done",
        "iptables -N PROWL_EGRESS 2>/dev/null || iptables -F PROWL_EGRESS",
        "iptables -A PROWL_EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
        f"iptables -A PROWL_EGRESS -m set --match-set {set_name} dst -j RETURN",
        "iptables -A PROWL_EGRESS -j LOG --log-prefix 'PROWL-EGRESS-DENY '",
        f"iptables -A PROWL_EGRESS -j {target}",
        f"iptables -I DOCKER-USER 1 -s {src} -m comment --comment prowl-egress -j PROWL_EGRESS",
    ]
    return "\n".join(lines) + "\n"
