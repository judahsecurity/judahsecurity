"""Export the approved scope as a host-firewall allowlist (egress-guard overlay).

Prowl never changes host firewall rules itself. This module turns the scope a
session (or every live session of an organization) is allowed to reach into:

* JSON: ``{"hosts": {host: [ip, ...]}, "unresolved": [...], ...}``;
* an nftables script (own table, sets of IPv4/IPv6 addresses, a forward-hook
  chain matching traffic from the sandbox subnet);
* an iptables + ipset script for Docker's ``DOCKER-USER`` chain.

An operator reviews the script and applies it (see
``deploy/egress-guard/README.md``). Addresses are resolved at export time;
``nft_sets_script`` (f1) is the refresh form the guard sidecar
(``deploy/egress-guard/guard.sh``) swaps in atomically on a schedule and when
the scope changes (``scope_key``). Wildcard scope entries cannot be listed
and are reported as ``unresolved``. Never-list destinations (cloud metadata,
link-local, loopback, ...; ``app/services/never_list.py``) are never
allowlisted and are dropped by their own rule, also in ``log`` mode.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional

from app.services import never_list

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


def collect_scope_all(extra_hosts: Iterable[str] = ()) -> List[str]:
    """Every live session's allowlist, all organizations (the host guard's
    source is probe-egress, which every organization shares)."""
    from app.services.agent import egress_ledger

    hosts: set = set()
    with egress_ledger._lock:
        ledgers = list(egress_ledger._sessions.values())
    for ledger in ledgers:
        hosts.update(ledger.allowlist)
    hosts.update(h.strip().lower().rstrip(".") for h in extra_hosts if h and h.strip())
    return sorted(h for h in hosts if h)[:MAX_HOSTS]


def scope_key(hosts: Iterable[str]) -> str:
    """Changes when the host list changes (cheap: no DNS)."""
    return hashlib.sha256("\n".join(sorted(set(hosts))).encode()).hexdigest()[:16]


def scope_hash(allowlist: Dict[str, Any]) -> str:
    """Changes when the resolved address set changes."""
    body = json.dumps({h: sorted(a) for h, a in sorted(allowlist.get("hosts", {}).items())}, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def _public(ip: ipaddress._BaseAddress) -> bool:
    return never_list.is_public(ip)


def _never_sets() -> tuple:
    nets = [ipaddress.ip_network(c) for c in never_list.NEVER_CIDRS]
    v4 = [str(n) for n in ipaddress.collapse_addresses(n for n in nets if n.version == 4)]
    v6 = [str(n) for n in ipaddress.collapse_addresses(n for n in nets if n.version == 6)]
    return v4, v6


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
        never = False
        for ip in candidates:
            if never_list.never_reason(ip):
                never = True
                continue
            if (allow_private or _public(ip)) and str(ip) not in addresses:
                addresses.append(str(ip))
        if addresses:
            out[host] = addresses
        elif never:
            unresolved.append({"host": host, "reason": "resolves only to never-reachable addresses "
                                                       "(metadata, link-local, loopback, ...)"})
        else:
            unresolved.append({"host": host, "reason": "resolves only to non-public addresses"})
    result = {"hosts": out, "unresolved": unresolved,
              "generated_at": datetime.utcnow().isoformat() + "Z"}
    result["scope_hash"] = scope_hash(result)
    return result


def _split(allowlist: Dict[str, Any]) -> tuple:
    v4, v6 = set(), set()
    for addresses in allowlist.get("hosts", {}).values():
        for address in addresses:
            (v6 if ":" in address else v4).add(address)
    return sorted(v4), sorted(v6)


def _cidr(value: str) -> str:
    return str(ipaddress.ip_network(value, strict=False))


def _elements(items: List[str]) -> str:
    return f" elements = {{ {', '.join(items)} }};" if items else ""


def nft_script(allowlist: Dict[str, Any], *, source_cidr: str = "172.30.0.0/16",
               mode: str = "enforce", table: str = DEFAULT_TABLE) -> str:
    """nftables ruleset: only allowlisted destinations from the sandbox subnet.

    The never-list is dropped first (also in ``log`` mode); named counters
    (``allowed``, ``denied``, ``never``) feed ``deploy/egress-guard/report.sh``.
    """
    src = _cidr(source_cidr)
    family = "ip6" if ":" in src else "ip"
    sfx = "6" if family == "ip6" else "4"
    v4, v6 = _split(allowlist)
    n4, n6 = _never_sets()
    verdict = "drop" if mode == "enforce" else "accept"
    lines = [
        "#!/usr/sbin/nft -f",
        f"# Prowl egress-guard allowlist, generated {allowlist.get('generated_at', '')}.",
        "# Review before applying. deploy/egress-guard/guard.sh refreshes the allow sets.",
        f"# scope-hash: {allowlist.get('scope_hash') or scope_hash(allowlist)}",
        f"# mode: {mode}",
        f"# Hosts: {', '.join(sorted(allowlist.get('hosts', {}))) or '(none)'}",
    ]
    for item in allowlist.get("unresolved", []):
        lines.append(f"# NOT INCLUDED: {item['host']} ({item['reason']})")
    lines += [
        f"table inet {table}",
        f"delete table inet {table}",
        f"table inet {table} {{",
        "  counter allowed { }",
        "  counter denied { }",
        "  counter never { }",
        "  set never4 { type ipv4_addr; flags interval;" + _elements(n4) + " }",
        "  set never6 { type ipv6_addr; flags interval;" + _elements(n6) + " }",
        "  set allow4 { type ipv4_addr; flags interval;" + _elements(v4) + " }",
        "  set allow6 { type ipv6_addr; flags interval;" + _elements(v6) + " }",
        "  chain forward {",
        "    type filter hook forward priority -10; policy accept;",
        # A source of one family only sends that family (the sets of the
        # other family are declared so the set refresh applies either way).
        f'    {family} saddr {src} {family} daddr @never{sfx} log prefix "PROWL-EGRESS-NEVER " counter name never drop',
        f"    {family} saddr {src} ct state established,related accept",
        f"    {family} saddr {src} {family} daddr @allow{sfx} counter name allowed accept",
        f'    {family} saddr {src} log prefix "PROWL-EGRESS-DENY " counter name denied {verdict}',
        "  }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def nft_sets_script(allowlist: Dict[str, Any], *, key: str = "", table: str = DEFAULT_TABLE) -> str:
    """Refresh of the allow sets only, for ``nft -f`` (one atomic transaction:
    the old and the new set contents are never both absent)."""
    v4, v6 = _split(allowlist)
    lines = [
        f"# Prowl egress-guard set refresh, generated {allowlist.get('generated_at', '')}.",
        f"# scope-hash: {allowlist.get('scope_hash') or scope_hash(allowlist)}",
        f"# scope-key: {key}",
        f"# addresses: {len(v4)} ipv4, {len(v6)} ipv6",
    ]
    for item in allowlist.get("unresolved", []):
        lines.append(f"# NOT INCLUDED: {item['host']} ({item['reason']})")
    lines += [f"flush set inet {table} allow4", f"flush set inet {table} allow6"]
    if v4:
        lines.append(f"add element inet {table} allow4 {{ {', '.join(v4)} }}")
    if v6:
        lines.append(f"add element inet {table} allow6 {{ {', '.join(v6)} }}")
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
        f"# scope-hash: {allowlist.get('scope_hash') or scope_hash(allowlist)}",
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
        "# Never-list (metadata, link-local, loopback, ...): dropped first, also in log mode.",
        f"ipset create {set_name}-never hash:net -exist",
        f"ipset flush {set_name}-never",
    ]
    lines += [f"ipset add {set_name}-never {net} -exist" for net in _never_sets()[0]]
    lines += [
        "# Idempotent: drop our rules, then add them again at the top of DOCKER-USER.",
        f"while iptables -D DOCKER-USER -s {src} -m comment --comment prowl-egress -j PROWL_EGRESS 2>/dev/null; do :; done",
        "iptables -N PROWL_EGRESS 2>/dev/null || iptables -F PROWL_EGRESS",
        f"iptables -A PROWL_EGRESS -m set --match-set {set_name}-never dst -j LOG --log-prefix 'PROWL-EGRESS-NEVER '",
        f"iptables -A PROWL_EGRESS -m set --match-set {set_name}-never dst -j DROP",
        "iptables -A PROWL_EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
        f"iptables -A PROWL_EGRESS -m set --match-set {set_name} dst -j RETURN",
        "iptables -A PROWL_EGRESS -j LOG --log-prefix 'PROWL-EGRESS-DENY '",
        f"iptables -A PROWL_EGRESS -j {target}",
        f"iptables -I DOCKER-USER 1 -s {src} -m comment --comment prowl-egress -j PROWL_EGRESS",
    ]
    return "\n".join(lines) + "\n"
