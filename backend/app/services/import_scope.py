"""Scope decisions for third-party asset imports (bbot, ScopeSentry).

An imported host is in scope for an organization when:

1. it does not match any Rules of Engagement ``scope_out`` rule (explicit
   exclusions are always honoured, even with RoE enforcement off), and
2. when RoE enforcement is on and ``scope_in`` has entries, it matches one of
   them (RoE is authoritative), otherwise
3. it, or one of its parent domains, is an in-scope DOMAIN / SUBDOMAIN /
   IP_ADDRESS asset of the org, it matches a ``scope_in`` rule, or it is an IP
   inside an in-scope netblock of the org.

Anything else is reported as out of scope and never written. The decision is
made from one snapshot loaded per import, so a large file costs four queries.

f6: the organization's asset block/allow rules (``asset_scope_rules``, plus
the rules of one agent run when ``session_id`` is given) are applied before
the checks above. If the rules cannot be loaded, :meth:`ImportScope.load`
raises ``AssetRulesUnavailable`` so the import refuses to write anything.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import List, Optional, Set, Tuple
from urllib.parse import urlsplit


def normalize_host(value: str) -> str:
    """Bare lower-case hostname or IP from a host, host:port or URL."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "//" + text
    try:
        host = urlsplit(text).hostname or ""
    except ValueError:
        return ""
    return host.strip().rstrip(".").lower()


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@dataclass
class ImportScope:
    roe_enforced: bool = False
    scope_in: List[str] = field(default_factory=list)
    scope_out: List[str] = field(default_factory=list)
    roots: Set[str] = field(default_factory=set)
    ips: Set[str] = field(default_factory=set)
    networks: List[object] = field(default_factory=list)
    rules: Optional[object] = None  # asset_scope_rules.RuleSet

    @classmethod
    def load(cls, db, organization_id: int, session_id: Optional[str] = None) -> "ImportScope":
        from app.models.asset import Asset, AssetType
        from app.services import roe_service
        from app.services.asset_scope_rules import load_rules

        # Fail closed: AssetRulesUnavailable propagates to the caller.
        rules = load_rules(db, organization_id, session_id)

        roe = roe_service.load_roe(db, organization_id) or {}
        scope = cls(
            roe_enforced=bool(roe.get("enabled")),
            scope_in=[str(r).strip().lower() for r in (roe.get("scope_in") or []) if str(r).strip()],
            scope_out=[str(r).strip().lower() for r in (roe.get("scope_out") or []) if str(r).strip()],
            rules=rules,
        )
        rows = db.query(Asset.value, Asset.asset_type).filter(
            Asset.organization_id == organization_id,
            Asset.in_scope.is_(True),
            Asset.asset_type.in_([AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP_ADDRESS]),
        ).all()
        for value, asset_type in rows:
            host = normalize_host(value)
            if not host:
                continue
            if asset_type == AssetType.IP_ADDRESS or is_ip(host):
                scope.ips.add(host)
            else:
                scope.roots.add(host)
        try:
            from app.models.netblock import Netblock

            blocks = db.query(Netblock.cidr_notation).filter(
                Netblock.organization_id == organization_id, Netblock.in_scope.is_(True)).all()
            for (cidrs,) in blocks:
                for cidr in str(cidrs or "").replace(";", ",").split(","):
                    try:
                        scope.networks.append(ipaddress.ip_network(cidr.strip(), strict=False))
                    except ValueError:
                        continue
        except Exception:  # netblocks are optional context
            pass
        return scope

    def check(self, value: str) -> Tuple[bool, str]:
        """``(in_scope, reason)`` for a host, host:port or URL."""
        from app.services.roe_service import _host_matches

        host = normalize_host(value)
        if not host:
            return False, "no host"
        if self.rules is not None:
            allowed, why, _rule = self.rules.evaluate(host)
            if not allowed:
                return False, why
        for rule in self.scope_out:
            if _host_matches(host, rule):
                return False, f"matches excluded rule {rule}"
        matches_in = any(_host_matches(host, rule) for rule in self.scope_in)
        if self.roe_enforced and self.scope_in:
            return (True, "rules of engagement") if matches_in else (
                False, "not covered by the rules of engagement")
        if matches_in:
            return True, "rules of engagement"
        if is_ip(host):
            if host in self.ips:
                return True, "known in-scope IP"
            addr = ipaddress.ip_address(host)
            for net in self.networks:
                try:
                    if addr in net:
                        return True, f"in-scope netblock {net}"
                except TypeError:
                    continue
            return False, "IP not in an in-scope asset or netblock"
        labels = host.split(".")
        for i in range(len(labels)):
            candidate = ".".join(labels[i:])
            if candidate in self.roots:
                return True, f"under in-scope asset {candidate}"
        return False, "not under an in-scope domain"

    def allows(self, value: str) -> bool:
        return self.check(value)[0]


def root_domain(host: str) -> Optional[str]:
    if not host or is_ip(host):
        return None
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host
