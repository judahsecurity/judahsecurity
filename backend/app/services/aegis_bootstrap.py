"""
aegis_bootstrap — translate platform settings into the shared aegis_praetorium
config and register a SQLAlchemy-backed scope resolver.

Called once at FastAPI startup from ``app.main``. Keeps all platform-specific
glue out of the shared package so ``aegis_praetorium`` stays dependency-free
and works inside the Aegis Vanguard container.

What it does:
  1. Snapshots ``app.core.config.settings.AGENT_*`` into a ``PraetoriumConfig``
     and pushes it into the shared package (``set_config``).
  2. Registers a ``ScopeResolver`` that queries the platform ``Asset`` and
     ``Netblock`` tables for the calling org_id (host, root-domain, URL-host
     or IP-range match). ``AGENT_ENFORCE_ORG_SCOPE`` is on by default; when
     it is turned off the resolver is still installed but never consulted
     (Lictor checks the config flag first).
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Optional

from aegis_praetorium import (
    PraetoriumConfig,
    ScopeResolver,
    set_config,
    set_scope_resolver,
)
from app.core.config import settings

logger = logging.getLogger(__name__)


def _split_scope_key(key: str) -> tuple[str, Optional[int]]:
    """Split Lictor's scope key (``host`` or ``host:port``) into host and port.

    Lictor keeps an explicit port on the key as an endpoint boundary; assets
    are registered by hostname or IP, so the port is dropped for matching.
    A bare IPv6 address has several colons and no port.
    """
    key = (key or "").strip().lower().strip("[]")
    if not key:
        return "", None
    try:
        ipaddress.ip_address(key)
        return key, None
    except ValueError:
        pass
    host, sep, port = key.rpartition(":")
    if sep and port.isdigit() and host:
        return host.strip("[]"), int(port)
    return key, None


def _ip_in_ranges(ip: "ipaddress._BaseAddress", ranges) -> bool:
    for raw in ranges:
        for part in str(raw or "").replace(";", ",").split(","):
            part = part.strip()
            if not part:
                continue
            try:
                if "-" in part:
                    lo, hi = (ipaddress.ip_address(x.strip()) for x in part.split("-", 1))
                    if lo.version == ip.version and lo <= ip <= hi:
                        return True
                elif ip in ipaddress.ip_network(part, strict=False):
                    return True
            except ValueError:
                continue
    return False


class _AssetTableScopeResolver(ScopeResolver):
    """Scope resolver that consults the platform ``Asset`` table per request.

    A hostname is in scope for org_id when an ``Asset`` row of that org has it
    as its value (bare, or as the host of a URL asset) or as its root_domain,
    or when a registered root_domain is a suffix of it. An IP address is also
    in scope inside an ``IP_RANGE`` asset or an in-scope ``Netblock`` of the
    org. An explicit port on the key is ignored for matching.

    The resolver is consulted only while ``AGENT_ENFORCE_ORG_SCOPE`` is on, so
    a lookup failure fails closed: an unverifiable target is not attacked.
    """

    def is_in_scope(self, hostname: str, *, org_id: Optional[int] = None) -> bool:
        host, _port = _split_scope_key(hostname)
        if not host:
            return False
        if org_id is None:
            # Without an org_id we cannot make a tenant-scoped decision.
            # The platform always passes org_id when it has one; callers
            # without one (CLI, harness) rely on the other Lictor hooks.
            return True
        try:
            from app.db.database import SessionLocal
            from app.models.asset import Asset, AssetType
            from app.models.netblock import Netblock
        except Exception as e:
            logger.error("aegis_bootstrap: asset/db imports failed (%s) — fail-closed", e)
            return False

        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        try:
            with SessionLocal() as session:
                url_hosts = [f"{scheme}://{host}" for scheme in ("http", "https")]
                exact = (
                    session.query(Asset.id)
                    .filter(Asset.organization_id == org_id)
                    .filter(
                        (Asset.value == host)
                        | (Asset.root_domain == host)
                        | Asset.value.in_(url_hosts)
                        | Asset.value.like(f"http://{host}/%")
                        | Asset.value.like(f"https://{host}/%")
                        | Asset.value.like(f"http://{host}:%")
                        | Asset.value.like(f"https://{host}:%")
                    )
                    .first()
                )
                if exact:
                    return True
                if ip is not None:
                    ranges = [
                        value for (value,) in session.query(Asset.value)
                        .filter(Asset.organization_id == org_id)
                        .filter(Asset.asset_type == AssetType.IP_RANGE)
                        .all()
                    ]
                    for cidr, start, end in (
                        session.query(Netblock.cidr_notation, Netblock.start_ip, Netblock.end_ip)
                        .filter(Netblock.organization_id == org_id)
                        .filter(Netblock.in_scope.is_(True))
                        .all()
                    ):
                        ranges.append(cidr or "")
                        if start and end:
                            ranges.append(f"{start}-{end}")
                    return _ip_in_ranges(ip, ranges)
                roots = (
                    session.query(Asset.root_domain)
                    .filter(Asset.organization_id == org_id)
                    .filter(Asset.root_domain.isnot(None))
                    .distinct()
                    .all()
                )
                for (rd,) in roots:
                    if not rd:
                        continue
                    rd = rd.strip().lower()
                    if host == rd or host.endswith("." + rd):
                        return True
                return False
        except Exception as e:
            logger.error("aegis_bootstrap: scope query failed (%s) — fail-closed", e)
            return False


def bootstrap_aegis_praetorium() -> None:
    """Push platform settings into the shared package and install the resolver."""
    cfg = PraetoriumConfig(
        lictor_enabled=getattr(settings, "AGENT_LICTOR_ENABLED", True),
        censor_enabled=getattr(settings, "AGENT_CENSOR_ENABLED", True),
        augur_enabled=getattr(settings, "AGENT_AUGUR_ENABLED", True),
        augur_verbose=getattr(settings, "AGENT_AUGUR_VERBOSE", False),
        enforce_scope=getattr(settings, "AGENT_ENFORCE_ORG_SCOPE", True),
        rate_capacity=getattr(settings, "AGENT_TOOL_RATE_CAPACITY", 30),
        rate_per_minute=getattr(settings, "AGENT_TOOL_RATE_PER_MINUTE", 30),
    )
    set_config(cfg)
    set_scope_resolver(_AssetTableScopeResolver())
    logger.info(
        "aegis_praetorium configured: lictor=%s censor=%s augur=%s enforce_scope=%s "
        "rate=%d/min (burst %d) — scope resolver: AssetTable",
        cfg.lictor_enabled, cfg.censor_enabled, cfg.augur_enabled,
        cfg.enforce_scope, cfg.rate_per_minute, cfg.rate_capacity,
    )
