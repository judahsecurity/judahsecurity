"""
aegis_bootstrap — translate platform settings into the shared aegis_praetorium
config and register a SQLAlchemy-backed scope resolver.

Called once at FastAPI startup from ``app.main``. Keeps all platform-specific
glue out of the shared package so ``aegis_praetorium`` stays dependency-free
and works inside the Aegis Vanguard container.

What it does:
  1. Snapshots ``app.core.config.settings.AGENT_*`` into a ``PraetoriumConfig``
     and pushes it into the shared package (``set_config``).
  2. Registers a ``ScopeResolver`` backed by the platform's shared scope
     check (``target_scope.agent_check``: never-list, asset rules, RoE,
     in-scope assets and netblocks, target-gate exemptions). It fails closed.
  3. m3: replaces Lictor's default ``enforce_scope`` pre-hook with the
     platform hook ``tool_target_scope.lictor_hook``. The package hook's
     target extraction reads ``-d`` / ``-h`` as hosts for every tool (curl
     data, sqlmap data, nmap help), does not read target files or proxy /
     DNS-override flags, and its resolver queried the database on the event
     loop and failed open. The platform hook uses the agent gate's
     extraction, never blocks the loop, honours hosts a person approved for
     the run, and fails closed. ``AGENT_ENFORCE_ORG_SCOPE`` (default on since
     m3) turns it on; ``AGENT_RUN_ORG_SCOPE`` off also turns it off.
"""

from __future__ import annotations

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


class _OrgScopeResolver(ScopeResolver):
    """Scope resolver backed by ``target_scope.agent_check`` (cached, never
    blocks the event loop). Without an org_id there is no tenant decision to
    make (CLI): the other Lictor hooks carry the load. Errors fail closed."""

    def is_in_scope(self, hostname: str, *, org_id: Optional[int] = None) -> bool:
        if not hostname:
            return False
        if org_id is None:
            return True
        try:
            from app.services import target_scope

            return bool(target_scope.agent_check(org_id, hostname)[0])
        except Exception as e:
            logger.error("aegis_bootstrap: scope check failed (%s): refused", type(e).__name__)
            return False


# Kept for imports of the old name.
_AssetTableScopeResolver = _OrgScopeResolver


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
    set_scope_resolver(_OrgScopeResolver())
    install_platform_scope_hook()
    logger.info(
        "aegis_praetorium configured: lictor=%s censor=%s augur=%s enforce_scope=%s "
        "rate=%d/min (burst %d) — scope hook: platform (target_scope)",
        cfg.lictor_enabled, cfg.censor_enabled, cfg.augur_enabled,
        cfg.enforce_scope, cfg.rate_per_minute, cfg.rate_capacity,
    )


def install_platform_scope_hook() -> None:
    """Swap Lictor's ``enforce_scope`` for the platform scope hook (m3)."""
    from aegis_praetorium.lictor import enforce_scope, get_lictor

    from app.services.agent.tool_target_scope import lictor_hook

    get_lictor().replace_pre_hook(enforce_scope, lictor_hook)
