"""Connect-time pinning for assessment (target) traffic (g2).

Target traffic goes to hosts the operator put in scope, which may be private
(internal assessments), so it is not public-only. What a hostile DNS answer
must not achieve at connect time is enforced here, for every connection the
assessment transport opens (each redirect hop included):

* **The never-list minus loopback** (f1, ``app/services/never_list.py``):
  cloud metadata (AWS/GCP/Azure/OCI/Alibaba, incl. 168.63.129.16 and
  100.100.100.200), link-local, unspecified and multicast addresses and their
  IPv4-mapped / NAT64 / 6to4 forms are refused always, also when the URL
  names the address literally (``Pinner._judge``).
* **Scope-request pins (P11 T34):** a host approved through
  ``request_network_access`` is connected to at the addresses pinned at
  approval, without a new DNS lookup. An address outside the pin is refused.
* **Rules of Engagement ``scope_out``** rules that name addresses or ranges
  are applied to the address actually connected to (IPv4-mapped and NAT64
  addresses by the IPv4 address they reach, as in P16).
* With ``AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES`` (default on since f1), a
  host *name* (other than ``localhost`` / ``*.localhost``) that resolves to
  loopback is refused: a rebinding name must not reach the platform's own
  loopback services. Local labs that map other names to 127.0.0.1 set it
  false. A literal loopback target (``http://127.0.0.1:8080``) is not
  affected: the scope gate decides about it.

The organization and session come from the agent's context variables
(``traffic_shaping.current_context``); the shaping policy (pins) and the RoE
exclusions are read from short-lived caches, loaded off the event loop.
"""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from app.services.pinned_transport import (
    EgressRefused, Pinner, effective_ips, hard_refusal, parse_ip,
)

ROE_TTL = 60.0
_roe_lock = threading.Lock()
_roe_cache: Dict[Any, Tuple[float, List[str]]] = {}


def _context() -> tuple:
    try:
        from app.services.agent.traffic_shaping import current_context

        return current_context()
    except Exception:
        return None, None


def _load_scope_out(organization_id: Any) -> List[str]:
    from app.services import roe_service
    from app.services.agent.traffic_shaping_store import _session

    db = _session()
    try:
        roe = roe_service.load_roe(db, int(organization_id)) or {}
    finally:
        db.close()
    return [str(rule) for rule in roe.get("scope_out") or [] if str(rule).strip()]


def prime_roe(organization_id: Any) -> None:
    """Blocking: refresh the RoE exclusion cache for ``organization_id``."""
    if organization_id in (None, ""):
        return
    with _roe_lock:
        hit = _roe_cache.get(organization_id)
        if hit and time.monotonic() - hit[0] < ROE_TTL:
            return
    try:
        rules = _load_scope_out(organization_id)
    except Exception:
        rules = []
    with _roe_lock:
        if len(_roe_cache) > 256:
            _roe_cache.clear()
        _roe_cache[organization_id] = (time.monotonic(), rules)


def _scope_out(organization_id: Any) -> List[str]:
    with _roe_lock:
        hit = _roe_cache.get(organization_id)
    return list(hit[1]) if hit else []


def clear_cache() -> None:
    with _roe_lock:
        _roe_cache.clear()


def _pins(organization_id: Any, session_id: Any) -> Dict[str, List[str]]:
    if organization_id in (None, ""):
        return {}
    try:
        from app.services.agent import traffic_shaping_store as store

        policy = store.peek_policy(organization_id, session_id)
    except Exception:
        policy = None
    return dict(getattr(policy, "pins", None) or {})


def _refuse_loopback_names() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES", True))
    except Exception:
        return True


def validate(host: str, ip) -> Optional[str]:
    literal = parse_ip(host)
    candidates = effective_ips(ip)
    hard = hard_refusal(ip)  # also enforced by Pinner._judge; kept for direct callers
    if hard:
        return f"{hard} is never reachable"
    if (literal is None and _refuse_loopback_names() and host != "localhost"
            and not host.endswith(".localhost") and any(c.is_loopback for c in candidates)):
        return "a host name that resolves to loopback (AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES)"
    organization_id, session_id = _context()
    pinned = _pins(organization_id, session_id).get(host)
    if pinned and not any(str(c) in pinned for c in candidates):
        return (f"outside the addresses pinned when access was approved ({sorted(pinned)}); "
                "ask for access again")
    rules = _scope_out(organization_id)
    if rules:
        from app.services import roe_service

        for c in candidates:
            for rule in rules:
                if roe_service._host_matches(str(c), rule):
                    return f"excluded by the Rules of Engagement rule '{rule}'"
    return None


class AssessmentPinner(Pinner):
    """Pinner whose pins are the live session's approved scope-request pins."""

    def _known(self, host: str):
        literal = parse_ip(host)
        if literal is None:
            organization_id, session_id = _context()
            pinned = _pins(organization_id, session_id).get(host)
            if pinned:
                return list(pinned)
        return super()._known(host)

    def addresses(self, host: Any, port: int) -> List[str]:
        organization_id, _session_id = _context()
        if organization_id not in (None, ""):
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                prime_roe(organization_id)  # worker thread: may block
        return super().addresses(host, port)

    async def addresses_async(self, host: Any, port: int) -> List[str]:
        organization_id, _session_id = _context()
        if organization_id not in (None, ""):
            await asyncio.to_thread(prime_roe, organization_id)
        return await super().addresses_async(host, port)


def assessment_pinner(resolver=None) -> AssessmentPinner:
    return AssessmentPinner(validate, resolver=resolver, ttl=30.0, label="assessment transport")


__all__ = ["AssessmentPinner", "EgressRefused", "assessment_pinner", "clear_cache", "prime_roe",
           "validate"]
