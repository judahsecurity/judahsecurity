"""
Per-tool confirmation gate for the ASM agent.

Workflow
--------
1. Before the agent executes any tool, ``gate(tool_name, tool_args)`` is
   called. It consults the per-org agent settings policy and returns one of:

        {"decision": "auto"}   - proceed immediately
        {"decision": "deny",   ...} - refuse; error message included
        {"decision": "confirm",
         "token": "<uuid>", ...} - register a pending request and surface
                                   it back to the UI for approval

2. The frontend (or a human operator via ``POST /agent/confirmations``) then
   approves or denies the token. The agent polls ``is_approved(token)`` and
   proceeds or halts accordingly.

The in-memory store is keyed by ``organization_id + session_id + token``
so a single worker sees a consistent view; for multi-worker deployments the
store can be swapped for Redis without touching callers.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
import uuid
from contextvars import ContextVar
from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Any, Optional

from app.db.database import SessionLocal
from app.models.project_settings import (
    MODULE_AGENT,
    MODULE_RULES_OF_ENGAGEMENT,
    ProjectSettings,
)

logger = logging.getLogger(__name__)


# Set by the orchestrator for autonomous ("agent") runs. An organization may
# explicitly enable auto-approval of policy "confirm" decisions, but the
# default is to pause for an analyst.
_autonomous_mode: ContextVar[bool] = ContextVar("agent_autonomous_mode", default=False)


def set_autonomous_mode(enabled: bool) -> Any:
    """Enable/disable auto-approval of confirm-gated tools for this context.

    Returns the ContextVar token so callers can reset it if desired.
    """
    return _autonomous_mode.set(bool(enabled))


def autonomous_mode_enabled() -> bool:
    return bool(_autonomous_mode.get())


# Asking a person to approve one DELETE (tools.request_delete_approval).
DELETE_APPROVAL_TOOL = "request_delete_approval"
# Adding a host to the session scope mid-run always needs a person (ARTEX
# target_gate / network_access): never auto, never the AI reviewer.
SCOPE_APPROVAL_TOOL = "request_scope_host"
# Exact HTTP bytes (smuggling/desync) can affect other users' requests on a
# shared front-end connection: a person approves every call.
RAW_WIRE_TOOL = "send_raw_http"
ALWAYS_HUMAN_TOOLS = (DELETE_APPROVAL_TOOL, SCOPE_APPROVAL_TOOL, RAW_WIRE_TOOL)

from contextvars import ContextVar as _ContextVar

# Set by the tool executor for the one call a person just approved, so a tool
# that must never run without a human decision can check it itself.
human_approved_tool: _ContextVar[str] = _ContextVar("human_approved_tool", default="")

READONLY_TOOLS = {
    "list_created_records",
    "lookup_component_vulns",
    "record_recon_inventory",
    "get_parameter_inventory",
    "get_api_operation_inventory",
    "scoped_assessment_status",
    "scoped_assessment_memory",
    "get_assessment_coverage", "map_application_traffic", "generate_authorization_matrix",
    "query_assets",
    "query_vulnerabilities",
    "query_ports",
    "query_technologies",
    "query_graph",
    "get_asset_details",
    "search_cve",
    "search_vulnx",
    "vulnx_query",
    "analyze_attack_surface",
    "get_notes",
    "web_search",
    "search_memory",
    "search_knowledge_base",
    "query_prior_sessions",
    "get_threat_model",
    "get_coverage",
    "get_engagement_brain",
    "get_methodology_progress",
    "plan_intruder_mutations",
    # Brain-only bookkeeping (no target traffic).
    "suggest_capability_chains",
    "analyze_screenshot",  # reads a local screenshot; no target traffic
    "describe_tools",
    "search_tools",
    "load_skill",
    # Background tool execution control: reads, waits and cancels only.
    "get_tool_execution",
    "wait_tool_execution",
    "cancel_tool_execution",
    "list_tool_executions",
}

# Offline artifact analysis (HAR import/export, APK surface, Ghidra): no target traffic.
from app.services.agent.artifact_tools import ARTIFACT_READONLY_TOOLS as _ARTIFACT_READONLY  # noqa: E402

READONLY_TOOLS |= _ARTIFACT_READONLY

# Passive / light recon: always auto-allow unless explicitly denied.
# Prevents assessment kickoff from stalling on approve-every-httpx.
SAFE_RECON_TOOLS = {
    "scoped_assessment_observe",
    "scoped_assessment_plan",
    "execute_httpx",
    "execute_dnsx",
    "execute_wafw00f",
    "execute_wappalyzer",
    "execute_whatweb",
    "execute_curl",
    "probe_registry_anonymous",
    "execute_katana",
    "execute_gau",
    "execute_waybackurls",
    "execute_crtsh",
    "execute_crt_name",
    "execute_subfinder",
    "execute_subfaster",
    "run_bbot",  # safe presets only (bbot_recon.PRESETS), scope-checked targets
    "execute_deep_crawl",
    "execute_interceptor",
    "execute_feroxbuster",  # bounded wordlist streams (app-dirs-common)
    "spawn_recon_workers",
    "wait_recon_workers",
    "list_recon_workers",
    "sync_engagement_brain",
    "build_threat_model",
    "get_threat_model",
    "update_threat_model",
    "submit_finding_candidate",
    "independent_verify",
    "record_verify_verdict",
    "record_surface_coverage",
    "get_coverage",
    "httpx_help",
    "dnsx_help",
    "mutate_list",
    "list_captured_requests",
    "plan_intruder_mutations",
    "fetch_lazy_chunks",
    "extract_js_endpoints",
    "scan_js_sinks",
    "fingerprint_api",
    "fingerprint_passive_stack",
    "check_cve_applicability",
}


@dataclass
class PendingConfirmation:
    token: str
    tool_name: str
    tool_args: dict
    organization_id: Optional[int]
    session_id: Optional[str]
    created_at: float
    status: str = "pending"  # pending | approved | denied | expired
    decided_by: Optional[str] = None
    decided_at: Optional[float] = None
    reason: Optional[str] = None
    timeout_seconds: int = 300
    waiters: list[asyncio.Future] = field(default_factory=list)
    ai_review: Optional[dict] = None
    # Set for risky/high-risk calls (governance/approvals.py): human-only,
    # approver needs agent.approve_tools; who/when/why is chained in the audit.
    governance: Optional[dict] = None
    initiator_user_id: Optional[int] = None


def preview_tool_args(tool_args: dict) -> dict:
    """Show the action being approved without disclosing browser session state."""
    from app.services.agent.orchestrator import redact_tool_args

    return redact_tool_args(tool_args or {})


def remember_key(session_id: Optional[str], tool_name: str, tool_args: dict) -> Optional[tuple]:
    """(session, tool, target hosts) for an "approve for this run" decision.

    None when the call must never be remembered: the riskiest tools (the AI
    reviewer's never-list), deletes and scope requests, or no session."""
    from app.services.agent.approval_reviewer import NEVER_AI_TOOLS
    from app.services.agent.governance.risk_scorer import hosts_in

    if not session_id or tool_name in NEVER_AI_TOOLS or tool_name in ALWAYS_HUMAN_TOOLS:
        return None
    args = {k: v for k, v in (tool_args or {}).items() if k != "_confirm_token"}
    return (str(session_id), tool_name, frozenset(h.lower() for h in hosts_in(args)))


class ConfirmationStore:
    def __init__(self) -> None:
        self._items: dict[str, PendingConfirmation] = {}
        self._lock = threading.Lock()
        # "Approve for this run" decisions (ARTEX always-allow), per worker.
        self._remembered: set = set()

    def remember(self, pc: "PendingConfirmation") -> bool:
        """Remember an approved request for the rest of its session."""
        if getattr(pc, "governance", None):
            return False  # a governance-required approval is never generalized
        key = remember_key(pc.session_id, pc.tool_name, pc.tool_args)
        if key is None:
            return False
        with self._lock:
            self._remembered.add(key)
        return True

    def is_remembered(self, session_id: Optional[str], tool_name: str, tool_args: dict) -> bool:
        key = remember_key(session_id, tool_name, tool_args)
        if key is None:
            return False
        with self._lock:
            return key in self._remembered

    def forget_session(self, session_id: str) -> None:
        with self._lock:
            self._remembered = {k for k in self._remembered if k[0] != session_id}

    def create(
        self,
        tool_name: str,
        tool_args: dict,
        organization_id: Optional[int],
        session_id: Optional[str],
        timeout_seconds: int = 300,
    ) -> PendingConfirmation:
        token = uuid.uuid4().hex
        pc = PendingConfirmation(
            token=token,
            tool_name=tool_name,
            tool_args=tool_args,
            organization_id=organization_id,
            session_id=session_id,
            created_at=time.time(),
            timeout_seconds=timeout_seconds,
        )
        with self._lock:
            self._items[token] = pc
        _shared().put(pc)
        return pc

    def get(self, token: str) -> Optional[PendingConfirmation]:
        with self._lock:
            pc = self._items.get(token)
        if pc is not None:
            return pc
        # Created on another backend worker (confirmation_shared.py).
        return _from_shared(_shared().load(token))

    def decide(
        self,
        token: str,
        approved: bool,
        decided_by: str = "",
        reason: str = "",
    ) -> Optional[PendingConfirmation]:
        status = "approved" if approved else "denied"
        with self._lock:
            pc = self._items.get(token)
        if pc is None:
            # Held by another worker: decide it in the shared store; that
            # worker's waiter picks the decision up.
            remote = _from_shared(_shared().load(token))
            if remote is None or remote.status != "pending":
                return None
            if time.time() >= remote.created_at + remote.timeout_seconds:
                _shared().mark_expired(token)
                return None
            if not _shared().decide(token, status, decided_by, reason):
                return None
            remote.status, remote.decided_by, remote.reason = status, decided_by, reason
            remote.decided_at = time.time()
            return remote
        with self._lock:
            if pc.status != "pending" or time.time() >= pc.created_at + pc.timeout_seconds:
                if pc.status == "pending":
                    pc.status = "expired"
                    _shared().mark_expired(token)
                return None
            # Another worker may have decided first; one decision wins.
            if _shared().decide(token, status, decided_by, reason) is False:
                _sync_from_shared(pc)
                return None
            pc.status = status
            pc.decided_by = decided_by
            pc.decided_at = time.time()
            pc.reason = reason
            waiters = list(pc.waiters)
            pc.waiters.clear()
        # The FastAPI decision route is synchronous and runs in a worker
        # thread. asyncio futures must be completed on their owning loop.
        for fut in waiters:
            fut.get_loop().call_soon_threadsafe(
                lambda waiter=fut: waiter.set_result(approved)
                if not waiter.done() else None
            )
        return pc

    def list_pending(
        self, organization_id: Optional[int] = None, session_id: Optional[str] = None
    ) -> list[PendingConfirmation]:
        with self._lock:
            out = []
            now = time.time()
            for pc in self._items.values():
                if pc.status != "pending":
                    continue
                if now >= pc.created_at + pc.timeout_seconds:
                    pc.status = "expired"
                    continue
                if organization_id is not None and pc.organization_id != organization_id:
                    continue
                if session_id is not None and pc.session_id != session_id:
                    continue
                out.append(pc)
            seen = {pc.token for pc in out} | set(self._items)
        shared = _shared()
        orgs = [organization_id] if organization_id is not None else shared.org_ids_with_pending()
        for org in orgs:
            for token in shared.pending_tokens(org):
                if token in seen:
                    continue
                pc = _from_shared(shared.load(token))
                if pc is None or pc.status != "pending" or now >= pc.created_at + pc.timeout_seconds:
                    continue
                if session_id is not None and pc.session_id != session_id:
                    continue
                seen.add(token)
                out.append(pc)
        return out

    async def wait_for(self, token: str, timeout: Optional[float] = None) -> Optional[bool]:
        with self._lock:
            pc = self._items.get(token)
            if not pc:
                return None
            if pc.status == "approved":
                return True
            if pc.status in ("denied", "expired"):
                return False
            if time.time() >= pc.created_at + pc.timeout_seconds:
                pc.status = "expired"
                return False
            fut: asyncio.Future = asyncio.get_event_loop().create_future()
            pc.waiters.append(fut)
            remaining = max(0.0, pc.created_at + pc.timeout_seconds - time.time())
            effective = min(timeout, remaining) if timeout is not None else remaining
        try:
            deadline = time.monotonic() + effective
            while True:
                slice_ = min(_SHARED_POLL_SECONDS, max(0.0, deadline - time.monotonic()))
                try:
                    return await asyncio.wait_for(asyncio.shield(fut), timeout=slice_)
                except asyncio.TimeoutError:
                    # A decision made on another worker lands in the shared
                    # store; adopt it and wake every local waiter.
                    if await asyncio.to_thread(_sync_from_shared, pc):
                        self._wake(pc)
                        return pc.status == "approved"
                    if time.monotonic() >= deadline:
                        raise
        except asyncio.TimeoutError:
            with self._lock:
                if pc.status == "pending":
                    pc.status = "expired"
                    _shared().mark_expired(token)
                return pc.status == "approved"
        finally:
            with self._lock:
                if fut in pc.waiters:
                    pc.waiters.remove(fut)


    def _wake(self, pc: PendingConfirmation) -> None:
        with self._lock:
            waiters = list(pc.waiters)
            pc.waiters.clear()
        approved = pc.status == "approved"
        for fut in waiters:
            fut.get_loop().call_soon_threadsafe(
                lambda waiter=fut: waiter.set_result(approved)
                if not waiter.done() else None
            )


_SHARED_POLL_SECONDS = 1.0


def _shared():
    from app.services.agent.confirmation_shared import get_shared

    return get_shared()


def _from_shared(data: Optional[dict]) -> Optional[PendingConfirmation]:
    if not data:
        return None
    try:
        return PendingConfirmation(**data)
    except TypeError:
        return None


def _sync_from_shared(pc: PendingConfirmation) -> bool:
    """Adopt a decision another worker wrote; True when ``pc`` is no longer pending."""
    if pc.status != "pending":
        return True
    remote = _shared().load(pc.token)
    if not remote or remote.get("status") in (None, "pending"):
        return False
    pc.status = remote["status"]
    pc.decided_by = remote.get("decided_by")
    pc.decided_at = remote.get("decided_at")
    pc.reason = remote.get("reason")
    return True


_STORE: Optional[ConfirmationStore] = None


def get_store() -> ConfirmationStore:
    global _STORE
    if _STORE is None:
        _STORE = ConfirmationStore()
    return _STORE


# ---------------------------------------------------------------------------
# Policy resolution
# ---------------------------------------------------------------------------


def _load_policy(organization_id: Optional[int]) -> dict:
    if organization_id is None:
        return {}
    db = SessionLocal()
    try:
        return ProjectSettings.get_config(db, organization_id, MODULE_AGENT) or {}
    finally:
        db.close()


def _roe_requires_confirmation(organization_id: Optional[int]) -> bool:
    if organization_id is None:
        return False
    db = SessionLocal()
    try:
        cfg = ProjectSettings.get_config(db, organization_id, MODULE_RULES_OF_ENGAGEMENT)
        return bool(cfg.get("enabled")) and bool(cfg.get("requires_agent_confirmation", True))
    finally:
        db.close()


def _resolve_decision(policy_map: dict, tool_name: str) -> str:
    """Longest-prefix/most-specific match wins."""
    if not policy_map:
        return "auto"
    # Exact first
    if tool_name in policy_map:
        return policy_map[tool_name]
    best: tuple[int, str] = (-1, "auto")
    for pattern, decision in policy_map.items():
        if fnmatch(tool_name, pattern):
            if len(pattern) > best[0]:
                best = (len(pattern), decision)
    return best[1]


def _is_bounded_nuclei_recon(tool_name: str, tool_args: Optional[dict]) -> bool:
    """Informational Nuclei recon (tech/exposure/panel) is light recon, not CVE spray."""
    if tool_name != "execute_nuclei":
        return False
    args = ""
    if isinstance(tool_args, dict):
        args = str(tool_args.get("args") or "")
    try:
        from app.services.agent.recon_workers import is_bounded_nuclei_recon_args

        return is_bounded_nuclei_recon_args(args)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Public gate
# ---------------------------------------------------------------------------


def _is_login_crawl(tool_name: str, tool_args: dict) -> bool:
    """A crawl with a login action must reach the analyst gate."""
    if tool_name not in {"execute_interceptor", "execute_deep_crawl"}:
        return False
    raw = (tool_args or {}).get("args")
    try:
        options = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return False
    return isinstance(options, dict) and bool(options.get("login"))


async def gate(
    tool_name: str,
    tool_args: dict,
    organization_id: Optional[int],
    session_id: Optional[str],
) -> dict[str, Any]:
    """
    Decide whether a tool invocation should proceed.

    Returns one of:

        {"decision": "auto"}
        {"decision": "deny", "reason": "..."}
        {"decision": "confirm", "token": "...", "tool_name": "...",
         "tool_args": {...}, "expires_at": <epoch>}

    If caller previously obtained a token and is re-invoking with
    ``_confirm_token`` in ``tool_args``, the gate checks the approval state
    and either returns ``{"decision": "auto"}`` (approved) or raises back
    a fresh ``confirm`` payload if the token is unknown/expired.
    """
    existing_token = tool_args.get("_confirm_token") if isinstance(tool_args, dict) else None

    policy_cfg = _load_policy(organization_id)
    from app.services.agent.pilot_policy import PILOT_NETWORK_TOOLS, current_pilot
    pilot = current_pilot()
    pilot_network_action = pilot is not None and tool_name in PILOT_NETWORK_TOOLS
    login_crawl = _is_login_crawl(tool_name, tool_args)
    # Operator rule: nothing is deleted without a person's approval. This
    # request always reaches a human: never auto, never autonomous
    # auto-approve, never the AI reviewer, whatever the policy says.
    delete_request = tool_name in ALWAYS_HUMAN_TOOLS
    # Operator rules on the arguments (operator_rules.py): deny / ask / allow.
    rule_hit = None
    try:
        from app.services.agent import operator_rules

        rule_hit = operator_rules.match(
            tool_name, {k: v for k, v in (tool_args or {}).items() if k != "_confirm_token"},
            operator_rules.rules_for(policy_cfg))
    except Exception:
        logger.warning("operator rules could not be evaluated", exc_info=True)
    if rule_hit is not None and rule_hit.rule.action == "deny":
        return {"decision": "deny", "reason": rule_hit.message, "rule": rule_hit.rule.name}
    ask_rule = rule_hit is not None and rule_hit.rule.action == "ask"
    allow_rule = rule_hit is not None and rule_hit.rule.action == "allow"
    # Risky action classes / high risk score (governance/): same human-only path.
    from app.services.agent.governance import approval_requirement
    governance = approval_requirement(tool_name, tool_args)
    delete_request = delete_request or bool(governance.get("required"))
    if (not policy_cfg.get("tool_confirmation_enabled", True) and not pilot_network_action
            and not login_crawl and not delete_request and not ask_rule):
        if existing_token:
            tool_args.pop("_confirm_token", None)
        return {"decision": "auto"}

    readonly_auto = policy_cfg.get("tool_confirmation_readonly_auto_allow", True)
    if readonly_auto and tool_name in READONLY_TOOLS and not pilot_network_action and not ask_rule:
        if existing_token:
            tool_args.pop("_confirm_token", None)
        return {"decision": "auto"}

    policy_map = policy_cfg.get("tool_confirmation_policy") or {}
    decision = _resolve_decision(policy_map, tool_name)

    nuclei_recon = _is_bounded_nuclei_recon(tool_name, tool_args)

    # Light recon must not block assessment kickoff behind approve dialogs.
    # Explicit "deny" still wins; everything else becomes auto for SAFE_RECON_TOOLS.
    # Bounded informational Nuclei (tech/exposure/panel) is the same class as httpx.
    if (tool_name in SAFE_RECON_TOOLS or nuclei_recon) and decision != "deny" and not login_crawl:
        decision = "auto"

    # An operator "allow" rule lifts the tool policy's confirm; the approvals
    # forced below (delete/scope, login crawl, pilot, governance) still apply.
    if allow_rule and decision == "confirm":
        decision = "auto"

    # RoE escalates "auto" -> "confirm" for non-readonly tools when enabled,
    # but keep SAFE_RECON_TOOLS auto so httpx/dns fingerprinting can start.
    roe_escalated = False
    if (
        decision == "auto"
        and not delete_request
        and _roe_requires_confirmation(organization_id)
        and tool_name not in READONLY_TOOLS
        and tool_name not in SAFE_RECON_TOOLS
        and not nuclei_recon
    ):
        decision = "confirm"
        roe_escalated = True

    # Every network-capable action in a bounded pilot goes to the analyst,
    # including tools normally covered by an organization auto policy. The
    # request-level budget still applies after approval.
    if login_crawl and decision != "deny":
        decision = "confirm"
        roe_escalated = True

    if pilot_network_action and decision != "deny":
        decision = "confirm"
        roe_escalated = True

    # An operator "ask" rule always reaches a person.
    if ask_rule and decision != "deny":
        decision = "confirm"
        roe_escalated = True

    if delete_request and (tool_name in ALWAYS_HUMAN_TOOLS or decision != "deny"):
        decision = "confirm"
        roe_escalated = True

    if decision == "deny":
        return {
            "decision": "deny",
            "reason": f"Tool '{tool_name}' is denied by the organization's agent policy.",
        }

    # Autonomous ("agent") runs auto-approve policy "confirm" decisions so an
    # unattended engagement doesn't stall waiting for an operator who will never
    # answer. Guardrails preserved: explicit "deny" (above) still wins, an
    # RoE-mandated confirmation is a compliance control and is NOT bypassed, and
    # operators can turn this off via the agent config flag.
    if (
        decision == "confirm"
        and _autonomous_mode.get()
        and not roe_escalated
        and tool_name not in {"run_intruder_batch"}
        and policy_cfg.get("agent_autonomous_auto_approve", False)
    ):
        logger.info(
            "Autonomous agent mode: auto-approving confirm-gated tool %s", tool_name
        )
        if existing_token:
            tool_args.pop("_confirm_token", None)
        return {"decision": "auto"}

    if decision == "auto":
        if existing_token:
            tool_args.pop("_confirm_token", None)
        return {"decision": "auto"}

    # decision == "confirm" ----------------------------------------------
    store = get_store()
    # The operator approved this tool against these hosts "for this run".
    # Forced approvals (RoE, deletes, scope, ask rules, pilot, governance)
    # are never covered.
    if (not existing_token and not roe_escalated and not governance.get("required")
            and store.is_remembered(session_id, tool_name, tool_args)):
        return {"decision": "auto", "human_approved": True, "remembered": True}
    if existing_token:
        pc = store.get(existing_token)
        if pc and pc.status == "approved":
            tool_args.pop("_confirm_token", None)
            return {"decision": "auto", "human_approved": True}
        if pc and pc.status == "denied":
            return {
                "decision": "deny",
                "reason": pc.reason or "Operator denied this tool invocation.",
            }
        if pc and pc.status == "expired":
            return {
                "decision": "deny",
                "reason": "Confirmation token expired; request a new one.",
            }
        # Unknown token → create a fresh request below.

    sanitized = {k: v for k, v in (tool_args or {}).items() if k != "_confirm_token"}
    timeout_seconds = int(policy_cfg.get("tool_confirmation_timeout_seconds", 300))
    if pilot_network_action:
        # Slow model turns can outlast the normal five-minute review window.
        # A Pilot still requires explicit approval, and its own deadline is
        # the latest time an outstanding request may remain actionable.
        remaining_seconds = max(1, int(pilot.expires_at_ms / 1000 - time.time()))
        timeout_seconds = min(max(timeout_seconds, 900), remaining_seconds)
    pc = store.create(
        tool_name=tool_name,
        tool_args=sanitized,
        organization_id=organization_id,
        session_id=session_id,
        timeout_seconds=timeout_seconds,
    )
    if governance.get("required"):
        from app.services.agent.tools import current_user_id

        pc.governance, pc.initiator_user_id = governance, current_user_id.get()
    logger.info(
        "Agent confirmation requested: tool=%s org=%s session=%s token=%s",
        tool_name, organization_id, session_id, pc.token,
    )
    from app.services.agent.approval_reviewer import eligible as ai_eligible

    return {
        "decision": "confirm",
        "token": pc.token,
        "tool_name": tool_name,
        "tool_args": sanitized,
        "expires_at": pc.created_at + pc.timeout_seconds,
        # RoE-mandated, login-crawl and pilot approvals always go to a human.
        "ai_review": (not roe_escalated and not pilot_network_action and not login_crawl
                      and ai_eligible(tool_name, policy_cfg)),
    }


async def wait_for_decision(token: str, timeout: Optional[float] = None) -> bool:
    """Block until ``token`` is approved/denied/expired. Returns True iff approved."""
    return bool(await get_store().wait_for(token, timeout=timeout))
