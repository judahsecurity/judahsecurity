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
so a single worker sees a consistent view. With a shared coordination backend
(G1, ``COORDINATION_BACKEND=redis``) the process-wide store also mirrors every
request (arguments redacted as in the approval queue) and its decision in
Redis: any process lists pending requests and can decide them; the first
decision wins (set-if-absent), and the waiter in the process running the tool
wakes on the published decision, or within ``SHARED_POLL_SECONDS`` by polling
the decision key if the message was lost.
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
# q4 (E91): the agent's proposal to change a finding's status. Always a
# person's decision; unlike a DELETE, an explicit policy "deny" refuses it.
FINDING_STATUS_TOOL = "set_finding_status"

from contextvars import ContextVar as _ContextVar

# Set by the tool executor for the one call a person just approved, so a tool
# that must never run without a human decision can check it itself.
human_approved_tool: _ContextVar[str] = _ContextVar("human_approved_tool", default="")

READONLY_TOOLS = {
    "list_created_records",
    "lease_status",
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
    # Background tool execution control: reads, waits and cancels only.
    "get_tool_execution",
    "wait_tool_execution",
    "cancel_tool_execution",
    "list_tool_executions",
    "mcp_registry_list",  # reads the org's MCP registry; no traffic
    # Org custom tool registry, skills and the session workspace: no target traffic.
    "custom_tool_list",
    "load_skill",
    "workspace_list_files",
    "workspace_read_file",
    "workspace_write_file",
}

# f2: shell tools are "auto" unless the risk score is high (>= 60), then they
# ask. Applies when the org's policy has no entry naming the tool; an entry
# (auto, confirm, deny or "risk") wins. shell_send lines are gated as
# sandbox_shell.
RISK_GATED_TOOLS = frozenset({"sandbox_shell", "shell_send"})
RISK_CONFIRM_SCORE = 60

# Tools that write platform data (assets) without target traffic: they ask a
# person unless the org's policy names them explicitly (G3, import_bbot_output).
CONFIRM_BY_DEFAULT_TOOLS = {
    "import_bbot_output",
    # f6: add_asset for a host outside the run's declared scope (gate view).
    "add_asset_out_of_run_scope",
}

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
    # human | rule | model | system | turbo (see interception_store).
    decided_by_kind: Optional[str] = None
    rule_id: Optional[str] = None
    risk: Optional[dict] = None
    # G1: False for approvals decided on the spot (rule, turbo, autonomous):
    # nobody elsewhere needs to see them, so they never leave the process.
    shared: bool = True
    # n3 (T59): set to "target_supplied_code" when the call fetches and runs,
    # or loads, code from the target or a third party. Only a person may
    # approve such a request; ``untrusted`` holds the exact origins shown.
    reason_class: Optional[str] = None
    untrusted: Optional[dict] = None
    # q4: an approved token is used once (``token_matches``).
    consumed: bool = False


def _comparable_args(tool_args: Any) -> dict:
    return {k: v for k, v in (tool_args or {}).items()
            if k not in ("_confirm_token", "rendered_request")} if isinstance(tool_args, dict) else {}


def token_matches(pc: "PendingConfirmation", tool_name: str, tool_args: Any,
                  organization_id: Optional[int], session_id: Optional[str], *,
                  person_only: bool = False) -> bool:
    """True if ``pc`` was issued for exactly this call and may still be used.

    The model can put any token it has seen into ``_confirm_token``; without
    this check an approval of one call (or a turbo/rule approval) would stand
    for a different tool, arguments, session or organization."""
    if getattr(pc, "consumed", False):
        return False
    if pc.tool_name != tool_name:
        return False
    if (pc.organization_id or None) != (organization_id or None):
        return False
    if (pc.session_id or None) != (session_id or None):
        return False
    if _comparable_args(pc.tool_args) != _comparable_args(tool_args):
        return False
    if person_only and pc.status == "approved" and (pc.decided_by_kind or "human") != "human":
        return False
    return True


def preview_tool_args(tool_args: dict) -> dict:
    """Show the action being approved without disclosing browser session state."""
    from app.services.agent.orchestrator import redact_tool_args

    return redact_tool_args(tool_args or {})


UNTRUSTED_CODE_CLASS = "target_supplied_code"
# f2: a call a built-in deny rule *possibly* matches (the line could not be
# read with confidence) waits for a person; like target-supplied code, only a
# human may approve it.
BUILTIN_HOLD_CLASS = "builtin_deny_possible"
PERSON_ONLY_CLASSES = frozenset({UNTRUSTED_CODE_CLASS, BUILTIN_HOLD_CLASS})
SHARED_POLL_SECONDS = 2.0
_SHARED_KEEP_SECONDS = 3600
_share_pool = None


def _share_executor():
    global _share_pool
    if _share_pool is None:
        from concurrent.futures import ThreadPoolExecutor

        _share_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="approval-share")
    return _share_pool


def _share_record(pc: PendingConfirmation) -> dict:
    try:
        args = preview_tool_args(pc.tool_args)
    except Exception:
        args = {}
    return {"token": pc.token, "tool_name": pc.tool_name, "tool_args": args,
            "organization_id": pc.organization_id, "session_id": pc.session_id,
            "created_at": pc.created_at, "status": pc.status, "decided_by": pc.decided_by,
            "decided_at": pc.decided_at, "reason": pc.reason,
            "timeout_seconds": pc.timeout_seconds, "ai_review": pc.ai_review,
            "decided_by_kind": pc.decided_by_kind, "rule_id": pc.rule_id, "risk": pc.risk,
            "reason_class": pc.reason_class, "untrusted": pc.untrusted}


def _from_record(rec: dict) -> PendingConfirmation:
    return PendingConfirmation(
        token=str(rec["token"]), tool_name=str(rec.get("tool_name") or ""),
        tool_args=dict(rec.get("tool_args") or {}), organization_id=rec.get("organization_id"),
        session_id=rec.get("session_id"), created_at=float(rec.get("created_at") or 0),
        status=str(rec.get("status") or "pending"), decided_by=rec.get("decided_by"),
        decided_at=rec.get("decided_at"), reason=rec.get("reason"),
        timeout_seconds=int(rec.get("timeout_seconds") or 300), ai_review=rec.get("ai_review"),
        decided_by_kind=rec.get("decided_by_kind"), rule_id=rec.get("rule_id"),
        risk=rec.get("risk"), reason_class=rec.get("reason_class"),
        untrusted=rec.get("untrusted"))


class ConfirmationStore:
    def __init__(self, persist: bool = False, coordinator: Any = None) -> None:
        self._items: dict[str, PendingConfirmation] = {}
        self._lock = threading.Lock()
        # The process-wide store records every request and decision in
        # agent_approval_decisions; stores built directly (tests) do not.
        self._persist = persist
        # G1: a distributed coordinator shares requests and decisions between
        # processes; None keeps the store process-local (the default).
        self._coord = coordinator if getattr(coordinator, "distributed", False) else None
        if self._coord is not None:
            self._coord.local_handler("conf.decided", self._on_remote_decision)

    # ------------------------------------------------------------- shared (G1)

    def _ttl(self, pc: PendingConfirmation) -> float:
        return float(pc.timeout_seconds) + _SHARED_KEEP_SECONDS

    def _share(self, pc: PendingConfirmation) -> None:
        """Mirror the request to the shared store. Runs on one background
        thread (in order), so the gate on the event loop never waits on Redis."""
        coord = self._coord
        if coord is None or not pc.shared:
            return
        rec = _share_record(pc)
        try:
            _share_executor().submit(self._write_shared, coord, rec, self._ttl(pc))
        except RuntimeError:  # interpreter shutting down
            pass

    @staticmethod
    def _write_shared(coord: Any, rec: dict, ttl: float) -> None:
        token = rec["token"]
        if rec["status"] == "pending" and coord.get_json(f"conf:decision:{token}"):
            return  # decided elsewhere meanwhile: never re-publish as pending
        coord.put_json(f"conf:item:{token}", rec, ttl=ttl)
        if rec["status"] == "pending":
            coord.hput_json("conf:pending", token, rec, ttl=86400)
        else:
            coord.hdel("conf:pending", token)

    def flush_shared(self, timeout: float = 5.0) -> None:
        """Wait until queued mirror writes are done (tests)."""
        _share_executor().submit(lambda: None).result(timeout=timeout)

    def update_shared(self, pc: Optional[PendingConfirmation]) -> None:
        """Re-publish a request after a field changed (the AI review verdict)."""
        if pc is not None:
            self._share(pc)

    def _claim_decision(self, pc: PendingConfirmation, status: str, decided_by: Optional[str],
                        kind: Optional[str], reason: Optional[str]) -> Optional[dict]:
        """Set-if-absent of the decision. Returns None when we won, else the
        decision recorded first."""
        coord = self._coord
        record = {"status": status, "decided_by": decided_by, "decided_by_kind": kind,
                  "reason": reason, "decided_at": time.time(), "process_id": coord.process_id}
        if coord.put_json(f"conf:decision:{pc.token}", record, ttl=self._ttl(pc), nx=True):
            return None
        existing = coord.get_json(f"conf:decision:{pc.token}")
        if isinstance(existing, dict) and existing.get("status"):
            return existing
        return None  # backend unavailable: decide locally

    def _apply_locked(self, pc: PendingConfirmation, decision: dict) -> list:
        """Apply a decision made elsewhere; returns the waiters to wake."""
        if pc.status != "pending":
            return []
        pc.status = str(decision.get("status") or "denied")
        pc.decided_by = decision.get("decided_by")
        pc.decided_by_kind = decision.get("decided_by_kind")
        pc.decided_at = decision.get("decided_at") or time.time()
        pc.reason = decision.get("reason")
        waiters = list(pc.waiters)
        pc.waiters.clear()
        return waiters

    @staticmethod
    def _wake(waiters: list, approved: bool) -> None:
        for fut in waiters:
            fut.get_loop().call_soon_threadsafe(
                lambda waiter=fut: waiter.set_result(approved)
                if not waiter.done() else None
            )

    def _on_remote_decision(self, payload: dict) -> bool:
        token = str(payload.get("token") or "")
        with self._lock:
            pc = self._items.get(token)
            if pc is None:
                return False
            waiters = self._apply_locked(pc, payload)
        self._wake(waiters, payload.get("status") == "approved")
        return True

    def _sync_decision(self, token: str) -> None:
        """Pick up a decision made in another process (lost message, or a
        request this process only learned about)."""
        coord = self._coord
        if coord is None:
            return
        decision = coord.get_json(f"conf:decision:{token}")
        if not isinstance(decision, dict) or not decision.get("status"):
            return
        with self._lock:
            pc = self._items.get(token)
            waiters = self._apply_locked(pc, decision) if pc is not None else []
        self._wake(waiters, decision.get("status") == "approved")

    def _hydrate(self, token: str) -> Optional[PendingConfirmation]:
        """A request created in another process, copied in (no waiters)."""
        coord = self._coord
        if coord is None or not token:
            return None
        rec = coord.get_json(f"conf:item:{token}")
        if not isinstance(rec, dict) or not rec.get("token"):
            return None
        pc = _from_record(rec)
        with self._lock:
            existing = self._items.get(token)
            if existing is not None:
                return existing
            self._items[token] = pc
        self._sync_decision(token)
        return pc

    def _hydrate_pending(self) -> None:
        coord = self._coord
        if coord is None:
            return
        now = time.time()
        for token, rec in coord.hgetall_json("conf:pending").items():
            if not isinstance(rec, dict):
                continue
            if now >= float(rec.get("created_at") or 0) + float(rec.get("timeout_seconds") or 0):
                coord.hdel("conf:pending", token)
                continue
            with self._lock:
                if token in self._items:
                    continue
                self._items[token] = _from_record(rec)

    def _record(self, pc: PendingConfirmation) -> None:
        if not self._persist:
            return
        try:
            from app.services.agent.interception_store import record_decision

            record_decision(pc)
        except Exception:
            logger.debug("Approval history write skipped", exc_info=True)

    def _prune(self) -> None:
        # Decided or expired requests are kept an hour for status lookups.
        cutoff = time.time() - 3600
        for token in [t for t, pc in self._items.items()
                      if pc.status != "pending" and (pc.decided_at or pc.created_at) < cutoff]:
            self._items.pop(token, None)

    def create(
        self,
        tool_name: str,
        tool_args: dict,
        organization_id: Optional[int],
        session_id: Optional[str],
        timeout_seconds: int = 300,
        rule_id: Optional[str] = None,
        shared: bool = True,
        risk: Optional[dict] = None,
        reason_class: Optional[str] = None,
        untrusted: Optional[dict] = None,
    ) -> PendingConfirmation:
        token = uuid.uuid4().hex
        if risk is None:
            try:
                from app.services.agent.interception_rules import risk_score

                risk = risk_score(tool_name, tool_args)
            except Exception:
                risk = None
        pc = PendingConfirmation(
            token=token,
            tool_name=tool_name,
            tool_args=tool_args,
            organization_id=organization_id,
            session_id=session_id,
            created_at=time.time(),
            timeout_seconds=timeout_seconds,
            rule_id=rule_id,
            risk=risk,
            shared=shared,
            reason_class=reason_class,
            untrusted=untrusted,
        )
        with self._lock:
            self._prune()
            self._items[token] = pc
        self._record(pc)
        self._share(pc)
        return pc

    def get(self, token: str) -> Optional[PendingConfirmation]:
        with self._lock:
            pc = self._items.get(token)
        if self._coord is not None:
            if pc is None:
                return self._hydrate(token)
            if pc.status == "pending":
                self._sync_decision(token)
        return pc

    def consume(self, token: str) -> None:
        """Mark an approved token used, so it cannot approve a second call."""
        with self._lock:
            pc = self._items.get(token)
            if pc is not None:
                pc.consumed = True

    def decide(
        self,
        token: str,
        approved: bool,
        decided_by: str = "",
        reason: str = "",
        kind: str = "human",
    ) -> Optional[PendingConfirmation]:
        expired = None
        if self._coord is not None and token not in self._items:
            self._hydrate(token)
        lost = None
        with self._lock:
            pc = self._items.get(token)
            if not pc:
                return None
            if (approved and kind != "human" and pc.status == "pending"
                    and pc.reason_class in PERSON_ONLY_CLASSES):
                # n3 (T59): target-supplied code is approved by a person only;
                # a rule, turbo, the system or a model may not, whatever path
                # reaches this store. f2: the same for a possible built-in deny.
                logger.warning("Refused a %s approval of target-supplied code (%s)", kind,
                               pc.tool_name)
                return None
            if pc.status != "pending" or time.time() >= pc.created_at + pc.timeout_seconds:
                if pc.status != "pending":
                    return None
                pc.status = "expired"
                pc.decided_by_kind = "system"
                expired = pc
            elif self._coord is not None and pc.shared and (lost := self._claim_decision(
                    pc, "approved" if approved else "denied", decided_by, kind, reason)) is not None:
                # Another process decided first: take its decision, report "no longer pending".
                waiters = self._apply_locked(pc, lost)
            else:
                pc.status = "approved" if approved else "denied"
                pc.decided_by = decided_by
                pc.decided_by_kind = kind
                pc.decided_at = time.time()
                pc.reason = reason
                waiters = list(pc.waiters)
                pc.waiters.clear()
        if expired is not None:
            self._record(expired)
            self._share(expired)
            return None
        if lost is not None:
            self._wake(waiters, lost.get("status") == "approved")
            self._share(pc)
            return None
        self._record(pc)
        # The FastAPI decision route is synchronous and runs in a worker
        # thread. asyncio futures must be completed on their owning loop.
        self._wake(waiters, approved)
        if self._coord is not None and pc.shared:
            self._share(pc)
            self._coord.broadcast("conf.decided", {
                "token": pc.token, "status": pc.status, "decided_by": pc.decided_by,
                "decided_by_kind": pc.decided_by_kind, "reason": pc.reason,
                "decided_at": pc.decided_at})
        return pc

    def list_pending(
        self, organization_id: Optional[int] = None, session_id: Optional[str] = None
    ) -> list[PendingConfirmation]:
        self._hydrate_pending()
        with self._lock:
            out = []
            now = time.time()
            for pc in self._items.values():
                if pc.status != "pending":
                    continue
                if now >= pc.created_at + pc.timeout_seconds:
                    pc.status = "expired"
                    pc.decided_by_kind = "system"
                    self._record(pc)
                    if self._coord is not None:
                        self._coord.hdel("conf:pending", pc.token)
                    continue
                if organization_id is not None and pc.organization_id != organization_id:
                    continue
                if session_id is not None and pc.session_id != session_id:
                    continue
                out.append(pc)
            return out

    async def wait_for(self, token: str, timeout: Optional[float] = None) -> Optional[bool]:
        if self._coord is not None:
            with self._lock:
                local = self._items.get(token)
            if local is None or local.shared:
                return await self._wait_shared(token, timeout)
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
            return await asyncio.wait_for(fut, timeout=effective)
        except asyncio.TimeoutError:
            with self._lock:
                if pc.status == "pending":
                    pc.status = "expired"
                return pc.status == "approved"
        finally:
            with self._lock:
                if fut in pc.waiters:
                    pc.waiters.remove(fut)


    async def _wait_shared(self, token: str, timeout: Optional[float]) -> Optional[bool]:
        """wait_for with a shared backend: woken by the published decision, and
        polling the decision key every SHARED_POLL_SECONDS as a fallback."""
        pc = await asyncio.to_thread(self.get, token)
        if pc is None:
            return None
        loop = asyncio.get_running_loop()
        with self._lock:
            if pc.status in ("approved", "denied", "expired"):
                return pc.status == "approved"
            fut: asyncio.Future = loop.create_future()
            pc.waiters.append(fut)
            remaining = max(0.0, pc.created_at + pc.timeout_seconds - time.time())
            effective = min(timeout, remaining) if timeout is not None else remaining
        deadline = loop.time() + effective
        try:
            while True:
                left = deadline - loop.time()
                if left <= 0:
                    break
                try:
                    return bool(await asyncio.wait_for(asyncio.shield(fut),
                                                       timeout=min(left, SHARED_POLL_SECONDS)))
                except asyncio.TimeoutError:
                    await asyncio.to_thread(self._sync_decision, token)
                    if fut.done():
                        return bool(fut.result())
            # Timed out: record "expired" unless another process decided first.
            expired = None
            lost = await asyncio.to_thread(self._claim_decision, pc, "expired", None, "system", None) \
                if pc.status == "pending" else None
            with self._lock:
                if lost is not None:
                    self._apply_locked(pc, lost)
                elif pc.status == "pending":
                    pc.status = "expired"
                    pc.decided_by_kind = "system"
                    expired = pc
            if expired is not None:
                await asyncio.to_thread(self._share, expired)
            return pc.status == "approved"
        finally:
            with self._lock:
                if fut in pc.waiters:
                    pc.waiters.remove(fut)
            if not fut.done():
                fut.cancel()


_STORE: Optional[ConfirmationStore] = None


def get_store() -> ConfirmationStore:
    global _STORE
    if _STORE is None:
        coordinator = None
        try:
            from app.services import coordination

            coordinator = coordination.get()
        except Exception:
            logger.debug("coordination unavailable; approvals stay process-local", exc_info=True)
        _STORE = ConfirmationStore(persist=True, coordinator=coordinator)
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


def _explicit_decision(policy_map: dict, name: str) -> Optional[str]:
    """The policy decision only when a key names this tool (exactly or by pattern)."""
    if not policy_map:
        return None
    if name in policy_map:
        return policy_map[name]
    best: tuple[int, Optional[str]] = (-1, None)
    for pattern, decision in policy_map.items():
        if fnmatch(name, pattern) and len(pattern) > best[0]:
            best = (len(pattern), decision)
    return best[1] if best[1] in ("auto", "confirm", "deny", "risk") else None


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


RULE_EVAL_BUDGET_S = 2.0


def _risk_of(tool_name: str, tool_args: Any) -> Optional[dict]:
    try:
        from app.services.agent.interception_rules import risk_score

        return risk_score(tool_name, tool_args)
    except Exception:
        return None


def _autonomous_never_auto_human() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_AUTONOMOUS_NEVER_AUTO_HUMAN", True))


def _custom_preview(organization_id: Optional[int], tool_args: dict) -> Optional[dict]:
    """The rendered request or script of a custom tool call (secrets masked). Blocking."""
    from app.services.agent import custom_tools

    target = ""
    try:
        from app.services.agent.tools import current_seed_target

        target = current_seed_target.get() or ""
    except Exception:
        pass
    try:
        return custom_tools.preview_for_call(organization_id, tool_args, target,
                                             custom_tools.current_specialist.get())
    except Exception:
        logger.debug("custom tool preview unavailable", exc_info=True)
        return None


# The session's download ledger is read from the database on first use per
# process; that I/O gets its own budget so a slow database does not eat the
# time-box of the (pure, CPU-only) classification below.
UNTRUSTED_LEDGER_BUDGET_S = 10.0


def _untrusted_code_check(tool_name: str, tool_args: dict, organization_id: Optional[int],
                          session_id: Optional[str], allowlist: Any,
                          entries: Optional[list] = None) -> list:
    """n3 (T59): the target-supplied code this call would run or load, and
    record what it downloads in the session ledger. Blocking."""
    from app.services.agent import interception_store, untrusted_code

    if entries is None:
        entries = interception_store.untrusted_artifacts_sync(session_id, organization_id)
    findings = untrusted_code.classify(
        tool_name, tool_args, ledger=untrusted_code.Ledger(entries),
        trusted=untrusted_code.TrustedSources.from_config(allowlist))
    for item in untrusted_code.downloads_in(tool_name, tool_args):
        interception_store.mark_untrusted(session_id, organization_id, item.path, item.origin,
                                          source="gate:" + tool_name[:58], is_dir=item.is_dir)
    return findings


def _runs_code(tool_name: str, tool_args: Any) -> bool:
    from app.services.agent.interception_rules import _script_text, command_text

    return (command_text(tool_name, tool_args) is not None
            or bool(_script_text(tool_name, tool_args)))


def _with_untrusted_risk(risk: Optional[dict], summary: dict) -> Optional[dict]:
    """The risk shown and stored with the request also names the class, so the
    approval history keeps it."""
    risk = dict(risk or {"score": 10, "level": "low", "factors": []})
    first = (summary.get("origins") or [{}])[0]
    factor = f"target-supplied code: {first.get('label', '')} ({first.get('origin', '')})"
    risk["factors"] = list(risk.get("factors") or []) + [factor[:300]]
    risk["score"] = max(int(risk.get("score") or 0), 60)
    risk["level"] = "high"
    risk["reason_class"] = summary.get("class")
    risk["origins"] = [o.get("origin") for o in summary.get("origins") or []][:12]
    return risk


_JUDGE_KIND = "model_judge"


def _seed_target() -> str:
    try:
        from app.services.agent.tools import current_seed_target

        return current_seed_target.get() or ""
    except Exception:
        return ""


def _record_refusal(tool_name: str, tool_args: Any, organization_id: Optional[int],
                    session_id: Optional[str], *, kind: str, by: str, reason: str,
                    rule_id: Optional[str] = None, risk: Optional[dict] = None) -> None:
    """Keep a refused call in the approval history (never blocks)."""
    try:
        store = get_store()
        sanitized = {k: v for k, v in (tool_args or {}).items() if k != "_confirm_token"}
        pc = store.create(tool_name=tool_name, tool_args=sanitized,
                          organization_id=organization_id, session_id=session_id,
                          rule_id=rule_id, risk=risk, shared=False)
        store.decide(pc.token, approved=False, decided_by=by, reason=reason, kind=kind)
    except Exception:
        logger.debug("could not record refused call", exc_info=True)


def _builtin_denial(tool_name: str, tool_args: Any, organization_id: Optional[int],
                    session_id: Optional[str], hit: Any) -> dict:
    reason = (f"Tool '{tool_name}' is refused by the built-in rule '{hit.rule.name}' "
              f"({hit.detail[:160]}). Built-in rules guard against irreversible damage; "
              "do not try to reach the same effect another way. If the engagement really "
              "needs this, ask the operator: an organization admin can disable this one "
              "built-in rule, with a reason.")
    _record_refusal(tool_name, tool_args, organization_id, session_id, kind="rule",
                    by=hit.rule.id, reason=reason[:600], rule_id=hit.rule.id,
                    risk={"score": 100, "level": "high", "factors": [f"built-in deny: {hit.rule.name}"],
                          "builtin": hit.to_dict()})
    return {"decision": "deny", "reason": reason, "rule_id": hit.rule.id,
            "builtin": hit.to_dict()}


def _judge_denial(tool_name: str, tool_args: Any, organization_id: Optional[int],
                  session_id: Optional[str], verdict: Any) -> dict:
    reason = (f"Tool '{tool_name}' is refused by the organization's model judge. "
              f"{verdict.reason_text()}")
    _record_refusal(tool_name, tool_args, organization_id, session_id, kind=_JUDGE_KIND,
                    by="model-judge", reason=reason[:600],
                    risk={"score": 60, "level": "high", "factors": ["model judge: deny"],
                          "judge": verdict.to_dict()})
    return {"decision": "deny", "reason": reason, "decided_by_kind": _JUDGE_KIND,
            "judge": verdict.to_dict()}


def _audit_judge(organization_id: Optional[int], session_id: Optional[str], tool_name: str,
                 verdict: Any) -> None:
    try:
        from app.services.agent.interception_store import _executor
        from app.services.platform_audit import record as audit

        # The audit write runs on the approval-history thread, off the event loop.
        _executor().submit(audit, "agent.intercept_judge_" + verdict.decision,
                           actor="model-judge", organization_id=organization_id,
                           target=tool_name,
                           detail={"session_id": session_id, **verdict.to_dict()})
    except Exception:
        logger.debug("judge audit skipped", exc_info=True)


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

    # d1 (T26): fail closed, not open. If the organization's policy (and so
    # its rules) cannot be read, read-only tools still run and every other
    # tool waits for a person; no rule, turbo or autonomous mode answers.
    policy_unavailable = False
    try:
        policy_cfg = _load_policy(organization_id)
    except Exception as exc:
        logger.warning("Agent policy of org %s unavailable (%s); asking a person for %s",
                       organization_id, type(exc).__name__, tool_name)
        policy_cfg = {}
        policy_unavailable = True

    def _roe_requires(org: Optional[int]) -> bool:
        try:
            return _roe_requires_confirmation(org)
        except Exception as exc:
            logger.warning("Rules of Engagement of org %s unavailable (%s); treating as required",
                           org, type(exc).__name__)
            return True
    from app.services.agent.pilot_policy import PILOT_NETWORK_TOOLS, current_pilot
    pilot = current_pilot()
    pilot_network_action = pilot is not None and tool_name in PILOT_NETWORK_TOOLS
    login_crawl = _is_login_crawl(tool_name, tool_args)
    # Operator rule: nothing is deleted without a person's approval. This
    # request always reaches a human: never auto, never autonomous
    # auto-approve, never the AI reviewer, whatever the policy says.
    delete_request = tool_name == DELETE_APPROVAL_TOOL
    finding_status_request = tool_name == FINDING_STATUS_TOOL

    # Operator interception rules (argument-aware). A matching deny rule
    # refuses the call before any fast path; a confirm rule keeps a call that
    # would otherwise run unattended in front of an operator.
    from app.services.agent.interception_rules import evaluate as _evaluate_rules
    from app.services.agent.interception_rules import needs_person
    from app.services.agent.interception_store import controls_apply, rules_for, session_controls

    controls = await session_controls(session_id)
    controls_unknown = bool(controls.get("unknown"))
    if not controls_apply(controls, organization_id):
        logger.warning("Session controls of %s belong to another organization; ignoring them",
                       session_id)
        controls = {"turbo": False, "rules": []}

    # Admin-registered custom tools (custom_tools.py) are governed per tool
    # under "custom:<name>" and default to confirm, whatever the global switch.
    from app.services.agent.custom_tools import split_policy_name

    policy_name, custom_call = split_policy_name(tool_name, tool_args)
    # d1 (P23): rules and the risk score read what a custom tool call would
    # actually send or run (URL, headers, body or script; secrets masked),
    # and a rule may name it as custom:<name>.
    eval_args = tool_args
    aliases: tuple = ()
    rendered = None
    if custom_call:
        aliases = (policy_name,)
        rendered = await asyncio.to_thread(_custom_preview, organization_id, tool_args)
        if rendered is not None:
            eval_args = {**(tool_args or {}), "rendered_request": rendered}

    # f2: built-in destructive deny rules come first. Nothing overrides a
    # definite match (no rule, policy, turbo, autonomous mode, reviewer or
    # judge; not even tool_confirmation_enabled=false). A possible match (a
    # line that could not be read with confidence) waits for a person.
    from app.services.agent import builtin_rules as _builtin

    builtin_hit = None
    builtin_hold = False
    try:
        disabled = set() if policy_unavailable else _builtin.disabled_ids(policy_cfg)
        builtin_hit = await asyncio.wait_for(
            asyncio.to_thread(_builtin.check, tool_name, eval_args, disabled),
            timeout=RULE_EVAL_BUDGET_S)
    except Exception as exc:
        logger.warning("Built-in deny rules for %s could not be checked (%s)", tool_name,
                       type(exc).__name__)
        if tool_name not in READONLY_TOOLS:
            builtin_hold = True
    if builtin_hit is not None and builtin_hit.status == _builtin.MATCH:
        return _builtin_denial(tool_name, tool_args, organization_id, session_id, builtin_hit)
    if builtin_hit is not None:
        builtin_hold = True

    # Operator regexes run off the event loop with a time budget (each search
    # is also bounded by safe_regex). If the budget runs out, the call waits
    # for a person rather than running on an unevaluated rule set.
    rule_set = rules_for(policy_cfg, controls, session_id)
    rules_timed_out = False
    matched_rule = None
    if rule_set:
        try:
            matched_rule = await asyncio.wait_for(
                asyncio.to_thread(_evaluate_rules, rule_set, tool_name, eval_args,
                                  aliases=aliases),
                timeout=RULE_EVAL_BUDGET_S)
        except asyncio.TimeoutError:
            logger.warning("Interception rules for %s did not finish in %.1fs; asking a person",
                           tool_name, RULE_EVAL_BUDGET_S)
            rules_timed_out = True
    if matched_rule is not None and matched_rule.action == "deny":
        return {
            "decision": "deny",
            "reason": (f"Tool '{tool_name}' is denied by interception rule "
                       f"'{matched_rule.name or matched_rule.id}'."),
            "rule_id": matched_rule.id,
        }

    # n3 (T59): a call that fetches and runs, or loads, code from the target
    # or a third party always goes to a person. Built in and not removable:
    # no policy, allow rule, turbo, autonomous mode or AI reviewer approves
    # it (the reviewer may only recommend). The org's trusted list exempts
    # git remotes, registries and images; an unreadable policy trusts none.
    from app.services.agent import untrusted_code as _untrusted

    untrusted_findings: list = []
    try:
        runs_code = _runs_code(tool_name, eval_args)
    except Exception:
        runs_code = True
    if runs_code:
        try:
            from app.services.agent import interception_store as _istore

            ledger_entries = await asyncio.wait_for(
                asyncio.to_thread(_istore.untrusted_artifacts_sync, session_id,
                                  organization_id),
                timeout=UNTRUSTED_LEDGER_BUDGET_S)
            untrusted_findings = await asyncio.wait_for(
                asyncio.to_thread(_untrusted_code_check, tool_name, eval_args, organization_id,
                                  session_id, None if policy_unavailable
                                  else policy_cfg.get(_untrusted.ALLOWLIST_KEY),
                                  ledger_entries),
                timeout=RULE_EVAL_BUDGET_S)
        except Exception as exc:
            logger.warning("Target-supplied code check of %s failed (%s); asking a person",
                           tool_name, type(exc).__name__)
            untrusted_findings = [_untrusted.Finding(
                "unreadable", f"unknown (the check did not finish: {type(exc).__name__})")]
    untrusted_summary = _untrusted.summary(untrusted_findings)
    untrusted = untrusted_summary is not None
    # Unknown session rules (controls unreadable, nothing cached) or an
    # unreadable org policy: a deny rule may exist, so ask a person.
    fail_closed = policy_unavailable or (controls_unknown and tool_name not in READONLY_TOOLS)
    if policy_unavailable and tool_name in READONLY_TOOLS:
        fail_closed = False
    rule_confirm = (rules_timed_out or fail_closed or builtin_hold
                    or (matched_rule is not None and matched_rule.action == "confirm"))

    # Never-auto and custom tools need a person (or an explicit admin policy
    # entry for custom:<name>): no allow rule and no turbo answers for them,
    # even a rule stored before validate_rule refused such patterns.
    person_only = needs_person(tool_name) or custom_call or untrusted or builtin_hold

    if (not policy_cfg.get("tool_confirmation_enabled", True) and not pilot_network_action
            and not login_crawl and not delete_request and not finding_status_request
            and not rule_confirm
            and not custom_call and not untrusted and not builtin_hold):
        if existing_token:
            tool_args.pop("_confirm_token", None)
        return {"decision": "auto"}

    readonly_auto = policy_cfg.get("tool_confirmation_readonly_auto_allow", True)
    if (readonly_auto and tool_name in READONLY_TOOLS and not pilot_network_action and not rule_confirm
            and not untrusted and not builtin_hold):
        if existing_token:
            tool_args.pop("_confirm_token", None)
        return {"decision": "auto"}

    policy_map = policy_cfg.get("tool_confirmation_policy") or {}
    if custom_call:
        decision = _explicit_decision(policy_map, policy_name) or "confirm"
    else:
        decision = _resolve_decision(policy_map, tool_name)
        if tool_name in CONFIRM_BY_DEFAULT_TOOLS and _explicit_decision(policy_map, tool_name) is None:
            decision = "confirm"
        if tool_name in RISK_GATED_TOOLS and _explicit_decision(policy_map, tool_name) is None:
            decision = "risk"
    # f2: "risk" runs the call unattended unless its risk score is high.
    risk_escalated = False
    if decision == "risk":
        score = (_risk_of(tool_name, eval_args) or {}).get("score")
        decision = "confirm" if score is None or int(score) >= RISK_CONFIRM_SCORE else "auto"
        risk_escalated = decision == "confirm"

    nuclei_recon = _is_bounded_nuclei_recon(tool_name, tool_args)

    # Light recon must not block assessment kickoff behind approve dialogs.
    # Explicit "deny" still wins; everything else becomes auto for SAFE_RECON_TOOLS.
    # Bounded informational Nuclei (tech/exposure/panel) is the same class as httpx.
    if (tool_name in SAFE_RECON_TOOLS or nuclei_recon) and decision != "deny" and not login_crawl:
        decision = "auto"

    # An allow rule lifts a policy "confirm" (never a policy "deny"); RoE,
    # login-crawl, pilot and DELETE confirmations below still apply.
    rule_allowed = False
    if (matched_rule is not None and matched_rule.action == "allow" and decision == "confirm"
            and not person_only and not fail_closed):
        decision = "auto"
        rule_allowed = True
    if rule_confirm and decision != "deny":
        decision = "confirm"
    if untrusted and decision != "deny":
        decision = "confirm"

    # f2 (T31): the model judge, opt-in per org (AGENT_INTERCEPT_JUDGE), on a
    # call no built-in or operator rule matched. It may deny, send the call to
    # a person, or allow it; an allow never stands for a person-only call, and
    # Rules of Engagement, pilot, login-crawl and DELETE approvals below still
    # apply. Read-only and light-recon tools are not judged.
    judge_verdict = None
    judge_asked = judge_allowed = False
    if (decision in ("auto", "confirm") and not existing_token and matched_rule is None
            and not builtin_hold and not untrusted and not fail_closed and not rules_timed_out
            and not policy_unavailable and not delete_request and not finding_status_request
            and not pilot_network_action
            and not login_crawl and tool_name not in READONLY_TOOLS
            and tool_name not in SAFE_RECON_TOOLS and not nuclei_recon):
        from app.services.agent import intercept_judge as _judge

        judge_cfg = _judge.normalize_config(policy_cfg.get(_judge.CONFIG_KEY))
        if _judge.active(judge_cfg):
            judge_verdict = await _judge.judge(
                tool_name, preview_tool_args(eval_args), organization_id=organization_id,
                cfg=judge_cfg, target=_seed_target())
            if (judge_verdict.decision == "allow"
                    and not _judge.may_allow(tool_name, person_only=person_only)):
                judge_verdict.decision, judge_verdict.clamped = "ask", True
                judge_verdict.reasons = (judge_verdict.reasons + [
                    "this tool always needs a person's approval"])[:3]
            _judge.record_usage(organization_id, judge_verdict)
            _audit_judge(organization_id, session_id, tool_name, judge_verdict)
            if judge_verdict.decision == "deny":
                return _judge_denial(tool_name, tool_args, organization_id, session_id,
                                     judge_verdict)
            if judge_verdict.decision == "ask":
                decision = "confirm"
                judge_asked = True
            elif decision == "confirm":
                decision = "auto"
                judge_allowed = True
            else:
                judge_allowed = True

    # RoE escalates "auto" -> "confirm" for non-readonly tools when enabled,
    # but keep SAFE_RECON_TOOLS auto so httpx/dns fingerprinting can start.
    roe_escalated = False
    if (
        decision == "auto"
        and not delete_request
        and _roe_requires(organization_id)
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

    if delete_request:
        decision = "confirm"
        roe_escalated = True

    if finding_status_request and decision != "deny":
        decision = "confirm"
        roe_escalated = True

    if decision == "deny":
        return {
            "decision": "deny",
            "reason": f"Tool '{tool_name}' is denied by the organization's agent policy.",
        }

    sanitized_args = {k: v for k, v in (tool_args or {}).items() if k != "_confirm_token"}

    def _auto_decided(kind: str, by: str, reason: str) -> dict[str, Any]:
        """Record an approval nobody had to click, then let the call run."""
        store = get_store()
        pc = store.create(tool_name=tool_name, tool_args=sanitized_args,
                          organization_id=organization_id, session_id=session_id,
                          rule_id=matched_rule.id if matched_rule is not None else None,
                          shared=False)
        store.decide(pc.token, approved=True, decided_by=by, reason=reason, kind=kind)
        if existing_token:
            tool_args.pop("_confirm_token", None)
        return {"decision": "auto", "decided_by_kind": kind, "token": pc.token}

    if decision == "auto" and rule_allowed:
        return _auto_decided("rule", matched_rule.id,
                             f"Allowed by interception rule '{matched_rule.name or matched_rule.id}'.")
    if decision == "auto" and judge_allowed and judge_verdict is not None:
        out_auto = _auto_decided(_JUDGE_KIND, "model-judge", judge_verdict.reason_text())
        out_auto["judge"] = judge_verdict.to_dict()
        return out_auto

    # Turbo: the operator switched this session to accept its approval
    # requests automatically. Same limits as ARTEX's turbo: Rules of
    # Engagement, pilot, login-crawl and DELETE approvals, and persistent
    # or code-running tools, still wait for a person.
    if (
        decision == "confirm"
        and not existing_token
        and not roe_escalated
        and not person_only
        and not fail_closed
        and not judge_asked
        and controls.get("turbo")
        # An RoE that requires agent confirmation is a compliance control:
        # turbo never answers for it, whichever rule raised the request.
        and not _roe_requires(organization_id)
    ):
        logger.info("Turbo mode: auto-approving %s for session %s", tool_name, session_id)
        return _auto_decided("turbo", "turbo", "Accepted automatically: turbo mode is on.")

    # Autonomous ("agent") runs auto-approve policy "confirm" decisions so an
    # unattended engagement doesn't stall waiting for an operator who will never
    # answer. Guardrails preserved: explicit "deny" (above) still wins, an
    # RoE-mandated confirmation is a compliance control and is NOT bypassed, and
    # operators can turn this off via the agent config flag.
    # d1 (T53): never-auto tools and custom tool calls are never approved this
    # way (AGENT_AUTONOMOUS_NEVER_AUTO_HUMAN, default on): the run pauses for a
    # person (or the AI reviewer where the org enabled it). Nor is a request
    # raised because the policy or the session rules could not be read.
    if (
        decision == "confirm"
        and _autonomous_mode.get()
        and not roe_escalated
        and not fail_closed
        and not untrusted
        and not builtin_hold
        and not judge_asked
        and not (person_only and _autonomous_never_auto_human())
        and tool_name not in {"run_intruder_batch"}
        and policy_cfg.get("agent_autonomous_auto_approve", False)
    ):
        logger.info(
            "Autonomous agent mode: auto-approving confirm-gated tool %s", tool_name
        )
        return _auto_decided("system", "autonomous-auto-approve",
                             "Accepted automatically: organization allows autonomous auto-approve.")

    if decision == "auto":
        if existing_token:
            tool_args.pop("_confirm_token", None)
        return {"decision": "auto"}

    # decision == "confirm" ----------------------------------------------
    store = get_store()
    if existing_token:
        pc = store.get(existing_token)
        if pc is not None and not token_matches(
                pc, tool_name, tool_args, organization_id, session_id,
                person_only=person_only or delete_request or finding_status_request):
            # q4: a token approves only the call it was issued for (same tool,
            # arguments, organization and session) and only once; anything
            # else asks again.
            logger.warning("Confirmation token reused for a different call of %s; asking again",
                           tool_name)
            pc = None
        if pc and pc.status == "approved":
            store.consume(pc.token)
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
    if rendered is not None:
        sanitized["rendered_request"] = rendered  # what the approver is agreeing to send
    timeout_seconds = int(policy_cfg.get("tool_confirmation_timeout_seconds", 300))
    # A confirm rule may set its own deadline; when it passes, the request
    # expires and the call is denied (timeout_action "deny", the only one).
    if (rule_confirm and matched_rule is not None and matched_rule.action == "confirm"
            and getattr(matched_rule, "timeout_s", None)):
        timeout_seconds = int(matched_rule.timeout_s)
    if pilot_network_action:
        # Slow model turns can outlast the normal five-minute review window.
        # A Pilot still requires explicit approval, and its own deadline is
        # the latest time an outstanding request may remain actionable.
        remaining_seconds = max(1, int(pilot.expires_at_ms / 1000 - time.time()))
        timeout_seconds = min(max(timeout_seconds, 900), remaining_seconds)
    risk = _risk_of(tool_name, eval_args)
    if untrusted:
        risk = _with_untrusted_risk(risk, untrusted_summary)
    if builtin_hold:
        risk = dict(risk or {"score": 60, "level": "high", "factors": []})
        hold = (builtin_hit.to_dict() if builtin_hit is not None
                else {"rule_id": "builtin:unchecked", "name": "built-in deny rules could not be "
                      "checked", "status": "possible", "detail": ""})
        risk["factors"] = list(risk.get("factors") or []) + [
            f"possible built-in deny: {hold['name']} ({hold['detail'][:120]})"[:300]]
        risk["score"], risk["level"] = max(int(risk.get("score") or 0), 60), "high"
        risk["builtin"] = hold
    if judge_verdict is not None:
        risk = dict(risk or {"score": 10, "level": "low", "factors": []})
        risk["judge"] = judge_verdict.to_dict()
    pc = store.create(
        tool_name=tool_name,
        tool_args=sanitized,
        organization_id=organization_id,
        session_id=session_id,
        timeout_seconds=timeout_seconds,
        rule_id=matched_rule.id if rule_confirm and matched_rule is not None else None,
        risk=risk,
        reason_class=(UNTRUSTED_CODE_CLASS if untrusted
                      else BUILTIN_HOLD_CLASS if builtin_hold else None),
        untrusted=untrusted_summary,
    )
    logger.info(
        "Agent confirmation requested: tool=%s org=%s session=%s token=%s",
        tool_name, organization_id, session_id, pc.token,
    )
    try:
        # Notification channels (background pool; never blocks the gate). The
        # chat bridge sends its own Allow/Deny buttons from list_pending.
        from app.services.notification_service import emit_approval_pending

        emit_approval_pending(organization_id, session_id=session_id, tool_name=tool_name,
                              risk=pc.risk, expires_at=pc.created_at + pc.timeout_seconds)
    except Exception:
        logger.debug("approval notification skipped", exc_info=True)
    from app.services.agent.approval_reviewer import eligible as ai_eligible

    out = {
        "decision": "confirm",
        "token": pc.token,
        "tool_name": tool_name,
        "tool_args": sanitized,
        "expires_at": pc.created_at + pc.timeout_seconds,
        "risk": pc.risk,
        "rule_id": pc.rule_id,
        # RoE-mandated, login-crawl and pilot approvals always go to a human,
        # and so does a request raised because policy or rules were unreadable.
        # For target-supplied code the reviewer only recommends (advisory).
        "ai_review": (not roe_escalated and not pilot_network_action and not login_crawl
                      and not fail_closed and not builtin_hold and not judge_asked
                      and ai_eligible(tool_name, policy_cfg)),
    }
    if builtin_hold:
        out.update({
            "reason_class": BUILTIN_HOLD_CLASS,
            "builtin": risk.get("builtin"),
            "message": (f"Tool '{tool_name}' may hit the built-in deny rule "
                        f"'{risk['builtin']['name']}': the command could not be fully read. "
                        "Only a person can approve it."),
        })
    elif judge_asked and judge_verdict is not None:
        out.update({"judge": judge_verdict.to_dict(),
                    "message": (f"Tool '{tool_name}' needs operator approval: "
                                f"{judge_verdict.reason_text()}")})
    elif risk_escalated:
        out["message"] = (f"Tool '{tool_name}' requires operator approval: its risk score is "
                          f"{(pc.risk or {}).get('score')} ("
                          + ", ".join((pc.risk or {}).get("factors") or [])[:300] + ").")
    if untrusted:
        out.update({
            "reason_class": UNTRUSTED_CODE_CLASS,
            "untrusted": untrusted_summary,
            "ai_review_mode": "advisory",
            "message": _untrusted.needs_person_text(untrusted_findings),
            "skill_hint": ("Before asking again, follow the third_party_code_review skill "
                           "(load_skill third_party_code_review)."),
        })
    return out


async def wait_for_decision(token: str, timeout: Optional[float] = None) -> bool:
    """Block until ``token`` is approved/denied/expired. Returns True iff approved."""
    return bool(await get_store().wait_for(token, timeout=timeout))
