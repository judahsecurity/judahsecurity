"""
AI Agent API Routes

REST and WebSocket endpoints for the AI security agent.
Includes conversation history CRUD and real-time WebSocket streaming.
"""

import asyncio
import functools
import json
import logging
import os
import time
import uuid
from datetime import datetime
from typing import Optional, Literal, List
from urllib.parse import urlsplit
from fastapi import APIRouter, Depends, Header, HTTPException, WebSocket, WebSocketDisconnect, Query, Response
from pydantic import BaseModel, field_validator, model_validator, Field

from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_analyst
from app.db.database import get_db, SessionLocal
from app.models.user import User
from app.models.organization import Organization
from app.models.agent_conversation import AgentConversation
from app.models.asset import Asset
from app.services.agent.prowl_service_bridge import provision_run
from app.services.agent.orchestrator import get_agent_orchestrator
from app.services.agent.state import InvokeResponse
from app.services.agent.playbooks import build_initial_objective, list_playbooks
from app.services.agent import evograph
from app.core.config import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/agent", tags=["Agent"])


def _agent_question_with_target(question: str, target: Optional[str]) -> str:
    """Pass the operator's selected target to the built-in Aegis assessment runtime."""
    if not target or not target.strip():
        return question
    from app.services.agent.scoped_assessment.browser import origin as browser_origin

    raw = target.strip()
    if "://" not in raw:
        raw = "https://" + raw
    try:
        allowed_origin = browser_origin(raw)
    except ValueError as exc:
        raise ValueError("Agent assessment target must be one HTTP(S) host") from exc
    # Put the selected target first: the agent's seed extractor uses the first
    # URL in the objective, and a pasted reference URL must not replace scope.
    return f"Assessment target: {allowed_origin}\n\n{question.strip()}"


async def _pause_aware_wait(aw, *, timeout: float, session_id: Optional[str] = None):
    """``asyncio.wait_for`` that does not count time the run spent paused (f4b)."""
    from app.services.agent.run_pause import wait_run

    return await wait_run(aw, timeout, session_id)


def _run_timeout_s() -> int:
    """Wall-clock cap for one invoke. Never below 1h — nginx 60s must not win."""
    return max(int(settings.AGENT_REQUEST_TIMEOUT_SECONDS), 3600)


def _timeout_result(session_id: str, org_id: int, user_id: int) -> InvokeResponse:
    """Build a user-facing partial report from receipts after an outer cutoff."""
    from app.services.agent.action_ledger import finish_run, latest_run, partial_report

    db = SessionLocal()
    try:
        run = latest_run(db, session_id=session_id,
                         organization_id=org_id, user_id=user_id)
    finally:
        db.close()
    if run:
        finish_run(run["run_id"], "timeout", "Outer request time limit")
    answer = partial_report(run["run_id"], "external time limit") if run else (
        "The agent reached its time limit before a tool action was recorded. "
        "Review the run ledger before continuing."
    )
    return InvokeResponse(answer=answer, task_complete=True)


# =============================================================================
# REQUEST/RESPONSE MODELS
# =============================================================================

class OwnerOnlyResource(BaseModel):
    target: str = Field(max_length=2048)
    owner_identity: str = Field(min_length=1, max_length=80)
    other_identity: str = Field(min_length=1, max_length=80)

    @model_validator(mode="after")
    def validate_resource(self):
        from app.services.agent.scoped_assessment.browser import origin
        from app.services.agent.scoped_assessment.browser_actions import allowed_discovery_path

        parts = urlsplit(self.target)
        path = parts.path or "/"
        if (self.owner_identity == self.other_identity or parts.query or parts.fragment
                or not allowed_discovery_path(path)
                or self.target != origin(self.target) + path):
            raise ValueError("Owner-only resource needs an exact safe path and distinct identities")
        return self


class AgentAssessmentPolicy(BaseModel):
    body_replay_paths: list[str] = Field(default_factory=list, max_length=8)
    stored_xss_cleanup_paths: list[str] = Field(default_factory=list, max_length=8)
    # Operator-approved state-changing actions for the race and CSRF proofs.
    # Each needs a matching cleanup path that accepts the __PROWL_NONCE__ canary.
    race_action_paths: list[str] = Field(default_factory=list, max_length=8)
    race_cleanup_paths: list[str] = Field(default_factory=list, max_length=8)
    csrf_action_paths: list[str] = Field(default_factory=list, max_length=8)
    csrf_cleanup_paths: list[str] = Field(default_factory=list, max_length=8)
    owner_only_resources: list[OwnerOnlyResource] = Field(default_factory=list, max_length=8)
    auth_login_path: Optional[str] = None
    # Explicit operator grants for lanes that are off by default. These arrive
    # through /agent (operator-controlled), never a model tool, and are read by
    # run_permissions.oob_callbacks_allowed / credential_testing_allowed, so the
    # operator can enable them with a structured flag instead of phrasing the
    # objective to match the authorization regex.
    oob_callbacks_allowed: bool = False
    credential_testing_allowed: bool = False
    # n1: upload-to-execution testing. With it, the file-upload specialist may
    # upload an arithmetic-only server-script canary (upload_exec.py) through
    # the run's write rules. Off unless an analyst or admin sets it; audited.
    upload_exec_allowed: bool = False
    # Hard ceiling on requests to the target for this session (request_budget.py).
    max_target_requests: Optional[int] = Field(default=None, ge=10, le=100_000)

    @field_validator("auth_login_path")
    @classmethod
    def validate_auth_login_path(cls, path: Optional[str]) -> Optional[str]:
        if path is None:
            return None
        if (not path.startswith("/") or path.startswith("//") or path == "/"
                or len(path) > 256 or ".." in path
                or any(not (char.isascii() and (char.isalnum() or char in "/_.-")) for char in path)):
            raise ValueError("Authenticated login path must be an exact same-origin path")
        return path

    @field_validator("body_replay_paths", "stored_xss_cleanup_paths",
                     "race_action_paths", "race_cleanup_paths",
                     "csrf_action_paths", "csrf_cleanup_paths")
    @classmethod
    def validate_body_paths(cls, paths: list[str]) -> list[str]:
        for path in paths:
            if (not path.startswith("/") or path.startswith("//") or path == "/"
                    or len(path) > 256 or any(char in path for char in "?#\\\r\n\t ")):
                raise ValueError("Approved write and cleanup paths must be exact absolute paths without query values")
        return paths


def _audit_upload_exec_grant(user, organization_id, session_id: str,
                             policy: Optional[dict], *, channel: str) -> None:
    """Audit a run launched with the upload-to-execution grant (n1)."""
    if not isinstance(policy, dict) or policy.get("upload_exec_allowed") is not True:
        return
    from app.services import platform_audit

    platform_audit.record("agent.upload_exec_granted", user=user,
                          organization_id=organization_id, target=str(session_id or ""),
                          detail={"channel": channel, "allow_writes": policy.get("allow_writes"),
                                  "session_id": str(session_id or "")})


class AgentQueryRequest(BaseModel):
    """Request to query the AI agent."""
    question: str
    session_id: Optional[str] = None
    playbook_id: Optional[str] = None
    target: Optional[str] = None
    mode: Optional[Literal["assist", "agent", "pilot"]] = "assist"
    pilot: Optional[dict] = None
    load_session_id: Optional[str] = None
    price_limit_usd: Optional[float] = None
    assessment_policy: Optional[AgentAssessmentPolicy] = None
    # "deep" lets the model choose steps after recon with larger budgets.
    # Scope and publication gates are identical in both modes.
    assessment_mode: Optional[Literal["standard", "deep"]] = None
    # Source checkout for a source-aware run, relative to AGENT_SOURCE_ROOT.
    source_ref: Optional[str] = None
    # Per-run model chain: ordered org LLM profile ids (first = preferred) and
    # whether successive worker runs rotate through them. Stored on the session.
    llm_profile_ids: Optional[list[int]] = Field(default=None, max_length=8)
    llm_rotate: bool = False
    # Per-call member order inside the chain: "priority" (chain order) or
    # "round_robin" (least recently used first among equal profile priorities).
    llm_rotation: Optional[Literal["priority", "round_robin"]] = None
    # Runs as objects (docs/parity/p9-runs.md).
    # An autonomous run must name a target unless the operator says it has none.
    targetless: bool = False
    # Saved preset: fills launch fields the request leaves unset and applies its
    # interception rules and category to the new session.
    template_id: Optional[int] = None
    category_id: Optional[int] = None
    # Explicit relation of this new run to an earlier one.
    parent_session_id: Optional[str] = Field(default=None, max_length=64)
    relation_kind: Optional[Literal["retest_of", "follow_up_of", "spawned_from_finding",
                                    "triggered_by"]] = None
    relation_finding_id: Optional[int] = None
    # Session workspace uploads (top-level file names) and @mentions, expanded into
    # framed context blocks for the agent (agent_workspace.chat_context_block).
    attachments: Optional[list[str]] = Field(default=None, max_length=10)
    mentions: Optional[list[dict]] = Field(default=None, max_length=10)
    # Run wall-clock deadline in seconds (E68); unset uses AGENT_RUN_MAX_SECONDS.
    run_max_seconds: Optional[int] = Field(default=None, ge=60, le=86400)

    @field_validator("question")
    @classmethod
    def validate_question_length(cls, v: str) -> str:
        if len(v) > 10_000:
            raise ValueError("question must be at most 10,000 characters")
        if not v.strip():
            raise ValueError("question must not be empty")
        return v


class ScopedAssessmentStartRequest(BaseModel):
    asset_id: int
    origin: str
    session_id: Optional[str] = None
    identities: dict[str, dict] = Field(default_factory=dict)
    body_replay_paths: list[str] = Field(default_factory=list)
    authz_expectations: list[dict] = Field(default_factory=list)

    @field_validator("session_id")
    @classmethod
    def validate_session_id(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and (not v or len(v) > 64):
            raise ValueError("session_id must be 1 to 64 characters")
        return v


def _pilot_launch_config(raw: Optional[dict], organization_id: int, session_id: str) -> dict:
    """Server-owned two-hour window; reject missing/invalid preflight fields."""
    from app.services.agent.pilot_policy import PilotDenied, PilotPolicy, configured_egress_ip

    if not isinstance(raw, dict):
        raise HTTPException(status_code=400, detail="Pilot target is required")
    web_only = raw.get("web_only", True)
    config = {
        "target": (raw or {}).get("target"),
        "source_ip": configured_egress_ip(),
        "expires_at_ms": int(time.time() * 1000) + (5_400_000 if web_only is True else 7_200_000),
        "web_only": web_only,
    }
    try:
        return PilotPolicy.from_config(config, organization_id, session_id).as_config()
    except PilotDenied as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _validated_llm_chain(db: Optional[Session], org_id: int, profile_ids, rotate,
                         rotation=None, *, autonomous: bool = False) -> Optional[dict]:
    """Normalize a launch-time model chain; every id must be an enabled profile of the org.

    When ``autonomous`` and ``LLM_REQUIRE_POSTURE_CHECK`` is on, every profile
    must also have a passing refusal-posture check (P55)."""
    from app.services.agent.llm_chain import MAX_CHAIN, normalize_chain

    if profile_ids is not None and not isinstance(profile_ids, (list, tuple)):
        raise ValueError("llm_profile_ids must be a list of profile ids")
    if profile_ids and len(profile_ids) > MAX_CHAIN:
        raise ValueError(f"At most {MAX_CHAIN} LLM profiles per run")
    if rotation not in (None, "", "priority", "round_robin"):
        raise ValueError("llm_rotation must be priority or round_robin")
    chain = normalize_chain(profile_ids, bool(rotate), rotation)
    if chain is None:
        return None
    from app.core.config import settings as _settings
    from app.db.database import SessionLocal
    from app.models.llm_profile import LLMProfile

    gate = autonomous and bool(getattr(_settings, "LLM_REQUIRE_POSTURE_CHECK", False))
    own = db is None
    session = SessionLocal() if own else db
    try:
        rows = session.query(LLMProfile.id, LLMProfile.posture_status).filter(
            LLMProfile.organization_id == org_id,
            LLMProfile.id.in_(chain["profile_ids"]),
            LLMProfile.enabled.is_(True),
        ).all()
    finally:
        if own:
            session.close()
    found = {row[0]: (row[1] or "unknown") for row in rows}
    missing = [pid for pid in chain["profile_ids"] if pid not in found]
    if missing:
        raise ValueError(f"Unknown or disabled LLM profile(s): {', '.join(map(str, missing))}")
    if gate:
        unchecked = [pid for pid in chain["profile_ids"] if found.get(pid) != "pass"]
        if unchecked:
            raise ValueError(
                "LLM profile(s) need a passing refusal-posture check before an "
                f"autonomous run can use them: {', '.join(map(str, unchecked))}")
    return chain


def _store_llm_chain(session_id: str, chain: Optional[dict]) -> None:
    """Persist the chain on the conversation row (written by _save_conversation)."""
    if chain is None:
        return
    from app.db.database import SessionLocal
    from app.services.agent.llm_chain import set_session_chain

    try:
        with SessionLocal() as session:
            set_session_chain(session, session_id, chain)
    except Exception:
        logger.warning("Could not store the LLM chain for session %s", session_id, exc_info=True)
        set_session_chain(None, session_id, chain)


def _check_pilot_session(db: Session, session_id: str, user_id: int, mode: str) -> None:
    """A bounded pilot starts in a fresh conversation and cannot be downgraded."""
    existing = db.query(AgentConversation).filter(
        AgentConversation.session_id == session_id,
    ).first()
    if existing and (mode == "pilot" or existing.mode == "pilot"):
        raise HTTPException(
            status_code=409,
            detail="Start a new conversation for a bounded pilot or a different mode",
        )


def _pilot_question(question: str, config: dict, playbook_id: Optional[str],
                    load_session_id: Optional[str]) -> str:
    """Keep a pilot's seed target and objective tied to its server-validated host."""
    if playbook_id or load_session_id:
        raise HTTPException(status_code=400, detail="A bounded pilot requires a fresh, direct objective")
    if config.get("web_only"):
        return (
            f"Pilot seed: {config['target']}/. Only this exact HTTPS origin and port. "
            "Use anonymous GET or HEAD only. No port probes, scanners, logins, or writes. "
            "Every network tool call requires analyst approval.\n"
            f"Assessment objective: {question}"
        )
    return (
        f"Pilot seed: {config['target']}/. Only assess this exact hostname or public IP. "
        "The seed is a starting web URL; other ports on this host may be probed within the shared budget. "
        "Use anonymous GET, HEAD, or OPTIONS HTTP requests and the bounded pilot tools. "
        "Every network tool call requires analyst approval.\n"
        f"Assessment objective: {question}"
    )


def _preset_question_with_note(objective: str, incoming: str) -> str:
    """Keep the operator's note when a preset expands into its full objective."""
    marker = "\nOperator note: "
    note = incoming.split(marker, 1)[1].strip() if marker in incoming else ""
    return f"{objective}\n\nOperator note: {note[:4000]}" if note else objective


class AgentSteerRequest(BaseModel):
    session_id: str
    message: str

    @field_validator("message")
    @classmethod
    def validate_steer(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("message must not be empty")
        if len(v) > 4000:
            raise ValueError("message must be at most 4,000 characters")
        return v.strip()


class AgentLoadRequest(BaseModel):
    session_id: str
    source_session_id: str


class AgentApprovalRequest(BaseModel):
    """Request to approve/modify/abort a phase transition."""
    session_id: str
    decision: str  # "approve", "modify", "abort"
    modification: Optional[str] = None


class AgentAnswerRequest(BaseModel):
    """Request to answer an agent question."""
    session_id: str
    answer: str


class AgentResponse(BaseModel):
    """Response from the AI agent."""
    answer: str
    session_id: str
    current_phase: str
    iteration_count: int
    task_complete: bool
    todo_list: list
    execution_trace_summary: str
    awaiting_approval: bool = False
    approval_request: Optional[dict] = None
    awaiting_question: bool = False
    question_request: Optional[dict] = None
    error: Optional[str] = None
    # Soft notice when preferred LLM was unavailable but a fallback kept serving
    warning: Optional[str] = None
    engagement_replay: list = Field(default_factory=list)
    token_usage: Optional[dict] = None
    cost_usd: Optional[float] = None
    price_limit_usd: Optional[float] = None
    # REST /query returns immediately and runs the hunt in the background so
    # nginx/ALB cannot 504 the browser. Poll GET /conversations/{session_id}.
    running: bool = False
    # f4a: set when the launch waits in the run queue (concurrency cap).
    queue: Optional[dict] = None


class ConversationSummary(BaseModel):
    """Summary of a conversation for the history list."""
    session_id: str
    title: Optional[str] = None
    mode: str = "assist"
    current_phase: str = "informational"
    is_active: bool = True
    message_count: int = 0
    created_at: str
    updated_at: str
    pinned: bool = False
    category_id: Optional[int] = None
    archived: bool = False
    running: bool = False


_WS_TEMPLATE_FIELDS = ("playbook_id", "assessment_mode", "price_limit_usd", "assessment_policy",
                       "llm_profile_ids")


def _ws_template_fill(data: dict, merged: "AgentQueryRequest") -> dict:
    """Template values for WS launch fields the message did not send."""
    fill: dict = {}
    for key in _WS_TEMPLATE_FIELDS + ("llm_rotate",):
        if data.get(key) is not None:
            continue
        value = getattr(merged, key, None)
        if value in (None, [], "") or (key == "llm_rotate" and not value):
            continue
        fill[key] = value.model_dump() if hasattr(value, "model_dump") else value
    return fill


def _ws_launch_request(db: Session, org_id: int, session_id: str, data: dict, question: str) -> tuple:
    """Build and gate a WS launch. The server applies the whole template, exactly
    as for ``POST /agent/query``: fields the message leaves unset come from the
    template; rules and category are applied after launch.

    Returns (data with template values filled in, target, mode, playbook_id,
    request, template). Raises HTTPException / ValueError like the HTTP path.
    """
    target = data.get("target")
    mode = data.get("mode") or None
    launch_fields = {
        "targetless": (bool(data["targetless"]) if data.get("targetless") is not None else None),
        "template_id": data.get("template_id"),
        "category_id": data.get("category_id"),
        "parent_session_id": data.get("parent_session_id"),
        "relation_kind": data.get("relation_kind"),
        "relation_finding_id": data.get("relation_finding_id"),
        "load_session_id": data.get("load_session_id") or None,
        "target": target,
        "mode": mode,
    }
    sent = {k: v for k, v in launch_fields.items() if v is not None}
    # Fields validated further down from the raw message: mark them as sent
    # (None) so the template does not override what the operator chose.
    markers = {k: None for k in _WS_TEMPLATE_FIELDS if data.get(k) is not None}
    if data.get("llm_rotate") is not None:
        markers["llm_rotate"] = bool(data.get("llm_rotate"))
    request = AgentQueryRequest(question=question, **sent, **markers)
    merged, template = _launch_gate_and_template(db, org_id, session_id, request)
    if template is not None:
        target = merged.target
        mode = merged.mode
        data = {**data, **_ws_template_fill(data, merged)}
    return data, target, mode or "assist", data.get("playbook_id"), request, template


def _launch_gate_and_template(db: Session, org_id: int, session_id: str,
                              request: "AgentQueryRequest") -> tuple:
    """Apply a run template and the objective ambiguity gate to a new run.

    Returns (request, template). Raises HTTPException 404 for an unknown
    template and 422 for an objective with no concrete target (E4).
    """
    template = None
    if request.template_id is not None:
        from app.services.agent import run_templates

        template = run_templates.get(db, org_id, request.template_id)
        if template is None:
            raise HTTPException(status_code=404, detail="Run template not found")
        request = run_templates.merge_into_request(template, request)
    mode = request.mode or "assist"
    if mode == "agent" and getattr(settings, "AGENT_OBJECTIVE_GATE", True):
        is_new = db.query(AgentConversation).filter_by(session_id=session_id).first() is None
        if is_new:
            from app.services.agent.run_goals import objective_gate_error

            error = objective_gate_error(request.question, target=request.target,
                                         targetless=request.targetless)
            if error:
                raise HTTPException(status_code=422, detail=error)
    _refuse_seed_outside_org_scope(db, org_id, session_id, request)
    return request, template


def launch_seed_targets(db: Optional[Session], session_id: str, request: "AgentQueryRequest") -> list:
    """The targets a launch would seed the run with (s3).

    An explicit ``target`` and a pilot target always count. For a new
    autonomous run (agent / pilot mode) without one, the first URL or domain
    of the objective counts too: the orchestrator seeds the run with it.
    """
    from app.services.agent.tools import extract_seed_target

    mode = request.mode or "assist"
    targets = []
    if request.target and request.target.strip():
        targets.append(request.target.strip())
    pilot_target = (request.pilot or {}).get("target") if isinstance(request.pilot, dict) else None
    if pilot_target and str(pilot_target).strip():
        targets.append(str(pilot_target).strip())
    if not targets and mode in ("agent", "pilot"):
        is_new = db is None or db.query(AgentConversation).filter_by(session_id=session_id).first() is None
        if is_new:
            seed = extract_seed_target(request.question or "")
            if seed:
                targets.append(seed)
    return targets


def _refuse_seed_outside_org_scope(db: Session, org_id: int, session_id: str,
                                   request: "AgentQueryRequest") -> None:
    """s3: a run cannot be launched at a seed outside the organization's scope.

    Covers every launch that goes through ``query_agent`` or the WebSocket
    (REST, triggers, run templates, orchestrator chat, custom assistants,
    the MCP platform server and run relaunches). 403 names the host and the
    reason; the refusal is audited.
    """
    from app.services import target_scope

    if not target_scope.agent_enforced():
        return
    targets = launch_seed_targets(db, session_id, request)
    if not targets:
        return
    target_scope.refuse_unless_in_scope(db, organization_id=org_id, targets=targets,
                                        action="agent.run")


def _after_launch(org_id: int, session_id: str, request: "AgentQueryRequest", question: str,
                  template, user_id: int) -> None:
    """Session-level effects of a launch: template rules/category and relations."""
    by = f"user:{user_id}"
    if template is not None:
        from app.services.agent.run_templates import apply_after_launch

        apply_after_launch(org_id, session_id, template, by=by)
    if request.category_id is not None:
        try:
            from app.models.agent_run_objects import AgentRunCategory

            with SessionLocal() as session:
                ok = session.query(AgentRunCategory.id).filter(
                    AgentRunCategory.id == request.category_id,
                    AgentRunCategory.organization_id == org_id).first()
                conv = session.query(AgentConversation).filter(
                    AgentConversation.session_id == session_id,
                    AgentConversation.organization_id == org_id).first()
                if ok and conv is not None:
                    conv.category_id = request.category_id
                    session.commit()
        except Exception:
            logger.debug("launch category skipped", exc_info=True)
    from app.services.agent.run_relations import record_launch

    record_launch(org_id, session_id, question=question, load_session_id=request.load_session_id,
                  parent_session_id=request.parent_session_id,
                  relation_kind=request.relation_kind,
                  finding_id=request.relation_finding_id, created_by=by)


# =============================================================================
# HELPERS
# =============================================================================

async def _queue_launch(org_id: int, session_id: str, user_id: int, kind: str,
                        payload: dict) -> Optional[dict]:
    """f4a: None when the run may start now, else the queue entry (position)."""
    from app.services.agent import run_queue

    try:
        decision = await asyncio.to_thread(run_queue.admit_launch, org_id, session_id, user_id,
                                           kind=run_queue.current_kind(kind), payload=payload)
    except run_queue.QueueRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except Exception:
        # The queue is a scheduler, not a gate: if its tables cannot be read
        # the launch proceeds as before the queue existed.
        logger.warning("run queue admission failed; starting session %s directly", session_id,
                       exc_info=True)
        return None
    return decision if decision.get("status") == "queued" else None


async def _refuse_if_queued(session_id: str) -> None:
    from app.services.agent import run_queue

    try:
        queued = await asyncio.to_thread(run_queue.is_queued, session_id)
    except Exception:
        logger.debug("run queue lookup failed", exc_info=True)
        return
    if queued:
        raise HTTPException(status_code=409,
                            detail="This run is already queued; cancel it in the run queue first")


def _resolve_agent_organization_id(current_user: User, db: Session):
    """Resolve organization_id for agent: user's org, or first org for superusers without org."""
    org_id = getattr(current_user, "organization_id", None)
    if org_id:
        return org_id
    if getattr(current_user, "is_superuser", False):
        first_org = db.query(Organization).order_by(Organization.id).first()
        if first_org:
            return first_org.id
    return None


def _handle_agent_error(result_error: str):
    """Raise appropriate HTTP exception for agent errors."""
    err = result_error.lower()
    if "emergency stop is engaged" in err:
        raise HTTPException(status_code=423, detail=result_error)
    if "emergency stop state could not be verified" in err:
        raise HTTPException(status_code=503, detail=result_error)
    if "529" in result_error or "overloaded" in err or "overloaded_error" in err:
        raise HTTPException(
            status_code=503,
            detail="The AI provider (Anthropic/Claude) is temporarily overloaded. Please try again in a few minutes."
        )
    if any(
        m in err
        for m in (
            "credit balance",
            "insufficient_quota",
            "insufficient quota",
            "exceeded your current quota",
            "purchase credits",
            "plans & billing",
            "out of credits",
        )
    ):
        raise HTTPException(
            status_code=402,
            detail=(
                "Cloud LLM credits are exhausted. Top up the provider, or enable local "
                "Ollama fallback (COMPOSE_PROFILES=ollama, OLLAMA_FALLBACK_ENABLED=true) "
                "and restart the backend."
            ),
        )
    if any(
        m in err
        for m in (
            "authentication_error",
            "api key is invalid",
            "invalid api key",
            "invalid x-api-key",
            "incorrect api key",
            "invalid_api_key",
        )
    ):
        raise HTTPException(
            status_code=502,
            detail=(
                "Cloud LLM API key is invalid. Update the configured provider key "
                "in .env, or enable local Ollama fallback "
                "(COMPOSE_PROFILES=ollama, OLLAMA_FALLBACK_ENABLED=true) and restart."
            ),
        )
    raise HTTPException(status_code=500, detail=result_error)


def _save_conversation(
    db: Session,
    session_id: str,
    user_id: int,
    org_id: int,
    role: str,
    content: str,
    result=None,
    mode: str = "assist",
):
    """Upsert conversation record and append the message; return persistence status.

    Always uses a short-lived session. The request-scoped ``db`` can sit idle
    for the whole invoke (tens of minutes) and then fail on commit with a
    stale-connection SQLAlchemyError — which the API surfaces as
    "A database error occurred." and kills a successful agent run.
    Persistence failure must not fail the agent request.
    """
    del db  # request session is often stale after a long invoke
    session = SessionLocal()
    try:
        conv = session.query(AgentConversation).filter(AgentConversation.session_id == session_id).first()
        if conv is not None and conv.organization_id != org_id:
            logger.warning("Refused to write conversation session=%s: it belongs to another organization",
                           session_id)
            return False
        if not conv:
            title = content[:80] if role == "user" else None
            conv = AgentConversation(
                session_id=session_id,
                user_id=user_id,
                organization_id=org_id,
                title=title,
                mode=mode,
                messages=[],
            )
            session.add(conv)

        msgs = list(conv.messages or [])
        msgs.append({"role": role, "content": content[:5000]})

        if result:
            if role != "agent":
                msgs.append({"role": "agent", "content": (result.answer or "")[:5000]})
            conv.current_phase = result.current_phase
            conv.is_active = not result.task_complete
            conv.todo_list = result.todo_list or []
            conv.execution_summary = result.execution_trace_summary or ""
            if getattr(result, "engagement_replay", None) is not None:
                conv.engagement_replay = result.engagement_replay
            if getattr(result, "token_usage", None) is not None:
                conv.token_usage = result.token_usage
            if getattr(result, "cost_usd", None) is not None:
                conv.cost_usd = result.cost_usd
            try:
                from app.services.agent.observability import export_otlp_replay

                export_otlp_replay(
                    {
                        "steps": result.engagement_replay or [],
                        "token_usage": result.token_usage or {},
                    },
                    service_name="judah-agent",
                    session_id=session_id,
                )
            except Exception:
                logger.debug("OTLP replay export skipped", exc_info=True)

        conv.messages = msgs
        session.commit()
        try:
            from app.services.agent.palace_memory import mine_conversation_turn

            mine_conversation_turn(org_id, role, content, session_id=session_id)
            if result and role != "agent":
                mine_conversation_turn(
                    org_id,
                    "agent",
                    result.answer or "",
                    session_id=session_id,
                )
        except Exception:
            logger.debug("palace conversation mine skipped", exc_info=True)
        return True
    except Exception:
        logger.exception("Failed to persist agent conversation session=%s", session_id)
        try:
            session.rollback()
        except Exception:
            pass
        return False
    finally:
        session.close()


def _agent_runtime_available() -> bool:
    """True when any cloud key is set or local Ollama can serve requests."""
    from app.services.agent.model_router import global_runtime_model_spec
    return global_runtime_model_spec() is not None


def _build_agent_response(result, session_id: str) -> AgentResponse:
    return AgentResponse(
        answer=result.answer,
        session_id=session_id,
        current_phase=result.current_phase,
        iteration_count=result.iteration_count,
        task_complete=result.task_complete,
        todo_list=result.todo_list,
        execution_trace_summary=result.execution_trace_summary,
        awaiting_approval=result.awaiting_approval,
        approval_request=result.approval_request,
        awaiting_question=result.awaiting_question,
        question_request=result.question_request,
        warning=getattr(result, "warning", None),
        engagement_replay=getattr(result, "engagement_replay", None) or [],
        token_usage=getattr(result, "token_usage", None),
        cost_usd=getattr(result, "cost_usd", None),
        price_limit_usd=getattr(result, "price_limit_usd", None),
    )


# =============================================================================
# REST ENDPOINTS
# =============================================================================

@router.post("/scoped-assessments", status_code=201)
async def start_scoped_assessment(
    request: ScopedAssessmentStartRequest,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Operator provisions an exact-origin executor for an Aegis agent session."""
    import httpx

    org_id = _resolve_agent_organization_id(current_user, db)
    if not org_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization")
    asset = db.query(Asset).filter(Asset.id == request.asset_id, Asset.organization_id == org_id).first()
    if asset is None:
        raise HTTPException(status_code=404, detail="In-scope asset not found")
    session_id = request.session_id or str(uuid.uuid4())
    conversation = db.query(AgentConversation).filter_by(session_id=session_id).first()
    if conversation is not None and (conversation.user_id != current_user.id or conversation.organization_id != org_id):
        raise HTTPException(status_code=403, detail="Agent session belongs to another user or organization")
    if conversation is None:
        conversation = AgentConversation(
            session_id=session_id, user_id=current_user.id, organization_id=org_id,
            title=f"Assessment: {asset.value[:70]}", mode="agent", messages=[],
        )
        db.add(conversation)
    try:
        binding = await provision_run(
            db, organization_id=org_id, user_id=current_user.id,
            session_id=session_id, asset=asset, origin=request.origin,
            identities=request.identities,
            body_replay_paths=request.body_replay_paths,
            authz_expectations=request.authz_expectations,
        )
    except httpx.RequestError:
        db.rollback()
        raise HTTPException(status_code=502, detail="Scoped assessment service is unavailable")
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
    return {
        "session_id": session_id, "run_id": binding.service_run_id,
        "asset_id": binding.asset_id, "allowed_origin": binding.allowed_origin,
    }


@router.post("/query", response_model=AgentResponse)
async def query_agent(
    request: AgentQueryRequest,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Send a query to the AI security agent."""
    if not _agent_runtime_available():
        raise HTTPException(
            status_code=503,
            detail=(
                "AI agent not available — configure a cloud LLM API key or enable "
                "local Ollama (COMPOSE_PROFILES=ollama)."
            ),
        )
    
    session_id = request.session_id or str(uuid.uuid4())
    
    org_id = _resolve_agent_organization_id(current_user, db)
    if not org_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization to use the agent.")
    existing = db.query(AgentConversation).filter_by(session_id=session_id).first()
    if existing is not None and (existing.user_id != current_user.id or existing.organization_id != org_id):
        raise HTTPException(status_code=403, detail="Agent session belongs to another user or organization")
    from app.services.agent.tenant_guard import session_owned_elsewhere

    if session_owned_elsewhere(org_id, session_id, db=db):
        raise HTTPException(status_code=403, detail="Agent session belongs to another user or organization")
    try:
        request, run_template = _launch_gate_and_template(db, org_id, session_id, request)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await _refuse_if_queued(session_id)

    question = request.question
    initial_todos = None
    if request.playbook_id:
        objective, initial_todos = build_initial_objective(request.playbook_id, request.target)
        if objective:
            question = _preset_question_with_note(objective, question)

    mode = request.mode or "assist"
    _check_pilot_session(db, session_id, current_user.id, mode)
    if mode == "pilot" and request.assessment_policy is not None:
        raise HTTPException(status_code=400, detail="Bounded pilot does not accept an assessment policy")
    pilot_config = _pilot_launch_config(request.pilot, org_id, session_id) if mode == "pilot" else None
    if pilot_config is not None:
        question = _pilot_question(question, pilot_config, request.playbook_id, request.load_session_id)
    assessment_policy = request.assessment_policy.model_dump() if request.assessment_policy else None
    await asyncio.to_thread(_audit_upload_exec_grant, current_user, org_id, session_id,
                            assessment_policy, channel="http")
    source_dir = None
    if request.source_ref:
        if mode != "agent":
            raise HTTPException(status_code=400, detail="source_ref requires mode='agent'")
        from app.services.agent.source_leads import SourceAccessError, resolve_source_dir

        try:
            source_dir = resolve_source_dir(request.source_ref)
        except SourceAccessError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if mode == "agent":
        try:
            question = _agent_question_with_target(question, request.target)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if request.attachments or request.mentions:
        if mode == "pilot":
            raise HTTPException(status_code=400, detail="Bounded pilot does not accept attachments or mentions")
        from app.api.routes.agent_workspace import chat_context_block

        block = chat_context_block(db, org_id, session_id, request.attachments, request.mentions)
        if block:
            question = f"{question}\n\n{block}"
    try:
        llm_chain = _validated_llm_chain(db, org_id, request.llm_profile_ids, request.llm_rotate,
                                         request.llm_rotation,
                                         autonomous=mode in ("agent", "pilot"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    saved = _save_conversation(db, session_id, current_user.id, org_id, "user", question, mode=mode)
    if pilot_config is not None and not saved:
        raise HTTPException(status_code=503, detail="Pilot session could not be persisted")
    _store_llm_chain(session_id, llm_chain)
    _after_launch(org_id, session_id, request, question, run_template, current_user.id)

    # Do not hold this HTTP request for the hunt. Playbooks against a live
    # target routinely exceed nginx/ALB idle timeouts; the UI then shows 504
    # with no agent message saved. Run in the background and let the client
    # poll GET /conversations/{session_id}.
    user_id = current_user.id
    load_session_id = request.load_session_id
    price_limit_usd = request.price_limit_usd
    run_max_seconds = request.run_max_seconds
    assessment_mode = request.assessment_mode
    todos = initial_todos

    async def _run_rest_query() -> None:
        from app.services.agent.run_control import register_run

        timeout_s = _run_timeout_s()
        try:
            orch = await get_agent_orchestrator(initialize=False)
            invoke_task = asyncio.create_task(
                orch.invoke(
                    question=question,
                    user_id=str(user_id),
                    organization_id=org_id,
                    session_id=session_id,
                    initial_todos=todos,
                    mode=mode,
                    max_iterations=settings.AGENT_WS_MAX_ITERATIONS,
                    load_session_id=load_session_id,
                    price_limit_usd=price_limit_usd,
                    assessment_policy=assessment_policy,
                    pilot_config=pilot_config,
                    assessment_mode=assessment_mode,
                    source_dir=source_dir,
                    run_max_seconds=run_max_seconds,
                )
            )
            register_run(session_id, invoke_task, org_id)
            from app.services.agent.run_pause import wait_run

            # Paused time does not count against the request timeout (f4b).
            result = await wait_run(invoke_task, timeout_s, session_id)
        except asyncio.TimeoutError:
            logger.warning(
                "Background REST agent query timed out after %ss session=%s",
                timeout_s,
                session_id,
            )
            timeout_result = _timeout_result(session_id, org_id, user_id)
            _save_conversation(None, session_id, user_id, org_id, "agent",
                               timeout_result.answer, timeout_result, mode=mode)
            return
        except Exception:
            logger.exception("Background REST agent query failed session=%s", session_id)
            _save_conversation(
                None,
                session_id,
                user_id,
                org_id,
                "agent",
                "Agent failed before it could return a report. Check the run ledger "
                "for completed actions and backend logs for the failure.",
                mode=mode,
            )
            return
        if result.error:
            _save_conversation(
                None, session_id, user_id, org_id, "agent", result.error, result, mode=mode
            )
            return
        _save_conversation(
            None, session_id, user_id, org_id, "agent", result.answer or "", result, mode=mode
        )

    queued = await _queue_launch(org_id, session_id, user_id, "http", {
        "question": question, "initial_todos": todos, "mode": mode,
        "load_session_id": load_session_id, "price_limit_usd": price_limit_usd,
        "assessment_policy": assessment_policy, "pilot_config": pilot_config,
        "assessment_mode": assessment_mode, "source_dir": source_dir,
        "run_max_seconds": run_max_seconds})
    if queued is not None:
        return AgentResponse(
            answer="", session_id=session_id, current_phase="queued", iteration_count=0,
            task_complete=False, todo_list=todos or [],
            execution_trace_summary=(f"Run queued (position {queued['position']}): the "
                                     "organization is at its running-run limit. It starts when "
                                     "a slot frees."),
            running=False, queue=queued)
    asyncio.create_task(_run_rest_query())
    return AgentResponse(
        answer="",
        session_id=session_id,
        current_phase="running",
        iteration_count=0,
        task_complete=False,
        todo_list=todos or [],
        execution_trace_summary="Agent run started. This conversation will update when it finishes.",
        running=True,
    )


@router.post("/approve", response_model=AgentResponse)
async def approve_phase_transition(
    request: AgentApprovalRequest,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Respond to a phase transition approval request."""
    if not _agent_runtime_available():
        raise HTTPException(
            status_code=503,
            detail=(
                "AI agent not available — configure a cloud LLM API key or enable "
                "local Ollama (COMPOSE_PROFILES=ollama)."
            ),
        )
    
    if request.decision not in ["approve", "modify", "abort"]:
        raise HTTPException(status_code=400, detail="Decision must be 'approve', 'modify', or 'abort'")
    
    # Resuming reads the session's checkpoint (keyed by session id): refuse
    # another organization's session before touching it (sec2).
    org_id = _require_session_org(db, current_user, request.session_id)
    orchestrator = await get_agent_orchestrator()

    try:
        invoke_task = asyncio.create_task(
            orchestrator.resume_after_approval(
                session_id=request.session_id,
                user_id=str(current_user.id),
                organization_id=org_id,
                decision=request.decision,
                modification=request.modification,
            )
        )
        result = await asyncio.wait_for(
            invoke_task,
            timeout=_run_timeout_s(),
        )
    except asyncio.TimeoutError:
        raise HTTPException(
            status_code=504,
            detail=f"Agent timed out after {_run_timeout_s() // 60} minutes. Use WebSocket mode for long operations."
        )
    
    if result.error:
        _handle_agent_error(result.error)

    _save_conversation(db, request.session_id, current_user.id, org_id, "agent", result.answer or "", result)
    return _build_agent_response(result, request.session_id)


@router.post("/answer", response_model=AgentResponse)
async def answer_agent_question(
    request: AgentAnswerRequest,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Answer a question from the AI agent."""
    if not _agent_runtime_available():
        raise HTTPException(
            status_code=503,
            detail=(
                "AI agent not available — configure a cloud LLM API key or enable "
                "local Ollama (COMPOSE_PROFILES=ollama)."
            ),
        )
    
    org_id = _require_session_org(db, current_user, request.session_id)
    orchestrator = await get_agent_orchestrator()

    _save_conversation(db, request.session_id, current_user.id, org_id, "user", request.answer)

    try:
        invoke_task = asyncio.create_task(
            orchestrator.resume_after_answer(
                session_id=request.session_id,
                user_id=str(current_user.id),
                organization_id=org_id,
                answer=request.answer,
            )
        )
        result = await asyncio.wait_for(
            invoke_task,
            timeout=_run_timeout_s(),
        )
    except asyncio.TimeoutError:
        raise HTTPException(
            status_code=504,
            detail=f"Agent timed out after {_run_timeout_s() // 60} minutes. Use WebSocket mode for long operations."
        )

    if result.error:
        _handle_agent_error(result.error)

    _save_conversation(db, request.session_id, current_user.id, org_id, "agent", result.answer or "", result)
    return _build_agent_response(result, request.session_id)


_background_answers: set = set()


async def resume_answer_in_background(session_id: str, organization_id: Optional[int], answer: str,
                                      *, by: str = "") -> bool:
    """Answer a paused commander question without a client request (shared
    browser hand-back, G3). Runs as the session's owner, like ``/answer``; the
    message records who handed back. Returns False when a run is in flight or
    the session is unknown."""
    from app.services.agent.run_control import has_running_task

    if not session_id or has_running_task(session_id):
        return False

    def _owner():
        with SessionLocal() as db:
            conv = db.query(AgentConversation).filter(AgentConversation.session_id == session_id).first()
            if conv is None or (organization_id is not None and conv.organization_id != organization_id):
                return None
            _save_conversation(db, session_id, conv.user_id, conv.organization_id, "user",
                               f"[shared browser hand-back by {by or 'operator'}] {answer}")
            return conv.user_id, conv.organization_id

    owner = await asyncio.to_thread(_owner)
    if owner is None:
        return False
    user_id, org_id = owner

    async def _run() -> None:
        try:
            orchestrator = await get_agent_orchestrator()
            result = await asyncio.wait_for(orchestrator.resume_after_answer(
                session_id=session_id, user_id=str(user_id), organization_id=org_id, answer=answer),
                timeout=_run_timeout_s())
            await asyncio.to_thread(_save_conversation, None, session_id, user_id, org_id, "agent",
                                    result.answer or "", result)
        except Exception:
            logger.exception("hand-back answer resume failed for session %s", session_id)

    task = asyncio.create_task(_run())
    _background_answers.add(task)
    task.add_done_callback(_background_answers.discard)
    return True


def _require_session_org(db: Session, current_user: User, session_id: str) -> int:
    """Resolve the caller's org and refuse sessions persisted under another org.

    Run control (stop/steer/compact/load) keys in-memory state by session_id
    alone, so without this a caller could cancel or steer another tenant's
    live run. A session with no conversation row yet holds no tenant data, so
    it is allowed (the row is written before any run starts).
    """
    org_id = _resolve_agent_organization_id(current_user, db)
    if not org_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization to use the agent.")
    # The owner is the conversation row, else a live run, the run ledger or the
    # run snapshot (sec2): a run without a conversation row (scheduled, durable,
    # or a WebSocket run in its first seconds) is still another tenant's.
    from app.services.agent.tenant_guard import session_owned_elsewhere

    if session_owned_elsewhere(org_id, session_id, db=db):
        raise HTTPException(status_code=404, detail="Conversation not found")
    return org_id


@router.post("/sessions/{session_id}/stop")
async def stop_agent_run(
    session_id: str,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Cancel an in-flight agent run so it stops spending LLM tokens."""
    if not session_id or not session_id.strip():
        raise HTTPException(status_code=400, detail="session_id is required")
    _require_session_org(db, current_user, session_id)
    # Run task and recon workers now; background tool executions and in-flight
    # sandbox jobs (probe-runner kills them, a per-session container is
    # reaped) in the cleanup it schedules, awaited here for the report.
    cancelled = _stop_agent_session(session_id)
    effect: dict = {"task_cancelled": cancelled}
    cleanup = _stop_cleanups.get(session_id)
    if cleanup is not None:
        try:
            done = await asyncio.wait_for(asyncio.shield(cleanup), timeout=20)
            effect.update(done or {})
        except Exception:
            logger.debug("stop cleanup did not finish in time", exc_info=True)
        effect["task_cancelled"] = cancelled or bool(effect.get("task_cancelled"))
        cancelled = effect["task_cancelled"]
    logger.info(
        "Agent stop requested by user %s for session %s (task_cancelled=%s effect=%s)",
        current_user.id,
        session_id,
        cancelled,
        effect,
    )
    return {"ok": True, "cancelled": cancelled, "session_id": session_id, "stopped": effect}


@router.post("/sessions/{session_id}/steer")
async def steer_agent_run(
    session_id: str,
    request: AgentSteerRequest,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Inject an operator instruction into a live hunt without cancelling it."""
    if request.session_id != session_id:
        raise HTTPException(status_code=400, detail="session_id mismatch")
    org_id = _require_session_org(db, current_user, session_id)
    from app.services.agent.operator_constraints import record_hint
    from app.services.agent.run_control import has_running_task, queue_steer

    in_flight = queue_steer(session_id, request.message)
    # Also durable, with its origin: survives a restart and reaches specialists.
    hint = await asyncio.to_thread(record_hint, org_id, session_id, request.message,
                                   origin="human",
                                   created_by=current_user.email or current_user.username or "")
    return {
        "ok": True,
        "session_id": session_id,
        "queued": True,
        "hint_id": (hint or {}).get("id"),
        "run_in_progress": in_flight or has_running_task(session_id),
    }


@router.post("/sessions/{session_id}/compact")
async def compact_agent_run(
    session_id: str,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Queue a CAI-style context compact for the next think turn."""
    _require_session_org(db, current_user, session_id)
    from app.services.agent.run_control import request_compact

    request_compact(session_id)
    return {"ok": True, "session_id": session_id, "compact_queued": True}


@router.post("/sessions/{session_id}/load")
async def load_prior_hunt(
    session_id: str,
    request: AgentLoadRequest,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Queue a prior conversation brief into this session (CAI /load)."""
    if request.session_id != session_id:
        raise HTTPException(status_code=400, detail="session_id mismatch")
    org_id = _require_session_org(db, current_user, session_id)
    from app.services.agent.run_control import queue_load_brief
    from app.services.agent.session_ops import load_prior_conversation_brief

    brief = load_prior_conversation_brief(db, org_id, request.source_session_id)
    if not brief:
        raise HTTPException(status_code=404, detail="Prior session not found")
    queue_load_brief(session_id, brief)
    return {"ok": True, "session_id": session_id, "source_session_id": request.source_session_id}


# =============================================================================
# PROOF CLASSES + EXTERNAL CANDIDATE INTAKE (Aegis Vanguard -> Prowl verifier)
# =============================================================================

class ExternalCandidateRequest(BaseModel):
    """An operator-supplied lead. Every field is untrusted text, never evidence."""

    title: str = Field(min_length=4, max_length=200)
    target: str = Field(min_length=8, max_length=2048)
    vulnerability_class: str = Field(min_length=2, max_length=64)
    description: str = Field(default="", max_length=2000)
    claimed_request: str = Field(default="", max_length=2000)
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    parameter: Optional[str] = Field(default=None, max_length=128)
    evidence_note: Optional[str] = Field(default=None, max_length=1000)


def _owned_conversation(db: Session, session_id: str, current_user: User) -> tuple:
    org_id = _resolve_agent_organization_id(current_user, db)
    if not org_id:
        raise HTTPException(status_code=400, detail="User must belong to an organization to use the agent.")
    conv = db.query(AgentConversation).filter(AgentConversation.session_id == session_id).first()
    if conv is None or conv.user_id != current_user.id or conv.organization_id != org_id:
        # Same answer for "missing" and "someone else's" so ids cannot be probed.
        raise HTTPException(status_code=404, detail="Conversation not found")
    return conv, org_id


@router.get("/proof-classes")
async def get_proof_classes(current_user: User = Depends(get_current_user)):
    """PROOFS_BY_CLASS, coverage classes and severity caps (read-only)."""
    from app.services.agent.external_candidates import proof_class_catalog

    return proof_class_catalog()


@router.post("/sessions/{session_id}/candidates", status_code=201)
async def submit_session_candidate(
    session_id: str,
    request: ExternalCandidateRequest,
    response: Response,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Add an external candidate as *pending* to a session's engagement brain.

    Idle session: written to the durable snapshot (201); resume the session
    (POST /query, same session_id) so its own independent verifier re-derives
    the proof in-session. Running session: validated the same way, then queued
    in the session's candidate inbox (202, ``queued: true``); the orchestrator
    merges it into the live brain where it drains operator steers. Never
    confirms anything.
    """
    conv, org_id = _owned_conversation(db, session_id, current_user)
    if conv.mode != "agent":
        raise HTTPException(status_code=409, detail="Candidate intake requires an agent-mode session")
    from app.services.agent.external_candidates import IntakeError, submit_external_candidate

    try:
        # Synchronous: running-task check and snapshot write share one event-loop slice.
        result = submit_external_candidate(
            org_id, session_id,
            title=request.title, target=request.target,
            vulnerability_class=request.vulnerability_class,
            description=request.description, claimed_request=request.claimed_request,
            severity=request.severity, parameter=request.parameter or "",
            evidence_note=request.evidence_note or "",
        )
    except IntakeError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.detail) from None
    if result.get("queued"):
        response.status_code = 202
    logger.info("External candidate intake user=%s session=%s accepted=%s queued=%s",
                current_user.id, session_id, result.get("accepted"), bool(result.get("queued")))
    return {"session_id": session_id, **result}


class CaptureTokenRequest(BaseModel):
    identity: str = Field(..., max_length=40)
    role: str = Field("", max_length=40)
    tenant: str = Field("", max_length=80)


class CaptureBatch(BaseModel):
    entries: List[dict] = Field(default_factory=list, max_length=1000)


class HarUpload(CaptureTokenRequest):
    har: dict


def _capture_http_error(exc) -> HTTPException:
    return HTTPException(status_code=exc.status, detail=exc.detail)


@router.post("/sessions/{session_id}/capture-token", status_code=201)
async def issue_capture_token(
    session_id: str,
    payload: CaptureTokenRequest,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Short-lived token the Judah capture extension uses to stream one
    logged-in session into this assessment as a named test identity."""
    from app.services.agent.operator_capture import CaptureError, issue_token

    _conv, org_id = _owned_conversation(db, session_id, current_user)
    try:
        return issue_token(organization_id=org_id, session_id=session_id, user_id=current_user.id,
                           identity=payload.identity, role=payload.role, tenant=payload.tenant)
    except CaptureError as exc:
        raise _capture_http_error(exc)


@router.post("/capture", status_code=202)
async def ingest_extension_capture(
    batch: CaptureBatch,
    authorization: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Receive captured exchanges from the capture extension (capture-token auth)."""
    from app.services.agent.operator_capture import CaptureError, enqueue, normalize_batch, verify_token

    token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    try:
        claims = verify_token(token)
        conv = db.query(AgentConversation).filter(
            AgentConversation.session_id == claims["sid"]).first()
        if conv is None or conv.user_id != claims["uid"] or conv.organization_id != claims["org"]:
            raise CaptureError(401, "capture token no longer matches a conversation")
        result = enqueue(claims["org"], claims["sid"], identity=claims["identity"],
                         role=claims.get("role", ""), tenant=claims.get("tenant", ""),
                         entries=normalize_batch(batch.entries), source="extension")
    except CaptureError as exc:
        raise _capture_http_error(exc)
    return {"session_id": claims["sid"], "identity": claims["identity"], **result}


@router.post("/sessions/{session_id}/har", status_code=202)
async def upload_har_capture(
    session_id: str,
    payload: HarUpload,
    current_user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Upload a DevTools HAR of a logged-in session as a named test identity."""
    from app.services.agent.operator_capture import (
        CaptureError, enqueue, har_entries, normalize_batch, validate_identity,
    )

    _conv, org_id = _owned_conversation(db, session_id, current_user)
    try:
        identity = validate_identity(payload.identity)
        entries = normalize_batch(har_entries(payload.har))
        result = enqueue(org_id, session_id, identity=identity, role=payload.role,
                         tenant=payload.tenant, entries=entries, source="har")
    except CaptureError as exc:
        raise _capture_http_error(exc)
    return {"session_id": session_id, "identity": identity, **result}


@router.get("/sessions/{session_id}/captures")
async def capture_status(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Number of captured batches waiting for the assessment to pick up."""
    from app.services.agent.operator_capture import pending_count

    _conv, org_id = _owned_conversation(db, session_id, current_user)
    return {"session_id": session_id, "pending_batches": pending_count(org_id, session_id)}


@router.get("/sessions/{session_id}/candidates")
async def list_session_candidates(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Candidate status from the durable snapshot plus undrained inbox items (status "queued")."""
    _conv, org_id = _owned_conversation(db, session_id, current_user)
    from app.services.agent.external_candidates import list_candidates
    from app.services.agent.run_control import has_running_task

    return {**list_candidates(org_id, session_id), "run_in_progress": has_running_task(session_id)}


@router.get("/playbooks")
async def get_agent_playbooks():
    """List preset playbook objectives for the agent."""
    return list_playbooks()


@router.get("/status")
async def get_agent_status():
    """Check if the AI agent is available."""
    from app.services.agent.model_router import global_runtime_model_spec, ollama_fallback_available

    configured = {
        "openai": bool(settings.OPENAI_API_KEY),
        "anthropic": bool(settings.ANTHROPIC_API_KEY),
        "deepseek": bool(settings.DEEPSEEK_API_KEY),
        "kimi": bool(settings.MOONSHOT_API_KEY),
        "groq": bool(settings.GROQ_API_KEY),
        "ollama": ollama_fallback_available(),
    }
    selection = global_runtime_model_spec()
    available = selection is not None
    active_provider, active_model = selection or (None, None)
    
    hint = None
    if not available:
        hint = (
            "Set a supported cloud LLM API key in .env, "
            "or enable local Ollama with COMPOSE_PROFILES=ollama, then restart the backend."
        )
    elif active_provider == "ollama":
        hint = (
            "Running on local Ollama. Add cloud API keys anytime for higher-quality models; "
            "if those keys run out of credits, the agent will keep working on Ollama."
        )

    return {
        "available": available,
        "provider": active_provider,
        "model": active_model,
        "providers_configured": configured,
        "resilient_fallback": True,
        "hint": hint,
        "max_iterations": settings.AGENT_MAX_ITERATIONS if available else None,
        "request_timeout_seconds": _run_timeout_s(),
        "features": {
            "attack_surface_analysis": True,
            "vulnerability_queries": True,
            "remediation_guidance": True,
            "natural_language_queries": True,
            "websocket_streaming": True,
            "cross_session_learning": True,
            "conversation_history": True,
            "mid_run_steer": True,
            "session_compact": True,
            "spend_cap": True,
            "mcp_client": True,
            "custom_probe": True,
        } if available else {},
        "price_limit_usd": settings.AGENT_PRICE_LIMIT_USD if available else None,
    }


@router.get("/pilot/status")
async def get_pilot_status(current_user: User = Depends(get_current_user)):
    """Report bounded-pilot launch readiness without exposing the egress IP."""
    import ipaddress

    del current_user
    from app.services.agent.pilot_policy import configured_egress_ip
    raw_ip = configured_egress_ip()
    try:
        egress_ready = bool(ipaddress.ip_address(raw_ip).is_global)
    except ValueError:
        egress_ready = False
    redis_ready = False
    try:
        import redis

        client = redis.Redis.from_url(
            os.environ.get("REDIS_URL", "redis://redis:6379/0"),
            socket_connect_timeout=1, socket_timeout=2,
        )
        redis_ready = bool(await asyncio.to_thread(client.ping))
    except Exception:
        pass
    return {
        "ready": egress_ready and redis_ready,
        "egress_ready": egress_ready,
        "redis_ready": redis_ready,
        "max_requests": 500,
        "requests_per_second": 1,
        "duration_seconds": 7200,
    }


# =============================================================================
# CONVERSATION HISTORY ENDPOINTS
# =============================================================================

@router.get("/conversations", response_model=List[ConversationSummary])
async def list_conversations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    limit: int = Query(default=50, le=200),
    category_id: Optional[int] = Query(default=None, description="0 = uncategorized"),
    pinned: Optional[bool] = Query(default=None),
):
    """List the current user's agent conversations (pinned first)."""
    org_id = _resolve_agent_organization_id(current_user, db)
    if not org_id:
        return []

    query = db.query(AgentConversation).filter(
        AgentConversation.user_id == current_user.id,
        AgentConversation.organization_id == org_id,
    )
    if category_id is not None:
        query = query.filter(AgentConversation.category_id == (None if category_id == 0 else category_id))
    if pinned is not None:
        query = query.filter(AgentConversation.pinned.is_(pinned))
    convs = (
        query.order_by(AgentConversation.pinned.desc(), AgentConversation.updated_at.desc())
        .limit(limit)
        .all()
    )
    from app.services.agent.run_control import has_running_task

    return [
        ConversationSummary(
            session_id=c.session_id,
            title=c.title,
            mode=c.mode or "assist",
            current_phase=c.current_phase or "informational",
            is_active=c.is_active if c.is_active is not None else True,
            message_count=len(c.messages) if c.messages else 0,
            created_at=c.created_at.isoformat() if c.created_at else "",
            updated_at=c.updated_at.isoformat() if c.updated_at else "",
            pinned=bool(c.pinned),
            category_id=c.category_id,
            archived=c.archived_at is not None,
            running=has_running_task(c.session_id),
        )
        for c in convs
    ]


@router.get("/conversations/{session_id}")
async def get_conversation(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Load a single conversation with full message history."""
    conv = (
        db.query(AgentConversation)
        .filter(
            AgentConversation.session_id == session_id,
            AgentConversation.user_id == current_user.id,
        )
        .first()
    )
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")

    return {
        "session_id": conv.session_id,
        "title": conv.title,
        "mode": conv.mode,
        "current_phase": conv.current_phase,
        "is_active": conv.is_active,
        "messages": conv.messages or [],
        "todo_list": conv.todo_list or [],
        "execution_summary": conv.execution_summary,
        "engagement_replay": conv.engagement_replay or [],
        "token_usage": conv.token_usage,
        "cost_usd": conv.cost_usd,
        "created_at": conv.created_at.isoformat() if conv.created_at else "",
        "updated_at": conv.updated_at.isoformat() if conv.updated_at else "",
    }


@router.get("/conversations/{session_id}/asset")
async def get_conversation_asset(
    session_id: str,
    host: Optional[str] = Query(None, max_length=300),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """The asset a run is assessing, for the agent page's application graph.

    Uses the target in the run's saved capability map, else ``host`` (the
    target the operator typed). Only assets in the caller's organization.
    """
    conv = db.query(AgentConversation).filter(
        AgentConversation.session_id == session_id,
        AgentConversation.user_id == current_user.id,
    ).first()
    org_id = conv.organization_id if conv else _resolve_agent_organization_id(current_user, db)
    if not org_id:
        raise HTTPException(status_code=404, detail="Asset not found")
    from app.services.agent.run_snapshot import load_run_snapshot
    from app.services.sitemap_service import find_asset_for_host

    candidates = []
    if conv:
        cmap = load_run_snapshot(org_id, session_id).get("capability_map") or {}
        if isinstance(cmap, dict):
            candidates += [cmap.get("target"), cmap.get("scope")]
    candidates.append(host)
    for value in candidates:
        raw = str(value or "").strip()
        if not raw:
            continue
        name = (urlsplit(raw if "://" in raw else f"//{raw}").hostname or "").lower().rstrip(".")
        if not name:
            continue
        asset = find_asset_for_host(db, int(org_id), name)
        if asset is not None:
            return {"asset_id": asset.id, "host": name, "value": asset.value}
    raise HTTPException(status_code=404, detail="Asset not found")


@router.get("/conversations/{session_id}/ledger")
async def get_conversation_ledger(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return persisted run receipts while a hunt is active or after it ends."""
    conv = db.query(AgentConversation).filter(
        AgentConversation.session_id == session_id,
        AgentConversation.user_id == current_user.id,
    ).first()
    from app.services.agent.action_ledger import latest_run

    org_id = conv.organization_id if conv else _resolve_agent_organization_id(current_user, db)
    if not org_id:
        raise HTTPException(status_code=404, detail="Run not found")
    run = latest_run(
        db, session_id=session_id,
        organization_id=org_id, user_id=current_user.id,
    )
    if not conv and not run:
        raise HTTPException(status_code=404, detail="Run not found")
    result = run or {"run_id": None, "status": "not_started", "actions": [],
                     "coverage": {"actions": 0, "by_status": {}, "published_findings": 0}}
    from app.services.agent.run_snapshot import load_run_snapshot
    from app.services.agent.scenario_surface import project_scenario_surface

    snapshot = load_run_snapshot(org_id, session_id)
    result["scenario_surface"] = project_scenario_surface(
        snapshot.get("capability_map"), snapshot.get("engagement_brain"),
    )
    from app.services.agent.coverage_cells import parameter_test_funnel

    result["input_testing"] = parameter_test_funnel(snapshot.get("engagement_brain"))
    return result


class WorkflowPlanSaveRequest(BaseModel):
    goal: str = Field("", max_length=2000)
    organization_id: int
    plan: dict
    warnings: List[str] = Field(default_factory=list)
    saved_workflow_id: Optional[int] = None


@router.put("/conversations/{session_id}/workflow-plans/{plan_id}")
async def save_workflow_plan_message(
    session_id: str,
    plan_id: str,
    body: WorkflowPlanSaveRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Store (or update) a workflow plan card in the chat so it survives a reload."""
    from app.services.workflow.plan import PlanError, normalize_plan, upsert_plan_message

    if len(session_id) > 64 or len(plan_id) > 64:
        raise HTTPException(status_code=400, detail="Invalid id")
    if not current_user.is_superuser and current_user.organization_id != body.organization_id:
        raise HTTPException(status_code=403, detail="Access denied")
    try:
        plan = normalize_plan(body.plan)
    except PlanError as e:
        raise HTTPException(status_code=422, detail=str(e))

    conv = db.query(AgentConversation).filter(AgentConversation.session_id == session_id).first()
    if conv and conv.user_id != current_user.id:
        raise HTTPException(status_code=404, detail="Conversation not found")
    if not conv:
        conv = AgentConversation(
            session_id=session_id,
            user_id=current_user.id,
            organization_id=body.organization_id,
            title=f"Plan a workflow: {body.goal}"[:80],
            messages=[],
        )
        db.add(conv)
    # Assign a new list: in-place edits to a JSON column are not persisted.
    conv.messages = upsert_plan_message(
        conv.messages or [],
        plan_id=plan_id,
        goal=body.goal,
        plan=plan,
        warnings=body.warnings,
        organization_id=body.organization_id,
        saved_workflow_id=body.saved_workflow_id,
    )
    conv.updated_at = datetime.utcnow()
    db.commit()
    return {"ok": True}


@router.delete("/conversations/{session_id}")
async def delete_conversation(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Delete a conversation."""
    conv = (
        db.query(AgentConversation)
        .filter(
            AgentConversation.session_id == session_id,
            AgentConversation.user_id == current_user.id,
        )
        .first()
    )
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")

    from app.services.agent.run_control import has_running_task
    if has_running_task(session_id):
        raise HTTPException(status_code=409, detail="Stop the active assessment before deleting its work record")

    from app.models.agent_run_ledger import AgentActionReceipt, AgentHypothesisCoverage, AgentRunLedger

    active_record = db.query(AgentRunLedger).filter(
        AgentRunLedger.session_id == session_id,
        AgentRunLedger.organization_id == conv.organization_id,
        AgentRunLedger.user_id == current_user.id,
        AgentRunLedger.status == "running",
        AgentRunLedger.ended_at.is_(None),
    ).first()
    if active_record and (active_record.deadline_at is None or
                          active_record.deadline_at > datetime.utcnow()):
        raise HTTPException(status_code=409, detail="Stop the active assessment before deleting its work record")

    run_ids = [row.id for row in db.query(AgentRunLedger.id).filter(
        AgentRunLedger.session_id == session_id,
        AgentRunLedger.organization_id == conv.organization_id,
        AgentRunLedger.user_id == current_user.id,
    ).all()]
    if run_ids:
        db.query(AgentActionReceipt).filter(AgentActionReceipt.run_id.in_(run_ids)).delete(synchronize_session=False)
        db.query(AgentHypothesisCoverage).filter(AgentHypothesisCoverage.run_id.in_(run_ids)).delete(synchronize_session=False)
        db.query(AgentRunLedger).filter(AgentRunLedger.id.in_(run_ids)).delete(synchronize_session=False)
    db.delete(conv)
    db.commit()
    # sec3: one purge for everything the session id left behind: in-memory
    # run control, egress ledger, cached controls, specialists, budgets, the
    # tool runtime, shared browser, evidence, workspace, per-session rows and
    # the LangGraph checkpoint (sec2), so a later session with the same id
    # starts clean. See app.services.agent.session_purge.
    from app.services.agent.session_purge import apurge_session

    results = await apurge_session(conv.organization_id, session_id)
    failed = {k: v for k, v in results.items() if v != "ok"}
    if failed:
        logger.warning("session %s purge incomplete: %s", session_id, failed)
    return {"ok": True}


# =============================================================================
# ATTACK SCENARIO / EVOGRAPH CHAIN
# =============================================================================

@router.get("/sessions/{session_id}/chain")
async def get_session_chain(
    session_id: str,
    include_attack_paths: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Fetch the EvoGraph attack chain for a session as graph nodes/edges.
    
    If include_attack_paths=true, also fetches Neo4j attack paths for the
    organization and merges them into the response.
    """
    org_id = _resolve_agent_organization_id(current_user, db)
    if not org_id:
        raise HTTPException(status_code=404, detail="No attack chain for this session")
    chain = evograph.get_session_chain(session_id, org_id)
    if not chain.get("meta"):
        # Same answer for "missing" and "another tenant's" so ids cannot be probed.
        raise HTTPException(status_code=404, detail="No attack chain for this session")
    from app.services.agent.attack_graph import attach_verified_graph

    chain = attach_verified_graph(chain, org_id, session_id, db)

    if include_attack_paths:
        try:
            from app.services.graph_service import get_graph_service
            graph_svc = get_graph_service()
            if graph_svc.connect():
                paths = graph_svc.get_attack_paths(org_id, max_depth=4)
                chain["attack_paths"] = paths[:10]
        except Exception:
            chain["attack_paths"] = []

    return chain


@router.get("/sessions/{session_id}/attack-graph")
async def get_session_attack_graph(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Entity-centric attack path for a session: Internet → host → endpoint →
    action → capability, with per-node validation status and step evidence.
    Scoped to the caller's organization, like /chain."""
    org_id = _resolve_agent_organization_id(current_user, db)
    if not org_id:
        raise HTTPException(status_code=404, detail="No attack chain for this session")
    chain = evograph.get_session_chain(session_id, org_id)
    if not chain.get("meta"):
        raise HTTPException(status_code=404, detail="No attack chain for this session")
    from app.services.agent.attack_graph import attach_verified_graph

    chain = attach_verified_graph(chain, org_id, session_id, db)
    return chain.get("attack_graph") or {"nodes": [], "edges": [], "meta": {}}


# =============================================================================
# WEBSOCKET ENDPOINT
# =============================================================================

class WebSocketManager:
    """Manage WebSocket connections for real-time agent streaming."""
    
    def __init__(self):
        self.active_connections: dict[str, WebSocket] = {}
    
    async def connect(self, websocket: WebSocket, session_id: str, *, accepted: bool = False):
        if not accepted:
            await websocket.accept()
        self.active_connections[session_id] = websocket
    
    def disconnect(self, session_id: str):
        self.active_connections.pop(session_id, None)
    
    async def send_message(self, session_id: str, message: dict):
        ws = self.active_connections.get(session_id)
        if ws:
            try:
                await ws.send_json(message)
            except Exception:
                self.disconnect(session_id)


ws_manager = WebSocketManager()


def _stop_agent_session(session_id: str) -> bool:
    """Cancel an in-flight agent run and its recon streams."""
    from app.services.agent.run_control import request_stop
    from app.services.agent import recon_workers

    cancelled = request_stop(session_id)
    try:
        recon_workers.clear_session(session_id)
    except Exception:
        logger.debug("recon worker clear on stop failed", exc_info=True)
    # Background tool executions and sandbox jobs need awaiting; do it on the
    # running loop so sync callers (chat bridge) stop them too.
    try:
        from app.services.agent.kill_switch import stop_session

        task = asyncio.get_running_loop().create_task(stop_session(session_id))
    except RuntimeError:
        return cancelled
    _stop_cleanups[session_id] = task

    def _forget(done: asyncio.Task, sid: str = session_id) -> None:
        if _stop_cleanups.get(sid) is done:
            _stop_cleanups.pop(sid, None)

    task.add_done_callback(_forget)
    return cancelled


# Kill-switch cleanup scheduled by _stop_agent_session, per session.
_stop_cleanups: dict = {}


def _ws_response_payload(result) -> dict:
    return {
        "type": "response",
        "answer": result.answer,
        "current_phase": result.current_phase,
        "iteration_count": result.iteration_count,
        "task_complete": result.task_complete,
        "todo_list": result.todo_list,
        "execution_trace_summary": result.execution_trace_summary,
        "awaiting_approval": result.awaiting_approval,
        "approval_request": result.approval_request,
        "awaiting_question": result.awaiting_question,
        "question_request": result.question_request,
        "warning": getattr(result, "warning", None),
        "engagement_replay": getattr(result, "engagement_replay", None) or [],
        "token_usage": getattr(result, "token_usage", None),
        "cost_usd": getattr(result, "cost_usd", None),
        "price_limit_usd": getattr(result, "price_limit_usd", None),
    }


def _authenticate_ws_token(token: str):
    """Validate a JWT token from the WebSocket init message. Returns (user, org_id) or raises."""
    from app.api.deps import optional_user_for_token

    db = SessionLocal()
    try:
        # access token, active user, no pending password change, not revoked
        user = optional_user_for_token(db, token)
        if not user:
            return None, None
        org_id = _resolve_agent_organization_id(user, db)
        return user, org_id
    finally:
        db.close()


NEW_SESSION_PLACEHOLDER = "new"


@router.post("/sessions", status_code=201)
async def issue_session_id(current_user: User = Depends(require_analyst)):
    """A fresh, server-issued session id for a new run (sec3).

    Session ids chosen by the client still work. A server-issued id is a
    random UUID nobody else knows before it is used, so no other organization
    can claim it first; the id belongs to the caller's organization from its
    first use (conversation row, live run, ledger or snapshot).
    """
    if not getattr(current_user, "organization_id", None) and not getattr(current_user, "is_superuser", False):
        raise HTTPException(status_code=403, detail="User must belong to an organization")
    return {"session_id": str(uuid.uuid4())}


@router.websocket("/ws/{session_id}")
async def agent_websocket(websocket: WebSocket, session_id: str):
    """
    WebSocket endpoint for real-time agent interaction.
    
    Message format (client -> server):
    - {"type": "init", "token": "jwt_token"}
    - {"type": "query", "question": "...", "playbook_id": "...", "target": "...", "mode": "...",
       "load_session_id": "...", "price_limit_usd": 5.0}
    - {"type": "steer", "message": "..."}  # mid-run; does not cancel the hunt
    - {"type": "compact"}
    - {"type": "load", "source_session_id": "..."}
    - {"type": "approval", "decision": "approve|modify|abort", "modification": "..."}
    - {"type": "answer", "answer": "..."}
    - {"type": "stop"}
    - {"type": "ping"}
    
    Message format (server -> client):
    - {"type": "connected", "session_id": "..."}
    - {"type": "authenticated", "user_id": N}
    - {"type": "thinking", "iteration": N, "phase": "...", "thought": "..."}
    - {"type": "tool_start", "tool_name": "...", "tool_args": {...}}
    - {"type": "capability_map_update", "quality_score": ..., "ranked_hunt_queue": [...]}
    - {"type": "auth_session_update", "authenticated": bool, "cookie_count": N}
    - {"type": "pending_confirmation", "token": "...", "tool_name": "..."}
    - {"type": "tool_complete", "tool_name": "...", "success": true, "output_summary": "..."}
    - {"type": "cost", "cost_usd": N, "limit_usd": N, "capped": bool}
    - {"type": "steered", "message": "..."}
    - {"type": "compacted", "brief": "..."}
    - {"type": "steer_queued" | "compact_queued" | "load_queued"}
    - {"type": "response", ...full AgentResponse fields...}
    - {"type": "cancelled", "message": "..."}
    - {"type": "error", "message": "..."}
    - {"type": "pong"}
    """
    await websocket.accept()

    # sec3: "/agent/ws/new" asks the server for a fresh session id (sent in
    # the "connected" message); the client uses it from then on.
    if session_id == NEW_SESSION_PLACEHOLDER:
        session_id = str(uuid.uuid4())
    try:
        await websocket.send_json({"type": "connected", "session_id": session_id})

        user = None
        user_id = None
        org_id = None
        authenticated = False
        run_holder: dict = {"task": None, "cancelled_sent": False}

        async def status_callback(msg: dict):
            """Forward orchestrator status updates to WebSocket."""
            await ws_manager.send_message(session_id, msg)

        async def emit_cancelled():
            if run_holder["cancelled_sent"]:
                return
            run_holder["cancelled_sent"] = True
            await ws_manager.send_message(session_id, {
                "type": "cancelled",
                "message": "Stopped by operator. No further LLM or tool calls will run.",
            })

        async def finish_result(result, *, save_user_question=None, mode=None):
            from app.services.agent.run_control import is_stop_requested
            if run_holder["cancelled_sent"] or is_stop_requested(session_id):
                if not run_holder["cancelled_sent"]:
                    await emit_cancelled()
                return
            db = SessionLocal()
            try:
                if save_user_question:
                    _save_conversation(
                        db, session_id, user_id, org_id, "user", save_user_question, mode=mode,
                    )
                if not result.error:
                    _save_conversation(db, session_id, user_id, org_id, "agent", result.answer or "", result)
            finally:
                db.close()
            if result.error:
                await ws_manager.send_message(session_id, {"type": "error", "message": result.error})
            else:
                await ws_manager.send_message(session_id, _ws_response_payload(result))

        def spawn_run(coro):
            from app.services.agent.run_control import register_run

            async def _guarded():
                try:
                    await coro
                except asyncio.CancelledError:
                    await emit_cancelled()

            task = asyncio.create_task(_guarded())
            run_holder["task"] = task
            run_holder["cancelled_sent"] = False
            register_run(session_id, task, org_id)
            return task

        def run_in_progress() -> bool:
            from app.services.agent.run_control import has_running_task

            task = run_holder.get("task")
            return bool(task is not None and not task.done()) or has_running_task(session_id)

        # Require authentication within 30 seconds
        try:
            data = await asyncio.wait_for(websocket.receive_json(), timeout=30.0)
        except asyncio.TimeoutError:
            await websocket.send_json({"type": "error", "message": "Authentication timeout. Send {type: 'init', token: '...'} within 30 seconds."})
            await websocket.close(code=4001)
            return

        if data.get("type") != "init":
            await websocket.send_json({"type": "error", "message": "First message must be {type: 'init', token: '...'}"})
            await websocket.close(code=4002)
            return

        token = data.get("token", "")
        user, org_id = _authenticate_ws_token(token)
        if not user or not org_id:
            await websocket.send_json({"type": "error", "message": "Authentication failed"})
            await websocket.close(code=4003)
            return
        from app.services.agent.tenant_guard import can_drive_agent, session_owned_elsewhere

        # Viewers keep read access through the REST routes; this socket starts,
        # resumes, steers and stops runs, which needs analyst or higher (sec2).
        if not can_drive_agent(user):
            await websocket.send_json({
                "type": "error",
                "message": "Starting or controlling agent runs needs the analyst role.",
                "code": "role_required",
            })
            await websocket.close(code=4003)
            return
        db = SessionLocal()
        try:
            existing = db.query(AgentConversation).filter_by(session_id=session_id).first()
            session_owned = (existing is None or (
                existing.user_id == user.id and existing.organization_id == org_id
            )) and not session_owned_elsewhere(org_id, session_id, db=db)
        finally:
            db.close()
        if not session_owned:
            await websocket.send_json({"type": "error", "message": "Agent session belongs to another user or organization"})
            await websocket.close(code=4003)
            return
        if session_id in ws_manager.active_connections:
            await websocket.send_json({"type": "error", "message": "Agent session already connected"})
            await websocket.close(code=4009)
            return
        await ws_manager.connect(websocket, session_id, accepted=True)
        user_id = user.id
        authenticated = True
        await websocket.send_json({"type": "authenticated", "user_id": user_id})
        await websocket.send_json({"type": "run_status", "run_in_progress": run_in_progress()})

        while True:
            data = await websocket.receive_json()
            msg_type = data.get("type")
            
            if msg_type == "init":
                token = data.get("token", "")
                next_user, next_org_id = _authenticate_ws_token(token)
                if not next_user or next_user.id != user_id or next_org_id != org_id:
                    await websocket.send_json({"type": "error", "message": "Authentication failed"})
                    continue
                await websocket.send_json({"type": "authenticated", "user_id": user_id})
            
            elif msg_type == "query":
                if not user_id:
                    await websocket.send_json({"type": "error", "message": "Not authenticated. Send {type: 'init', token: '...'} first."})
                    continue
                if run_in_progress():
                    await websocket.send_json({
                        "type": "error",
                        "message": "A run is already in progress. Stop it first.",
                    })
                    continue
                
                question = data.get("question", "")
                if not question or not question.strip():
                    await websocket.send_json({"type": "error", "message": "question must not be empty"})
                    continue
                if len(question) > 10_000:
                    await websocket.send_json({"type": "error", "message": "question must be at most 10,000 characters"})
                    continue
                playbook_id = data.get("playbook_id")
                target = data.get("target")
                mode = data.get("mode") or None
                if mode not in (None, "assist", "agent", "pilot"):
                    await websocket.send_json({"type": "error", "message": "Invalid agent mode"})
                    continue
                db_check = SessionLocal()
                try:
                    (data, target, mode, playbook_id, launch_request,
                     ws_template) = _ws_launch_request(db_check, org_id, session_id, data, question)
                    _check_pilot_session(db_check, session_id, user_id, mode)
                except HTTPException as exc:
                    detail = exc.detail
                    if isinstance(detail, dict):
                        await websocket.send_json({"type": "error", "message": detail.get("message"),
                                                   "code": detail.get("code"), "detail": detail})
                    else:
                        await websocket.send_json({"type": "error", "message": detail})
                    continue
                except ValueError as exc:
                    await websocket.send_json({"type": "error", "message": str(exc)[:500]})
                    continue
                finally:
                    db_check.close()
                try:
                    pilot_config = _pilot_launch_config(
                        data.get("pilot"), org_id, session_id,
                    ) if mode == "pilot" else None
                except HTTPException as exc:
                    await websocket.send_json({"type": "error", "message": exc.detail})
                    continue
                load_session_id = data.get("load_session_id") or None
                assessment_policy = None
                if data.get("assessment_policy") is not None:
                    if mode == "pilot":
                        await websocket.send_json({
                            "type": "error", "message": "Bounded pilot does not accept an assessment policy",
                        })
                        continue
                    try:
                        assessment_policy = AgentAssessmentPolicy.model_validate(
                            data["assessment_policy"]
                        ).model_dump()
                        await asyncio.to_thread(_audit_upload_exec_grant, user, org_id,
                                                session_id, assessment_policy, channel="ws")
                    except Exception:
                        await websocket.send_json({
                            "type": "error", "message": "Invalid bounded assessment policy",
                        })
                        continue
                if pilot_config is not None:
                    try:
                        question = _pilot_question(question, pilot_config, playbook_id, load_session_id)
                    except HTTPException as exc:
                        await websocket.send_json({"type": "error", "message": exc.detail})
                        continue
                price_limit_usd = None
                if data.get("price_limit_usd") is not None:
                    try:
                        price_limit_usd = float(data.get("price_limit_usd"))
                    except (TypeError, ValueError):
                        await websocket.send_json({
                            "type": "error",
                            "message": "price_limit_usd must be a number",
                        })
                        continue

                assessment_mode = data.get("assessment_mode") or None
                if assessment_mode not in (None, "standard", "deep"):
                    await websocket.send_json({
                        "type": "error",
                        "message": "assessment_mode must be 'standard' or 'deep'",
                    })
                    continue

                initial_todos = None
                if playbook_id:
                    objective, initial_todos = build_initial_objective(playbook_id, target)
                    if objective:
                        question = _preset_question_with_note(objective, question)

                if mode == "agent":
                    try:
                        question = _agent_question_with_target(question, target)
                    except ValueError as exc:
                        await websocket.send_json({"type": "error", "message": str(exc)})
                        continue
                if data.get("attachments") or data.get("mentions"):
                    if mode == "pilot":
                        await websocket.send_json({
                            "type": "error",
                            "message": "Bounded pilot does not accept attachments or mentions",
                        })
                        continue
                    from app.api.routes.agent_workspace import chat_context_block

                    def _context_block(atts=data.get("attachments"), refs=data.get("mentions")):
                        ctx_db = SessionLocal()
                        try:
                            return chat_context_block(ctx_db, org_id, session_id, atts, refs)
                        finally:
                            ctx_db.close()

                    try:
                        block = await asyncio.to_thread(_context_block)
                    except HTTPException as exc:
                        await websocket.send_json({"type": "error", "message": exc.detail})
                        continue
                    if block:
                        question = f"{question}\n\n{block}"

                try:
                    llm_chain = await asyncio.to_thread(
                        functools.partial(
                            _validated_llm_chain, None, org_id,
                            data.get("llm_profile_ids"), data.get("llm_rotate"),
                            data.get("llm_rotation"),
                            autonomous=mode in ("agent", "pilot"),
                        )
                    )
                except ValueError as exc:
                    await websocket.send_json({"type": "error", "message": str(exc)})
                    continue

                # Persist the session before invoking so the authenticated
                # ledger endpoint can show live receipts during a WebSocket run.
                saved = _save_conversation(None, session_id, user_id, org_id,
                                           "user", question, mode=mode)
                if pilot_config is not None and not saved:
                    await websocket.send_json({"type": "error", "message": "Pilot session could not be persisted"})
                    continue
                if llm_chain is not None:
                    await asyncio.to_thread(_store_llm_chain, session_id, llm_chain)
                await asyncio.to_thread(_after_launch, org_id, session_id, launch_request,
                                        question, ws_template, user_id)

                async def _run_query(
                    q=question,
                    todos=initial_todos,
                    run_mode=mode,
                    load_id=load_session_id,
                    limit=price_limit_usd,
                    policy=assessment_policy,
                    pilot=pilot_config,
                    depth=assessment_mode,
                ):
                    try:
                        orchestrator = await get_agent_orchestrator(initialize=False)
                        result = await _pause_aware_wait(
                            orchestrator.invoke(
                                question=q,
                                user_id=str(user_id),
                                organization_id=org_id,
                                session_id=session_id,
                                initial_todos=todos,
                                mode=run_mode,
                                status_callback=status_callback,
                                max_iterations=settings.AGENT_WS_MAX_ITERATIONS,
                                load_session_id=load_id,
                                price_limit_usd=limit,
                                assessment_policy=policy,
                                pilot_config=pilot,
                                assessment_mode=depth,
                            ),
                            timeout=_run_timeout_s(), session_id=session_id,
                        )
                        await finish_result(result, mode=run_mode)
                    except asyncio.CancelledError:
                        await emit_cancelled()
                    except asyncio.TimeoutError:
                        logger.warning(f"WS agent query timed out after {_run_timeout_s()}s for session {session_id}")
                        await finish_result(_timeout_result(session_id, org_id, user_id),
                                            mode=run_mode)
                    except Exception as e:
                        logger.error(f"WS agent query error for session {session_id}: {e}")
                        await ws_manager.send_message(session_id, {"type": "error", "message": f"Agent error: {e}"})

                try:
                    ws_queued = await _queue_launch(org_id, session_id, user_id, "ws", {
                        "question": question, "initial_todos": initial_todos, "mode": mode,
                        "load_session_id": load_session_id, "price_limit_usd": price_limit_usd,
                        "assessment_policy": assessment_policy, "pilot_config": pilot_config,
                        "assessment_mode": assessment_mode})
                except HTTPException as exc:
                    await websocket.send_json({"type": "error", "message": exc.detail})
                    continue
                if ws_queued is not None:
                    await websocket.send_json({
                        "type": "queued", "position": ws_queued["position"],
                        "queue_id": ws_queued["id"],
                        "message": (f"Run queued (position {ws_queued['position']}): the "
                                    "organization is at its running-run limit."),
                    })
                    continue
                spawn_run(_run_query())
            
            elif msg_type == "approval":
                if not user_id:
                    await websocket.send_json({"type": "error", "message": "Not authenticated"})
                    continue
                if run_in_progress():
                    await websocket.send_json({
                        "type": "error",
                        "message": "A run is already in progress. Stop it first.",
                    })
                    continue

                async def _run_approval(decision=data.get("decision", "abort"), modification=data.get("modification")):
                    try:
                        orchestrator = await get_agent_orchestrator()
                        result = await _pause_aware_wait(
                            orchestrator.resume_after_approval(
                                session_id=session_id,
                                user_id=str(user_id),
                                organization_id=org_id,
                                decision=decision,
                                modification=modification,
                                status_callback=status_callback,
                            ),
                            timeout=_run_timeout_s(), session_id=session_id,
                        )
                        await finish_result(result)
                    except asyncio.CancelledError:
                        await emit_cancelled()
                    except asyncio.TimeoutError:
                        logger.warning(f"WS agent approval timed out for session {session_id}")
                        await websocket.send_json({"type": "error", "message": "Agent approval processing timed out."})
                    except Exception as e:
                        logger.error(f"WS agent approval error for session {session_id}: {e}")
                        await websocket.send_json({"type": "error", "message": f"Agent error: {e}"})

                spawn_run(_run_approval())
            
            elif msg_type == "answer":
                if not user_id:
                    await websocket.send_json({"type": "error", "message": "Not authenticated"})
                    continue
                if run_in_progress():
                    await websocket.send_json({
                        "type": "error",
                        "message": "A run is already in progress. Stop it first.",
                    })
                    continue
                
                answer_text = data.get("answer", "")

                db = SessionLocal()
                try:
                    _save_conversation(db, session_id, user_id, org_id, "user", answer_text)
                finally:
                    db.close()

                async def _run_answer(answer=answer_text):
                    try:
                        orchestrator = await get_agent_orchestrator()
                        result = await _pause_aware_wait(
                            orchestrator.resume_after_answer(
                                session_id=session_id,
                                user_id=str(user_id),
                                organization_id=org_id,
                                answer=answer,
                                status_callback=status_callback,
                            ),
                            timeout=_run_timeout_s(), session_id=session_id,
                        )
                        await finish_result(result)
                    except asyncio.CancelledError:
                        await emit_cancelled()
                    except asyncio.TimeoutError:
                        logger.warning(f"WS agent answer timed out for session {session_id}")
                        await websocket.send_json({"type": "error", "message": "Agent answer processing timed out."})
                    except Exception as e:
                        logger.error(f"WS agent answer error for session {session_id}: {e}")
                        await websocket.send_json({"type": "error", "message": f"Agent error: {e}"})

                spawn_run(_run_answer())

            elif msg_type == "steer":
                if not user_id:
                    await websocket.send_json({"type": "error", "message": "Not authenticated"})
                    continue
                message = (data.get("message") or "").strip()
                if not message:
                    await websocket.send_json({"type": "error", "message": "message must not be empty"})
                    continue
                if len(message) > 4000:
                    await websocket.send_json({
                        "type": "error",
                        "message": "message must be at most 4,000 characters",
                    })
                    continue
                from app.services.agent.operator_constraints import record_hint
                from app.services.agent.run_control import has_running_task, queue_steer

                in_flight = queue_steer(session_id, message)
                await asyncio.to_thread(record_hint, org_id, session_id, message,
                                        origin="human", created_by=f"user:{user_id}")
                await websocket.send_json({
                    "type": "steer_queued",
                    "queued": True,
                    "run_in_progress": in_flight or has_running_task(session_id),
                })

            elif msg_type == "compact":
                if not user_id:
                    await websocket.send_json({"type": "error", "message": "Not authenticated"})
                    continue
                from app.services.agent.run_control import request_compact

                request_compact(session_id)
                await websocket.send_json({"type": "compact_queued", "session_id": session_id})

            elif msg_type == "load":
                if not user_id:
                    await websocket.send_json({"type": "error", "message": "Not authenticated"})
                    continue
                source = (data.get("source_session_id") or "").strip()
                if not source:
                    await websocket.send_json({
                        "type": "error",
                        "message": "source_session_id is required",
                    })
                    continue
                from app.services.agent.run_control import queue_load_brief
                from app.services.agent.session_ops import load_prior_conversation_brief

                db = SessionLocal()
                try:
                    brief = load_prior_conversation_brief(db, org_id, source)
                finally:
                    db.close()
                if not brief:
                    await websocket.send_json({"type": "error", "message": "Prior session not found"})
                    continue
                queue_load_brief(session_id, brief)
                await websocket.send_json({
                    "type": "load_queued",
                    "source_session_id": source,
                })

            elif msg_type == "stop":
                logger.info("Agent stop requested via WebSocket for session %s by user %s", session_id, user_id)
                _stop_agent_session(session_id)
                await emit_cancelled()
            
            elif msg_type == "ping":
                await websocket.send_json({"type": "pong"})
    
    except WebSocketDisconnect:
        if ws_manager.active_connections.get(session_id) is websocket:
            ws_manager.disconnect(session_id)
        logger.info("WebSocket disconnected: %s; in-flight run continues", session_id)
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        if ws_manager.active_connections.get(session_id) is websocket:
            ws_manager.disconnect(session_id)
