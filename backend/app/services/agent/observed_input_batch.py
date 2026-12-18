"""Bounded first pass over discovered SQLi and XSS inputs.

This queue does not replace the specialists. It gives every observed input a
small, execution-owned test before a specialist spends a whole LLM wave on one
lead. Inconclusive and unsupported shapes stay visible for follow-up.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import Counter
from typing import Any
from urllib.parse import urlsplit

from app.services.agent.assessment_depth import hunter_budget
from app.services.agent.coverage_cells import (
    CELL_OPEN,
    claim_coverage_cell_leases,
    migrate_coverage_cells,
    parameter_test_funnel,
    release_coverage_cell_lease,
    verified_input_paths,
)
from app.services.agent.engagement_brain import engagement_brain_from_dict
from app.services.agent.parameter_inventory import _origin
from app.services.agent.scoped_assessment_tools import (
    HUNTER_GET_BUDGET,
    first_pass_get_context,
)
from app.services.agent.tester_loop import OBSERVED_INPUT_SOURCES

logger = logging.getLogger(__name__)
# Leave ten minutes for independent verification after the longest tool
# confirmation wait that a single first-pass call may consume.
FIRST_PASS_CONFIRMATION_TIMEOUT_SECONDS = 360
FIRST_PASS_START_MARGIN_SECONDS = 600 + FIRST_PASS_CONFIRMATION_TIMEOUT_SECONDS
_STALE_LEASE_REASONS = frozenset({
    "not_leased", "lease_mismatch", "lease_expired", "lease_changed",
})
_RETRYABLE_HANDOFF_ERRORS = frozenset({
    "invalid_coverage_lease", "lease_changed", "missing_probe_evidence",
    "sweep_request_failed",
    "sweep_capture_failed",
    "First-pass probe timed out without a proof receipt",
})
XSS_GET_TECHNIQUES = (
    "html_body", "html_body_svg", "html_attribute", "html_attribute_single",
    "js_single", "js_double",
)
XSS_POST_XHR_TECHNIQUES = (
    "xss_browser", "xss_browser_svg", "xss_browser_attribute",
    "xss_browser_attribute_single", "xss_browser_js_single", "xss_browser_js_double",
)


def _proof_signal(result: dict[str, Any]) -> bool:
    probe = result.get("probe_result") or {}
    return (result.get("proof_confirmed") is True
            or probe.get("proof_confirmed") is True
            or probe.get("executed") is True)


def _identity_unavailable(manager: Any, cell: dict[str, Any], active_origin: str) -> bool:
    """Check local session state before a probe can reserve requests or a lease."""
    identity = str(cell.get("identity") or "anonymous")
    if identity == "anonymous":
        return False
    resolve = getattr(manager, "_scoped_state", None)
    if not callable(resolve):
        return True
    try:
        resolve(identity, f"{active_origin}{cell.get('path') or '/'}")
    except (KeyError, ValueError):
        return True
    return False


def _retryable_first_pass(cell: dict[str, Any], now: float) -> bool:
    reason = str(cell.get("first_pass_handoff_error") or "")
    return bool(
        cell.get("first_pass_outcome") == "unattempted"
        and reason.split(":", 1)[0] in _RETRYABLE_HANDOFF_ERRORS
        and int(cell.get("first_pass_attempts") or 0) < 2
        and float(cell.get("first_pass_retry_at") or 0) <= now
    )


async def _invoke(manager: Any, name: str, kwargs: dict[str, Any]) -> Any:
    """Keep nested active probes inside policy and reserve their GET budget."""
    token = first_pass_get_context.set(True)
    try:
        if callable(getattr(manager, "execute", None)):
            wrapped = await manager.execute(name, kwargs)
            output = wrapped.get("output") if isinstance(wrapped, dict) else None
            return output if isinstance(output, dict) else wrapped
        return await getattr(manager, name)(**kwargs)
    finally:
        first_pass_get_context.reset(token)


def _renew_stale_first_pass_lease(
    manager: Any, lease: Any, specialist: str, lease_seconds: int,
) -> Any | None:
    """Reclaim only the same input after a stale handoff; never take another lease."""
    brain = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
    current = next((row for row in brain.coverage_cells
                    if row.get("id") == lease.coverage_cell_id), None)
    if current is None:
        return None
    if current.get("lease_id") == lease.id:
        release_coverage_cell_lease(
            brain, lease, reason="Stale first-pass lease; renewing once",
        )
    renewed = claim_coverage_cell_leases(
        brain, [specialist],
        allowed_observation_sources=OBSERVED_INPUT_SOURCES,
        allowed_test_types=frozenset({"sqli", "xss"}),
        allowed_cell_ids=frozenset({lease.coverage_cell_id}),
        first_pass_only=True, lease_seconds=lease_seconds,
    ).get(specialist)
    manager._engagement_brain = brain.to_dict()
    return renewed


def pending_first_pass_cells(brain: Any, *, target: str = "") -> list[dict[str, Any]]:
    """Return exact input/class checks not yet given a bounded first pass."""
    active_origin = _origin(target) if target else ""
    if target and not active_origin:
        return []
    scheme = urlsplit(active_origin).scheme if active_origin else ""
    cells = brain.get("coverage_cells", []) if isinstance(brain, dict) else getattr(brain, "coverage_cells", [])
    focus_paths = verified_input_paths(brain)
    # Cover distinct inputs and paths before repeating a checked input for
    # another class. The same parameter can have both SQLi and XSS cells.
    def input_key(cell: dict[str, Any]) -> tuple[str, str, str, str]:
        return (
            str(cell.get("host") or ""),
            str(cell.get("method") or "GET").upper(),
            str(cell.get("path") or ""),
            str(cell.get("parameter") or ""),
        )

    completed = [
        cell for cell in cells
        if isinstance(cell, dict)
        and cell.get("source") == "parameter_inventory"
        and cell.get("specialist") in {"sqli", "xss"}
        and (
            cell.get("first_pass_outcome") in {"inconclusive", "proof_signal", "tested_clean"}
            or cell.get("first_pass_evidence_id")
            or cell.get("probe_artifact_ids")
            or cell.get("service_probe_artifact_ids")
            or cell.get("candidate_id")
            or cell.get("finding_id")
        )
    ]
    touched_inputs = {input_key(cell) for cell in completed}
    touched_paths = Counter(key[:3] for key in touched_inputs)
    completed_by_class = Counter(str(cell.get("specialist")) for cell in completed)
    now = time.time()
    ordered = sorted(
        (
            cell for cell in cells
            if isinstance(cell, dict)
            and cell.get("source") == "parameter_inventory"
            and cell.get("observation_source") in OBSERVED_INPUT_SOURCES
            and cell.get("test_type") in {"sqli", "xss"}
            and cell.get("specialist") in {"sqli", "xss"}
            and (
                # Keep legacy cells with incomplete shape in the queue so the
                # existing scheduler can surface their missing metadata.
                not cell.get("method") or not cell.get("parameter")
                or (str(cell.get("method") or "").upper() == "GET"
                 and str(cell.get("parameter") or "").startswith("query:"))
                or (str(cell.get("method") or "").upper() == "POST"
                    and (str(cell.get("parameter") or "").startswith("body_form:")
                         or str(cell.get("parameter") or "").startswith("body_json:"))
                    and cell.get("observation_source") == "browser_traffic"
                    and bool(cell.get("capture_id")))
                or (str(cell.get("method") or "").upper() == "POST"
                    and str(cell.get("parameter") or "").startswith("body_form:")
                    and cell.get("specialist") == "xss"
                    and cell.get("observation_source") == "observed_form")
            )
            and (not active_origin or _origin(
                f"{scheme}://{cell.get('host') or ''}"
            ) == active_origin)
            and (
                cell.get("status") in CELL_OPEN
                or (cell.get("status") == "leased"
                    and float(cell.get("lease_deadline") or 0) <= time.time())
            )
            and (not cell.get("first_pass_outcome") or _retryable_first_pass(cell, now)
                 or (cell.get("triage_pending")
                     and float(cell.get("triage_retry_at") or 0) <= now)
                 or (cell.get("test_type") == "xss" and cell.get("xss_pending_techniques")
                     and float(cell.get("first_pass_retry_at") or 0) <= now))
            and not cell.get("candidate_id")
            and (not cell.get("probe_artifact_ids") or cell.get("xss_pending_techniques")
                 or cell.get("triage_pending"))
            and (not cell.get("service_probe_artifact_ids") or cell.get("xss_pending_techniques")
                 or cell.get("triage_pending"))
        ),
        key=lambda cell: (
            int(cell.get("first_pass_attempts") or 0),
            int(cell.get("observation_source") == "observed_form"),
            int(input_key(cell) in touched_inputs),
            completed_by_class[str(cell.get("specialist") or "")],
            touched_paths[input_key(cell)[:3]],
            int(cell.get("attempts") or 0),
            0 if cell.get("path") in focus_paths else 1,
            int(cell.get("priority_rank", 2)),
            cell.get("surface_key", ""),
            cell.get("parameter", ""),
            cell.get("test_type", ""),
        ),
    )
    # Finish the breadth sweep across the entire queue, then triage saved
    # leads before spending time on more browser variants from one input.
    first = [cell for cell in ordered if not cell.get("first_pass_outcome")
             or _retryable_first_pass(cell, now)]
    if first:
        return first
    leads = [cell for cell in ordered if cell.get("triage_pending")]
    return leads if leads else ordered


async def run_observed_input_batch(
    manager: Any, *, target: str = "", max_checks: int = 32,
    max_seconds: int = 180,
) -> dict[str, Any]:
    """Probe a small fair slice, and persist a result even when proof is blocked."""
    max_checks = max(1, min(int(max_checks), 32))
    max_seconds = max(15, min(int(max_seconds), 180))
    deadline = time.monotonic() + max_seconds
    # Inputs that already have a published finding for this target are not
    # re-proved (a fresh session re-confirmed and re-published catalog SQLi).
    from app.services.agent.prior_findings import ensure_prior_findings

    _prior_cmap = getattr(manager, "_capability_map", None) or {}
    ensure_prior_findings(manager, str(target or getattr(manager, "_fallback_target", "")
                                       or _prior_cmap.get("target") or ""))
    brain = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
    migrate_coverage_cells(brain)
    manager._engagement_brain = brain.to_dict()
    from app.services.agent.orchestrator import _turn_deadline_var
    turn_deadline = _turn_deadline_var.get(None)
    if (turn_deadline is not None and
            turn_deadline - time.monotonic() <= FIRST_PASS_START_MARGIN_SECONDS):
        return {
            "processed": 0, "remaining": len(pending_first_pass_cells(brain, target=target)),
            "results": [], "reason": "verification_time_reserved",
            "funnel": parameter_test_funnel(brain),
        }
    cmap = getattr(manager, "_capability_map", None) or {}
    active_target = str(target or getattr(manager, "_fallback_target", "") or
                        cmap.get("target") or "")
    active_origin = _origin(active_target)
    def map_origin(key: str) -> str:
        value = str(cmap.get(key) or "").strip()
        # Deep crawl stores its exact-host scope as a bare hostname, while
        # target is a URL. Normalize that host before comparing origins.
        if key == "scope" and value and "://" not in value:
            if any(char in value for char in "/?#@\\"):
                return ""
            value = f"{urlsplit(active_origin).scheme}://{value}"
        return _origin(value)
    map_origins = [
        map_origin(key) for key in ("target", "scope") if cmap.get(key)
    ]
    if (not active_origin or not map_origins
            or any(origin != active_origin for origin in map_origins)):
        return {
            "processed": 0, "remaining": 0, "results": [],
            "error": "assessment_target_mismatch",
            "funnel": parameter_test_funnel(brain),
        }
    results: list[dict[str, Any]] = []
    from app.services.agent.write_ledger import replay_approved

    def post_approved(path: str) -> bool:
        return replay_approved(manager, path)
    # Authentication may be established after mapping. Reopen only cells that
    # this preflight blocked, and leave other policy decisions intact.
    identity_reopened = 0
    policy_reopened = 0
    for cell in brain.coverage_cells:
        if (cell.get("status") == "blocked"
                and cell.get("first_pass_blocked_reason") == "post_path_not_approved"
                and post_approved(str(cell.get("path") or ""))
                and _origin(f"{urlsplit(active_origin).scheme}://{cell.get('host') or ''}") == active_origin):
            cell["status"] = "untested"
            policy_reopened += 1
            cell.pop("reason", None)
            for key in (
                "first_pass_blocked_reason", "first_pass_outcome", "first_pass_reason",
                "first_pass_at", "first_pass_handoff_error", "first_pass_retry_at",
                "first_pass_attempts",
            ):
                cell.pop(key, None)
        if (cell.get("status") == "blocked"
                and cell.get("first_pass_blocked_reason") == "identity_unavailable"
                and _origin(f"{urlsplit(active_origin).scheme}://{cell.get('host') or ''}") == active_origin
                and not _identity_unavailable(manager, cell, active_origin)):
            cell["status"] = "untested"
            identity_reopened += 1
            cell.pop("reason", None)
            for key in (
                "first_pass_blocked_reason", "first_pass_outcome", "first_pass_reason",
                "first_pass_at", "first_pass_handoff_error", "first_pass_retry_at",
                "first_pass_attempts",
            ):
                cell.pop(key, None)
    # A discovered POST input is still open coverage when this run has no
    # operator-approved replay path. Record that fact before scheduling so a
    # rejected write does not consume a probe slot or masquerade as a test.
    policy_blocked = 0
    identity_blocked = 0
    for cell in pending_first_pass_cells(brain, target=active_target):
        if (str(cell.get("method") or "").upper() == "POST"
                and not post_approved(str(cell.get("path") or ""))):
            reason = "POST replay path requires operator approval for this run"
            cell["status"] = "blocked"
            cell["reason"] = reason
            cell["first_pass_outcome"] = "unattempted"
            cell["first_pass_reason"] = reason
            cell["first_pass_blocked_reason"] = "post_path_not_approved"
            cell["first_pass_at"] = time.time()
            policy_blocked += 1
        elif _identity_unavailable(manager, cell, active_origin):
            reason = "Captured identity has no usable session on this origin"
            cell["status"] = "blocked"
            cell["reason"] = reason
            cell["first_pass_outcome"] = "unattempted"
            cell["first_pass_reason"] = reason
            cell["first_pass_blocked_reason"] = "identity_unavailable"
            cell["first_pass_at"] = time.time()
            cell.pop("first_pass_handoff_error", None)
            identity_blocked += 1
    if policy_blocked or identity_blocked or identity_reopened or policy_reopened:
        manager._engagement_brain = brain.to_dict()

    # Query-key inventories include forms and discovered endpoints that have
    # never produced a concrete GET request. Resolve a saved original before
    # leasing or submitting a sweep. This lookup is local and sends no traffic.
    baseline_blocked = 0
    sample = getattr(manager, "_observed_get_query_sample", None)
    if callable(sample):
        for cell in pending_first_pass_cells(brain, target=active_target):
            location, _, parameter = str(cell.get("parameter") or "").partition(":")
            if (str(cell.get("method") or "GET").upper() != "GET"
                    or location != "query"
                    or cell.get("first_pass_outcome") not in (None, "", "unattempted")):
                continue
            try:
                sample(
                    f"{active_origin}{cell.get('path') or '/'}", parameter,
                    str(cell.get("identity") or "anonymous"),
                    str(cell.get("capture_id") or ""),
                )
            except ValueError as exc:
                if str(exc) != "observed_query_baseline_missing":
                    raise
                cell["status"] = "blocked"
                cell["reason"] = "No replayable original GET query request was captured"
                cell["first_pass_outcome"] = "unattempted"
                cell["first_pass_reason"] = cell["reason"]
                cell["first_pass_blocked_reason"] = "observed_query_baseline_missing"
                cell["first_pass_at"] = time.time()
                cell["triage_pending"] = False
                cell["xss_pending_techniques"] = []
                baseline_blocked += 1
        if baseline_blocked:
            manager._engagement_brain = brain.to_dict()

    from app.services.agent.request_budget import active as active_request_budget

    ceiling_reached = False
    while len(results) < max_checks and time.monotonic() < deadline - 5:
        budget = active_request_budget()
        if budget is not None and budget.exhausted:
            # Every further sweep would fail before sending anything. Stop
            # here and leave the remaining cells open (untested, not failed).
            ceiling_reached = True
            break
        brain = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
        pending = pending_first_pass_cells(brain, target=active_target)
        if not pending:
            break
        # The queue orders new inputs first, then balances SQLi and XSS.
        selected = pending[0]
        specialist = str(selected["specialist"])
        if (specialist == "sqli"
                and str(selected.get("method") or "").upper() == "GET"
                and int(getattr(manager, "_scoped_get_count", 0) or 0) >= hunter_budget(HUNTER_GET_BUDGET)):
            # No SQLi control can issue another GET. Close this scheduling
            # attempt as budget-blocked so the queue can still reach XSS and
            # other inputs instead of repeating the same failed proof call.
            selected["status"] = "blocked"
            selected["reason"] = "Scoped HTTP GET budget exhausted"
            selected["first_pass_outcome"] = "unattempted"
            selected["first_pass_reason"] = selected["reason"]
            selected["first_pass_blocked_reason"] = "get_budget_exhausted"
            selected["first_pass_at"] = time.time()
            manager._engagement_brain = brain.to_dict()
            results.append({
                "coverage_cell_id": selected["id"], "test_type": "sqli",
                "outcome": "unattempted", "reason": selected["reason"],
                "evidence_id": "", "candidate_id": "", "evidence_source": "",
                "candidate_handoff_error": "", "handoff_failed": False,
                "candidate_handoff_pending": False,
                "xss_techniques_attempted": [], "xss_pending_techniques": [],
                "xss_variant_failures": {},
            })
            continue
        triage = bool(selected.get("triage_pending"))
        if _retryable_first_pass(selected, time.time()):
            # Preserve the attempt count but allow the lease selector to take
            # this exact cell for one more execution after the cooldown.
            selected.pop("first_pass_outcome", None)
            selected.pop("first_pass_handoff_error", None)
        leases = claim_coverage_cell_leases(
            brain, [specialist],
            allowed_observation_sources=OBSERVED_INPUT_SOURCES,
            allowed_test_types=frozenset({"sqli", "xss"}),
            allowed_cell_ids=frozenset({selected["id"]}),
            first_pass_only=True,
            lease_seconds=max_seconds + 60,
        )
        lease = leases.get(specialist)
        if not lease:
            break
        cell = next(row for row in brain.coverage_cells if row["id"] == lease.coverage_cell_id)
        manager._engagement_brain = brain.to_dict()
        location, _, parameter = str(cell.get("parameter") or "").partition(":")
        method = str(cell.get("method") or "GET").upper()
        outcome = "unattempted"
        reason = "No supported scoped first-pass probe for this input shape"
        evidence_id = ""
        baseline_evidence_id = ""
        probe_evidence_id = ""
        candidate_id = ""
        evidence_source = ""
        candidate_handoff_error = ""
        result: dict[str, Any] = {}
        followup_failure = ""
        followup_deferred = False
        xss_attempted = list(cell.get("xss_techniques_attempted") or [])
        xss_pending = list(cell.get("xss_pending_techniques") or [])
        xss_variant_failures = dict(cell.get("xss_variant_failures") or {})
        first_technique = ""

        operation_name = ""
        # Limit one cell's first pass so a slow lead cannot monopolize a batch.
        cell_deadline = min(deadline - 2, time.monotonic() + 65)
        try:
            remaining = max(1.0, cell_deadline - time.monotonic())
            probe_args = {"coverage_cell_id": cell["id"], "coverage_lease_id": lease.id}
            if method == "GET" and location == "query" and parameter:
                if not triage and callable(getattr(manager, "scoped_input_sweep_assigned", None)):
                    operation_name = "scoped_input_sweep_assigned"
                elif specialist == "sqli" and cell.get("value_type") in {"positive_integer", "number"}:
                    if cell.get("observation_source") == "browser_traffic" and cell.get("capture_id"):
                        operation_name = "scoped_assessment_probe_assigned"
                    else:
                        operation_name = "scoped_input_probe_assigned"
                        probe_args["technique"] = "html_body"
                else:
                    operation_name = "scoped_input_probe_assigned"
                    first_technique = (xss_pending[0] if specialist == "xss" and xss_pending
                                       else "html_body")
                    probe_args["technique"] = first_technique
            elif method == "POST" and location == "body_form" and specialist == "xss" and any(
                isinstance(form, dict) and str(form.get("method") or "").upper() == "POST"
                and _origin(str(form.get("action") or "")) == active_origin
                and urlsplit(str(form.get("action") or "")).path == cell.get("path")
                and parameter in (form.get("inputs") or []) and form.get("page")
                for form in (cmap.get("forms") or [])[:80]
            ) and (not xss_pending or xss_pending[0] in XSS_GET_TECHNIQUES):
                operation_name = "scoped_input_probe_assigned"
                first_technique = xss_pending[0] if xss_pending else "html_body"
                probe_args["technique"] = first_technique
            elif (cell.get("observation_source") == "browser_traffic"
                  and cell.get("capture_id") and method == "POST"
                  and location in {"body_json", "body_form"}):
                if not triage and callable(getattr(manager, "scoped_input_sweep_assigned", None)):
                    operation_name = "scoped_input_sweep_assigned"
                else:
                    operation_name = "scoped_assessment_probe_assigned"
                if specialist == "xss" and operation_name != "scoped_input_sweep_assigned":
                    first_technique = (xss_pending[0] if xss_pending
                                       and xss_pending[0] in XSS_POST_XHR_TECHNIQUES
                                       else "xss_browser")
                    probe_args["technique"] = first_technique
            elif method == "POST" and location in {"body_json", "body_form"}:
                reason = "POST input needs a private browser capture and approved replay"
            if operation_name:
                result = await asyncio.wait_for(
                    _invoke(manager, operation_name, probe_args),
                    # Tool confirmation may wait up to five minutes. Do not
                    # abandon its live approval after the old 45s probe cap.
                    timeout=FIRST_PASS_CONFIRMATION_TIMEOUT_SECONDS,
                )
                if (isinstance(result, dict)
                        and result.get("error") == "invalid_coverage_lease"
                        and result.get("reason") in _STALE_LEASE_REASONS):
                    renewed = _renew_stale_first_pass_lease(
                        manager, lease, specialist, max_seconds + 60,
                    )
                    if renewed is not None:
                        lease = renewed
                        probe_args["coverage_lease_id"] = lease.id
                        remaining = max(1.0, cell_deadline - time.monotonic())
                        result = await asyncio.wait_for(
                            _invoke(manager, operation_name, probe_args),
                            timeout=FIRST_PASS_CONFIRMATION_TIMEOUT_SECONDS,
                        )
                evidence_id = str(result.get("evidence_id") or next(
                    iter(result.get("service_artifact_ids") or []), ""
                ))
                baseline_evidence_id = str(result.get("baseline_evidence_id") or "")
                probe_evidence_id = str(result.get("probe_evidence_id") or "")
                if evidence_id:
                    evidence_source = "local" if result.get("evidence_id") else "service"
                if (specialist == "xss" and first_technique
                        and result.get("first_pass_mode") != "sweep"
                        and result.get("success") is True
                        and result.get("evidence_id")):
                    if first_technique and first_technique not in xss_attempted:
                        xss_attempted.append(first_technique)
                    xss_variant_failures.pop(first_technique, None)
                    if not _proof_signal(result):
                        contexts = set((result.get("probe_result") or {}).get("reflection_contexts") or [])
                        post_xhr = (method == "POST"
                                    and result.get("operation") == "scoped_browser_check_xhr_xss"
                                    and (result.get("probe_result") or {}).get("xhr_mutated") is True
                                    and (result.get("probe_result") or {}).get("xhr_response_seen") is True)
                        if post_xhr:
                            contextual = (
                                (["xss_browser_svg"] if "html_text" in contexts else [])
                                + (["xss_browser_attribute", "xss_browser_attribute_single"]
                                   if "html_attribute" in contexts else [])
                                + (["xss_browser_js_single", "xss_browser_js_double"]
                                   if "javascript" in contexts else [])
                            )
                        else:
                            contextual = (
                                (["html_body_svg"] if "html_text" in contexts else [])
                                + (["html_attribute", "html_attribute_single"]
                                   if "html_attribute" in contexts else [])
                                + (["js_single", "js_double"] if "javascript" in contexts else [])
                            )
                        # Preserve the bounded variants, but give other pending
                        # input/class checks a first probe before this sweep.
                        # A single remaining check still gets the full sweep.
                        full_get = list(XSS_GET_TECHNIQUES[1:]) if (
                            method == "GET" or
                            result.get("operation") == "scoped_browser_check_form_xss"
                        ) else []
                        full_post = list(XSS_POST_XHR_TECHNIQUES[1:]) if post_xhr else []
                        techniques = [
                            technique for technique in dict.fromkeys([
                                *(contextual if post_xhr or full_get else []),
                                *full_post, *full_get,
                            ])
                            if technique not in xss_attempted
                            and int(xss_variant_failures.get(technique) or 0) < 2
                        ]
                        breadth_pending = (
                            not int(cell.get("first_pass_attempts") or 0)
                            and any(
                                row.get("id") != cell["id"]
                                for row in pending_first_pass_cells(
                                    getattr(manager, "_engagement_brain", None),
                                    target=active_target,
                                )
                            )
                        )
                        for technique in ([] if breadth_pending else techniques):
                            remaining = cell_deadline - time.monotonic()
                            if remaining < 5:
                                break
                            try:
                                followup = await asyncio.wait_for(_invoke(
                                    manager, operation_name,
                                    {"coverage_cell_id": cell["id"], "coverage_lease_id": lease.id,
                                     "technique": technique},
                                ), timeout=FIRST_PASS_CONFIRMATION_TIMEOUT_SECONDS)
                            except asyncio.TimeoutError:
                                xss_variant_failures[technique] = int(
                                    xss_variant_failures.get(technique) or 0
                                ) + 1
                                followup_deferred = True
                                break
                            if followup.get("success") is not True or not followup.get("evidence_id"):
                                xss_variant_failures[technique] = int(
                                    xss_variant_failures.get(technique) or 0
                                ) + 1
                                followup_failure = str(followup.get("error") or "missing_followup_receipt")[:100]
                                break
                            xss_variant_failures.pop(technique, None)
                            xss_attempted.append(technique)
                            result = followup
                            if _proof_signal(result):
                                break
                        xss_pending = ([] if _proof_signal(result)
                                       else [technique for technique in techniques
                                             if technique not in xss_attempted
                                             and int(xss_variant_failures.get(technique) or 0) < 2])
                    else:
                        xss_pending = []
                if (specialist == "xss" and first_technique
                        and (result.get("success") is not True
                                                 or not result.get("evidence_id"))):
                    xss_variant_failures[first_technique] = int(
                        xss_variant_failures.get(first_technique) or 0
                    ) + 1
                evidence_id = str(result.get("evidence_id") or next(
                    iter(result.get("service_artifact_ids") or []), ""
                ))
                if evidence_id:
                    evidence_source = "local" if result.get("evidence_id") else "service"
                if result.get("success") is not True:
                    reason = str(result.get("error") or "probe_failed")[:160]
                    if result.get("reason"):
                        reason += ": " + str(result["reason"])[:120]
                elif not evidence_id:
                    reason = "Probe completed without an evidence receipt"
                else:
                    signal = _proof_signal(result)
                    if signal:
                        outcome = "proof_signal"
                        reason = "Execution-owned proof signal; fresh verification required"
                        # Local proof artifacts can be handed directly to the
                        # independent verifier. Service artifacts have their
                        # own candidate bridge and stay in focus for the agent.
                        if result.get("evidence_id"):
                            origin = urlsplit(active_origin)
                            if (origin.scheme in {"http", "https"} and _origin(
                                f"{origin.scheme}://{cell.get('host') or ''}"
                            ) == active_origin):
                                scoped_target = f"{origin.scheme}://{origin.netloc}{cell['path']}"
                                try:
                                    submission = await _invoke(manager, "submit_finding_candidate", {
                                        "title": f"{specialist.upper()} proof on {method} {cell['path']} ({parameter})",
                                        "description": "Bounded observed-input probe returned an execution-owned proof signal.",
                                        "target": scoped_target,
                                        "evidence": f"First-pass proof receipt: {evidence_id}",
                                        "specialist": specialist,
                                        "coverage_cell_id": cell["id"],
                                        "evidence_ids": [evidence_id],
                                        "vulnerability_class": "sql_injection" if specialist == "sqli" else "xss",
                                    })
                                    if isinstance(submission, str):
                                        try:
                                            submission = json.loads(submission)
                                        except ValueError:
                                            submission = {}
                                    if isinstance(submission, dict) and submission.get("error"):
                                        candidate_handoff_error = str(submission["error"])[:200]
                                except Exception as exc:
                                    # Keep the proof receipt available for the
                                    # deterministic candidate retry in tester_loop.
                                    logger.exception("First-pass candidate handoff failed for %s", cell["id"])
                                    candidate_handoff_error = type(exc).__name__
                                submitted_brain = engagement_brain_from_dict(
                                    getattr(manager, "_engagement_brain", None)
                                )
                                candidate_id = next((
                                    str(row.get("id") or "")
                                    for row in submitted_brain.candidates
                                    if isinstance(row, dict)
                                    and row.get("coverage_cell_id") == cell["id"]
                                    and evidence_id in (row.get("evidence_ids") or [])
                                ), "")
                                if not candidate_id:
                                    reason = "Proof receipt exists; candidate handoff pending"
                                    candidate_handoff_error = candidate_handoff_error or "candidate_not_persisted"
                                else:
                                    candidate_handoff_error = ""
                        else:
                            reason = "Scoped service proof signal; service candidate handoff required"
                            candidate_handoff_error = "service_candidate_handoff_required"
                    elif result.get("first_pass_mode") == "sweep":
                        outcome = "inconclusive"
                        lead = str((result.get("probe_result") or {}).get("lead_kind") or "")
                        reason = (
                            f"First-pass {lead} lead queued for controlled follow-up"
                            if lead and not (result.get("probe_result") or {}).get("inconclusive")
                            else "Baseline and one mutation saved; "
                            + ("baseline unusable: " + str(
                                (result.get("probe_result") or {}).get("baseline_failure_reason")
                            ) if (result.get("probe_result") or {}).get("baseline_failure_reason")
                               else "no executable proof")
                        )
                    elif (specialist == "sqli" and result.get("evidence_id")
                          and (result.get("probe_result") or {}).get("proof_recipe")
                              in {"numeric_and_boolean_v1", "string_or_boolean_v1",
                                  "string_or_json_rows_v1",
                                  "string_and_boolean_v1", "string_error_v1",
                                  "post_form_error_v1", "post_json_error_v1",
                                  "post_or_boolean_v1"}):
                        # A bounded Boolean recipe is a proof attempt, not
                        # complete SQLi coverage. Preserve negative receipts
                        # without closing the input as tested_clean.
                        outcome = "inconclusive"
                        reason = "Bounded Boolean controls did not independently prove SQLi"
                    elif specialist == "sqli" and result.get("evidence_id"):
                        # A quote differential on a captured POST body is a
                        # lead, including when its response did not change.
                        # It cannot close all SQLi techniques as clean.
                        outcome = "inconclusive"
                        reason = "Captured input needs class-specific SQLi controls and independent proof"
                    else:
                        outcome = "inconclusive"
                        reason = (
                            "POST reflection observed; browser execution is still required"
                            if specialist == "xss" and (result.get("probe_result") or {}).get("reflection_detected") else
                            "XSS browser execution not observed in bounded reflected contexts"
                            if specialist == "xss" else
                            "Captured request changed without an independent SQLi proof"
                        )
                        if followup_failure:
                            reason += f"; follow-up blocked: {followup_failure}"
                        elif followup_deferred:
                            reason += "; follow-up deferred after timeout"
        except asyncio.TimeoutError:
            if specialist == "xss" and first_technique and not evidence_id:
                xss_variant_failures[first_technique] = int(
                    xss_variant_failures.get(first_technique) or 0
                ) + 1
            outcome = "inconclusive" if evidence_id else "unattempted"
            reason = "First-pass probe timed out" + (" after a partial receipt" if evidence_id else " without a proof receipt")
            logger.warning("Observed input first pass timed out for %s", cell["id"])
        except asyncio.CancelledError:
            interrupted = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
            release_coverage_cell_lease(
                interrupted, lease, verdict="inconclusive",
                reason="First-pass tool was interrupted before a receipt",
            )
            manager._engagement_brain = interrupted.to_dict()
            raise
        except Exception as exc:
            if specialist == "xss" and first_technique and not evidence_id:
                xss_variant_failures[first_technique] = int(
                    xss_variant_failures.get(first_technique) or 0
                ) + 1
            outcome = "inconclusive" if evidence_id else "unattempted"
            reason = f"First-pass probe failed: {type(exc).__name__}"
            logger.exception("Observed input first pass failed for %s", cell["id"])

        live = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
        current = next((row for row in live.coverage_cells if row.get("id") == cell["id"]), None)
        owns_lease = current and current.get("lease_id") == lease.id
        closed_with_receipt = (current and outcome == "tested_clean"
                               and current.get("status") == "tested_clean"
                               and not current.get("lease_id"))
        if owns_lease or closed_with_receipt:
            current["first_pass_attempts"] = int(current.get("first_pass_attempts") or 0) + 1
            current["first_pass_outcome"] = outcome
            current["first_pass_reason"] = reason[:300]
            current["first_pass_at"] = time.time()
            if outcome == "unattempted" and operation_name:
                current["first_pass_handoff_error"] = reason[:300]
                if (reason.split(":", 1)[0] in _RETRYABLE_HANDOFF_ERRORS
                        and current["first_pass_attempts"] < 2):
                    current["first_pass_retry_at"] = time.time() + 60
                else:
                    current.pop("first_pass_retry_at", None)
            else:
                current.pop("first_pass_handoff_error", None)
                current.pop("first_pass_retry_at", None)
            if evidence_id:
                current["first_pass_evidence_id"] = evidence_id
                current["first_pass_evidence_source"] = evidence_source
            if baseline_evidence_id:
                current["first_pass_baseline_id"] = baseline_evidence_id
            if probe_evidence_id:
                current["first_pass_probe_id"] = probe_evidence_id
            response_ids = list(dict.fromkeys(
                artifact for artifact in (baseline_evidence_id, probe_evidence_id)
                if artifact
            ))
            if response_ids:
                current["evidence_ids"] = list(dict.fromkeys([
                    *(current.get("evidence_ids") or []), *response_ids,
                ]))[:30]
            if triage:
                current["triage_pending"] = False
                current["triage_attempts"] = int(current.get("triage_attempts") or 0) + 1
                current.pop("triage_retry_at", None)
            xss_techniques = ()
            if specialist == "xss":
                if ((method == "GET" and location == "query")
                        or (method == "POST" and result.get("operation") == "scoped_browser_check_form_xss")):
                    xss_techniques = XSS_GET_TECHNIQUES
                elif method == "POST" and result.get("operation") == "scoped_browser_check_xhr_xss":
                    xss_techniques = XSS_POST_XHR_TECHNIQUES
            if xss_techniques and result.get("first_pass_mode") != "sweep":
                xss_pending = ([] if outcome == "proof_signal" else [
                    technique for technique in xss_techniques
                    if technique not in xss_attempted
                    and int(xss_variant_failures.get(technique) or 0) < 2
                ])
                current["xss_techniques_attempted"] = xss_attempted
                current["xss_pending_techniques"] = xss_pending
                current["xss_variant_failures"] = xss_variant_failures
                exhausted = [
                    technique for technique in xss_techniques
                    if technique not in xss_attempted
                    and int(xss_variant_failures.get(technique) or 0) >= 2
                ]
                variant_error = (
                    "XSS variants exhausted after two failed attempts: " + ", ".join(exhausted)
                    if exhausted else followup_failure or (
                        reason if outcome == "unattempted" and not xss_pending else ""
                    )
                )
                if variant_error:
                    current["xss_variant_error"] = variant_error
                    current["xss_unattempted_techniques"] = [
                        technique for technique in xss_techniques
                        if technique not in xss_attempted
                    ]
                else:
                    current.pop("xss_variant_error", None)
                    current.pop("xss_unattempted_techniques", None)
            if candidate_id:
                current["candidate_id"] = candidate_id
            if candidate_handoff_error:
                current["first_pass_candidate_handoff_error"] = candidate_handoff_error
            else:
                current.pop("first_pass_candidate_handoff_error", None)
            release_coverage_cell_lease(
                live, lease, verdict="proven" if outcome == "proof_signal" else "inconclusive",
                evidence_ids=list(dict.fromkeys([
                    *response_ids, *([evidence_id] if evidence_id else []),
                ])), candidate_id=candidate_id,
                reason=reason,
            )
            if outcome == "unattempted" and reason == "observed_query_baseline_missing":
                # A capture can be evicted between preflight and execution.
                # Treat that as a durable replay blocker, not another variant
                # or a retriable tool handoff.
                current["status"] = "blocked"
                current["reason"] = "No replayable original GET query request was captured"
                current["first_pass_reason"] = current["reason"]
                current["first_pass_blocked_reason"] = "observed_query_baseline_missing"
                current["triage_pending"] = False
                current["xss_pending_techniques"] = []
            if (outcome == "unattempted" and current.get("status") == "inconclusive"
                    and reason.split(":", 1)[0] in {
                        "policy_denied", "confirmation_denied", "confirmation_expired",
                        "assessment_scope_denied", "scope_mismatch",
                    }):
                current["status"] = "blocked"
        manager._engagement_brain = live.to_dict()
        results.append({
            "coverage_cell_id": cell["id"], "test_type": cell.get("test_type"),
            "outcome": outcome, "reason": reason, "evidence_id": evidence_id,
            "baseline_evidence_id": baseline_evidence_id,
            "probe_evidence_id": probe_evidence_id,
            "candidate_id": candidate_id,
            "evidence_source": evidence_source,
            "candidate_handoff_error": candidate_handoff_error,
            "handoff_failed": outcome == "unattempted" and bool(operation_name),
            "candidate_handoff_pending": outcome == "proof_signal" and bool(evidence_id) and not candidate_id,
            "xss_techniques_attempted": xss_attempted if specialist == "xss" else [],
            "xss_pending_techniques": xss_pending if specialist == "xss" else [],
            "xss_variant_failures": xss_variant_failures if specialist == "xss" else {},
        })
        if reason.split(":", 1)[0] in {"confirmation_expired", "confirmation_denied"}:
            break
        if "request_ceiling_reached" in reason:
            ceiling_reached = True
            break

    # CRLF and NoSQL have scripted probes too; give them the checks and time
    # the SQLi/XSS slice left. They used to wait for an LLM specialist that
    # never chose them (0 of 13 CRLF and 0 of 14 NoSQL checks in one run).
    if not ceiling_reached and len(results) < max_checks:
        extra = await run_extra_class_pass(
            manager, target=active_target, max_checks=max_checks - len(results),
            deadline=deadline, post_approved=post_approved,
        )
        results.extend(extra["results"])
        ceiling_reached = ceiling_reached or extra["request_ceiling_reached"]

    brain = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
    return {
        "processed": len(results), "policy_blocked": policy_blocked,
        "identity_blocked": identity_blocked,
        "baseline_blocked": baseline_blocked,
        "identity_reopened": identity_reopened,
        "policy_reopened": policy_reopened,
        "remaining": len(pending_first_pass_cells(
            brain, target=active_target,
        )),
        "handoff_failures": sum(bool(row["handoff_failed"]) for row in results),
        "candidate_handoffs_pending": sum(bool(row["candidate_handoff_pending"]) for row in results),
        "results": results, "funnel": parameter_test_funnel(brain),
        # Remaining cells are untested because the run's request ceiling is
        # spent: report them as not run, never as failed or clean.
        "request_ceiling_reached": ceiling_reached,
    }


# Classes with a scripted single-input probe tool, beyond the SQLi/XSS slice.
EXTRA_CLASS_TOOLS = {
    "crlf": "scoped_response_probe_assigned",
    "nosql": "scoped_injection_probe_assigned",
}


def _extra_class_shape_ok(cell: dict[str, Any], post_approved: Any) -> bool:
    method = str(cell.get("method") or "").upper()
    location, _, name = str(cell.get("parameter") or "").partition(":")
    if not name:
        return False
    from app.services.agent.parameter_inventory import is_harness_parameter

    if is_harness_parameter(name):
        return False
    if method == "GET" and location == "query":
        return True
    # NoSQL also probes form and JSON bodies, on an operator-approved path.
    return (cell.get("test_type") == "nosql" and method == "POST"
            and location in {"body_form", "body_json"}
            and bool(cell.get("capture_id"))
            and cell.get("observation_source") == "browser_traffic"
            and bool(post_approved(str(cell.get("path") or ""))))


def pending_extra_class_cells(brain: Any, *, target: str = "",
                              post_approved: Any = lambda _path: False) -> list[dict[str, Any]]:
    """Open CRLF/NoSQL input cells that have not had their scripted probe."""
    active_origin = _origin(target) if target else ""
    scheme = urlsplit(active_origin).scheme if active_origin else ""
    cells = brain.get("coverage_cells", []) if isinstance(brain, dict) else getattr(brain, "coverage_cells", [])
    now = time.time()
    out = [
        cell for cell in cells
        if isinstance(cell, dict)
        and cell.get("test_type") in EXTRA_CLASS_TOOLS
        and cell.get("source") == "parameter_inventory"
        and cell.get("observation_source") in OBSERVED_INPUT_SOURCES
        and (cell.get("status") in CELL_OPEN
             or (cell.get("status") == "leased" and float(cell.get("lease_deadline") or 0) <= now))
        and not cell.get("extra_pass_at")
        and not cell.get("probe_artifact_ids") and not cell.get("candidate_id")
        and (not active_origin
             or _origin(f"{scheme}://{cell.get('host') or ''}") == active_origin)
        and _extra_class_shape_ok(cell, post_approved)
    ]
    # Alternate classes and spread across paths before deepening one input.
    seen_paths: Counter = Counter()
    ordered = []
    for cell in sorted(out, key=lambda c: (int(c.get("attempts") or 0), str(c.get("path") or ""),
                                          str(c.get("parameter") or ""), str(c.get("test_type")))):
        ordered.append((seen_paths[(cell.get("path"), cell.get("test_type"))], cell))
        seen_paths[(cell.get("path"), cell.get("test_type"))] += 1
    return [cell for _rank, cell in sorted(ordered, key=lambda pair: pair[0])]


async def run_extra_class_pass(
    manager: Any, *, target: str, max_checks: int, deadline: float,
    post_approved: Any = lambda _path: False,
) -> dict[str, Any]:
    """Run the CRLF/NoSQL probe once per open observed input, within budget."""
    from app.services.agent.request_budget import active as active_request_budget

    results: list[dict[str, Any]] = []
    ceiling_reached = False
    while len(results) < max_checks and time.monotonic() < deadline - 5:
        budget = active_request_budget()
        if budget is not None and budget.exhausted:
            ceiling_reached = True
            break
        brain = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
        # Only classes this manager can probe; never lease what it cannot run.
        pending = [cell for cell in pending_extra_class_cells(
                       brain, target=target, post_approved=post_approved)
                   if callable(getattr(manager, EXTRA_CLASS_TOOLS[cell["test_type"]], None))]
        if not pending:
            break
        selected = pending[0]
        test_type = str(selected["test_type"])
        specialist = str(selected.get("specialist") or "injection")
        leases = claim_coverage_cell_leases(
            brain, [specialist],
            allowed_observation_sources=OBSERVED_INPUT_SOURCES,
            allowed_test_types=frozenset({test_type}),
            allowed_cell_ids=frozenset({selected["id"]}),
            lease_seconds=max(60, int(deadline - time.monotonic()) + 60),
        )
        lease = leases.get(specialist)
        cell = next(row for row in brain.coverage_cells if row["id"] == selected["id"])
        # Marked before the call, so a crash or refusal never loops on it.
        cell["extra_pass_at"] = time.time()
        manager._engagement_brain = brain.to_dict()
        if not lease:
            results.append({"coverage_cell_id": cell["id"], "test_type": test_type,
                            "outcome": "unattempted", "reason": "lease_unavailable",
                            "evidence_id": "", "candidate_id": "",
                            "handoff_failed": False, "candidate_handoff_pending": False})
            continue
        tool = getattr(manager, EXTRA_CLASS_TOOLS[test_type])
        try:
            outcome = await tool(coverage_cell_id=cell["id"], coverage_lease_id=lease.id)
        except Exception as exc:  # A probe failure leaves the cell open, not clean.
            logger.warning("extra-class probe %s failed on %s", test_type, cell["id"], exc_info=True)
            outcome = {"success": False, "error": f"{type(exc).__name__}"}
        if isinstance(outcome, str):
            try:
                outcome = json.loads(outcome)
            except ValueError:
                outcome = {"success": False, "error": "unreadable tool result"}
        success = bool(outcome.get("success"))
        if not success:
            live = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
            current = next((row for row in live.coverage_cells if row.get("id") == cell["id"]), None)
            if current and current.get("lease_id") == lease.id:
                release_coverage_cell_lease(
                    live, lease, reason=f"{test_type} first pass: {outcome.get('error') or 'failed'}",
                )
                manager._engagement_brain = live.to_dict()
        error = str(outcome.get("error") or "")
        results.append({
            "coverage_cell_id": cell["id"], "test_type": test_type,
            "outcome": ("proof_signal" if outcome.get("proof_confirmed")
                        else "tested" if success else "unattempted"),
            "reason": error, "evidence_id": str(outcome.get("evidence_id") or ""),
            "candidate_id": "", "handoff_failed": False,
            "candidate_handoff_pending": bool(outcome.get("proof_confirmed")),
        })
        if "request_ceiling_reached" in error:
            ceiling_reached = True
            break
    return {"results": results, "request_ceiling_reached": ceiling_reached}
