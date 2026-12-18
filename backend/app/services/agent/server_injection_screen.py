"""Deterministic first pass for server-side injection on every observed input (s7).

Before s7 the catalog only opened command injection, path traversal and SSTI
work for inputs whose *names* suggested them (``host``, ``file``,
``template``...), and only the model-driven ``server_injection`` specialist ever
ran those checks. An input called ``addr``, ``doc`` or ``name`` was never
tested for them, and a run without a model never tested any of them.

Now every body and query input carries those classes (``vulnerability_catalog``)
and this pass gives each input a cheap screen without a model:

1. Inputs are taken best evidence first: the lowest ``priority_rank`` of the
   input's cells, after passive traffic leads on the same input lift their
   classes to rank 0.
2. One shared inert control plus one probe per open class
   (``injection_probe.screen_injection``): at most four requests per input.
3. A class escalates to the full fixed-recipe proof
   (``scoped_injection_probe_assigned``, the same tool the specialist uses) when
   its screen showed the computed or known-file signal, when the response
   differed from the control in a way echoing cannot explain (status class,
   error text, body, timing), or when the input already had strong evidence
   for that class (rank 0: e.g. a hostname value for command injection, a file
   name for traversal). Proof receipts go to ``submit_finding_candidate`` and
   then the independent verifier, exactly like the SQLi/XSS first pass.
4. A class whose screen showed nothing closes as ``tested_clean`` with the
   screen receipt. The specialist can still reopen it.

Bounded by the caller's input cap and deadline, the scoped GET/POST budgets,
the run's request ceiling, and the constant-response gate (enforce mode skips
gated routes). Gated by ``AGENT_SERVER_INJECTION_SCREEN``.
"""

from __future__ import annotations

import json
import logging
import secrets
import time
from typing import Any, Iterable
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

SPECIALIST = "server_injection"
_CLASS_TITLES = {
    "ssti": "Server-side template injection",
    "command_injection": "OS command injection",
    "path_traversal": "Path traversal",
}


def screen_enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_SERVER_INJECTION_SCREEN", True))


def max_inputs_per_batch() -> int:
    from app.core.config import settings

    try:
        return max(1, min(int(getattr(settings, "AGENT_SERVER_INJECTION_SCREEN_MAX_INPUTS", 12)), 64))
    except (TypeError, ValueError):
        return 12


def _screen_classes() -> frozenset[str]:
    from app.services.agent.vulnerability_catalog import SCREEN_CLASSES

    return frozenset(SCREEN_CLASSES)


def _input_key(cell: dict[str, Any]) -> tuple[str, str, str, str, str]:
    return (str(cell.get("host") or ""), str(cell.get("method") or "GET").upper(),
            str(cell.get("path") or ""), str(cell.get("parameter") or ""),
            str(cell.get("identity") or "anonymous"))


def _supported_shape(cell: dict[str, Any]) -> bool:
    method = str(cell.get("method") or "").upper()
    location = str(cell.get("parameter") or "").partition(":")[0]
    if method == "GET" and location == "query":
        return True
    return (method == "POST" and location in {"body_form", "body_json"}
            and cell.get("observation_source") == "browser_traffic"
            and bool(cell.get("capture_id")))


def pending_screen_cells(brain: Any, *, target: str = "") -> list[dict[str, Any]]:
    """Open SSTI/command/traversal cells that have not had a first pass."""
    from app.services.agent.coverage_cells import CELL_OPEN
    from app.services.agent.parameter_inventory import _origin
    from app.services.agent.tester_loop import OBSERVED_INPUT_SOURCES

    active_origin = _origin(target) if target else ""
    if target and not active_origin:
        return []
    scheme = urlsplit(active_origin).scheme if active_origin else ""
    cells = (brain.get("coverage_cells", []) if isinstance(brain, dict)
             else getattr(brain, "coverage_cells", [])) or []
    classes = _screen_classes()
    now = time.time()
    return [
        cell for cell in cells
        if isinstance(cell, dict)
        and cell.get("source") == "parameter_inventory"
        and cell.get("test_type") in classes
        and cell.get("observation_source") in OBSERVED_INPUT_SOURCES
        and _supported_shape(cell)
        and (cell.get("status") in CELL_OPEN
             or (cell.get("status") == "leased"
                 and float(cell.get("lease_deadline") or 0) <= now))
        and not cell.get("first_pass_outcome")
        and not cell.get("candidate_id")
        and not cell.get("probe_artifact_ids")
        and (not active_origin
             or _origin(f"{scheme}://{cell.get('host') or ''}") == active_origin)
    ]


def current_leads(manager: Any) -> list[Any]:
    """Passive leads already in this run's book; never refreshes or sends traffic."""
    try:
        from app.services.agent import passive_signals

        if not passive_signals.enabled():
            return []
        organization_id, session_id = passive_signals._context_ids()
        if not organization_id or not session_id:
            return []
        with passive_signals._BOOKS_LOCK:
            book = passive_signals._BOOKS.get((str(organization_id), str(session_id)))
        if book is None:
            return []
        with book._lock:
            return list(book.leads.values())
    except Exception:
        logger.debug("passive leads unavailable for the screen", exc_info=True)
        return []


def plan_inputs(cells: Iterable[dict[str, Any]], leads: Iterable[Any] = ()) -> list[list[dict[str, Any]]]:
    """Group pending cells per input; best evidence first. Applies lead boosts."""
    from app.services.agent.vulnerability_catalog import lead_classes

    leads = list(leads or [])
    groups: dict[tuple, list[dict[str, Any]]] = {}
    for cell in cells:
        groups.setdefault(_input_key(cell), []).append(cell)
    for key, group in groups.items():
        if not leads:
            break
        location, _, name = key[3].partition(":")
        raised = lead_classes({"method": key[1], "path": key[2], "name": name,
                               "location": location}, leads)
        for cell in group:
            if cell.get("test_type") in raised:
                cell["priority_rank"] = 0
                cell["lead_boost"] = True
    return sorted(groups.values(), key=lambda group: (
        min(int(cell.get("priority_rank", 2)) for cell in group),
        sum(int(cell.get("priority_rank", 2)) for cell in group),
        _input_key(group[0])[2], _input_key(group[0])[3],
    ))


def _budget_error(error: str) -> bool:
    return ("budget exhausted" in error or "request_ceiling" in error
            or "BudgetExhausted" in error)


async def _invoke(manager: Any, name: str, kwargs: dict[str, Any]) -> Any:
    from app.services.agent.observed_input_batch import _invoke as invoke

    return await invoke(manager, name, kwargs)


def _close(cell: dict[str, Any], *, outcome: str, reason: str, evidence_id: str = "",
           status: str | None = None) -> None:
    cell["first_pass_outcome"] = outcome
    cell["first_pass_reason"] = reason[:300]
    cell["first_pass_at"] = time.time()
    cell["first_pass_attempts"] = int(cell.get("first_pass_attempts") or 0) + 1
    if evidence_id:
        cell["first_pass_evidence_id"] = evidence_id
        cell["first_pass_evidence_source"] = "local"
        cell["evidence_ids"] = list(dict.fromkeys([*(cell.get("evidence_ids") or []),
                                                   evidence_id]))[:30]
    if status:
        cell["status"] = status
        cell["reason"] = reason[:500]
    for key in ("lease_id", "lease_owner", "task_lease_id"):
        cell[key] = ""
    for key in ("lease_started_at", "lease_deadline"):
        cell[key] = 0.0


async def run_server_injection_screen(
    manager: Any, *, target: str = "", max_inputs: int | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Screen up to ``max_inputs`` observed inputs; escalate only on evidence."""
    from app.services.agent.constant_gate import gate_enabled, gate_for_target
    from app.services.agent.coverage_cells import (
        claim_coverage_cell_leases, release_coverage_cell_lease,
    )
    from app.services.agent.engagement_brain import engagement_brain_from_dict
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.observed_input_batch import _identity_unavailable
    from app.services.agent.parameter_inventory import _origin
    from app.services.agent.request_budget import active as active_request_budget
    from app.services.agent.scoped_assessment.browser_actions import allowed_discovery_path
    from app.services.agent.scoped_assessment.injection_probe import new_factors
    from app.services.agent.tester_loop import OBSERVED_INPUT_SOURCES
    from app.services.agent.write_ledger import replay_approved

    summary: dict[str, Any] = {
        "inputs": 0, "requests": 0, "screen_requests": 0, "escalations": 0,
        "outcomes": {}, "results": [], "remaining": 0,
    }
    if not screen_enabled():
        summary["skipped"] = "disabled"
        return summary
    if not callable(getattr(manager, "_run_injection_screen", None)):
        summary["skipped"] = "unsupported_manager"
        return summary
    limit = max(1, int(max_inputs if max_inputs is not None else max_inputs_per_batch()))
    cmap = getattr(manager, "_capability_map", None) or {}
    active_target = str(target or getattr(manager, "_fallback_target", "") or cmap.get("target") or "")
    active_origin = _origin(active_target)
    scoped_origin = _origin(str(cmap.get("target") or cmap.get("scope") or ""))
    if not active_origin or scoped_origin != active_origin:
        summary["skipped"] = "assessment_target_mismatch"
        return summary
    scheme = urlsplit(active_origin).scheme
    leads = current_leads(manager)

    def outcome(name: str) -> None:
        summary["outcomes"][name] = summary["outcomes"].get(name, 0) + 1

    while summary["inputs"] < limit:
        if deadline is not None and time.monotonic() > deadline - 5:
            break
        budget = active_request_budget()
        if budget is not None and budget.exhausted:
            summary["request_ceiling_reached"] = True
            break
        brain = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
        groups = plan_inputs(pending_screen_cells(brain, target=active_target), leads)
        if not groups:
            break
        group = groups[0]
        first = group[0]
        method = str(first.get("method") or "GET").upper()
        path = str(first.get("path") or "/")
        url = active_origin + path
        identity = str(first.get("identity") or "anonymous")
        location, _, parameter = str(first.get("parameter") or "").partition(":")
        blocked = ""
        if _origin(f"{scheme}://{first.get('host') or ''}") != active_origin:
            blocked = "scope_mismatch"
        elif not allowed_discovery_path(path):
            blocked = "unsafe_route_name"
        elif gate_enabled() and gate_for_target(getattr(manager, "_engagement_brain", None), url):
            blocked = "constant_response_gate"
        elif method == "POST" and not replay_approved(manager, path):
            blocked = "post_path_not_approved"
        elif _identity_unavailable(manager, first, active_origin):
            blocked = "identity_unavailable"
        if blocked:
            for cell in group:
                _close(cell, outcome="unattempted", status="blocked",
                       reason=f"Server-side screen not run: {blocked}")
                cell["first_pass_blocked_reason"] = blocked
                outcome("unattempted")
            manager._engagement_brain = brain.to_dict()
            summary["inputs"] += 1
            continue
        leases = {}
        for cell in group:
            lease = claim_coverage_cell_leases(
                brain, [SPECIALIST], allowed_observation_sources=OBSERVED_INPUT_SOURCES,
                allowed_test_types=_screen_classes(),
                allowed_cell_ids=frozenset({cell["id"]}), first_pass_only=True,
                lease_seconds=600,
            ).get(SPECIALIST)
            if lease is not None:
                leases[cell["test_type"]] = lease
        cells = {row["test_type"]: row for row in brain.coverage_cells
                 if row.get("id") in {lease.coverage_cell_id for lease in leases.values()}}
        if not leases:
            # Another worker holds them, or they belong to a different lane.
            for cell in group:
                cell["first_pass_outcome"] = "unattempted"
                cell["first_pass_reason"] = "Server-side screen could not lease this input"
            manager._engagement_brain = brain.to_dict()
            summary["inputs"] += 1
            continue
        manager._engagement_brain = brain.to_dict()
        classes = tuple(name for name in ("ssti", "command_injection", "path_traversal")
                        if name in leases)
        nonce = secrets.token_hex(8)
        factors = new_factors()
        screen: dict[str, Any] = {}
        evidence_id = ""
        error = ""
        context = ""
        try:
            from app.services.agent.observed_input_batch import first_pass_get_context

            token = first_pass_get_context.set(True)
            try:
                screen, context = await manager._run_injection_screen(
                    cells[classes[0]], url, parameter, classes, nonce, factors, identity,
                    scoped_origin=active_origin,
                )
            finally:
                first_pass_get_context.reset(token)
            evidence_id = evidence_store(manager).record(
                "scoped_injection_screen",
                {"parameter": parameter, "location": location, "path": path,
                 "request_context": context, "nonce": nonce, **screen},
                target=url, identity=identity,
                coverage_cell_id=cells[classes[0]]["id"], test_type=",".join(classes),
                capture_id=str(first.get("capture_id") or ""), success=False,
            )
            summary["requests"] += int(screen.get("requests_sent") or 0)
            summary["screen_requests"] += int(screen.get("requests_sent") or 0)
        except (ValueError, OSError) as exc:
            error = f"{type(exc).__name__}: {str(exc)[:160]}"
        except Exception as exc:  # never let one input stop the batch
            if "BudgetExhausted" not in type(exc).__name__:
                logger.exception("Server-side screen failed for %s %s", path, parameter)
            error = type(exc).__name__
        live = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
        escalate: list[str] = []
        for name in classes:
            cell = next((row for row in live.coverage_cells
                         if row.get("id") == leases[name].coverage_cell_id), None)
            if cell is None or cell.get("lease_id") != leases[name].id:
                continue
            row = (screen.get("classes") or {}).get(name) or {}
            cell["screen"] = {"evidence_id": evidence_id, "signal": bool(row.get("signal")),
                              "differential": list(row.get("differential") or [])}
            if error:
                reason = "Server-side screen failed: " + error
                release_coverage_cell_lease(live, leases[name], reason=reason)
                if _budget_error(error):
                    # Not run because the run's budget is spent: leave it
                    # open and untested, never closed or failed.
                    cell["status"] = "untested"
                    cell["reason"] = "Server-side screen not run: request budget spent"
                    outcome("not_run_budget")
                    continue
                cell["first_pass_outcome"] = "unattempted"
                cell["first_pass_reason"] = reason[:300]
                cell["first_pass_at"] = time.time()
                if "observed_query_baseline_missing" in error:
                    cell["first_pass_blocked_reason"] = "observed_query_baseline_missing"
                outcome("unattempted")
                continue
            strong = int(cell.get("priority_rank", 2)) == 0
            if row.get("escalate") or strong:
                # Keep the lease: the full probe below needs it.
                escalate.append(name)
                continue
            _close(cell, outcome="tested_clean", status="tested_clean", evidence_id=evidence_id,
                   reason=("Differential screen: no computed/known-file signal and no "
                           "response change beyond echo versus the inert control"))
            outcome("tested_clean")
            summary["results"].append({"coverage_cell_id": cell["id"], "test_type": name,
                                       "outcome": "tested_clean", "evidence_id": evidence_id})
        manager._engagement_brain = live.to_dict()
        summary["inputs"] += 1
        if error and _budget_error(error):
            summary["request_ceiling_reached"] = True
            break
        for name in escalate:
            if deadline is not None and time.monotonic() > deadline - 5:
                break
            await _escalate(manager, leases[name], name, screen, evidence_id,
                            active_origin, summary, outcome)
    brain = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
    summary["remaining"] = len(pending_screen_cells(brain, target=active_target))
    return summary


async def _escalate(manager: Any, lease: Any, test_type: str, screen: dict, screen_id: str,
                    active_origin: str, summary: dict, outcome: Any) -> None:
    """Run the full fixed-recipe proof for one class; hand a proof to verification."""
    from app.services.agent.coverage_cells import release_coverage_cell_lease
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    summary["escalations"] += 1
    result: Any = {}
    try:
        result = await _invoke(manager, "scoped_injection_probe_assigned", {
            "coverage_cell_id": lease.coverage_cell_id, "coverage_lease_id": lease.id,
        })
    except Exception as exc:
        logger.exception("Server-side escalation failed for %s", lease.coverage_cell_id)
        result = {"success": False, "error": type(exc).__name__}
    if not isinstance(result, dict):
        result = {"success": False, "error": "unexpected_result"}
    probe = result.get("probe_result") or {}
    sent = 1 + len(probe.get("probes") or []) if result.get("success") else 0
    summary["requests"] += sent
    live = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
    cell = next((row for row in live.coverage_cells if row.get("id") == lease.coverage_cell_id), None)
    if cell is None:
        return
    evidence_id = str(result.get("evidence_id") or "")
    row = (screen.get("classes") or {}).get(test_type) or {}
    why = ("screen signal" if row.get("signal") else
           "screen differential: " + ",".join(row.get("differential") or [])
           if row.get("differential") else "strong prior evidence for this class")
    candidate_id = ""
    handoff_error = ""
    if result.get("success") is not True:
        reason = f"Full {test_type} probe did not run ({why}): {str(result.get('error') or '')[:120]}"
        _close(cell, outcome="unattempted", reason=reason, status="inconclusive")
        outcome("unattempted")
        manager._engagement_brain = live.to_dict()
        summary["results"].append({"coverage_cell_id": cell["id"], "test_type": test_type,
                                   "outcome": "unattempted", "evidence_id": screen_id})
        return
    if result.get("proof_confirmed") is True and evidence_id:
        manager._engagement_brain = live.to_dict()
        method = str(cell.get("method") or "GET").upper()
        parameter = str(cell.get("parameter") or "").partition(":")[2]
        try:
            submission = await _invoke(manager, "submit_finding_candidate", {
                "title": f"{_CLASS_TITLES[test_type]} on {method} {cell['path']} ({parameter})",
                "description": ("Deterministic server-side screen escalated to the fixed "
                                f"recipe proof ({why}); the server returned the "
                                + ("known file signature." if test_type == "path_traversal"
                                   else "computed product of fresh random factors.")),
                "target": active_origin + str(cell["path"]),
                "evidence": f"Proof receipt {evidence_id}; screen receipt {screen_id}",
                "specialist": SPECIALIST,
                "coverage_cell_id": cell["id"],
                "evidence_ids": [evidence_id],
                "vulnerability_class": test_type,
            })
            if isinstance(submission, str):
                try:
                    submission = json.loads(submission)
                except ValueError:
                    submission = {}
            if isinstance(submission, dict) and submission.get("error"):
                handoff_error = str(submission["error"])[:200]
        except Exception as exc:
            logger.exception("Server-side candidate handoff failed for %s", cell["id"])
            handoff_error = type(exc).__name__
        live = engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))
        cell = next((row for row in live.coverage_cells if row.get("id") == lease.coverage_cell_id), None)
        if cell is None:
            return
        candidate_id = next((str(row.get("id") or "") for row in live.candidates
                             if isinstance(row, dict)
                             and row.get("coverage_cell_id") == cell["id"]
                             and evidence_id in (row.get("evidence_ids") or [])), "")
        if cell.get("lease_id") == lease.id:
            release_coverage_cell_lease(live, lease, verdict="proven",
                                        evidence_ids=[evidence_id], candidate_id=candidate_id,
                                        reason="Server-side proof signal; independent verification required")
        cell["first_pass_outcome"] = "proof_signal"
        cell["first_pass_reason"] = "Execution-owned proof signal; fresh verification required"
        cell["first_pass_at"] = time.time()
        cell["first_pass_evidence_id"] = evidence_id
        cell["first_pass_evidence_source"] = "local"
        cell["first_pass_attempts"] = int(cell.get("first_pass_attempts") or 0) + 1
        if candidate_id:
            cell["candidate_id"] = candidate_id
        if handoff_error or not candidate_id:
            cell["first_pass_candidate_handoff_error"] = handoff_error or "candidate_not_persisted"
        outcome("proof_signal")
    else:
        reason = f"Full {test_type} recipes ran after {why}; no signal"
        if cell.get("lease_id") == lease.id:
            release_coverage_cell_lease(live, lease, evidence_ids=[evidence_id], reason=reason)
        # Every fixed recipe ran with a control and none showed the signal.
        _close(cell, outcome="tested_clean", status="tested_clean",
               evidence_id=evidence_id, reason=reason)
        outcome("tested_clean")
    manager._engagement_brain = live.to_dict()
    summary["results"].append({"coverage_cell_id": cell["id"], "test_type": test_type,
                               "outcome": cell.get("first_pass_outcome"),
                               "evidence_id": evidence_id, "candidate_id": candidate_id,
                               "candidate_handoff_error": handoff_error})
