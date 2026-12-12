"""
Curious-tester control loop.

Joshua (the scheduler) must observe, enumerate, and hunt unknown bugs — not
fingerprint and stop. A 404 / empty root is a reason to brute directories, not
to declare the host clean. Parameter mining and fireteam dispatch are required
before complete on web targets.

Known-CVE spray (Nuclei) is coverage leftover, never a substitute for this loop.
Informational Nuclei (tech/exposure/panel) runs as a parallel recon stream
(`nuclei_recon`) and does not count as that leftover coverage pass.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set
from urllib.parse import urlparse

import logging

logger = logging.getLogger(__name__)

_CRAWL_TOOLS = {
    "execute_interceptor",
    "execute_deep_crawl",
    "scoped_browser_crawl",
    "recon_worker:katana_urls",
    "execute_katana",
}
_DIR_BRUTE_TOOLS = {
    "execute_feroxbuster",
    "execute_ffuf",
    "recon_worker:ferox_dirs",
}
_PARAM_TOOLS = {
    "discover_parameters",
    "execute_arjun",
}
_BRAIN_TOOLS = {"sync_engagement_brain", "fireteam_dispatch"}
_JS_SURFACE_TOOLS = ("fingerprint_api", "fetch_lazy_chunks", "extract_js_endpoints")

_404_TEXT_RE = re.compile(
    r"\b(404|not found|doesn'?t exist|does not exist|page not found|cannot get|no route)\b",
    re.I,
)
_WEB_HINT_RE = re.compile(r"https?://|\bwww\.|\.(com|net|io|org|app)\b", re.I)
OBSERVED_INPUT_SOURCES = frozenset({
    "observed_form", "form_action", "captured_api", "browser_traffic",
    "browser_request", "page_url", "browser_link", "api_endpoint",
    "application_operation",
})


def _steps(trace: Optional[Iterable[Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for step in trace or []:
        if isinstance(step, dict):
            out.append(step)
    return out


def normalized_tools_run(trace: Optional[Iterable[Any]]) -> Set[str]:
    """Tool names plus aliases (recon_worker:ferox_dirs ≡ execute_feroxbuster)."""
    names: Set[str] = set()
    for step in _steps(trace):
        # A timed-out crawl or scanner is an attempt, not coverage. Counting it
        # as completed lets the agent skip the browser fallback and testing.
        if step.get("success") is False:
            continue
        name = str(step.get("tool_name") or "").strip()
        if not name:
            continue
        names.add(name)
        args = step.get("tool_args") or {}
        pack = ""
        kinds: Sequence[Any] = []
        if isinstance(args, dict):
            pack = str(args.get("pack") or "").lower()
            raw_kinds = args.get("kinds") or []
            if isinstance(raw_kinds, str):
                kinds = [raw_kinds]
            elif isinstance(raw_kinds, (list, tuple)):
                kinds = raw_kinds
        kinds_blob = " ".join(str(k) for k in kinds).lower()
        if name == "spawn_recon_workers":
            if pack in ("enrich", "full") or "ferox" in kinds_blob:
                names.add("dir_brute_started")
            if pack in ("enrich", "full") or "katana" in kinds_blob:
                names.add("crawl_enrich_started")
        if name == "recon_worker:ferox_dirs":
            names.add("execute_feroxbuster")
        if name == "recon_worker:katana_urls":
            names.add("execute_katana")
        if name == "execute_interceptor":
            names.add("execute_deep_crawl")
        if (name == "scoped_browser_assessment" and isinstance(args, dict)
                and args.get("operation") in ("crawl", "inspect_js")):
            names.add("scoped_browser_crawl")
    return names


def _kickoff_step(trace: Optional[Iterable[Any]]) -> Dict[str, Any]:
    for step in _steps(trace):
        if step.get("tool_name") == "assessment_kickoff":
            return step
    return {}


def surface_looks_empty(state: Optional[Dict[str, Any]] = None) -> bool:
    """True when the root looks like 404 / forbidden / empty — brute dirs."""
    state = state or {}
    if state.get("needs_dir_brute"):
        return True
    args = (_kickoff_step(state.get("execution_trace")).get("tool_args") or {})
    if isinstance(args, dict) and args.get("needs_dir_brute"):
        return True
    status = args.get("root_status") if isinstance(args, dict) else None
    try:
        if int(status) in (404, 403, 410):
            return True
    except (TypeError, ValueError):
        pass
    blob = " ".join(
        [
            str((_kickoff_step(state.get("execution_trace")).get("tool_output") or ""))[:1500],
            str(state.get("kickoff_brief") or "")[:1500],
        ]
    )
    if re.search(r"Root:\s*status=40[134]", blob) or _404_TEXT_RE.search(blob[:400]):
        return True
    cmap = state.get("capability_map") or {}
    pages = cmap.get("pages_visited") or []
    apis = cmap.get("api_endpoints") or []
    if cmap and not pages and not apis:
        return True
    notes = " ".join(str(n) for n in (cmap.get("notes") or [])[:6])
    if "thin" in notes.lower() and len(pages) <= 1 and not apis:
        return True
    return False


def is_web_target(state: Optional[Dict[str, Any]] = None) -> bool:
    state = state or {}
    cmap = state.get("capability_map") or {}
    if cmap:
        return True
    target = primary_web_target(state)
    if target:
        return True
    blob = " ".join(
        [
            str(state.get("objective") or ""),
            str(state.get("original_objective") or ""),
            str((state.get("target_info") or {}).get("primary_target") or ""),
        ]
    )
    return bool(_WEB_HINT_RE.search(blob) or "http" in blob.lower())


def primary_web_target(state: Optional[Dict[str, Any]] = None) -> str:
    state = state or {}
    info = state.get("target_info") or {}
    for raw in (
        info.get("primary_target"),
        (state.get("capability_map") or {}).get("target"),
        state.get("objective"),
        state.get("original_objective"),
    ):
        text = str(raw or "").strip()
        if not text:
            continue
        if text.startswith("http://") or text.startswith("https://"):
            return text.split()[0].rstrip(".,)")
        m = re.search(r"https?://[^\s\"']+", text)
        if m:
            return m.group(0).rstrip(".,)")
        parsed = urlparse("https://" + text.split()[0])
        if parsed.netloc and "." in parsed.netloc:
            return f"https://{parsed.netloc}"
    return ""


def observed_input_signature(state: Optional[Dict[str, Any]] = None) -> str:
    """Stable, value-free key for browser-observed inputs ready for a hunt wave."""
    cmap = (state or {}).get("capability_map") or {}
    if not isinstance(cmap, dict) or not cmap.get("target"):
        return ""
    from app.services.agent.parameter_inventory import _origin, collect_parameter_inventory

    active_origin = _origin(primary_web_target(state))
    if (not active_origin or _origin(str(cmap.get("target") or "")) != active_origin
            or (cmap.get("scope") and _origin(str(cmap["scope"])) != active_origin)):
        return ""

    inputs = sorted({
        (
            row["host"], row["method"], row["path"], row["location"],
            row["name"], row["identity"],
        )
        for row in collect_parameter_inventory(cmap)
        if row.get("testable") and row.get("source") in OBSERVED_INPUT_SOURCES
    })
    if not inputs:
        return ""
    return hashlib.sha256(json.dumps(inputs, separators=(",", ":")).encode()).hexdigest()[:16]


def _dispatched_input_signature(trace: List[Dict[str, Any]], signature: str) -> bool:
    return bool(signature) and any(
        step.get("tool_name") == "fireteam_dispatch"
        and (step.get("tool_args") or {}).get("surface_signature") == signature
        for step in trace
    )


def _full_fireteam_completed(trace: List[Dict[str, Any]]) -> bool:
    return any(
        step.get("tool_name") == "fireteam_dispatch"
        and step.get("success") is not False
        and (step.get("tool_args") or {}).get("mode") not in {
            "observed_inputs", "cms_followup", "coverage_followup",
        }
        and not (step.get("tool_args") or {}).get("surface_signature")
        for step in trace
    )


def cms_followup_product(state: Optional[Dict[str, Any]] = None) -> str:
    """Return a CMS with a concrete fingerprint in current assessment state."""
    state = state or {}
    from app.services.agent.wordpress_surface import wordpress_detected

    if wordpress_detected(state):
        return "WordPress"
    cmap = state.get("capability_map") or {}
    info = state.get("target_info") or {}
    signals = [
        *(info.get("technologies") or []),
        *((cmap.get("notes") or []) if isinstance(cmap, dict) else []),
        *((cmap.get("capabilities") or []) if isinstance(cmap, dict) else []),
    ]
    blob = " ".join(str(item) for item in signals)
    for product in ("Drupal", "Joomla", "Magento"):
        if re.search(rf"\b{product}\b", blob, re.I):
            return product
    return ""


def _cms_followup_dispatched(trace: List[Dict[str, Any]]) -> bool:
    return any(
        step.get("tool_name") == "fireteam_dispatch"
        and "cms_followup" in ((step.get("tool_args") or {}).get("specialists") or [])
        for step in trace
    )


def _untested_observed_input_count(state: Dict[str, Any]) -> int:
    brain = state.get("engagement_brain") or {}
    return sum(
        1
        for cell in (brain.get("coverage_cells") or [])
        if isinstance(cell, dict)
        and cell.get("source") == "parameter_inventory"
        and cell.get("observation_source") in OBSERVED_INPUT_SOURCES
        and cell.get("specialist") in {"xss", "sqli"}
        and cell.get("status") == "untested"
    )


def _pending_first_pass_count(state: Dict[str, Any]) -> int:
    from app.services.agent.observed_input_batch import pending_first_pass_cells

    target = primary_web_target(state)
    return len(pending_first_pass_cells(
        state.get("engagement_brain") or {}, target=target,
    )) + len(_resumable_identity_first_pass_cells(state, target))


def _resumable_identity_first_pass_cells(
    state: Dict[str, Any], target: str,
) -> List[Dict[str, Any]]:
    """Requeue auth-blocked inputs when the run gains a proven legacy session."""
    from app.services.agent.parameter_inventory import _origin

    auth = state.get("auth_session") or {}
    if (not isinstance(auth, dict) or auth.get("authenticated") is not True
            or not target or _origin(str(auth.get("target") or "")) != _origin(target)):
        return []
    active_origin = _origin(target)
    scheme = urlparse(active_origin).scheme
    return [
        cell for cell in ((state.get("engagement_brain") or {}).get("coverage_cells") or [])
        if isinstance(cell, dict)
        and cell.get("source") == "parameter_inventory"
        and cell.get("test_type") in {"sqli", "xss"}
        and cell.get("identity") == "legacy"
        and cell.get("status") == "blocked"
        and cell.get("first_pass_blocked_reason") == "identity_unavailable"
        and _origin(f"{scheme}://{cell.get('host') or ''}") == active_origin
    ]


def _observed_input_batch_step(
    state: Dict[str, Any], trace: List[Dict[str, Any]], signature: str,
) -> Optional[Dict[str, Any]]:
    from app.services.agent.observed_input_batch import (
        FIRST_PASS_START_MARGIN_SECONDS, pending_first_pass_cells,
    )
    from app.services.agent.orchestrator import _turn_deadline_var
    import time

    turn_deadline = _turn_deadline_var.get(None)
    # A browser approval can remain pending for five minutes. Start no new
    # first-pass batch unless verification still has room after that wait.
    if (turn_deadline is not None and
            turn_deadline - time.monotonic() <= FIRST_PASS_START_MARGIN_SECONDS):
        return None

    pending_cells = pending_first_pass_cells(
        state.get("engagement_brain") or {}, target=primary_web_target(state),
    )
    resumable = _resumable_identity_first_pass_cells(state, primary_web_target(state))
    pending_cells.extend(resumable)
    if not pending_cells:
        return None
    # A saved coverage queue can outlive the capability-map inventory used to
    # create its surface signature. Resume its exact cells instead of silently
    # handing them back to the model when that inventory is absent.
    if not signature:
        signature = "saved-coverage"
    # The queue count can stay flat or grow when crawling discovers new inputs
    # while a batch is running. Compare the actual pending work instead.
    resumable_ids = {str(cell.get("id") or "") for cell in resumable}
    pending_signature = hashlib.sha256(json.dumps(sorted(
        (str(cell.get("id") or "|".join(str(cell.get(key) or "") for key in (
            "host", "method", "path", "parameter", "test_type",
        ))) + ":" + str(cell.get("first_pass_attempts") or 0)
         + (":identity-ready" if str(cell.get("id") or "") in resumable_ids else ""))
        for cell in pending_cells
    ), separators=(",", ":")).encode()).hexdigest()[:16]
    prior = next((
        step for step in reversed(trace)
        if step.get("tool_name") == "probe_observed_input_batch"
        and (step.get("tool_args") or {}).get("surface_signature") == signature
    ), None)
    # Avoid a tight retry loop only when the same exact queue failed or made
    # no progress. A newly discovered input deserves its own first pass.
    if prior and (prior.get("tool_args") or {}).get("pending_batch_signature") == pending_signature:
        # A failed tool call has not tested the queue. Retry it once; a second
        # failure yields to the normal scheduler without claiming clean coverage.
        failures = sum(
            step.get("tool_name") == "probe_observed_input_batch"
            and (step.get("tool_args") or {}).get("surface_signature") == signature
            and (step.get("tool_args") or {}).get("pending_batch_signature") == pending_signature
            and step.get("success") is False
            for step in trace
        )
        if prior.get("success") is not False or failures >= 2:
            return None
    return {
        "tool_name": "probe_observed_input_batch",
        "tool_args": {
            "max_checks": 32, "max_seconds": 180,
            "target": primary_web_target(state),
            "surface_signature": signature,
            "pending_batch_signature": pending_signature,
            "pending_input_count": len(pending_cells),
        },
        "thought": "Run bounded SQLi and XSS first passes across observed inputs before deeper specialist work.",
    }


# Classes whose independent verifier is a scripted replay of a hunter receipt
# (no LLM), so a pending candidate can be verified as a forced step.
DETERMINISTIC_REPLAY_CLASSES = frozenset({
    "exposure",
    "sql_injection", "xss", "crlf", "open_redirect", "cors", "race_condition",
    "dom_open_redirect", "client_template_injection", "client_prototype_pollution",
    "ssti", "command_injection", "path_traversal", "nosql", "csrf", "jwt",
    # Deterministic rechecks (hygiene_checks.py).
    "missing_hsts", "cookie_httponly", "password_autocomplete", "request_url_override",
    "url_override_access_bypass",
})


VERIFY_BATCH = 4


def verification_priority(candidate: Dict[str, Any]) -> int:
    """Lower first: reproduced, complete proof packet, scripted class verifier,
    the rest, and incomplete packets last."""
    if (candidate.get("reproduction") or {}).get("status") == "reproduced":
        return 0
    packet = candidate.get("proof_packet") or {}
    if packet.get("complete"):
        return 1
    library = (candidate.get("vulnerability_class") == "known_cve"
               and candidate.get("test_type") == "vulnerable_js_library")
    if (candidate.get("vulnerability_class") in DETERMINISTIC_REPLAY_CLASSES
            or candidate.get("specialist") in {"sqli", "xss"} or library):
        return 2
    if packet and not packet.get("complete"):
        return 4
    return 3


def _verify_attempts(trace: List[Dict[str, Any]], candidate_id: str, revision: int) -> int:
    count = 0
    for step in trace:
        if step.get("tool_name") != "independent_verify":
            continue
        args = step.get("tool_args") or {}
        batch = [c for c in str(args.get("candidate_ids") or "").split(",") if c]
        if candidate_id in batch or (args.get("candidate_id") == candidate_id
                                     and int(args.get("candidate_revision") or 1) == revision):
            count += 1
    return count


def _pending_candidate_verify_step(
    state: Dict[str, Any], trace: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Every pending candidate that cites evidence, best-supported first, in
    parallel batches. Only scripted classes used to be verified here, one per
    step; the rest waited for the model to ask."""
    eligible = []
    for candidate in ((state.get("engagement_brain") or {}).get("candidates") or []):
        if not isinstance(candidate, dict) or candidate.get("status") != "pending":
            continue
        candidate_id = str(candidate.get("id") or "")
        revision = max(1, int(candidate.get("revision") or 1))
        priority = verification_priority(candidate)
        # Scripted class verifiers find their own receipts; a model verifier
        # needs something cited to work from.
        if not candidate_id or (priority > 2 and not candidate.get("evidence_ids")):
            continue
        if _verify_attempts(trace, candidate_id, revision) >= 2:
            continue
        eligible.append((priority, candidate_id, revision))
    if not eligible:
        return None
    eligible.sort(key=lambda row: row[0])
    batch = eligible[:VERIFY_BATCH]
    _priority, first_id, first_revision = batch[0]
    args: Dict[str, Any] = {"candidate_id": first_id, "candidate_revision": first_revision,
                            "max_parallel": 3 if len(batch) > 1 else 1}
    if len(batch) > 1:
        args["candidate_ids"] = ",".join(cid for _p, cid, _r in batch)
    return {
        "tool_name": "independent_verify",
        "tool_args": args,
        "thought": (f"Verify {len(batch)} pending finding(s), best-supported first, before more "
                    "discovery work."),
    }


def _unsubmitted_first_pass_proofs(
    state: Dict[str, Any], target: str,
) -> List[Dict[str, Any]]:
    """Find proof receipts that never made it across the candidate handoff."""
    from app.services.agent.parameter_inventory import _origin

    active_origin = _origin(target)
    if not active_origin:
        return []
    scheme = urlparse(active_origin).scheme
    brain = state.get("engagement_brain") or {}
    candidates = [row for row in (brain.get("candidates") or [])
                  if isinstance(row, dict)]
    return [
        cell for cell in (brain.get("coverage_cells") or [])
        if isinstance(cell, dict)
        and cell.get("source") == "parameter_inventory"
        and cell.get("test_type") in {"sqli", "xss"}
        and cell.get("specialist") == cell.get("test_type")
        and cell.get("first_pass_outcome") == "proof_signal"
        and cell.get("first_pass_evidence_id")
        and cell.get("id")
        and not any(
            row.get("coverage_cell_id") == cell["id"]
            and cell["first_pass_evidence_id"] in (row.get("evidence_ids") or [])
            for row in candidates
        )
        and str(cell.get("path") or "").startswith("/")
        and _origin(f"{scheme}://{cell.get('host') or ''}") == active_origin
    ]


def _first_pass_candidate_gaps(
    state: Dict[str, Any], target: str,
) -> List[Dict[str, str]]:
    """Keep local retries and service proof handoffs distinct in the checklist."""
    trace = _steps(state.get("execution_trace"))
    local, service, exhausted = 0, 0, 0
    for cell in _unsubmitted_first_pass_proofs(state, target):
        proof_id = str(cell["first_pass_evidence_id"])
        is_service = (
            cell.get("first_pass_evidence_source") == "service"
            or (not cell.get("first_pass_evidence_source")
                and proof_id in (cell.get("service_probe_artifact_ids") or []))
        )
        if is_service:
            service += 1
            continue
        attempts = sum(
            step.get("tool_name") == "submit_finding_candidate"
            and (step.get("tool_args") or {}).get("coverage_cell_id") == cell["id"]
            and proof_id in ((step.get("tool_args") or {}).get("evidence_ids") or [])
            for step in trace
        )
        if attempts >= 2:
            exhausted += 1
        else:
            local += 1
    gaps = []
    if local:
        gaps.append({
            "id": "candidate_handoff",
            "title": f"{local} positive input proofs lack finding candidates",
            "next": "submit_finding_candidate with each saved local proof receipt",
        })
    if exhausted:
        gaps.append({
            "id": "candidate_handoff_exhausted",
            "title": f"{exhausted} local proof handoffs failed twice",
            "next": "Inspect the candidate submission errors and saved first_pass_evidence_id",
        })
    if service:
        gaps.append({
            "id": "service_candidate_handoff",
            "title": f"{service} scoped service proof signals lack candidates",
            "next": "Submit through scoped_assessment_candidate with the service artifact and verification recipe",
        })
    return gaps


def _failed_first_pass_handoffs(
    state: Dict[str, Any], target: str,
) -> List[Dict[str, Any]]:
    """Find attempted probe handoffs that never produced a proof receipt."""
    from app.services.agent.parameter_inventory import _origin

    active_origin = _origin(target)
    if not active_origin:
        return []
    scheme = urlparse(active_origin).scheme
    return [
        cell for cell in ((state.get("engagement_brain") or {}).get("coverage_cells") or [])
        if isinstance(cell, dict)
        and cell.get("source") == "parameter_inventory"
        and cell.get("test_type") in {"sqli", "xss"}
        and cell.get("first_pass_outcome") == "unattempted"
        and cell.get("first_pass_handoff_error")
        and _origin(f"{scheme}://{cell.get('host') or ''}") == active_origin
    ]


def _pending_first_pass_candidate_step(
    state: Dict[str, Any], trace: List[Dict[str, Any]], target: str,
) -> Optional[Dict[str, Any]]:
    from app.services.agent.parameter_inventory import _origin

    active_origin = _origin(target)
    for cell in _unsubmitted_first_pass_proofs(state, target):
        proof_id = str(cell["first_pass_evidence_id"])
        if (cell.get("first_pass_evidence_source") == "service"
                or (not cell.get("first_pass_evidence_source")
                    and proof_id in (cell.get("service_probe_artifact_ids") or []))):
            continue
        attempts = sum(
            step.get("tool_name") == "submit_finding_candidate"
            and (step.get("tool_args") or {}).get("coverage_cell_id") == cell["id"]
            and proof_id in ((step.get("tool_args") or {}).get("evidence_ids") or [])
            for step in trace
        )
        if attempts >= 2:
            continue
        method = str(cell.get("method") or "GET").upper()
        _, _, parameter = str(cell.get("parameter") or "").partition(":")
        specialist = str(cell["specialist"])
        evidence_id = proof_id
        return {
            "tool_name": "submit_finding_candidate",
            "tool_args": {
                "title": f"{specialist.upper()} proof on {method} {cell['path']} ({parameter})",
                "description": "Bounded observed-input probe returned an execution-owned proof signal.",
                "target": f"{active_origin}{cell['path']}",
                "evidence": f"First-pass proof receipt: {evidence_id}",
                "specialist": specialist,
                "coverage_cell_id": cell["id"],
                "evidence_ids": [evidence_id],
                "vulnerability_class": "sql_injection" if specialist == "sqli" else "xss",
            },
            "thought": "Hand the saved positive input proof to independent verification.",
        }
    return None


def _observed_input_specialists(state: Dict[str, Any]) -> List[str]:
    cells = (state.get("engagement_brain") or {}).get("coverage_cells") or []
    pending = {
        cell.get("specialist")
        for cell in cells
        if isinstance(cell, dict)
        and cell.get("source") == "parameter_inventory"
        and cell.get("observation_source") in OBSERVED_INPUT_SOURCES
        and cell.get("status") == "untested"
    }
    return [name for name in ("xss", "sqli") if name in pending] or ["xss", "sqli"]


def _input_wave_made_progress(
    state: Dict[str, Any], trace: List[Dict[str, Any]], signature: str
) -> bool:
    """Continue a leased input queue only when the last wave consumed work."""
    prior = next((
        step for step in reversed(trace)
        if step.get("tool_name") == "fireteam_dispatch"
        and (step.get("tool_args") or {}).get("surface_signature") == signature
    ), None)
    if not prior:
        return False
    previous = (prior.get("tool_args") or {}).get("pending_input_count")
    current = _untested_observed_input_count(state)
    return isinstance(previous, int) and 0 < current < previous


def _observed_input_wave(
    target: str, signature: str, pending_count: int, specialists: List[str],
    cms_product: str = "",
) -> Dict[str, Any]:
    chosen = [*specialists, *(["cms_followup"] if cms_product else [])]
    return {
        "tool_name": "fireteam_dispatch",
        "tool_args": {
            "specialists": chosen,
            "mode": "observed_inputs",
            "targets": [target],
            "surface_signature": signature,
            "pending_input_count": pending_count,
            "mission": (
                "Test browser-observed inputs for XSS and SQL injection first. "
                "Lease one concrete input per specialist; use live evidence "
                "and approved actions. "
                + (f"In parallel, investigate fingerprinted {cms_product} components and configuration. "
                   if cms_product else "")
                + "Other bug classes run in the full wave."
            ),
        },
        "thought": "Dispatch a parallel hunt wave on observed inputs now.",
    }


def _unprobed_class_cells(
    state: Dict[str, Any], target: str,
) -> List[Dict[str, Any]]:
    """Applicable non-SQLi/XSS work without a live probe receipt."""
    from urllib.parse import urlsplit

    from app.services.agent.coverage_cells import CELL_OPEN
    from app.services.agent.parameter_inventory import _origin

    active_origin = _origin(target)
    if not active_origin:
        return []
    scheme = urlsplit(active_origin).scheme
    return [
        row
        for row in ((state.get("engagement_brain") or {}).get("coverage_cells") or [])
        if isinstance(row, dict)
        and row.get("source") in {"parameter_inventory", "surface_applicability", "js_inventory"}
        and row.get("test_type") not in {"xss", "sqli", "js_secret_review"}
        and row.get("status") in {*CELL_OPEN, "leased", "blocked"}
        and row.get("specialist") not in {"", None, "sqli", "js_secrets"}
        and (not row.get("host") or _origin(f"{scheme}://{row['host']}") == active_origin)
        and not (row.get("first_pass_outcome") or row.get("candidate_id")
                 or row.get("probe_artifact_ids") or row.get("service_probe_artifact_ids")
                 or row.get("first_pass_evidence_id") or row.get("evidence_ids")
                 or row.get("finding_id"))
    ]


def _coverage_followup_wave(
    state: Dict[str, Any], trace: List[Dict[str, Any]], target: str,
) -> Optional[Dict[str, Any]]:
    """Give each applicable non-SQLi/XSS check one bounded first pass."""
    from app.services.agent.coverage_cells import CELL_OPEN, CELL_TERMINAL

    all_cells = [
        row for row in ((state.get("engagement_brain") or {}).get("coverage_cells") or [])
        if isinstance(row, dict)
        and row.get("source") in {"parameter_inventory", "surface_applicability", "js_inventory"}
        and row.get("test_type") not in {"xss", "sqli", "js_secret_review"}
    ]
    unattempted = [row for row in _unprobed_class_cells(state, target)
                   if not int(row.get("attempts") or 0)]
    cells = [row for row in unattempted if row.get("status") in CELL_OPEN]
    if not cells:
        return None
    prior_waves = [
        step for step in trace
        if step.get("tool_name") == "fireteam_dispatch"
        and (step.get("tool_args") or {}).get("mode") == "coverage_followup"
    ]
    if len(prior_waves) >= min(32, max(8, len(all_cells))):
        return None
    classes_by_specialist: Dict[str, set[str]] = {}
    for row in cells:
        specialist = str(row.get("specialist") or "")
        if specialist and specialist not in {"sqli", "js_secrets"}:
            classes_by_specialist.setdefault(specialist, set()).add(
                str(row.get("test_type") or "")
            )
    specialists = sorted(classes_by_specialist)
    if prior_waves:
        previous = (prior_waves[-1].get("tool_args") or {}).get("pending_coverage_count")
        if not isinstance(previous, int):
            return None
        if len(unattempted) >= previous:
            # A stalled specialist must not consume the whole follow-up lane.
            # Try different classes once, then stop until a receipt is repaired.
            attempted = {
                name
                for wave in reversed(prior_waves)
                if (wave.get("tool_args") or {}).get("pending_coverage_count") == previous
                for name in (wave.get("tool_args") or {}).get("specialists", [])
            }
            specialists = [name for name in specialists if name not in attempted]
    # One bounded wave has four execution slots. Dispatch the next classes
    # on a later wave instead of timing them out behind this batch.
    specialists = specialists[:4]
    if not specialists:
        return None
    classes = sorted({kind for name in specialists for kind in classes_by_specialist[name]})
    return {
        "tool_name": "fireteam_dispatch",
        "tool_args": {
            "specialists": specialists,
            "mode": "coverage_followup",
            "targets": [target],
            "pending_coverage_count": len(unattempted),
            "completed_coverage_count": sum(
                row.get("status") in CELL_TERMINAL for row in all_cells
            ),
            "mission": (
                "Execute the leased observed input, endpoint, or JavaScript lead "
                "for its assigned vulnerability class. For JavaScript, reproduce "
                "behavior on an observed page; the script URL is the source artifact. "
                "Use a baseline and a class-specific discriminating control; "
                "record a live evidence ID on the exact coverage cell. An unexecuted, "
                "blocked, or inconclusive probe stays open. Applicable classes: "
                + ", ".join(classes)
            ),
        },
        "thought": "Dispatch specialists on untested applicable vulnerability classes.",
    }


def _cms_followup_wave(target: str, product: str) -> Dict[str, Any]:
    return {
        "tool_name": "fireteam_dispatch",
        "tool_args": {
            "specialists": ["cms_followup"],
            "mode": "cms_followup",
            "targets": [target],
            "mission": (
                f"Investigate fingerprinted {product} core, plugin/theme, and "
                "configuration leads on the scoped host. Submit evidence-backed "
                "candidates for independent verification."
            ),
        },
        "thought": "Run CMS follow-up analysis while path enrichment continues.",
    }


def _confirmed_candidate_publication_step(
    state: Dict[str, Any], trace: List[Dict[str, Any]], target: str,
) -> Optional[Dict[str, Any]]:
    """File a verified claim with its exact fields before more hunt work."""
    from app.services.agent.independent_verify import verify_receipt_key

    brain = state.get("engagement_brain") or {}
    receipts = brain.get("verification_receipts") or {}
    scope_host = urlparse(target).hostname
    if not scope_host:
        return None
    for candidate in brain.get("candidates") or []:
        if not isinstance(candidate, dict):
            continue
        if candidate.get("status") != "confirmed" or candidate.get("finding_id"):
            continue
        title = str(candidate.get("title") or "")
        claim_target = str(candidate.get("target") or "")
        parsed_claim = urlparse(claim_target)
        if (
            not title or parsed_claim.scheme not in {"http", "https"}
            or parsed_claim.hostname != scope_host
        ):
            continue
        receipt = receipts.get(verify_receipt_key(title, claim_target)) or {}
        if (
            receipt.get("verdict") != "confirmed"
            or receipt.get("candidate_id") != candidate.get("id")
            or receipt.get("title") != title
            or receipt.get("target") != claim_target
            or receipt.get("revision") != candidate.get("revision")
            or receipt.get("run_id") != candidate.get("verifier_run_id")
            or not receipt.get("nonce_observed")
            or receipt.get("nonce") != candidate.get("nonce")
            or not receipt.get("evidence_ids")
            or not set(receipt["evidence_ids"]).issubset(set(candidate.get("evidence_ids") or []))
            or not candidate.get("verified_at")
        ):
            continue
        description = str(candidate.get("description") or "")
        severity = str(candidate.get("severity") or "medium")
        if severity.strip().lower() not in {"medium", "high", "critical"}:
            continue
        # A model may have tried to rewrite the claim. Retry once with the
        # exact verified fields, but do not loop on a failed exact submission.
        prior_attempts = [
            step for step in trace
            if step.get("tool_name") == "create_finding"
            and (step.get("tool_args") or {}).get("title") == title
            and (step.get("tool_args") or {}).get("target") == claim_target
        ]
        if len(prior_attempts) >= 2:
            continue
        if any(
            all((step.get("tool_args") or {}).get(key) == value for key, value in (
                ("title", title), ("target", claim_target),
                ("description", description), ("severity", severity),
            ))
            for step in prior_attempts
        ):
            continue
        evidence = "\n\n".join(filter(None, (
            str(candidate.get("evidence") or ""),
            str(candidate.get("verifier_evidence") or ""),
        )))[:5000]
        args = {
            "title": title,
            "description": description,
            "severity": severity,
            "target": claim_target,
            "evidence": evidence,
        }
        if candidate.get("claimed_request"):
            args["steps_to_reproduce"] = str(candidate["claimed_request"])[:10000]
        return {
            "tool_name": "create_finding",
            "tool_args": args,
            "thought": "Publish the independently confirmed candidate with its verified claim fields.",
        }
    return None


def tester_loop_progress(state: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Checklist a curious tester must finish before calling the host clean.

    ready_to_complete here is the *surface* loop (crawl / dirs / params / fireteam).
    Methodology cards (prove/kill) are gated separately.
    """
    state = state or {}
    ran = normalized_tools_run(state.get("execution_trace"))
    empty = surface_looks_empty(state)
    crawled = bool(ran & _CRAWL_TOOLS)
    waits = sum(
        1 for s in _steps(state.get("execution_trace"))
        if s.get("tool_name") == "wait_recon_workers"
    )
    dir_brute = bool(ran & _DIR_BRUTE_TOOLS) or (
        "dir_brute_started" in ran and waits >= 2
    )
    params = bool(ran & _PARAM_TOOLS)
    fireteam = _full_fireteam_completed(_steps(state.get("execution_trace")))
    js_surface = all(t in ran for t in _JS_SURFACE_TOOLS)
    brain = bool(ran & _BRAIN_TOOLS) or bool(
        ((state.get("engagement_brain") or {}).get("hypotheses") or [])
    )
    web = is_web_target(state)
    registry_only = False
    try:
        from app.services.agent.registry_surface import is_registry_primary

        registry_only = is_registry_primary(state)
    except Exception:
        # A failing import or helper used to silently drop this gate.
        logger.exception("Tester-loop gate check failed")
    pipeline = web and not registry_only
    handoff_failures = (_failed_first_pass_handoffs(state, primary_web_target(state))
                        if pipeline else [])

    missing: List[Dict[str, str]] = []
    try:
        from app.services.agent.retest_mode import is_retest_request, retest_missing

        if is_retest_request(state):
            missing = retest_missing(state)
            return {
                "is_web": web,
                "surface_empty": empty,
                "crawled": crawled,
                "dir_brute": dir_brute,
                "js_surface": js_surface,
                "params": params or fireteam,
                "fireteam": fireteam,
                "brain": brain,
                "missing": missing,
                "ready_to_complete": not missing,
                "next_action": missing[0]["next"] if missing else "complete: every named finding has a retest verdict",
                "retest_only": True,
                "summary": f"Retest of named findings: missing={len(missing)}",
            }
    except Exception:
        logger.exception("Retest mode check failed")
    try:
        from app.services.agent.cve_applicability import (
            create_finding_succeeded,
            cve_check_ran,
            is_cve_applicability_question,
            last_cve_verdict,
            validate_finding_submitted,
        )

        if is_cve_applicability_question(state):
            if not cve_check_ran(state):
                missing.append({
                    "id": "cve_applicability",
                    "title": "Named CVE not checked against the live homepage",
                    "next": "check_cve_applicability — lookup the CVE, GET the URL, compare product+version",
                })
            elif last_cve_verdict(state) == "applicable":
                if not validate_finding_submitted(state):
                    missing.append({
                        "id": "cve_validate",
                        "title": "Applicable CVE not judged",
                        "next": "validate_finding with the version evidence, then create_finding",
                    })
                elif not create_finding_succeeded(state):
                    missing.append({
                        "id": "cve_finding",
                        "title": "Applicable CVE not filed",
                        "next": "create_finding (same title/target as validate_finding)",
                    })
            next_action = missing[0]["next"] if missing else "complete — applicability is answered; do not pentest"
            return {
                "is_web": web,
                "surface_empty": empty,
                "crawled": crawled,
                "dir_brute": dir_brute,
                "js_surface": js_surface,
                "params": params or fireteam,
                "fireteam": fireteam,
                "brain": brain,
                "missing": missing,
                "ready_to_complete": not missing,
                "next_action": next_action,
                "cve_applicability_only": True,
                "summary": (
                    f"CVE applicability check: ran={cve_check_ran(state)} "
                    f"missing={len(missing)}"
                ),
            }
    except Exception:
        # A failing import or helper used to silently drop this gate.
        logger.exception("Tester-loop gate check failed")
    if state.get("assessment_resume") and pipeline:
        pending = _pending_first_pass_count(state)
        missing = ([{
            "id": "observed_input_first_pass",
            "title": f"{pending} observed SQLi/XSS checks need a first pass",
            "next": "probe_observed_input_batch on the current assessment target",
        }] if pending else [])
        broad_pending = _unprobed_class_cells(state, primary_web_target(state))
        if broad_pending:
            missing.append({
                "id": "class_coverage_first_pass",
                "title": f"{len(broad_pending)} other class checks lack probe evidence",
                "next": (
                    "dispatch coverage_followup for untried classes; reconcile "
                    "specialist receipts for checks already claimed"
                ),
            })
        missing.extend(_first_pass_candidate_gaps(state, primary_web_target(state)))
        if handoff_failures:
            missing.append({
                "id": "first_pass_handoff",
                "title": f"{len(handoff_failures)} observed inputs failed before probing",
                "next": "Inspect first_pass_handoff_error and repair the exact input mapping or lease",
            })
        return {
            "is_web": web,
            "surface_empty": empty,
            "crawled": True,
            "dir_brute": True,
            "js_surface": True,
            "params": True,
            "fireteam": True,
            "brain": True,
            "missing": missing,
            "ready_to_complete": not missing,
            "next_action": (missing[0]["next"] if missing else
                            "Test the latest scoped follow-up objective with saved evidence"),
            "summary": (f"Resumed mapped assessment; {pending} observed first-pass "
                        "checks remain on the current target"),
        }
    if pipeline and not crawled:
        missing.append({
            "id": "crawl",
            "title": "Walk the app (execute_interceptor or execute_deep_crawl)",
            "next": "execute_interceptor (or execute_deep_crawl) on the primary URL",
        })
    if pipeline and (empty or not dir_brute):
        why = (
            "Root looks empty/404 — directory brute-force is mandatory"
            if empty and not dir_brute
            else "Bounded directory/path enum not run"
        )
        if not dir_brute:
            missing.append({
                "id": "dir_brute",
                "title": why,
                "next": "spawn_recon_workers(pack='enrich') or execute_feroxbuster with /opt/wordlists/app-dirs-common.txt",
            })
    if pipeline and crawled and not js_surface:
        if "fingerprint_api" not in ran:
            missing.append({
                "id": "fingerprint",
                "title": "API fingerprint from captured XHR not run",
                "next": "fingerprint_api — sibling API hosts + coverage matrix (not Caido)",
            })
        if "fetch_lazy_chunks" not in ran:
            missing.append({
                "id": "lazy_chunks",
                "title": "Lazy/code-split JS chunks not reconstructed",
                "next": "fetch_lazy_chunks(dry_run then download) on first-party runtime",
            })
        if "extract_js_endpoints" not in ran:
            missing.append({
                "id": "js_endpoints",
                "title": "JS endpoint extraction not run",
                "next": "extract_js_endpoints then ingest_urls_into_map",
            })
    if pipeline and not fireteam:
        missing.append({
            "id": "fireteam",
            "title": "Fireteam never dispatched — no specialist hunted unknown bugs",
            "next": "fireteam_dispatch(specialists='auto') — content_api mines params on live paths",
        })
    if pipeline and not params and not fireteam:
        missing.append({
            "id": "params",
            "title": "Parameter discovery not run (forms, query, hidden, JS, Arjun)",
            "next": "discover_parameters on live URLs, then execute_arjun, or fireteam_dispatch so content_api mines params",
        })
    if pipeline and not brain:
        missing.append({
            "id": "brain",
            "title": "Threat model / methodology cards not seeded",
            "next": "sync_engagement_brain (or build_threat_model) — aim before fireteam",
        })
    if pipeline:
        pending = _pending_first_pass_count(state)
        if pending:
            missing.append({
                "id": "observed_input_first_pass",
                "title": f"{pending} observed SQLi/XSS checks need a first pass",
                "next": "probe_observed_input_batch on the current assessment target",
            })
        broad_pending = _unprobed_class_cells(state, primary_web_target(state))
        if broad_pending:
            missing.append({
                "id": "class_coverage_first_pass",
                "title": f"{len(broad_pending)} other class checks lack probe evidence",
                "next": (
                    "dispatch coverage_followup for untried classes; reconcile "
                    "specialist receipts for checks already claimed"
                ),
            })
        missing.extend(_first_pass_candidate_gaps(state, primary_web_target(state)))
        if handoff_failures:
            missing.append({
                "id": "first_pass_handoff",
                "title": f"{len(handoff_failures)} observed inputs failed before probing",
                "next": "Inspect first_pass_handoff_error and repair the exact input mapping or lease",
            })
    try:
        from app.services.agent.registry_surface import registry_missing_probes

        missing.extend(registry_missing_probes(state))
    except Exception:
        # A failing import or helper used to silently drop this gate.
        logger.exception("Tester-loop gate check failed")
    try:
        from app.services.agent.wordpress_surface import wordpress_missing_probes

        missing.extend(wordpress_missing_probes(state))
    except Exception:
        # A failing import or helper used to silently drop this gate.
        logger.exception("Tester-loop gate check failed")

    next_action = missing[0]["next"] if missing else ""
    return {
        "is_web": web,
        "surface_empty": empty,
        "crawled": crawled,
        "dir_brute": dir_brute,
        "js_surface": js_surface,
        "params": params or fireteam,
        "fireteam": fireteam,
        "brain": brain,
        "missing": missing,
        "ready_to_complete": (not web) or (not missing),
        "next_action": next_action,
        "summary": (
            f"Tester loop: crawl={crawled} dir_brute={dir_brute} "
            f"js_surface={js_surface} params={params or fireteam} "
            f"fireteam={fireteam} empty_surface={empty} missing={len(missing)}"
        ),
    }


def format_tester_loop_for_prompt(progress: Dict[str, Any], state: Optional[Dict[str, Any]] = None) -> str:
    if not progress or not progress.get("is_web"):
        return ""
    if (state or {}).get("assessment_resume") and not progress.get("cve_applicability_only"):
        message = (
            "### Resumed assessment\n"
            "The first-turn surface loop already ran. Use the saved map and "
            "evidence to test the latest scoped objective. Do not restart broad "
            "discovery or fireteam dispatch solely because this turn's trace is empty."
        )
        if progress.get("missing"):
            message += ("\n" + progress["summary"] + ". Next: "
                        + progress["next_action"] + ".")
        return message
    if progress.get("cve_applicability_only"):
        lines = [
            "### CVE applicability (Glasswing observe — do this before Interceptor)",
            progress.get("summary") or "",
        ]
        missing = progress.get("missing") or []
        if missing:
            lines.append("Do NOT complete and do NOT crawl yet:")
            for row in missing:
                lines.append(f"  - {row.get('title')}: {row.get('next')}")
        else:
            lines.append(
                "Applicability is answered. If a finding was required it is filed. "
                "COMPLETE now. Do not WPScan, Interceptor, fireteam, or admin-ajax. "
                "This question is not a full pentest."
            )
        return "\n".join(lines)
    lines = [
        "### Curious tester loop (mandatory — unknown bugs, not just known CVEs)",
        progress.get("summary") or "",
    ]
    if progress.get("surface_empty"):
        lines.append(
            "Root looks like 404/empty. A 404 is not 'no attack surface'. "
            "Run bounded ferox/ffuf, then mine parameters on anything that answers."
        )
    missing = progress.get("missing") or []
    if missing:
        lines.append("Do NOT complete. Next tester steps:")
        for row in missing:
            lines.append(f"  - {row.get('title')}: {row.get('next')}")
    else:
        lines.append(
            "Surface loop done. Hunt unknown vulns via fireteam summaries "
            "(authz, params, SSRF/URL-fetch, logic) — Nuclei is coverage leftover only."
        )
    cmap = (state or {}).get("capability_map") or {}
    assessment = cmap.get("assessment") if isinstance(cmap, dict) else None
    if assessment:
        from app.services.agent.page_assessment import format_page_assessment_for_prompt
        brief = format_page_assessment_for_prompt(assessment)
        if brief:
            lines.append(brief)
    return "\n".join(lines)


_OVERRIDE_TOKENS = ("force complete", "defer methodologies", "defer remaining")
SYSTEM_CVE_COMPLETE_REASON = "CVE applicability answered; defer methodologies"
# Lean run (orchestrator._lean_next_step): the pipeline and the hunt engine
# have no work left. Accepted only when AGENT_LEAN_RUN is on.
SYSTEM_LEAN_COMPLETE_REASON = (
    "Lean run finished: the assessment pipeline and the hunt engine have nothing new "
    "to test. Coverage is incomplete; untested inputs remain unknown, not clean."
)


def completion_override_allowed(
    state: Optional[Dict[str, Any]], completion_reason: str = "",
) -> bool:
    """Only an operator or a system-forced path may skip the tester loop.

    The model's own ``completion_reason`` text is not authority: a phrase like
    "force complete" written by the model used to bypass every coverage gate.
    Overrides now require operator-supplied text (the objective or an operator
    steer) or the system's named-CVE applicability shortcut.
    """
    state = state or {}
    operator_text = " ".join(
        [str(state.get("objective") or ""), str(state.get("original_objective") or "")]
        + [str(item) for item in (state.get("operator_steers") or [])]
    ).lower()
    if any(token in operator_text for token in _OVERRIDE_TOKENS):
        return True
    if (completion_reason or "").strip() == SYSTEM_LEAN_COMPLETE_REASON:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_LEAN_RUN", False))
    if (completion_reason or "").strip() == SYSTEM_CVE_COMPLETE_REASON:
        try:
            from app.services.agent.cve_applicability import is_cve_applicability_question

            return bool(is_cve_applicability_question(state))
        except Exception:
            import logging

            logging.getLogger(__name__).exception(
                "CVE applicability check failed; completion stays gated")
            return False
    return False


def complete_blocked_reason(
    state: Optional[Dict[str, Any]] = None,
    *,
    completion_reason: str = "",
) -> Optional[str]:
    """Return a block message, or None if complete is allowed."""
    if (state or {}).get("mode") == "pilot":
        # The full tester loop requires crawlers, directory brute force and
        # fireteam tools that the bounded pilot deliberately cannot run.
        return None
    if completion_override_allowed(state, completion_reason):
        return None
    progress = tester_loop_progress(state)
    if progress.get("retest_only"):
        if progress.get("ready_to_complete"):
            return None
        missing = progress.get("missing") or []
        return (
            "Cannot complete yet: retest verdicts missing.\n"
            + "\n".join(f"- {m.get('title')}: {m.get('next')}" for m in missing[:5])
            + "\nRecord inconclusive (with what blocked you) rather than skipping a finding."
        )
    if progress.get("is_web") and not progress.get("ready_to_complete"):
        missing = progress.get("missing") or []
        blocker_txt = "; ".join(
            f"{b.get('id')}: {b.get('title')}" for b in missing[:5]
        ) or "tester loop incomplete"
        return (
            "Cannot complete yet — curious-tester loop incomplete.\n"
            f"{progress.get('summary')}\n"
            f"Blocking: {blocker_txt}\n\n"
            f"Next: {progress.get('next_action')}\n"
            "Fingerprint-only recon is not an assessment. Crawl, brute dirs "
            "(especially on 404), fingerprint APIs, reconstruct lazy JS chunks, "
            "extract endpoints, mine parameters, dispatch the fireteam, then "
            "prove or kill methodology cards. If WordPress was fingerprinted, "
            "REST user enum and admin-ajax timing must have run. "
            "If *.azurecr.io is in inventory or the target, "
            "probe_registry_anonymous must have run. "
            "Named CVE + URL: check_cve_applicability (homepage fingerprint) "
            "runs first — version-in-range is a finding. "
            "Nuclei spray is leftover coverage, not a substitute for that observe pass.\n"
            "Or set completion_reason to include 'defer methodologies' / "
            "'force complete' if intentionally skipping."
        )
    return None


def _ready_hypothesis_wave(
    state: Dict[str, Any], trace: List[Dict[str, Any]], target: str,
) -> Optional[Dict[str, Any]]:
    """Dispatch a new task-graph revision once, including on resumed turns."""
    if state.get("mode") != "agent":
        return None
    from app.services.agent.parameter_inventory import _origin

    cmap = state.get("capability_map") or {}
    target_origin = _origin(target)
    if not target_origin or _origin(str(cmap.get("target") or "")) != target_origin:
        return None
    from app.services.agent.engagement_brain import engagement_brain_from_dict
    from app.services.agent.penetration_task_graph import (
        NODE_READY, ready_wave, sync_graph_from_brain,
    )

    brain = engagement_brain_from_dict(state.get("engagement_brain"))
    if not brain.hypotheses:
        return None
    graph = sync_graph_from_brain(brain)
    selected = ready_wave(graph, max_specialists=4)
    if not selected:
        return None
    # A specialist lease picks its highest-priority ready node. Group the
    # actual next leases by origin so a scoped recon subdomain is dispatched
    # with its own target rather than silently dropped from the web run.
    by_id = {h.id: h for h in brain.hypotheses}
    priority = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    from app.services.agent.autonomy_limits import current_autonomy_limits
    from app.services.agent.recon_observation_adapter import _allowed, _host

    limits = current_autonomy_limits.get()
    recon_hosts = {
        host
        for row in brain.recon_observations
        if isinstance(row, dict)
        and row.get("kind") in {"dns_cname", "discovered_host", "live_host"}
        if (host := _host(str(row.get("target") or "")))
        and host == str(row.get("host") or "")
        and _allowed(host, (row.get("scope") or {}).get("allowed_hosts") or [])
        and (not limits or _allowed(host, limits.allowed_hosts))
    }
    groups: dict[str, list[str]] = {}
    for name in selected:
        candidates = [
            node for node in graph.nodes.values()
            if node.status == NODE_READY and node.specialist == name and node.id in by_id
        ]
        candidates.sort(key=lambda node: (
            priority.get(node.priority, 9), node.attempts, node.title, node.id,
        ))
        if not candidates:
            continue
        hypothesis = by_id[candidates[0].id]
        origin = _origin(hypothesis.target) if hypothesis.target else target_origin
        from urllib.parse import urlsplit
        host = urlsplit(origin).hostname or ""
        if origin != target_origin and not (
            hypothesis.source == "recon" and host in recon_hosts
        ):
            continue
        groups.setdefault(origin, []).append(name)
    dispatch_origin = target_origin if groups.get(target_origin) else next(iter(groups), "")
    selected = groups.get(dispatch_origin, [])[:4]
    if not selected:
        return None
    ready = sorted(
        (node.id, node.attempts, node.specialist)
        for node in graph.nodes.values()
        if node.status == NODE_READY and node.specialist in selected
        and node.id in by_id
        and (_origin(by_id[node.id].target) if by_id[node.id].target else target_origin) == dispatch_origin
    )
    signature = hashlib.sha256(
        json.dumps([dispatch_origin, ready], separators=(",", ":")).encode()
    ).hexdigest()[:16]
    wave_steps = [
        step for step in trace
        if step.get("tool_name") == "fireteam_dispatch"
        and (step.get("tool_args") or {}).get("hypothesis_signature") == signature
    ]
    # A tool error before the specialists run must not consume this revision.
    # Retry it once, then stop a persistent dispatch failure from looping.
    if (signature in brain.hypothesis_wave_history
            or any(step.get("success") is True for step in wave_steps)
            or sum(step.get("success") is False for step in wave_steps) >= 2):
        return None
    return {
        "tool_name": "fireteam_dispatch",
        "tool_args": {
            "specialists": selected, "targets": [dispatch_origin], "mode": "attack",
            "hypothesis_signature": signature,
        },
        "thought": "New ready hypotheses need a bounded specialist wave.",
    }


def _early_attack_wave(
    state: Dict[str, Any], trace: List[Dict[str, Any]], target: str,
) -> Optional[Dict[str, Any]]:
    """One attack wave on recon-seeded hypotheses while the browser walk runs.

    Only when ``AGENT_EARLY_ATTACK_WAVE`` is on, in agent mode, and the
    Interceptor crawl was queued at kickoff, so the walk keeps running on the
    Interceptor workers while the wave runs. At most one early dispatch per
    run; if recon streams are still running and nothing is ready yet, wait for
    them once without collecting, so the next think step seeds the graph.
    """
    from app.core.config import settings

    if not getattr(settings, "AGENT_EARLY_ATTACK_WAVE", False):
        return None
    if state.get("mode") != "agent" or not state.get("interceptor_job_id"):
        return None
    if any(step.get("tool_name") == "execute_interceptor" for step in trace):
        return None
    if any(step.get("tool_name") == "fireteam_dispatch" for step in trace):
        return None
    wave = _ready_hypothesis_wave(state, trace, target)
    if wave:
        return {
            **wave,
            "thought": ("Early wave: test recon-seeded hypotheses while the "
                        "browser walk runs; later waves use the full map."),
        }
    waited = any(
        step.get("tool_name") == "wait_recon_workers"
        and (step.get("tool_args") or {}).get("collect") is False
        for step in trace
    )
    if not waited:
        from app.services.agent import recon_workers

        if recon_workers.has_pending(str(state.get("session_id") or "")):
            return {
                "tool_name": "wait_recon_workers",
                "tool_args": {"timeout_sec": 30, "collect": False},
                "thought": ("Let early recon streams finish so their leads seed "
                            "the task graph before the first wave."),
            }
    return None


def _source_scan_step(state: Dict[str, Any], trace: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Source-aware run: turn the checkout's static-analysis hits into leads once.

    Runs while the queued browser crawl proceeds, so the first hunt wave can
    already carry file:line and route-backed hypotheses.
    """
    if not state.get("source_dir") or state.get("mode") not in ("agent", None):
        return None
    if any(step.get("tool_name") == "scan_source_leads" for step in trace):
        return None
    return {
        "tool_name": "scan_source_leads",
        "tool_args": {},
        "thought": ("Source-aware run: scan the checkout and turn static-analysis hits "
                    "into hypotheses the live specialists can prove."),
    }


def _client_first_pass_step(
    state: Dict[str, Any], trace: List[Dict[str, Any]], target: str,
) -> Optional[Dict[str, Any]]:
    """After the crawl: library versions once, then browser probes whenever the
    JavaScript inventory has client cells nobody probed (up to 3 runs; the
    inventory grows after inspect_js)."""
    from app.core.config import settings

    if not getattr(settings, "AGENT_CLIENT_FIRST_PASS", True) or state.get("mode") == "pilot":
        return None
    from app.services.agent.request_budget import active as active_request_budget

    budget = active_request_budget()
    if budget is not None and budget.exhausted:
        return None
    runs = sum(1 for step in trace if step.get("tool_name") == "client_first_pass")
    if runs >= 3:
        return None
    from app.services.agent.client_first_pass import pending_client_cells
    from app.services.agent.exposure_check import _origin

    origin = _origin(target)
    brain = state.get("engagement_brain") or {}
    libraries_done = runs > 0 or any(
        isinstance(row, dict) and row.get("kind") == "client_first_pass"
        and row.get("target") == origin for row in (brain.get("recon_observations") or []))
    cmap = state.get("capability_map") or {}
    pending = bool(pending_client_cells(brain))
    if not ((not libraries_done and (cmap.get("js_files") or cmap.get("js_sources"))) or pending):
        return None
    return {
        "tool_name": "client_first_pass",
        "tool_args": {"target": target},
        "thought": ("Prowl: check first-party script versions and probe client-side sinks "
                    "(template injection, DOM redirect, prototype pollution) before input testing."),
    }


def _prior_recheck_step(
    state: Dict[str, Any], trace: List[Dict[str, Any]], target: str,
) -> Optional[Dict[str, Any]]:
    """Once per run: replay the recorded proof of the target's open findings.

    The first pass skips inputs that already have a published finding, so on
    ginandjuice.shop the known catalog SQL injection was neither retested nor
    mentioned. A replay is the recorded request plus its control, and files
    nothing.
    """
    from app.core.config import settings

    if not getattr(settings, "AGENT_PRIOR_RECHECK", True) or state.get("mode") == "pilot":
        return None
    from app.services.agent.request_budget import active as active_request_budget

    budget = active_request_budget()
    if budget is not None and budget.exhausted:
        return None
    if any(step.get("tool_name") == "recheck_prior_findings" for step in trace):
        return None
    from app.services.agent.exposure_check import _origin

    origin = _origin(target)
    if not origin or any(
        isinstance(row, dict) and row.get("kind") == "prior_recheck"
        and row.get("target") == origin
        for row in ((state.get("engagement_brain") or {}).get("recon_observations") or [])
    ):
        return None
    return {
        "tool_name": "recheck_prior_findings",
        "tool_args": {"target": target},
        "thought": ("Prowl: replay the recorded proof of findings already open on this target, "
                    "so the report says whether each still reproduces; files nothing."),
    }


def _exposure_check_step(
    state: Dict[str, Any], trace: List[Dict[str, Any]], target: str,
) -> Optional[Dict[str, Any]]:
    """Once per target: anonymous GETs to well-known sensitive paths.

    AntiFox reports an unauthenticated config, schema or debug endpoint as a
    finding; Prowl used to rely on the model noticing one. About a dozen
    requests, skipped in pilot runs and once the request budget is spent.
    """
    from app.core.config import settings

    if not getattr(settings, "AGENT_EXPOSURE_CHECK", True) or state.get("mode") == "pilot":
        return None
    from app.services.agent.request_budget import active as active_request_budget

    budget = active_request_budget()
    if budget is not None and budget.exhausted:
        return None
    if any(step.get("tool_name") == "check_exposures" for step in trace):
        return None
    # The trace does not survive a restart; the brain (run snapshot) does.
    from app.services.agent.exposure_check import _origin

    origin = _origin(target)
    if any(isinstance(row, dict) and row.get("kind") == "exposure_check"
           and row.get("target") == origin
           for row in ((state.get("engagement_brain") or {}).get("recon_observations") or [])):
        return None
    return {
        "tool_name": "check_exposures",
        "tool_args": {"target": target},
        "thought": "Check well-known sensitive paths anonymously; a signature hit is an exposure candidate.",
    }


FIRST_PASS_BATCHES_BEFORE_HUNT = 2


def _first_pass_should_yield(trace: List[Dict[str, Any]], budget: Any) -> bool:
    """True once the first pass has had its share and the hunt should go next."""
    from app.core.config import settings

    batches = sum(1 for step in trace if step.get("tool_name") == "probe_observed_input_batch")
    if batches >= FIRST_PASS_BATCHES_BEFORE_HUNT:
        return True
    if budget is None:
        return False
    try:
        share = float(getattr(settings, "AGENT_FIRST_PASS_BUDGET_SHARE", 0.35))
    except (TypeError, ValueError):
        share = 0.35
    testing_total = max(1, int(budget.limit) - int(budget.discovery_limit))
    testing_used = max(0, int(budget.used) - int(budget.discovery_used))
    return testing_used >= share * testing_total


def _first_pass_capped(budget: Any) -> bool:
    """True once the first pass has used its cap of the testing budget."""
    from app.core.config import settings

    if budget is None:
        return False
    try:
        cap = float(getattr(settings, "AGENT_FIRST_PASS_BUDGET_CAP", 0.5))
    except (TypeError, ValueError):
        cap = 0.5
    if cap <= 0 or cap >= 1:
        return False
    testing_total = max(1, int(budget.limit) - int(budget.discovery_limit))
    testing_used = max(0, int(budget.used) - int(budget.discovery_used))
    return testing_used >= cap * testing_total


# The hunt engine starts by itself once there are leads: first-pass signals,
# map leads, or new things seen in live traffic. It used to run only when the
# model chose to call it, and later at most twice per run. Now it is bounded
# by time, the request ceiling and model spend (live_hunt.hunt_limits); a
# run count applies only if AGENT_HUNT_AUTO_MAX_RUNS is set. Each new hunt
# still needs a lead set it has not planned over.
HUNT_AUTO_MAX_RUNS = 0  # default when the setting is absent: no count limit


def _hunt_int(name: str, default: int) -> int:
    from app.core.config import settings

    try:
        return int(getattr(settings, name, default))
    except (TypeError, ValueError):
        return default


def _first_pass_signal_ids(state: Dict[str, Any]) -> List[str]:
    ids = []
    for cell in ((state.get("engagement_brain") or {}).get("coverage_cells") or []):
        if isinstance(cell, dict) and cell.get("first_pass_outcome") in ("proof_signal", "inconclusive"):
            ids.append(str(cell.get("id") or "|".join(
                str(cell.get(k) or "") for k in ("method", "path", "parameter", "test_type"))))
    # A value flow (an id from one response reused in a later request) is an
    # authorization lead the first pass does not test; it starts the hunt too.
    from app.services.agent.value_flow import flow_key

    for flow in ((state.get("capability_map") or {}).get("value_flows") or []):
        if isinstance(flow, dict) and flow.get("consumer"):
            ids.append("flow:" + flow_key(flow))
    # Map leads (versioned JS libraries, forms, non-GET bodies, reflections)
    # start the hunt too: the first pass never tests those classes. The bare
    # list of script names is context, not a lead.
    from app.services.agent.hunt_engine import facts_from_map

    ids += [row["key"] for row in facts_from_map(state.get("capability_map") or {})
            if not row["key"].startswith("map:scripts:")]
    # New endpoints, parameters and server errors seen in live traffic.
    from app.services.agent.live_hunt import inbox, live_traffic_enabled

    if live_traffic_enabled():
        box = inbox(create=False)
        if box is not None:
            ids += box.keys()
    return sorted(set(ids))


def hunt_auto_args(
    state: Dict[str, Any], target: str, trace: Optional[List[Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """run_hunt_engine arguments when there are unplanned leads, else None."""
    from app.core.config import settings

    if not getattr(settings, "AGENT_HUNT_ENGINE", False) or state.get("mode") == "pilot":
        return None
    signals = _first_pass_signal_ids(state)
    if not signals:
        return None
    from app.services.agent.request_budget import active as active_request_budget

    budget = active_request_budget()
    if budget is not None and budget.exhausted:
        return None
    runs = [step for step in trace or [] if step.get("tool_name") == "run_hunt_engine"]
    max_runs = _hunt_int("AGENT_HUNT_AUTO_MAX_RUNS", HUNT_AUTO_MAX_RUNS)
    if max_runs > 0 and len(runs) >= max_runs:
        return None
    # A hunt the limits stopped (spend, request ceiling) is not retried.
    if any(str(step.get("error") or "") in ("hunt_spend_limit", "hunt_request_ceiling")
           for step in runs):
        return None
    signature = hashlib.sha256("\n".join(signals).encode()).hexdigest()[:16]
    if any((step.get("tool_args") or {}).get("signal_signature") == signature for step in runs):
        return None
    from app.services.agent.live_hunt import hunt_limits

    return {"target": target, "max_seconds": hunt_limits()["max_seconds"],
            "max_rounds": _hunt_int("AGENT_HUNT_AUTO_MAX_ROUNDS", 40),
            "max_intents": _hunt_int("AGENT_HUNT_AUTO_MAX_INTENTS", 96),
            "signal_signature": signature, "signal_count": len(signals)}


def _hunt_engine_step(
    state: Dict[str, Any], trace: List[Dict[str, Any]], target: str,
) -> Optional[Dict[str, Any]]:
    args = hunt_auto_args(state, target, trace)
    if args is None:
        return None
    return {
        "tool_name": "run_hunt_engine",
        "tool_args": args,
        "thought": (f"{args['signal_count']} lead(s) from the first pass, the map and live "
                    "traffic; hand them to the hunt planner and parallel specialists."),
    }


def forced_next_step(state: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """
    Deterministic next tool for a web assessment.

    Joshua does not get to choose fingerprint-and-stop. Start a hunt wave as
    soon as the browser exposes real inputs; background enrichment continues
    and a changed input inventory can trigger another wave.
    """
    state = state or {}
    if state.get("mode") == "pilot":
        target = primary_web_target(state)
        ran = normalized_tools_run(_steps(state.get("execution_trace")))
        if target and "execute_browser" not in ran:
            return {
                "tool_name": "execute_browser",
                "tool_args": {"args": json.dumps({"actions": [
                    {"action": "navigate", "url": target},
                    {"action": "get_source"},
                ]})},
                "thought": "Bounded pilot: inspect the exact target origin before testing inputs.",
            }
        if (state.get("pilot_policy") or {}).get("web_only"):
            # Web-only pilots hand observed GET inputs to the bounded planner;
            # the legacy host-wide Pilot port sequence is outside this scope.
            return None
        port_steps = [step for step in _steps(state.get("execution_trace"))
                      if step.get("tool_name") == "probe_pilot_ports"]
        probed_protocols = {
            str((step.get("tool_args") or {}).get("protocol") or "").lower()
            for step in port_steps
        }
        if target and "tcp" not in probed_protocols:
            from app.models.scan_schedule import CRITICAL_PORTS

            priority = [
                *CRITICAL_PORTS["web"],
                *CRITICAL_PORTS["remote_access"],
                *CRITICAL_PORTS["databases"],
            ]
            ports = list(dict.fromkeys(priority))[:20]
            return {
                "tool_name": "probe_pilot_ports",
                "tool_args": {"protocol": "tcp", "ports": ports},
                "thought": "Check the platform's priority TCP service ports under the shared pilot budget.",
            }
        if target and "udp" not in probed_protocols:
            return {
                "tool_name": "probe_pilot_ports",
                "tool_args": {"protocol": "udp", "ports": [53, 69, 123, 161, 162, 500, 1434, 1900, 4500, 5353]},
                "thought": "Check priority UDP ports; no response will remain inconclusive.",
            }
        # The remaining choices must come from the pilot allowlist in the
        # dedicated planner prompt; never force the normal scanner pipeline.
        return None
    try:
        from app.services.agent.retest_mode import is_retest_request

        if is_retest_request(state):
            # A retest replays the recorded proof of named findings; it never runs the pipeline.
            return None
    except Exception:
        logger.exception("Retest mode check failed")
    try:
        from app.services.agent.registry_surface import (
            is_registry_primary,
            registry_forced_step,
        )

        from app.services.agent.model_led import registry_step_due

        reg_step = registry_forced_step(state)
        if reg_step and registry_step_due(state):
            return reg_step
        if is_registry_primary(state):
            # Registry hosts are not websites — do not Interceptor-crawl /v2/.
            return None
    except Exception:
        # A failing import or helper used to silently drop this gate.
        logger.exception("Tester-loop gate check failed")
    if not is_web_target(state):
        return None
    try:
        from app.services.agent.cve_applicability import (
            cve_applicability_forced_step,
            cve_applicability_writeup_forced_step,
            is_cve_applicability_question,
        )

        cve_step = cve_applicability_forced_step(state)
        if cve_step:
            return cve_step
        writeup = cve_applicability_writeup_forced_step(state)
        if writeup:
            return writeup
        if is_cve_applicability_question(state):
            return None
    except Exception:
        # A failing import or helper used to silently drop this gate.
        logger.exception("Tester-loop gate check failed")
    target = primary_web_target(state)
    if not target:
        return None
    trace = _steps(state.get("execution_trace"))
    publication = _confirmed_candidate_publication_step(state, trace, target)
    if publication:
        return publication
    candidate_handoff = _pending_first_pass_candidate_step(state, trace, target)
    if candidate_handoff:
        return candidate_handoff
    verification = _pending_candidate_verify_step(state, trace)
    if verification:
        return verification
    if state.get("assessment_resume"):
        signature = observed_input_signature(state)
        batch = _observed_input_batch_step(state, trace, signature)
        if batch:
            return batch
        followup = _coverage_followup_wave(state, trace, target)
        if followup:
            return followup
        return _ready_hypothesis_wave(state, trace, target)
    ran = normalized_tools_run(trace)
    from app.services.agent.request_budget import active as active_request_budget

    # Under an operator request ceiling: background enrichment and the external
    # Interceptor cannot be counted, so they are skipped, and once discovery's
    # share is spent the map is final and testing starts.
    budget = active_request_budget()
    crawled = bool(ran & _CRAWL_TOOLS) or bool(budget and budget.discovery_exhausted)
    # Respect an operator's no-directory constraint without stalling the
    # observed-input queue behind enrichment that will never be launched.
    dir_done = (bool(ran & _DIR_BRUTE_TOOLS) or bool(state.get("skip_directory_enrichment"))
                or budget is not None)
    dir_started = "dir_brute_started" in ran or dir_done
    full_fireteam = _full_fireteam_completed(trace)
    input_signature = observed_input_signature(state)
    input_dispatched = _dispatched_input_signature(trace, input_signature)
    cms_product = cms_followup_product(state)
    cms_dispatched = _cms_followup_dispatched(trace)
    waits = sum(
        1 for s in trace
        if s.get("tool_name") == "wait_recon_workers"
        and (s.get("tool_args") or {}).get("collect") is not False
    )

    source_step = _source_scan_step(state, trace)
    if source_step:
        return source_step

    if not crawled:
        early = _early_attack_wave(state, trace, target)
        if early:
            return early
        auth_login = state.get("auth_login")
        interceptor_failed = any(
            step.get("tool_name") == "execute_interceptor"
            and step.get("success") is False
            for step in trace
        )
        if state.get("interceptor_job_id") and not interceptor_failed and budget is None:
            return {
                "tool_name": "execute_interceptor",
                "tool_args": {
                    "args": (
                        f'{{"url":"{target}","depth":3,"max_pages":20,"interact":true}}'
                    ),
                },
                "thought": (
                    "Assessment pipeline: walk the app in a real browser "
                    "(Interceptor already queued)."
                ),
            }
        # The built-in scoped browser is a distinct fallback when deep crawl
        # cannot complete. Do not retry either operation indefinitely.
        if any(step.get("tool_name") == "execute_deep_crawl"
               and step.get("success") is False for step in trace):
            if state.get("mode") == "agent" and not any(
                step.get("tool_name") == "scoped_browser_assessment"
                and isinstance(step.get("tool_args"), dict)
                and step["tool_args"].get("operation") == "crawl"
                for step in trace
            ):
                return {
                    "tool_name": "scoped_browser_assessment",
                    "tool_args": {"operation": "crawl", "url": target, "max_pages": 10},
                    "thought": "Prowl: recover the application map with the built-in scoped browser.",
                }
            return None
        return {
            "tool_name": "execute_deep_crawl",
            "tool_args": {
                "args": (json.dumps({
                    "url": target, "depth": 3, "interact": True,
                    "login": auth_login,
                }) if auth_login else
                         f'{{"url":"{target}","depth":3,"interact":true}}'),
            },
            "thought": (
                "Assessment pipeline: crawl the primary URL before any "
                "'no vulns' conclusion."
            ),
        }

    # inspect_js is discovery: once discovery's share of the request ceiling
    # is spent, every browser request it sends is refused (it used to fail
    # with net::ERR_FAILED, three times in one run). Move on to testing.
    discovery_spent = bool(budget and budget.discovery_exhausted)
    if state.get("mode") == "agent" and not discovery_spent and (
        not input_signature or (
            bool((state.get("capability_map") or {}).get("js_files")
                 or (state.get("capability_map") or {}).get("js_sources"))
            and ("sync_engagement_brain" in ran or "build_threat_model" in ran)
            and not _pending_first_pass_count(state)
        )
    ) and not any(
        step.get("tool_name") == "scoped_browser_assessment"
        and isinstance(step.get("tool_args"), dict)
        and step["tool_args"].get("operation") == "inspect_js"
        for step in trace
    ):
        return {
            "tool_name": "scoped_browser_assessment",
            "tool_args": {"operation": "inspect_js", "url": target,
                          "max_pages": 10, "max_actions": 3},
            "thought": "Prowl: capture browser actions, inputs, and first-party API traffic for specialist work.",
        }

    # Known findings: replay their recorded proof once, before new testing,
    # so the report says whether each still reproduces.
    prior_recheck = _prior_recheck_step(state, trace, target)
    if prior_recheck:
        return prior_recheck

    # Client-side issues and vulnerable libraries, once, before the input
    # first pass: they used to wait for a specialist the time limit cut off.
    client_pass = _client_first_pass_step(state, trace, target)
    if client_pass:
        return client_pass

    # Test the inputs already mapped before spending requests on more
    # discovery: seed their hypotheses, then run the bounded SQLi/XSS first
    # pass. Enrichment used to start first and share the request budget with
    # the crawl, so the first pass never ran.
    if input_signature and not input_dispatched:
        if "sync_engagement_brain" not in ran and "build_threat_model" not in ran:
            return {
                "tool_name": "sync_engagement_brain",
                "tool_args": {},
                "thought": "Seed observed input hypotheses before further discovery.",
            }
        # The first pass used to keep its turn while any XSS cell had untried
        # techniques: on ginandjuice.shop it spent all 1,200 testing requests
        # in batches and the hunt never ran. After a couple of batches, or a
        # share of the testing budget, the exposure check and the hunt go
        # first; batches resume afterwards with what is left.
        if _first_pass_should_yield(trace, budget):
            exposure = _exposure_check_step(state, trace, target)
            if exposure:
                return exposure
            hunt = _hunt_engine_step(state, trace, target)
            if hunt:
                return hunt
        # Past its cap, the first pass waits until the specialist wave has
        # had its turn; batches resume below with what is left after it.
        if not _first_pass_capped(budget):
            batch = _observed_input_batch_step(state, trace, input_signature)
            if batch:
                return batch

    # Unauthenticated exposures: a dozen anonymous GETs, before enrichment.
    exposure = _exposure_check_step(state, trace, target)
    if exposure:
        return exposure

    # First-pass signals go straight to the hunt engine (when it is enabled),
    # ahead of enrichment and the broad specialist wave.
    hunt = _hunt_engine_step(state, trace, target)
    if hunt:
        return hunt

    # Launch enrichment in the background once the first pass has run.
    if not dir_started:
        return {
            "tool_name": "spawn_recon_workers",
            "tool_args": {"pack": "enrich", "target": target},
            "thought": "Start bounded directory and URL enrichment in the background.",
        }

    if input_signature and not input_dispatched:
        return _observed_input_wave(
            target, input_signature, _untested_observed_input_count(state),
            _observed_input_specialists(state),
            cms_product if not cms_dispatched else "",
        )

    if cms_product and not cms_dispatched:
        return _cms_followup_wave(target, cms_product)

    if input_signature:
        batch = _observed_input_batch_step(state, trace, input_signature)
        if batch:
            return batch

    if input_signature and _input_wave_made_progress(state, trace, input_signature):
        return _observed_input_wave(
            target, input_signature, _untested_observed_input_count(state),
            _observed_input_specialists(state),
        )

    try:
        from app.services.agent.model_led import wordpress_step_due
        from app.services.agent.wordpress_surface import wordpress_forced_step

        # Model-led: the hunt note tells the model what WordPress offers; the
        # code only takes over if the model stalls on that surface.
        wp_step = wordpress_forced_step(state)
        if wp_step and wordpress_step_due(state):
            return wp_step
    except Exception:
        # A failing import or helper used to silently drop this gate.
        logger.exception("Tester-loop gate check failed")

    if not dir_done and waits < 2:
        return {
            "tool_name": "wait_recon_workers",
            "tool_args": {"timeout_sec": 45},
            "thought": "Join background enrichment for additional paths and inputs.",
        }

    if "fingerprint_api" not in ran:
        return {
            "tool_name": "fingerprint_api",
            "tool_args": {},
            "thought": (
                "Assessment pipeline: fingerprint API hosts/tech from captured "
                "XHR (not Caido). Blocked/no-data is OK — continue."
            ),
        }
    if "fetch_lazy_chunks" not in ran:
        return {
            "tool_name": "fetch_lazy_chunks",
            "tool_args": {"dry_run": False},
            "thought": (
                "Assessment pipeline: reconstruct webpack/Vite/Next lazy chunks "
                "the crawl never loaded."
            ),
        }
    if "extract_js_endpoints" not in ran:
        return {
            "tool_name": "extract_js_endpoints",
            "tool_args": {},
            "thought": (
                "Assessment pipeline: mine /api, IDOR, and SSRF/redirect leads "
                "from first-party JS + fetched chunks."
            ),
        }

    if "sync_engagement_brain" not in ran and "build_threat_model" not in ran:
        return {
            "tool_name": "sync_engagement_brain",
            "tool_args": {},
            "thought": (
                "Assessment pipeline: aim — threat-model the app (actors, assets, "
                "ranked outcomes, focus areas) before dispatching hunters. "
                "This is the map; vulns are the metal detector."
            ),
        }

    # Do not gate concrete class work behind the broad fireteam wave. A slow
    # general hunt otherwise consumes the assessment window while mapped
    # injection and client-side cells remain unattempted.
    followup = _coverage_followup_wave(state, trace, target)
    if followup:
        return followup

    if not full_fireteam:
        return {
            "tool_name": "fireteam_dispatch",
            "tool_args": {
                "specialists": "auto",
                "targets": [target],
                "mission": (
                    "Hunt unknown bugs on mapped and brute-forced surfaces: "
                    "unauth APIs, hidden params, URL-fetch/SSRF, authz, default creds. "
                    "Prove with a live request. Nuclei is leftover coverage only."
                ),
            },
            "thought": (
                "Assessment pipeline: dispatch fireteam (content_api, api_authz, "
                "xss, sqli, ssrf, …). Fingerprints are not an assessment."
            ),
        }

    hypothesis_wave = _ready_hypothesis_wave(state, trace, target)
    if hypothesis_wave:
        return hypothesis_wave

    try:
        from app.services.agent.model_led import wordpress_step_due
        from app.services.agent.wordpress_surface import wordpress_forced_step

        # Model-led: the hunt note tells the model what WordPress offers; the
        # code only takes over if the model stalls on that surface.
        wp_step = wordpress_forced_step(state)
        if wp_step and wordpress_step_due(state):
            return wp_step
    except Exception:
        # A failing import or helper used to silently drop this gate.
        logger.exception("Tester-loop gate check failed")
    try:
        from app.services.agent.model_led import registry_step_due
        from app.services.agent.registry_surface import registry_forced_step

        reg_step = registry_forced_step(state)
        if reg_step and registry_step_due(state):
            return reg_step
    except Exception:
        # A failing import or helper used to silently drop this gate.
        logger.exception("Tester-loop gate check failed")
    return None
