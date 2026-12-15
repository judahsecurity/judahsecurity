"""Prowl's coverage cells for David's own worker (the hybrid worker).

Prowl maps a target into coverage cells: one exact input, endpoint or script
per test type (``sqli`` on ``POST /login`` field ``user``, ``cors`` on
``/api/me``, ``js_dependency_review`` on ``/static/app.js``...). Its strongest
detectors, the ``*_assigned`` probes, only run on a cell held under a lease, so
the dispatch path could use them and David's generic worker could not.

Here the worker leases cells itself:

* ``probe_cells`` lists open cells on the run's scope (optionally one test
  type), each with the probe tools that can prove it;
* ``claim_probe_cell`` leases one to this intent (at most a few at a time) and
  returns the ``coverage_cell_id`` / ``coverage_lease_id`` pair the probes take;
* the probe call is refused unless that pair is one this intent claimed;
* ``release_probe_cell`` returns a cell; every claim is released when the
  worker ends, and Prowl's lease expiry covers a crash.

The cells live in the tool manager's engagement brain, shared with the
dispatch path; lease IDs keep the two from probing the same cell at once.
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

CELL_LIST_TOOL = "probe_cells"
CELL_CLAIM_TOOL = "claim_probe_cell"
CELL_RELEASE_TOOL = "release_probe_cell"
NATIVE_TOOLS = (CELL_LIST_TOOL, CELL_CLAIM_TOOL, CELL_RELEASE_TOOL)

LEASE_SECONDS = 900
MAX_CLAIMS_PER_INTENT = 3
LIST_LIMIT = 15
OWNER_PREFIX = "david:"

# test type -> the assigned probes that can prove a cell of that type.
PROBES: Dict[str, Tuple[str, ...]] = {
    "sqli": ("scoped_input_probe_assigned", "scoped_input_sweep_assigned"),
    "xss": ("scoped_input_probe_assigned", "scoped_input_sweep_assigned"),
    "dom_xss": ("scoped_dom_xss_assigned",),
    "stored_xss": ("scoped_stored_xss_assigned",),
    "xxe": ("scoped_xml_entity_assigned",),
    "ssti": ("scoped_injection_probe_assigned",),
    "command_injection": ("scoped_injection_probe_assigned",),
    "path_traversal": ("scoped_injection_probe_assigned",),
    "crlf": ("scoped_response_probe_assigned",),
    "open_redirect": ("scoped_response_probe_assigned",),
    "cors": ("scoped_cors_probe_assigned",),
    "csrf": ("scoped_csrf_assigned",),
    "race_condition": ("scoped_race_assigned",),
    "js_dependency_review": ("scan_assigned_js_dependency",),
    "js_secret_review": ("scan_assigned_js",),
}
# Other client-side cells found in JavaScript (DOM redirect, prototype
# pollution, client templates) are reproduced in a browser.
JS_CLIENT_PROBE = "scoped_client_probe_assigned"
CELL_TOOLS = frozenset({p for tools in PROBES.values() for p in tools} | {JS_CLIENT_PROBE})

# What proves each type: the bar the probes enforce, shown when a cell is claimed.
GUIDANCE: Dict[str, str] = {
    "sqli": "Compare repeated baseline, true, false and invalid controls; a lone quote error is a lead.",
    "xss": "Read xss_trace; proof is a fresh nonce dialog in the target origin, not reflection.",
    "dom_xss": "Trace source to an executable sink and prove it with a fresh browser nonce.",
    "stored_xss": "Needs an approved reversible write, a unique canary, a separate read and browser execution.",
    "xxe": "Start with technique=parser_control; only callback_observed=true is a signal.",
    "ssti": "Proof is the computed product of fresh factors, absent from the control.",
    "command_injection": "Proof is a benign output marker or a repeatable timing differential vs controls.",
    "path_traversal": "Proof is a known world-readable file signature absent from the control.",
    "crlf": "Proof is the injected response-header marker; a body change is not.",
    "open_redirect": "Proof is the canary domain in Location, without following the redirect.",
    "cors": "Proof is the exact nonce origin echoed with Access-Control-Allow-Credentials: true.",
    "csrf": "Needs operator-approved action/cleanup paths and a readback showing the cross-site write.",
    "race_condition": "Needs approved action/cleanup paths and a readback; count survivors, not errors.",
    "js_dependency_review": "A version match is a lead; check the vulnerable behavior is reachable.",
    "js_secret_review": "Verify a secret is live and sensitive before reporting it.",
}

TOOL_DOCS = (
    f"- **{CELL_LIST_TOOL}**: list Prowl coverage cells (one exact input, endpoint or script per test "
    "type) on this run's scope that are open for testing. Args: test_type (optional, e.g. sqli, xss, "
    "cors, ssti, xxe, open_redirect), host (optional). Each row names the probe tools that prove it.\n"
    f"- **{CELL_CLAIM_TOOL}**: lease one cell to yourself. Args: cell_id. Returns coverage_cell_id and "
    "coverage_lease_id: pass both to that cell's probe tool (the *_assigned probes and "
    f"scan_assigned_js*). At most {MAX_CLAIMS_PER_INTENT} at a time; leases expire after "
    f"{LEASE_SECONDS // 60} minutes.\n"
    f"- **{CELL_RELEASE_TOOL}**: give a cell back when done. Args: cell_id, verdict "
    "(proven|disproven|inconclusive), reason. Unreleased cells are returned when you finish."
)


def _brain(tools_manager: Any) -> Any:
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    return engagement_brain_from_dict(getattr(tools_manager, "_engagement_brain", None))


def _save(tools_manager: Any, brain: Any) -> None:
    try:
        tools_manager._engagement_brain = brain.to_dict()
    except Exception:
        pass  # a manager without session storage keeps the in-place edits


def probe_tools(cell: Dict[str, Any]) -> Tuple[str, ...]:
    tools = PROBES.get(str(cell.get("test_type") or ""))
    if tools:
        return tools
    if cell.get("source") == "js_inventory":
        return (JS_CLIENT_PROBE,)
    return ()


def _origin(tools_manager: Any) -> str:
    cmap = getattr(tools_manager, "_capability_map", None) or {}
    raw = str(cmap.get("target") or cmap.get("scope") or "") if isinstance(cmap, dict) else ""
    parts = urlsplit(raw if "://" in raw else "")
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def cell_url(tools_manager: Any, cell: Dict[str, Any]) -> str:
    """The URL a cell addresses (for scope and the per-host mutation lease)."""
    if cell.get("url"):
        return str(cell["url"])
    host = str(cell.get("host") or "").lower()
    path = str(cell.get("path") or "/")
    origin = _origin(tools_manager)
    if origin and (not host or urlsplit(origin).netloc.lower() == host):
        return origin + path
    return f"https://{host}{path}" if host else ""


def find_cell(tools_manager: Any, cell_id: str) -> Optional[Dict[str, Any]]:
    for cell in _brain(tools_manager).coverage_cells or []:
        if cell.get("id") == cell_id:
            return cell
    return None


def _in_scope(url: str, scope: List[str]) -> bool:
    from app.services.agent.david.browser import host_allowed

    host = (urlsplit(url).hostname or "").lower()
    return bool(host) and host_allowed(host, {h.lower() for h in scope})


def _row(tools_manager: Any, cell: Dict[str, Any]) -> Dict[str, Any]:
    keep = ("id", "test_type", "method", "path", "parameter", "location", "identity", "status")
    row = {k: cell.get(k) for k in keep if cell.get(k) not in (None, "")}
    row["url"] = cell_url(tools_manager, cell)
    row["probe_tools"] = list(probe_tools(cell))
    if cell.get("first_pass_outcome"):
        row["first_pass"] = cell["first_pass_outcome"]
    return row


def list_cells(tools_manager: Any, scope: List[str], *, test_type: str = "", host: str = "",
               limit: int = LIST_LIMIT) -> Dict[str, Any]:
    from app.services.agent.coverage_cells import CELL_OPEN, recover_expired_coverage_leases

    brain = _brain(tools_manager)
    if recover_expired_coverage_leases(brain):
        _save(tools_manager, brain)
    want_type = (test_type or "").strip().lower()
    want_host = (host or "").strip().lower()
    rows, by_type = [], {}
    for cell in brain.coverage_cells or []:
        if cell.get("status") not in CELL_OPEN or cell.get("lease_id") or not probe_tools(cell):
            continue
        url = cell_url(tools_manager, cell)
        if not _in_scope(url, scope):
            continue
        kind = str(cell.get("test_type") or "")
        by_type[kind] = by_type.get(kind, 0) + 1
        if want_type and kind != want_type:
            continue
        if want_host and (urlsplit(url).hostname or "").lower() != want_host:
            continue
        rows.append(_row(tools_manager, cell))
    rows.sort(key=lambda r: (0 if not r.get("first_pass") else 1, str(r.get("test_type")), str(r.get("url"))))
    return {"open_by_test_type": by_type, "cells": rows[:max(1, min(limit, 40))],
            "more": max(0, len(rows) - limit),
            "note": "" if by_type else "No open cells on this scope: map the surface first (crawl, "
                                       "parameter discovery) or test with the general tools."}


def claim(tools_manager: Any, cell_id: str, owner: str, scope: List[str], held: int) -> Tuple[Dict[str, Any], str]:
    from app.services.agent.coverage_cells import CELL_OPEN, recover_expired_coverage_leases

    if held >= MAX_CLAIMS_PER_INTENT:
        return {}, f"you already hold {held} cells; release one first"
    brain = _brain(tools_manager)
    recover_expired_coverage_leases(brain)
    cell = next((c for c in brain.coverage_cells or [] if c.get("id") == cell_id), None)
    if cell is None:
        return {}, f"no cell {cell_id!r}; list them with {CELL_LIST_TOOL}"
    if cell.get("lease_id"):
        return {}, "that cell is leased by another worker"
    if cell.get("status") not in CELL_OPEN:
        return {}, f"that cell is {cell.get('status')}, not open"
    tools = probe_tools(cell)
    if not tools:
        return {}, "no probe can prove that cell"
    url = cell_url(tools_manager, cell)
    if not _in_scope(url, scope):
        return {}, f"{url} is not in this run's scope"
    now = time.time()
    lease_id = uuid.uuid4().hex
    cell.update(status="leased", lease_id=lease_id, lease_owner=owner, lease_started_at=now,
                lease_deadline=now + LEASE_SECONDS, task_lease_id="",
                attempts=int(cell.get("attempts") or 0) + 1)
    _save(tools_manager, brain)
    kind = str(cell.get("test_type") or "")
    return {"coverage_cell_id": cell_id, "coverage_lease_id": lease_id, "test_type": kind,
            "url": url, "probe_tools": list(tools), "expires_in_seconds": LEASE_SECONDS,
            "proof_bar": GUIDANCE.get(kind, "Show the security impact; a pattern match is a lead.")}, ""


def release(tools_manager: Any, cell_id: str, lease_id: str, *, verdict: str = "inconclusive",
            reason: str = "") -> bool:
    from app.services.agent.coverage_cells import release_coverage_cell_lease

    brain = _brain(tools_manager)
    out = release_coverage_cell_lease(brain, {"id": lease_id, "coverage_cell_id": cell_id},
                                      verdict=verdict, reason=reason[:500])
    if out is not None:
        _save(tools_manager, brain)
    return out is not None


def held_lease(claims: Dict[str, Any], args: Dict[str, Any]) -> str:
    """'' if the probe call uses a pair this intent claimed, else why not."""
    cell_id = str(args.get("coverage_cell_id") or "")
    lease_id = str(args.get("coverage_lease_id") or "")
    if not cell_id or not lease_id:
        return f"this probe needs coverage_cell_id and coverage_lease_id from {CELL_CLAIM_TOOL}"
    if (claims.get(cell_id) or {}).get("lease_id") != lease_id:
        return f"cell {cell_id} is not leased to you; claim it with {CELL_CLAIM_TOOL} first"
    return ""
