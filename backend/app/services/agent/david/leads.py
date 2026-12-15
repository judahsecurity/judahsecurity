"""Prowl's leads become David hypotheses (Judah layer).

Prowl's mapping fills its engagement brain with leads David's planner never
saw: capability-map hypotheses (``brain.hypotheses``) and coverage cells
where a first-pass probe saw a proof signal but nothing proved it yet. After
each mapping pass they are opened as David hypotheses, so the planner can
assign workers to them, close them with a reason, or ignore them.

Only leads on the run's scope are imported, each once (by Prowl ID), and
only a few per round. Lead text comes from the target: the planner shows
hypotheses inside untrusted-data markers.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Set
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.services.agent.david import graph_store as gs

logger = logging.getLogger(__name__)

PER_ROUND = 5
PER_RUN = 30
SIGNAL_OUTCOMES = frozenset({"proof_signal", "signal", "lead"})


def _host(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    return (urlsplit(raw if "://" in raw else "http://" + raw).hostname or "").lower()


def _in_scope(host: str, scope: Set[str]) -> bool:
    from app.services.agent.david.browser import host_allowed

    return host_allowed(host, scope)


def candidates(tools_manager: Any, scope: Set[str]) -> List[Dict[str, str]]:
    """Open Prowl leads on the scope: {prowl_id, statement, vuln_class, host}."""
    from app.services.agent.david import cells as C
    from app.services.agent.david.vocab import normalize_class

    brain = C._brain(tools_manager)
    out: List[Dict[str, str]] = []
    for h in brain.hypotheses or []:
        if getattr(h, "status", "open") != "open":
            continue
        host = _host(getattr(h, "target", ""))
        if host and not _in_scope(host, scope):
            continue
        text = " ".join(f"{h.title}: {h.assumption}. Test: {h.test}. Pass: {h.pass_criteria}".split())
        prio = 0 if getattr(h, "priority", "") == "high" else 1
        out.append({"prowl_id": f"hyp:{h.id}", "statement": text[:500], "host": host,
                    "vuln_class": normalize_class(getattr(h, "specialist", "") or ""), "prio": str(prio)})
    for cell in brain.coverage_cells or []:
        signal = cell.get("first_pass_outcome") in SIGNAL_OUTCOMES or cell.get("triage_pending")
        if not signal or cell.get("candidate_id") or cell.get("finding_id") or cell.get("lease_id"):
            continue
        url = C.cell_url(tools_manager, cell)
        host = _host(url)
        if not host or not _in_scope(host, scope):
            continue
        kind = str(cell.get("test_type") or "")
        where = f"{cell.get('method') or ''} {cell.get('path') or '/'}".strip()
        param = f" parameter {cell['parameter']}" if cell.get("parameter") else ""
        text = (f"Prowl's first-pass {kind} probe saw a signal on {where}{param} ({host}); "
                f"unproven. Coverage cell {cell.get('id')} can be claimed for the assigned probe.")
        out.append({"prowl_id": f"cell:{cell.get('id')}", "statement": text[:500], "host": host,
                    "vuln_class": normalize_class(kind), "prio": "0"})
    out.sort(key=lambda c: c["prio"])
    return out


def import_leads(db: Session, run_id: str, tools_manager: Any, scope: Set[str]) -> int:
    """Open new Prowl leads as hypotheses. Returns how many were opened."""
    from app.services.agent.david import ledger

    ctx = gs.run_context(db, run_id)
    seen = [str(x) for x in ctx.get("prowl_leads") or []]
    if len(seen) >= PER_RUN:
        return 0
    opened = 0
    for lead in candidates(tools_manager, {h.lower() for h in scope}):
        if lead["prowl_id"] in seen:
            continue
        seen.append(lead["prowl_id"])
        node, _why = ledger.open_hypothesis(db, run_id, lead["statement"],
                                            vuln_class=lead["vuln_class"], host=lead["host"])
        if node is not None and not (node.payload or {}).get("prowl_id"):
            gs.patch_payload(db, run_id, node.id, {"prowl_id": lead["prowl_id"], "source": "prowl"})
            opened += 1
        if opened >= PER_ROUND or len(seen) >= PER_RUN:
            break
    gs.save_run_context(db, run_id, prowl_leads=seen)
    return opened
