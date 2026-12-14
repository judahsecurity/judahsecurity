"""Advisory duplicate check across runs (as ARTEX's triage): flag, never block.

A newly reported finding is compared with verified findings from the same
organization's other David runs by its fingerprint (normalized class, host,
path template, parameter). A match is recorded on the new finding as
``possible_duplicates`` and told to the worker. Nothing is merged or
refused: a re-found bug on a later run is still evidence that it is open.
"""

from __future__ import annotations

from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models.david_exploration import DavidNode, DavidRun
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S

SCAN_LIMIT = 500
MATCHES_KEPT = 3


def possible_duplicates(db: Session, run_id: str, fingerprint: str) -> List[Dict[str, Any]]:
    if not fingerprint:
        return []
    run = gs.get_run(db, run_id)
    if run is None:
        return []
    from app.services.agent.david.vocab import finding_fingerprint

    rows = (db.query(DavidNode, DavidRun.session_id)
            .join(DavidRun, DavidRun.id == DavidNode.run_id)
            .filter(DavidRun.organization_id == run.organization_id, DavidNode.run_id != run_id,
                    DavidNode.kind == S.KIND_FINDING, DavidNode.state == "confirmed")
            .order_by(DavidNode.created_at.desc()).limit(SCAN_LIMIT).all())
    out: List[Dict[str, Any]] = []
    for node, session_id in rows:
        p: Dict[str, Any] = dict(node.payload or {})
        if not p.get("verified"):
            continue
        have = str(p.get("fingerprint") or "") or finding_fingerprint(
            str(p.get("vuln_class") or ""), str(p.get("target") or ""), str(p.get("parameter") or ""))
        if have == fingerprint:
            out.append({"run_id": node.run_id, "session_id": session_id, "node_id": node.id,
                        "title": str(p.get("title") or "")[:160], "finding_id": str(p.get("finding_id") or ""),
                        "status": str(p.get("status") or p.get("retest_status") or "")})
            if len(out) >= MATCHES_KEPT:
                break
    return out
