"""Related runs: read-only overviews of earlier runs on the same hosts.

A new run on a host David has tested before starts with a short overview of
what those runs found, which goals they met, and what they left open. The
overview is context for the planner, never evidence: it is not written into
the graph as facts, so nothing in it can prove a goal or support a finding.
The planner must re-observe anything it wants to rely on.

Runs are matched within the same organization only, by scope host (host
plus any non-default port). The overview is computed once per run, capped,
and framed as untrusted because earlier findings quote target text.
"""

from __future__ import annotations

from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models.david_exploration import DavidRun
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S

RELATED_LIMIT = 3
RELATED_CHARS = 2000
CANDIDATES = 50
_LIVE = ("running", "settling")


def _hosts(db: Session, run_id: str) -> set:
    from app.services.agent.david.lessons import scope_host

    return {scope_host(str(t)) for t in gs.run_context(db, run_id).get("scope_targets") or []} - {""}


def find(db: Session, run_id: str, limit: int = RELATED_LIMIT) -> List[DavidRun]:
    """Ended runs in the same org that shared a scope host, newest first."""
    run = gs.get_run(db, run_id)
    hosts = _hosts(db, run_id)
    if run is None or not hosts:
        return []
    rows = (db.query(DavidRun)
            .filter(DavidRun.organization_id == run.organization_id, DavidRun.id != run_id,
                    DavidRun.status.notin_(_LIVE))
            .order_by(DavidRun.updated_at.desc()).limit(CANDIDATES).all())
    out = [r for r in rows if _hosts(db, r.id) & hosts]
    # The same session's earlier runs first, then the rest by recency.
    out.sort(key=lambda r: r.session_id != run.session_id)
    return out[:limit]


def overview(db: Session, run: DavidRun) -> Dict[str, Any]:
    goals = gs.nodes_by_kind(db, run.id, S.KIND_GOAL)
    findings = [f for f in gs.nodes_by_kind(db, run.id, S.KIND_FINDING, ["confirmed"])
                if (f.payload or {}).get("verified")]
    cov: Dict[str, Any] = {}
    try:
        from app.services.agent.david import coverage

        cov = coverage.summary(db, run.id)
    except Exception:
        cov = {}
    return {
        "run_id": run.id,
        "status": run.status,
        "ended": (run.ended_at or run.updated_at).isoformat() if (run.ended_at or run.updated_at) else "",
        "objective": (run.objective or "")[:200],
        "targets": sorted(_hosts(db, run.id)),
        "goals": {state: sum(1 for g in goals if g.state == state) for state in (S.GOAL_MET, S.GOAL_OPEN, S.GOAL_ABANDONED)},
        "open_goals": [str((g.payload or {}).get("statement") or "")[:160] for g in goals if g.state != S.GOAL_MET][:4],
        "findings": [
            {"title": str((f.payload or {}).get("title") or "")[:120],
             "vuln_class": str((f.payload or {}).get("vuln_class") or ""),
             "target": str((f.payload or {}).get("target") or "")[:200]}
            for f in findings[:6]
        ],
        "coverage": cov,
    }


def render_one(o: Dict[str, Any]) -> str:
    g = o["goals"]
    lines = [f"run {o['run_id']} ({o['status']}, ended {o['ended'][:10]}) on {', '.join(o['targets'])}: "
             f"goals met {g.get(S.GOAL_MET, 0)}, open {g.get(S.GOAL_OPEN, 0)}, abandoned {g.get(S.GOAL_ABANDONED, 0)}"]
    if o["objective"]:
        lines.append(f"  objective: {o['objective']}")
    for f in o["findings"]:
        lines.append(f"  finding: [{f['vuln_class']}] {f['title']} at {f['target']}")
    for s in o["open_goals"]:
        lines.append(f"  not met: {s}")
    cov = o.get("coverage") or {}
    if cov.get("total"):
        lines.append(f"  coverage: {cov.get('covered', 0)}/{cov.get('total', 0)} cells examined")
    return "\n".join(lines)


def prepare(db: Session, run_id: str) -> str:
    """Compute the overview once per run (a resume reuses it)."""
    rc = gs.run_context(db, run_id)
    if "related_runs" in rc:
        return str(rc.get("related_text") or "")
    overviews = [overview(db, r) for r in find(db, run_id)]
    text = ""
    for o in overviews:
        block = render_one(o)
        if len(text) + len(block) + 1 > RELATED_CHARS:
            break
        text = (text + "\n" + block).strip()
    gs.save_run_context(db, run_id, related_runs=[o["run_id"] for o in overviews], related_text=text)
    return text


def render(db: Session, run_id: str) -> str:
    from app.services.agent.content_shield import frame_untrusted

    text = str(gs.run_context(db, run_id).get("related_text") or "")
    return frame_untrusted(text) if text else ""
