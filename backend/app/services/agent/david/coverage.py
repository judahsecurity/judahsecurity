"""The coverage ledger: what was examined, per surface and risk class.

ARTEX's idea, our implementation. A run that finds nothing is only worth
something if it can say *what it looked at*. The ledger holds one cell per
(surface, risk class); a surface is a host (with a non-default port) plus a
path. Every cell starts **uncovered** and gets exactly one outcome:

==================  ============================================================
outcome             what it needs
==================  ============================================================
``reported``        a verified finding node in this run (set automatically)
``no_issue_found``  activity ids the worker itself recorded against that host
``ruled_out``       a reason (the class cannot apply here, with why)
``not_applicable``  a reason
``needs_follow_up`` a reason (still open: counts against completeness)
``waived``          operator only, with a reason
==================  ============================================================

A ``reported`` cell is never downgraded by a later "no issue".

Modes (``AGENT_DAVID_COVERAGE``):

* ``off``: no ledger.
* ``track`` (default): the frontier is seeded from the in-scope targets and
  the surfaces workers have reached; the planner sees the uncovered cells
  and the answer reports coverage.
* ``enforce``: as ``track``, plus a coverage goal, met only when no cell is
  uncovered or waiting on follow-up, so the run cannot finish ``done`` early.

Completeness: a run is *complete* only when it ended ``done`` on its own
(not on the time limit, spend cap, budget or an operator stop) and, when
the ledger is on, nothing is left uncovered. Anything else is reported as
"absence of a finding is not a clean result".
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.david_exploration import DavidActivity, DavidCoverageCell
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S
from app.services.agent.david.vocab import normalize_class

COVERAGE_MODES = ("off", "track", "enforce")
REPORTED = "reported"
NO_ISSUE = "no_issue_found"
RULED_OUT = "ruled_out"
NOT_APPLICABLE = "not_applicable"
FOLLOW_UP = "needs_follow_up"
WAIVED = "waived"
OUTCOMES = (REPORTED, NO_ISSUE, RULED_OUT, NOT_APPLICABLE, FOLLOW_UP, WAIVED)
WORKER_OUTCOMES = (NO_ISSUE, RULED_OUT, NOT_APPLICABLE, FOLLOW_UP)
REASON_MIN_CHARS = 15
# Classes a run with no specific goal class is expected to look at.
DEFAULT_CLASSES = (
    "sqli", "xss", "ssti", "cmdi", "path_traversal", "ssrf", "idor", "authz",
    "auth", "csrf", "open_redirect", "info_disclosure",
)
COVERAGE_GOAL_CLASS = "coverage"
SURFACE_CAP = 40
FRONTIER_SHOWN = 15
NATURAL_DONE_REASON = "all goals met or abandoned"


def surface_of(url: str) -> str:
    """``host[:port]/path`` for a URL; "" when it has no host."""
    from app.services.agent.david.lessons import _path, scope_host

    host = scope_host(url)
    return f"{host}{_path(url)}" if host else ""


def _host_of_surface(surface: str) -> str:
    return surface.split("/", 1)[0]


def mode(db: Session, run_id: str) -> str:
    m = str(gs.run_context(db, run_id).get("coverage_mode") or "off")
    return m if m in COVERAGE_MODES else "off"


def classes_for(goals: Iterable[Any]) -> List[str]:
    found = []
    for g in goals:
        c = normalize_class(str((g.payload or {}).get("vuln_class") or g.vuln_class or ""))
        if c and c != COVERAGE_GOAL_CLASS and c not in found:
            found.append(c)
    return found or list(DEFAULT_CLASSES)


def _cell(db: Session, run_id: str, surface: str, risk_class: str) -> Optional[DavidCoverageCell]:
    return db.get(DavidCoverageCell, (run_id, surface, risk_class))


def _ensure(db: Session, run_id: str, surface: str, risk_class: str, origin: str) -> DavidCoverageCell:
    cell = _cell(db, run_id, surface, risk_class)
    if cell is None:
        cell = DavidCoverageCell(run_id=run_id, surface=surface[:300], risk_class=risk_class[:40],
                                 status="", evidence=[], reason="", origin=origin)
        db.add(cell)
        db.flush()
    return cell


def cells(db: Session, run_id: str) -> List[DavidCoverageCell]:
    return (db.query(DavidCoverageCell).filter(DavidCoverageCell.run_id == run_id)
            .order_by(DavidCoverageCell.surface, DavidCoverageCell.risk_class).all())


def _surfaces(db: Session, run_id: str) -> List[str]:
    return sorted({c.surface for c in cells(db, run_id)})


def seed(db: Session, run_id: str, targets: Iterable[str], classes: Iterable[str]) -> int:
    """Add a cell per (target surface, class). Idempotent. Returns cells added."""
    before = len(cells(db, run_id))
    for t in targets:
        surface = surface_of(str(t))
        if not surface:
            continue
        for c in classes:
            _ensure(db, run_id, surface, c, "seed")
    db.commit()
    return len(cells(db, run_id)) - before


def scope_hosts(db: Session, run_id: str) -> set:
    from app.services.agent.david.lessons import scope_host

    return {scope_host(str(t)) for t in gs.run_context(db, run_id).get("scope_targets") or []} - {""}


def seed_surfaces(db: Session, run_id: str, urls: Iterable[str], origin: str) -> int:
    """In-scope URLs become surfaces with a cell per tracked class (capped)."""
    if mode(db, run_id) == "off":
        return 0
    classes = list(gs.run_context(db, run_id).get("coverage_classes") or DEFAULT_CLASSES)
    hosts = scope_hosts(db, run_id)
    known = set(_surfaces(db, run_id))
    added = 0
    for url in urls:
        surface = surface_of(str(url))
        if not surface or surface in known or _host_of_surface(surface) not in hosts:
            continue
        if len(known) >= SURFACE_CAP:
            break
        for c in classes:
            _ensure(db, run_id, surface, c, origin)
        known.add(surface)
        added += 1
    if added:
        db.commit()
    return added


def seed_from_activity(db: Session, run_id: str, classes: Iterable[str]) -> int:
    """Surfaces workers reached (answered, not 404) on in-scope hosts become cells."""
    from app.services.agent.david.activity import target_url

    hosts = scope_hosts(db, run_id)
    known = set(_surfaces(db, run_id))
    added = 0
    rows = (db.query(DavidActivity.host, DavidActivity.path, DavidActivity.args)
            .filter(DavidActivity.run_id == run_id, DavidActivity.status.isnot(None),
                    DavidActivity.status != 404)
            .all())
    for _host, _path, args in rows:
        surface = surface_of(target_url(dict(args or {})))
        if not surface or surface in known or _host_of_surface(surface) not in hosts:
            continue
        if len(known) >= SURFACE_CAP:
            break
        for c in classes:
            _ensure(db, run_id, surface, c, "activity")
        known.add(surface)
        added += 1
    if added:
        db.commit()
    return added


def sync_findings(db: Session, run_id: str) -> int:
    """Every verified finding marks its (surface, class) cell reported."""
    changed = 0
    for f in gs.nodes_by_kind(db, run_id, S.KIND_FINDING, ["confirmed"]):
        p: Dict[str, Any] = dict(f.payload or {})
        if not p.get("verified"):
            continue
        surface = surface_of(str(p.get("target") or ""))
        cls = normalize_class(str(p.get("vuln_class") or f.vuln_class or ""))
        if not surface or not cls:
            continue
        cell = _ensure(db, run_id, surface, cls, "finding")
        if cell.status != REPORTED:
            cell.status, cell.evidence, cell.reason = REPORTED, [f.id], ""
            changed += 1
    if changed:
        db.commit()
    return changed


def record(db: Session, run_id: str, intent_id: str, spec: Dict[str, Any]) -> Tuple[bool, str]:
    """A worker's coverage outcome for one cell, validated. Returns (ok, message)."""
    surface = surface_of(str(spec.get("surface") or spec.get("target") or ""))
    cls = normalize_class(str(spec.get("risk_class") or ""))[:40]
    status = str(spec.get("status") or "").strip().lower()
    reason = " ".join(str(spec.get("reason") or "").split())[:1000]
    evidence = [str(e) for e in spec.get("evidence") or [] if str(e).strip()][:10]
    if not surface or not cls:
        return False, "coverage refused: give the surface URL and a risk_class"
    if status not in WORKER_OUTCOMES:
        return False, f"coverage refused: status must be one of {', '.join(WORKER_OUTCOMES)}"
    if _host_of_surface(surface) not in scope_hosts(db, run_id):
        return False, "coverage refused: the surface is not on an in-scope host"
    if status == NO_ISSUE:
        rows = [db.get(DavidActivity, e) for e in evidence]
        want_host = _host_of_surface(surface).rsplit(":", 1)[0]
        good = [r for r in rows if r is not None and r.run_id == run_id and r.intent_id == intent_id
                and r.host == want_host]
        if not good or len(good) != len(rows):
            return False, ("coverage refused: no_issue_found must cite activity ids you recorded "
                           "against that host")
    elif len(reason) < REASON_MIN_CHARS:
        return False, f"coverage refused: {status} needs a reason of at least {REASON_MIN_CHARS} characters"
    cell = _ensure(db, run_id, surface, cls, "worker")
    if cell.status == REPORTED:
        db.commit()
        return False, "coverage unchanged: that cell already has a reported finding"
    if cell.status == WAIVED:
        db.commit()
        return False, "coverage unchanged: the operator waived that cell"
    cell.status, cell.evidence, cell.reason, cell.intent_id = status, evidence, reason, intent_id
    db.commit()
    return True, f"coverage recorded: {surface} {cls} = {status}"


def waive(db: Session, run_id: str, surface: str, risk_class: str, reason: str) -> Tuple[bool, str]:
    reason = " ".join((reason or "").split())[:1000]
    if len(reason) < REASON_MIN_CHARS:
        return False, f"a waiver needs a reason of at least {REASON_MIN_CHARS} characters"
    s = surface if "/" in surface and "://" not in surface else surface_of(surface)
    cell = _cell(db, run_id, s, normalize_class(risk_class or ""))
    if cell is None:
        return False, "no such coverage cell"
    if cell.status == REPORTED:
        return False, "that cell has a reported finding; it cannot be waived"
    cell.status, cell.reason, cell.origin = WAIVED, reason, "operator"
    db.commit()
    return True, f"waived {cell.surface} {cell.risk_class}"


def open_cells(db: Session, run_id: str) -> List[DavidCoverageCell]:
    """Uncovered cells first, then those waiting on follow-up."""
    cs = cells(db, run_id)
    return [c for c in cs if not c.status] + [c for c in cs if c.status == FOLLOW_UP]


def summary(db: Session, run_id: str) -> Dict[str, Any]:
    cs = cells(db, run_id)
    counts: Dict[str, int] = {o: 0 for o in OUTCOMES}
    counts["uncovered"] = 0
    for c in cs:
        counts[c.status or "uncovered"] = counts.get(c.status or "uncovered", 0) + 1
    open_n = counts["uncovered"] + counts[FOLLOW_UP]
    return {"total": len(cs), "covered": len(cs) - open_n, "open": open_n, "counts": counts}


def is_complete(db: Session, run_id: str) -> bool:
    s = summary(db, run_id)
    return s["total"] > 0 and s["open"] == 0


def to_dict(c: DavidCoverageCell) -> Dict[str, Any]:
    return {"surface": c.surface, "risk_class": c.risk_class, "status": c.status or "uncovered",
            "evidence": list(c.evidence or []), "reason": c.reason, "origin": c.origin,
            "intent_id": c.intent_id}


def render_frontier(db: Session, run_id: str) -> str:
    """The uncovered cells for the planner (surfaces are target-derived: framed)."""
    from app.services.agent.content_shield import frame_untrusted

    s = summary(db, run_id)
    if not s["total"]:
        return ""
    lines = [f"- {c.surface} {c.risk_class} [{c.status or 'uncovered'}]"
             + (f": {c.reason[:120]}" if c.reason else "")
             for c in open_cells(db, run_id)[:FRONTIER_SHOWN]]
    head = f"{s['covered']}/{s['total']} cells covered, {s['open']} open"
    return head + ("\n" + frame_untrusted("\n".join(lines)) if lines else "")


def sync(db: Session, run_id: str) -> int:
    """Per planner round: new surfaces, finding outcomes, the coverage goal."""
    if mode(db, run_id) == "off":
        return 0
    classes = list(gs.run_context(db, run_id).get("coverage_classes") or DEFAULT_CLASSES)
    return seed_from_activity(db, run_id, classes) + sync_findings(db, run_id)


def is_coverage_goal(goal: Any) -> bool:
    return str((goal.payload or {}).get("goal_kind") or "") == COVERAGE_GOAL_CLASS


def start(db: Session, run_id: str, coverage_mode: str, targets: List[str]) -> None:
    """Seed the ledger at run start (idempotent, so a resume is safe)."""
    if coverage_mode not in COVERAGE_MODES:
        coverage_mode = "track"
    gs.save_run_context(db, run_id, coverage_mode=coverage_mode)
    if coverage_mode == "off":
        return
    classes = classes_for([g for g in gs.nodes_by_kind(db, run_id, S.KIND_GOAL) if not is_coverage_goal(g)])
    gs.save_run_context(db, run_id, coverage_classes=classes)
    seed(db, run_id, targets, classes)
    if coverage_mode == "enforce" and not any(is_coverage_goal(g) for g in gs.nodes_by_kind(db, run_id, S.KIND_GOAL)):
        gs.add_node(
            db, run_id, kind=S.KIND_GOAL, origin="coverage", priority=4, vuln_class=COVERAGE_GOAL_CLASS,
            payload={"statement": "Examine every cell of the coverage frontier (or record why not)",
                     "vuln_class": COVERAGE_GOAL_CLASS, "goal_kind": COVERAGE_GOAL_CLASS},
        )


def completeness(db: Session, run_id: str, status: str, reason: str) -> Dict[str, Any]:
    """Whether a run's silence means anything."""
    m = mode(db, run_id)
    natural = status == "done" and reason == NATURAL_DONE_REASON
    covered = m == "off" or is_complete(db, run_id)
    return {"complete": natural and covered, "ended_naturally": natural, "coverage_mode": m,
            "coverage": summary(db, run_id) if m != "off" else None}
