"""Read/write layer over David's exploration-graph tables.

Every method takes an explicit SQLAlchemy ``Session`` and commits its own
unit of work, so callers (the engine, planner, workers) do not share a
session across the ``await`` points of concurrent workers. Intent claiming
uses a heartbeat lease with a random unclaim token: a worker whose lease has
expired cannot write back over a node another worker has since taken.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from app.models.david_exploration import (
    DavidAnchor,
    DavidEdge,
    DavidNode,
    DavidRun,
)
from app.services.agent.david import state as S

# Lease defaults for an in-flight intent (mirrors ARTEX's 90s/15s shape).
LEASE_TTL_SECONDS = 90
HEARTBEAT_SECONDS = 15
# A running run with no heartbeat for this long belongs to a dead process.
RUN_STALE_SECONDS = 120
# How many claimable intents one claim call considers (deferred ones are skipped).
CLAIM_SCAN_LIMIT = 25


def utcnow() -> datetime:
    """Naive UTC, as the David tables store it."""
    return datetime.now(UTC).replace(tzinfo=None)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


# --- runs -------------------------------------------------------------------


def create_run(
    db: Session,
    *,
    session_id: str,
    organization_id: int,
    user_id: int,
    objective: str,
) -> DavidRun:
    run = DavidRun(
        id=_new_id("david"),
        session_id=session_id,
        organization_id=organization_id,
        user_id=user_id,
        objective=objective or "",
        status="running",
    )
    db.add(run)
    # Flush the run first: the models declare the foreign key but no ORM
    # relationship, so the unit of work does not order these inserts and
    # Postgres would reject the node (SQLite does not enforce the key).
    db.flush()
    # The begin node is the root every intent ultimately hangs off.
    db.add(
        DavidNode(
            id=_new_id("begin"),
            run_id=run.id,
            kind=S.KIND_BEGIN,
            state="open",
            origin="system",
            payload={},
        )
    )
    db.commit()
    db.refresh(run)
    return run


def get_run(db: Session, run_id: str) -> Optional[DavidRun]:
    return db.query(DavidRun).filter(DavidRun.id == run_id).one_or_none()


def latest_run_for_session(
    db: Session, session_id: str, organization_id: Optional[int] = None
) -> Optional[DavidRun]:
    q = db.query(DavidRun).filter(DavidRun.session_id == session_id)
    if organization_id is not None:
        q = q.filter(DavidRun.organization_id == organization_id)
    return q.order_by(DavidRun.started_at.desc()).first()


def touch_run(db: Session, run_id: str) -> None:
    """Heartbeat a run: a live engine keeps ``updated_at`` fresh."""
    db.query(DavidRun).filter(DavidRun.id == run_id).update(
        {DavidRun.updated_at: utcnow()}, synchronize_session=False
    )
    db.commit()


def _stale_before(now: Optional[datetime] = None) -> datetime:
    return (now or utcnow()) - timedelta(seconds=RUN_STALE_SECONDS)


def is_stale(run: DavidRun, now: Optional[datetime] = None) -> bool:
    return run.status == "running" and run.updated_at < _stale_before(now)


def mark_stale_runs_interrupted(db: Session, now: Optional[datetime] = None) -> int:
    """Mark runs whose process died as ``interrupted``. Returns how many.

    Safe with several backend processes: a live engine heartbeats its run
    every ``HEARTBEAT_SECONDS``, far inside ``RUN_STALE_SECONDS``.
    """
    n = (
        db.query(DavidRun)
        .filter(DavidRun.status == "running", DavidRun.updated_at < _stale_before(now))
        .update(
            {
                DavidRun.status: "interrupted",
                DavidRun.reason: "the process running it stopped; send \"continue\" to resume",
                DavidRun.updated_at: utcnow(),
            },
            synchronize_session=False,
        )
    )
    db.commit()
    return int(n or 0)


def resumable_run_for_session(
    db: Session, session_id: str, organization_id: int
) -> Optional[DavidRun]:
    """The session's latest run if it was interrupted (or its process died)."""
    run = latest_run_for_session(db, session_id, organization_id)
    if run is None:
        return None
    if run.status == "interrupted" or is_stale(run):
        return run
    return None


def _begin_node(db: Session, run_id: str) -> Optional[DavidNode]:
    return (
        db.query(DavidNode)
        .filter(DavidNode.run_id == run_id, DavidNode.kind == S.KIND_BEGIN)
        .first()
    )


def save_run_context(db: Session, run_id: str, **values: Any) -> None:
    """Persist what a resume needs (scope, constraints, spend) on the begin node."""
    node = _begin_node(db, run_id)
    if node is None:
        return
    node.payload = {**(node.payload or {}), **values}
    db.commit()


def run_context(db: Session, run_id: str) -> Dict[str, Any]:
    node = _begin_node(db, run_id)
    return dict(node.payload or {}) if node is not None else {}


TIME_LIMIT_REASON = "time limit reached"


def extend_deadline(db: Session, run_id: str, seconds: float, now: float) -> Optional[float]:
    """Push the run's wall-clock deadline out by ``seconds`` from now or the old deadline.

    A run that already settled on its time limit is marked ``interrupted`` so
    the session's next David turn resumes it with the new deadline. Returns
    the new deadline, or None when the run is missing or ended for another
    reason.
    """
    run = get_run(db, run_id)
    if run is None:
        return None
    timed_out = run.status == "needs_attention" and (run.reason or "") == TIME_LIMIT_REASON
    if run.status != "running" and not timed_out:
        return None
    current = float(run_context(db, run_id).get("deadline") or 0.0)
    deadline = max(current, now) + max(0.0, float(seconds))
    save_run_context(db, run_id, deadline=deadline)
    if timed_out:
        run.status = "interrupted"
        run.reason = "time limit extended"
        run.ended_at = None
        db.commit()
    return deadline


def release_orphaned_intents(db: Session, run_id: str) -> int:
    """Return a dead process's running intents to ``open`` for the resumed run."""
    n = (
        db.query(DavidNode)
        .filter(
            DavidNode.run_id == run_id,
            DavidNode.kind == S.KIND_INTENT,
            DavidNode.state == S.INTENT_RUNNING,
        )
        .update(
            {
                DavidNode.state: S.INTENT_OPEN,
                DavidNode.owner: "",
                DavidNode.unclaim_token: "",
                DavidNode.heartbeat: None,
            },
            synchronize_session=False,
        )
    )
    db.commit()
    return int(n or 0)


def set_run_status(
    db: Session, run_id: str, status: str, reason: str = ""
) -> None:
    run = get_run(db, run_id)
    if not run:
        return
    run.status = status
    if reason:
        run.reason = reason
    if status in ("done", "needs_attention", "error", "stopped"):
        run.ended_at = utcnow()
    db.commit()


def bump_round(db: Session, run_id: str) -> int:
    run = get_run(db, run_id)
    if not run:
        return 0
    run.round_no = (run.round_no or 0) + 1
    db.commit()
    return run.round_no


# --- nodes ------------------------------------------------------------------


def add_node(
    db: Session,
    run_id: str,
    *,
    kind: str,
    payload: Dict[str, Any],
    state: Optional[str] = None,
    priority: int = 5,
    origin: str = "system",
    vuln_class: str = "",
    parents: Optional[List[str]] = None,
    parent_edge: str = S.EDGE_DERIVED_FROM,
    round_no: int = 0,
) -> DavidNode:
    if kind not in S.NODE_KINDS:
        raise ValueError(f"unknown node kind {kind!r}")
    if state is None:
        state = S.NODE_STATES[kind][0]
    if state not in S.NODE_STATES[kind]:
        raise ValueError(f"state {state!r} invalid for kind {kind!r}")
    node = DavidNode(
        id=_new_id(kind),
        run_id=run_id,
        kind=kind,
        state=state,
        payload=payload or {},
        priority=int(priority),
        origin=origin,
        vuln_class=vuln_class or "",
        created_round=int(round_no),
    )
    db.add(node)
    db.flush()
    for parent_id in parents or []:
        _add_edge_nocommit(db, run_id, parent_id, node.id, parent_edge)
    db.commit()
    db.refresh(node)
    return node


def get_node(db: Session, run_id: str, node_id: str) -> Optional[DavidNode]:
    return (
        db.query(DavidNode)
        .filter(DavidNode.run_id == run_id, DavidNode.id == node_id)
        .one_or_none()
    )


def nodes_by_kind(
    db: Session, run_id: str, kind: str, states: Optional[List[str]] = None
) -> List[DavidNode]:
    q = db.query(DavidNode).filter(
        DavidNode.run_id == run_id, DavidNode.kind == kind
    )
    if states:
        q = q.filter(DavidNode.state.in_(states))
    return q.order_by(DavidNode.priority.desc(), DavidNode.created_at.asc()).all()


def open_goals(db: Session, run_id: str) -> List[DavidNode]:
    return nodes_by_kind(db, run_id, S.KIND_GOAL, [S.GOAL_OPEN])


def update_node_state(
    db: Session,
    run_id: str,
    node_id: str,
    state: str,
    *,
    blocked_reason: str = "",
    payload_updates: Optional[Dict[str, Any]] = None,
) -> Optional[DavidNode]:
    node = get_node(db, run_id, node_id)
    if not node:
        return None
    if state not in S.NODE_STATES[node.kind]:
        raise ValueError(f"state {state!r} invalid for kind {node.kind!r}")
    node.state = state
    if blocked_reason:
        node.blocked_reason = blocked_reason[:300]
    if payload_updates:
        merged = dict(node.payload or {})
        merged.update(payload_updates)
        node.payload = merged
    db.commit()
    db.refresh(node)
    return node


def patch_payload(db: Session, run_id: str, node_id: str, updates: Dict[str, Any]) -> bool:
    """Merge ``updates`` into a node's payload without touching its state."""
    node = get_node(db, run_id, node_id)
    if not node:
        return False
    node.payload = {**(node.payload or {}), **updates}
    db.commit()
    return True


def pop_steer(db: Session, run_id: str, node_id: str, key: str = "steer") -> List[str]:
    """Take queued course corrections for a running intent.

    ``steer`` holds the operator's (trusted); ``planner_steer`` the planner's.
    """
    node = get_node(db, run_id, node_id)
    if not node:
        return []
    msgs = [str(m) for m in (node.payload or {}).get(key) or []]
    if msgs:
        node.payload = {**(node.payload or {}), key: []}
        db.commit()
    return msgs


# --- intent leasing ---------------------------------------------------------


def claim_next_intent(
    db: Session, run_id: str, owner: str,
    skip: Optional[Callable[[Dict[str, Any]], bool]] = None,
) -> Optional[DavidNode]:
    """Lease the single highest-priority claimable intent for ``owner``.

    Claimable = an ``open`` intent, or a ``running`` intent whose lease has
    expired (the previous owner died). The lease is a fresh unclaim token and
    a heartbeat; a stale owner's later write is rejected by that token.
    """
    now = utcnow()
    expiry = now - timedelta(seconds=LEASE_TTL_SECONDS)
    # Snapshot (id, state, token) as plain values when the row matched the
    # claimable filter. The ORM objects must not be reused for the swap: a
    # commit after a lost race expires them, and reading them again reloads
    # the *current* row, whose live lease the swap would then match and steal.
    rows = (
        db.query(DavidNode.id, DavidNode.state, DavidNode.unclaim_token, DavidNode.payload)
        .filter(
            DavidNode.run_id == run_id,
            DavidNode.kind == S.KIND_INTENT,
            or_(
                DavidNode.state == S.INTENT_OPEN,
                and_(
                    DavidNode.state == S.INTENT_RUNNING,
                    or_(DavidNode.heartbeat.is_(None), DavidNode.heartbeat < expiry),
                ),
            ),
        )
        .order_by(DavidNode.priority.desc(), DavidNode.created_at.asc())
        .limit(CLAIM_SCAN_LIMIT)
        .all()
    )
    for node_id, seen_state, seen_token, payload in rows:
        # not_before defer: skip an intent the planner parked for later, but
        # keep looking: a parked intent must not starve the ones behind it.
        not_before = (payload or {}).get("not_before") or ""
        if not_before:
            try:
                if datetime.fromisoformat(not_before) > now:
                    continue
            except ValueError:
                pass
        # Caller's gate (a host lease it waits for, a capability it lacks):
        # skipped like a parked intent, so it never blocks the rest.
        if skip is not None and skip(dict(payload or {})):
            continue
        token = uuid.uuid4().hex
        # Compare-and-swap against the snapshot: the lease is ours only if the
        # row still holds exactly what we read. Concurrent claimers (threads
        # or processes) cannot both win; the loser tries the next candidate.
        won = (
            db.query(DavidNode)
            .filter(
                DavidNode.id == node_id,
                DavidNode.state == seen_state,
                DavidNode.unclaim_token == seen_token,
            )
            .update(
                {
                    DavidNode.state: S.INTENT_RUNNING,
                    DavidNode.owner: owner,
                    DavidNode.heartbeat: now,
                    DavidNode.unclaim_token: token,
                },
                synchronize_session=False,
            )
        )
        db.commit()
        if won == 1:
            return get_node(db, run_id, node_id)
    return None


def heartbeat_intent(db: Session, run_id: str, node_id: str, token: str) -> bool:
    """Extend a lease. Conditional, so it can never refresh someone else's."""
    n = (
        db.query(DavidNode)
        .filter(
            DavidNode.run_id == run_id,
            DavidNode.id == node_id,
            DavidNode.unclaim_token == token,
            DavidNode.state == S.INTENT_RUNNING,
        )
        .update({DavidNode.heartbeat: utcnow()}, synchronize_session=False)
    )
    db.commit()
    return n == 1


def finish_intent(
    db: Session,
    run_id: str,
    node_id: str,
    token: str,
    *,
    state: str,
    blocked_reason: str = "",
    outcome: Optional[Dict[str, Any]] = None,
) -> bool:
    """Close a leased intent. Rejected if the lease token no longer matches.

    ``outcome`` (what the worker found, its verdict) is merged into the
    payload so the planner can see what was already tried. The close is a
    compare-and-swap on the token: a stale owner can never close a lease
    that was reclaimed after it read the row.
    """
    if state not in S.INTENT_TERMINAL and state != S.INTENT_PAUSED:
        raise ValueError(f"{state!r} is not a terminal/paused intent state")
    node = get_node(db, run_id, node_id)
    if not node or not token or node.unclaim_token != token:
        return False
    values: Dict[Any, Any] = {
        DavidNode.state: state,
        DavidNode.heartbeat: None,
        DavidNode.unclaim_token: "",
        DavidNode.updated_at: utcnow(),
    }
    if blocked_reason:
        values[DavidNode.blocked_reason] = blocked_reason[:300]
    if outcome:
        values[DavidNode.payload] = {**(node.payload or {}), "outcome": outcome}
    n = (
        db.query(DavidNode)
        .filter(DavidNode.run_id == run_id, DavidNode.id == node_id,
                DavidNode.unclaim_token == token)
        .update(values, synchronize_session=False)
    )
    db.commit()
    db.expire_all()
    return n == 1


# --- edges & anchors --------------------------------------------------------


def _add_edge_nocommit(
    db: Session, run_id: str, src_id: str, dst_id: str, type_: str
) -> None:
    if type_ not in S.EDGE_TYPES:
        raise ValueError(f"unknown edge type {type_!r}")
    exists = (
        db.query(DavidEdge)
        .filter(
            DavidEdge.run_id == run_id,
            DavidEdge.src_id == src_id,
            DavidEdge.dst_id == dst_id,
            DavidEdge.type == type_,
        )
        .first()
    )
    if exists:
        return
    db.add(DavidEdge(run_id=run_id, src_id=src_id, dst_id=dst_id, type=type_))


def add_edge(db: Session, run_id: str, src_id: str, dst_id: str, type_: str) -> None:
    _add_edge_nocommit(db, run_id, src_id, dst_id, type_)
    db.commit()


def edges_from(db: Session, run_id: str, src_id: str) -> List[DavidEdge]:
    return (
        db.query(DavidEdge)
        .filter(DavidEdge.run_id == run_id, DavidEdge.src_id == src_id)
        .all()
    )


def finding_node_for_candidate(
    db: Session, run_id: str, candidate_id: str
) -> Optional[DavidNode]:
    """The finding node already written for an engagement-brain candidate."""
    if not candidate_id:
        return None
    for node in nodes_by_kind(db, run_id, S.KIND_FINDING):
        if (node.payload or {}).get("candidate_id") == candidate_id:
            return node
    return None


def asset_id_for_finding(db: Session, run_id: str, finding_id: str) -> Optional[int]:
    """The platform asset a filed finding belongs to, in the run's organization."""
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability

    try:
        fid = int(str(finding_id).strip())
    except (TypeError, ValueError):
        return None
    run = get_run(db, run_id)
    if run is None:
        return None
    row = (
        db.query(Vulnerability.asset_id)
        .join(Asset, Asset.id == Vulnerability.asset_id)
        .filter(Vulnerability.id == fid, Asset.organization_id == run.organization_id)
        .first()
    )
    return int(row[0]) if row else None


def anchor_node(db: Session, run_id: str, node_id: str, asset_id: int) -> None:
    exists = (
        db.query(DavidAnchor)
        .filter(
            DavidAnchor.run_id == run_id,
            DavidAnchor.node_id == node_id,
            DavidAnchor.asset_id == asset_id,
        )
        .first()
    )
    if exists:
        return
    db.add(DavidAnchor(run_id=run_id, node_id=node_id, asset_id=asset_id))
    db.commit()


def anchored_asset_ids(db: Session, run_id: str) -> List[int]:
    rows = (
        db.query(DavidAnchor.asset_id)
        .filter(DavidAnchor.run_id == run_id)
        .distinct()
        .all()
    )
    return [r[0] for r in rows]


# --- views for the planner / UI ---------------------------------------------


def graph_snapshot(db: Session, run_id: str) -> Dict[str, Any]:
    """A compact, JSON-safe view of the whole exploration graph."""
    nodes = db.query(DavidNode).filter(DavidNode.run_id == run_id).all()
    edges = db.query(DavidEdge).filter(DavidEdge.run_id == run_id).all()
    return {
        "nodes": [
            {
                "id": n.id,
                "kind": n.kind,
                "state": n.state,
                "priority": n.priority,
                "origin": n.origin,
                "owner": n.owner,
                "vuln_class": n.vuln_class,
                "blocked_reason": n.blocked_reason,
                # Transcripts and queued steering are worker-internal and
                # can be large: the read API omits them.
                "payload": {k: v for k, v in (n.payload or {}).items() if k not in ("transcript", "steer")},
            }
            for n in nodes
        ],
        "edges": [
            {"src": e.src_id, "dst": e.dst_id, "type": e.type} for e in edges
        ],
    }


def work_in_flight(db: Session, run_id: str) -> bool:
    """True while any intent is claimable or running (the frontier isn't drained)."""
    n = (
        db.query(DavidNode)
        .filter(
            DavidNode.run_id == run_id,
            DavidNode.kind == S.KIND_INTENT,
            DavidNode.state.in_([S.INTENT_OPEN, S.INTENT_RUNNING, S.INTENT_PAUSED]),
        )
        .count()
    )
    return n > 0
