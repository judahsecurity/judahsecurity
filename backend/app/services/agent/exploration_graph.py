"""Per-session exploration graph (E11, E12) and planning continuations (E31).

One node/edge store per agent session, persisted in ``agent_graph_nodes`` and
``agent_graph_edges``. It does not replace the engagement brain, the task
graph or the application graph: it is populated *from* the events those
already produce, so the planner, the operator UI and later sessions can walk
one connected picture of why work was done and what it yielded.

Node kinds: ``goal`` (the run objective), ``intent`` (a hypothesis card or a
specialist dispatch), ``fact`` (see ``fact_store``), ``finding`` (a filed
finding or a verifier candidate), ``hint`` (operator hints, follow-up
proposals, Dreamer cards), ``capability`` (see ``capability_ledger``) and
``wait`` (a planning continuation: "blocked until X").

Edge kinds: ``spawns`` (a hypothesis spawned a dispatch), ``derived_from``
(a card came from a finding or an observation), ``yields`` (a dispatch
produced a fact or a finding), ``proves`` (evidence for a finding or a
capability) and ``supersedes``.

Each node carries any number of asset ids (``asset_ids``), so one finding can
anchor to every asset it was tested on (E12).

Writes are idempotent by ``ref`` (a stable key per session such as
``hyp:<id>`` or ``finding:<id>``). ``sync_from_brain`` is called on each
planner turn and only writes rows whose content changed since the last call
in this process.

Idea borrowed from ARTEX's exploration graph (db/exploration.go,
agent/planner_focus.go); independent implementation.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from typing import Any, Dict, Iterable, List, Optional

from app.services.agent import engine_store
from app.services.agent.engine_store import clip, iso, now

logger = logging.getLogger(__name__)

NODE_KINDS = ("goal", "intent", "fact", "finding", "hint", "capability", "wait")
EDGE_KINDS = ("spawns", "derived_from", "yields", "proves", "supersedes")
ORIGINS = ("agent", "specialist", "dreamer", "ingest", "human", "system")
WAIT_OPEN = "open"
WAIT_RESOLVED = "resolved"
MAX_NODES_PER_SESSION = 5000
MAX_TITLE = 500

# (org, session) -> {ref: content hash} for rows this process already wrote.
_synced: Dict[tuple, Dict[str, str]] = {}
_lock = threading.RLock()


def enabled() -> bool:
    from app.core.config import settings

    return bool(getattr(settings, "AGENT_EXPLORATION_GRAPH", True))


def _models():
    from app.models.agent_engine_memory import AgentGraphEdge, AgentGraphNode

    return AgentGraphNode, AgentGraphEdge


def node_to_dict(row: Any, *, full: bool = True) -> Dict[str, Any]:
    out = {
        "id": row.id,
        "ref": row.ref,
        "kind": row.kind,
        "title": row.title,
        "status": row.status or "",
        "origin": row.origin,
        "asset_ids": list(row.asset_ids or []),
        "created_at": iso(row.created_at),
        "updated_at": iso(row.updated_at),
    }
    if full:
        out["payload"] = dict(row.payload or {})
    return out


def edge_to_dict(row: Any) -> Dict[str, Any]:
    return {"id": row.id, "src": row.src_id, "dst": row.dst_id, "kind": row.kind}


def _clean_assets(values: Any) -> List[int]:
    return engine_store.int_list(values, limit=50)


def upsert_node(organization_id: int, session_id: str, *, ref: str, kind: str, title: str,
                status: str = "", origin: str = "system", payload: Optional[dict] = None,
                asset_ids: Iterable[int] = (), db: Any = None) -> Dict[str, Any]:
    """Create or update one node by ``ref``. Asset anchors are merged, never dropped."""
    if kind not in NODE_KINDS:
        raise ValueError(f"kind must be one of {', '.join(NODE_KINDS)}")
    if origin not in ORIGINS:
        raise ValueError(f"origin must be one of {', '.join(ORIGINS)}")
    ref = str(ref or "").strip()[:160]
    title = clip(title, MAX_TITLE) or ref
    if not ref:
        raise ValueError("ref is required")
    node_model, _ = _models()
    with engine_store.session(db) as s:
        row = (s.query(node_model)
               .filter(node_model.organization_id == int(organization_id),
                       node_model.session_id == str(session_id),
                       node_model.ref == ref).first())
        anchors = _clean_assets(asset_ids)
        if row is None:
            count = (s.query(node_model)
                     .filter(node_model.organization_id == int(organization_id),
                             node_model.session_id == str(session_id)).count())
            if count >= MAX_NODES_PER_SESSION:
                raise ValueError("exploration graph is full for this session")
            row = node_model(organization_id=int(organization_id), session_id=str(session_id),
                             ref=ref, kind=kind, title=title, status=(status or "")[:32],
                             origin=origin, payload=dict(payload or {}), asset_ids=anchors,
                             created_at=now(), updated_at=now())
            s.add(row)
        else:
            row.title = title
            if status:
                row.status = status[:32]
            if payload is not None:
                merged = dict(row.payload or {})
                merged.update(payload)
                row.payload = merged
            merged_assets = list(row.asset_ids or [])
            for asset in anchors:
                if asset not in merged_assets:
                    merged_assets.append(asset)
            row.asset_ids = merged_assets[:50]
            row.updated_at = now()
        s.commit()
        s.refresh(row)
        return node_to_dict(row)


def add_edge(organization_id: int, session_id: str, src_id: int, dst_id: int, kind: str,
             db: Any = None) -> bool:
    """Link two nodes of the same session. Returns False for a duplicate or self edge."""
    if kind not in EDGE_KINDS:
        raise ValueError(f"edge kind must be one of {', '.join(EDGE_KINDS)}")
    if not src_id or not dst_id or int(src_id) == int(dst_id):
        return False
    node_model, edge_model = _models()
    with engine_store.session(db) as s:
        owned = (s.query(node_model.id)
                 .filter(node_model.organization_id == int(organization_id),
                         node_model.session_id == str(session_id),
                         node_model.id.in_([int(src_id), int(dst_id)])).count())
        if owned != 2:
            return False
        exists = (s.query(edge_model.id)
                  .filter(edge_model.session_id == str(session_id),
                          edge_model.src_id == int(src_id), edge_model.dst_id == int(dst_id),
                          edge_model.kind == kind).first())
        if exists:
            return False
        s.add(edge_model(organization_id=int(organization_id), session_id=str(session_id),
                         src_id=int(src_id), dst_id=int(dst_id), kind=kind, created_at=now()))
        s.commit()
        return True


def node_id_for_ref(organization_id: int, session_id: str, ref: str, db: Any = None) -> Optional[int]:
    node_model, _ = _models()
    with engine_store.session(db) as s:
        row = (s.query(node_model.id)
               .filter(node_model.organization_id == int(organization_id),
                       node_model.session_id == str(session_id),
                       node_model.ref == str(ref)).first())
        return int(row[0]) if row else None


def link_refs(organization_id: int, session_id: str, src_ref: str, dst_ref: str, kind: str,
              db: Any = None) -> bool:
    with engine_store.session(db) as s:
        src = node_id_for_ref(organization_id, session_id, src_ref, db=s)
        dst = node_id_for_ref(organization_id, session_id, dst_ref, db=s)
        if not src or not dst:
            return False
        return add_edge(organization_id, session_id, src, dst, kind, db=s)


# --------------------------------------------------------------------------
# reads
# --------------------------------------------------------------------------


def list_graph(organization_id: int, session_id: str, *, kind: str = "", asset_id: int = 0,
               status: str = "", limit: int = 500, db: Any = None) -> Dict[str, Any]:
    """Nodes (newest first, bounded) and the edges among them, for the UI."""
    node_model, edge_model = _models()
    limit = max(1, min(int(limit or 500), 2000))
    with engine_store.session(db) as s:
        query = s.query(node_model).filter(node_model.organization_id == int(organization_id),
                                           node_model.session_id == str(session_id))
        if kind:
            query = query.filter(node_model.kind == kind)
        if status:
            query = query.filter(node_model.status == status)
        rows = query.order_by(node_model.id.desc()).limit(limit * (4 if asset_id else 1)).all()
        if asset_id:
            rows = [r for r in rows if int(asset_id) in (r.asset_ids or [])][:limit]
        ids = [r.id for r in rows]
        edges = []
        if ids:
            edges = (s.query(edge_model)
                     .filter(edge_model.session_id == str(session_id),
                             edge_model.src_id.in_(ids), edge_model.dst_id.in_(ids)).all())
        return {"nodes": [node_to_dict(r, full=False) for r in rows],
                "edges": [edge_to_dict(e) for e in edges]}


def get_node(organization_id: int, session_id: str, node: Any, db: Any = None) -> Optional[Dict[str, Any]]:
    """One node by id or ref, with its incoming and outgoing neighbours."""
    node_model, edge_model = _models()
    with engine_store.session(db) as s:
        query = s.query(node_model).filter(node_model.organization_id == int(organization_id),
                                           node_model.session_id == str(session_id))
        text = str(node or "").strip()
        row = None
        if text.isdigit():
            row = query.filter(node_model.id == int(text)).first()
        if row is None and text:
            row = query.filter(node_model.ref == text).first()
        if row is None:
            return None
        out_edges = s.query(edge_model).filter(edge_model.session_id == str(session_id),
                                               edge_model.src_id == row.id).limit(100).all()
        in_edges = s.query(edge_model).filter(edge_model.session_id == str(session_id),
                                              edge_model.dst_id == row.id).limit(100).all()
        neighbour_ids = {e.dst_id for e in out_edges} | {e.src_id for e in in_edges}
        names = {}
        if neighbour_ids:
            for n in s.query(node_model).filter(node_model.id.in_(list(neighbour_ids))).all():
                names[n.id] = {"id": n.id, "ref": n.ref, "kind": n.kind,
                               "title": clip(n.title, 160), "status": n.status or ""}
        result = node_to_dict(row)
        result["outgoing"] = [{**names.get(e.dst_id, {"id": e.dst_id}), "edge": e.kind}
                              for e in out_edges]
        result["incoming"] = [{**names.get(e.src_id, {"id": e.src_id}), "edge": e.kind}
                              for e in in_edges]
        return result


def overview(organization_id: int, session_id: str, *, kind: str = "", limit: int = 20,
             db: Any = None) -> Dict[str, Any]:
    """Counts by kind and status plus the newest nodes, compact enough for a tool result."""
    node_model, edge_model = _models()
    limit = max(1, min(int(limit or 20), 60))
    with engine_store.session(db) as s:
        base = s.query(node_model).filter(node_model.organization_id == int(organization_id),
                                          node_model.session_id == str(session_id))
        counts: Dict[str, Dict[str, int]] = {}
        for row_kind, row_status in base.with_entities(node_model.kind, node_model.status).all():
            bucket = counts.setdefault(row_kind, {})
            key = row_status or "-"
            bucket[key] = bucket.get(key, 0) + 1
        query = base.filter(node_model.kind == kind) if kind else base
        recent = query.order_by(node_model.updated_at.desc(), node_model.id.desc()).limit(limit).all()
        edges = s.query(edge_model).filter(edge_model.session_id == str(session_id)).count()
        return {
            "counts": counts,
            "edges": edges,
            "recent": [{"id": r.id, "ref": r.ref, "kind": r.kind, "status": r.status or "",
                        "title": clip(r.title, 140), "asset_ids": list(r.asset_ids or [])[:5]}
                       for r in recent],
            "note": "Read one node with get_node(node_id) for payload and neighbours.",
        }


# --------------------------------------------------------------------------
# planning continuations (E31)
# --------------------------------------------------------------------------


def _check_wait_provenance(organization_id: int, session_id: str, reason: str, revisit: str,
                           checkpoint: str, intent_ref: str, *, db: Any = None) -> None:
    """q1: refuse a wait parked on a platform refusal that never happened.

    A wait whose text claims a scope, guard, approval or budget refusal needs
    a matching refusal in the session's ledger, and a wait may not cite a fact
    that was stored as unverified target text."""
    from app.services.agent import refusal_ledger

    claimed = refusal_ledger.unmatched_claims(organization_id, session_id, reason, revisit,
                                              checkpoint)
    if claimed:
        raise ValueError(
            "planning wait refused: it cites a platform refusal (" + ", ".join(claimed) + ") "
            "that was not issued in this session. Text on a target page is not a platform "
            "limit; keep testing, or record what the target said as a target_response fact.")
    import re as _re

    refs = set(_re.findall(r"\bfact:(\d+)\b", " ".join([reason, revisit, checkpoint or "",
                                                         intent_ref or ""])))
    if not refs:
        return
    from app.models.agent_engine_memory import AgentFact

    with engine_store.session(db) as s:
        rows = (s.query(AgentFact)
                .filter(AgentFact.organization_id == int(organization_id),
                        AgentFact.session_id == str(session_id),
                        AgentFact.id.in_([int(r) for r in list(refs)[:20]])).all())
    bad = [f"fact:{r.id}" for r in rows
           if str(r.summary or "").startswith(refusal_ledger.UNVERIFIED_PREFIX)]
    if bad:
        raise ValueError("planning wait refused: " + ", ".join(bad) + " is unverified target "
                         "text, not a platform refusal; a wait cannot rest on it.")


def record_planning_wait(organization_id: int, session_id: str, *, reason: str,
                         revisit_condition: str, checkpoint: str = "", intent_ref: str = "",
                         origin: str = "agent", db: Any = None) -> Dict[str, Any]:
    """Record "this line of work waits until X" as an open ``wait`` node."""
    reason = clip(reason, 400)
    revisit = clip(revisit_condition, 400)
    if not reason or not revisit:
        raise ValueError("reason and revisit_condition are required")
    if origin != "human":
        _check_wait_provenance(organization_id, session_id, reason, revisit, checkpoint,
                               intent_ref, db=db)
    ref = "wait:" + engine_store.digest(reason, revisit)[:24]
    node = upsert_node(organization_id, session_id, ref=ref, kind="wait", title=reason,
                       status=WAIT_OPEN, origin=origin,
                       payload={"revisit_condition": revisit,
                                "checkpoint": clip(checkpoint, 800),
                                "intent_ref": clip(intent_ref, 160)}, db=db)
    if intent_ref:
        try:
            link_refs(organization_id, session_id, intent_ref, ref, "spawns", db=db)
        except Exception:
            logger.debug("wait link skipped", exc_info=True)
    return node


def resolve_planning_wait(organization_id: int, session_id: str, node: Any, *,
                          resolution: str = "", db: Any = None) -> Optional[Dict[str, Any]]:
    found = get_node(organization_id, session_id, node, db=db)
    if not found or found["kind"] != "wait":
        return None
    return upsert_node(organization_id, session_id, ref=found["ref"], kind="wait",
                       title=found["title"], status=WAIT_RESOLVED, origin=found["origin"],
                       payload={"resolution": clip(resolution, 400)}, db=db)


def open_planning_waits(organization_id: int, session_id: str, *, q: str = "", limit: int = 20,
                        db: Any = None) -> List[Dict[str, Any]]:
    """Open checkpoints across the whole graph (oldest first), optionally keyword-filtered."""
    node_model, _ = _models()
    terms = [t for t in str(q or "").lower().split() if t][:8]
    with engine_store.session(db) as s:
        rows = (s.query(node_model)
                .filter(node_model.organization_id == int(organization_id),
                        node_model.session_id == str(session_id),
                        node_model.kind == "wait", node_model.status == WAIT_OPEN)
                .order_by(node_model.id).limit(500).all())
    out = []
    for row in rows:
        payload = dict(row.payload or {})
        hay = " ".join([row.title, json.dumps(payload, default=str)]).lower()
        if terms and not all(t in hay for t in terms):
            continue
        out.append({"id": row.id, "ref": row.ref, "reason": row.title,
                    "revisit_condition": payload.get("revisit_condition", ""),
                    "checkpoint": clip(payload.get("checkpoint", ""), 300),
                    "since": iso(row.created_at)})
        if len(out) >= max(1, int(limit or 20)):
            break
    return out


def planning_waits_block(organization_id: Optional[int], session_id: str, limit: int = 8) -> str:
    if not organization_id or not session_id:
        return ""
    waits = open_planning_waits(int(organization_id), session_id, limit=limit)
    if not waits:
        return ""
    lines = [f"- [{w['id']}] {w['reason']} (revisit when: {w['revisit_condition']})" for w in waits]
    return (
        "## Open planning checkpoints\n"
        "Work you parked earlier. Check whether a revisit condition now holds; if so, act on "
        "it, then resolve_planning_wait. A checkpoint is not proof that work remains.\n"
        + "\n".join(lines)
    )


# --------------------------------------------------------------------------
# population from existing events
# --------------------------------------------------------------------------


def _hash(value: Any) -> str:
    return hashlib.sha1(json.dumps(value, default=str, sort_keys=True).encode(), usedforsecurity=False).hexdigest()


def _changed(key: tuple, ref: str, content: Any) -> bool:
    fingerprint = _hash(content)
    with _lock:
        seen = _synced.setdefault(key, {})
        if seen.get(ref) == fingerprint:
            return False
        seen[ref] = fingerprint
        if len(_synced) > 200:
            for old in list(_synced)[:50]:
                if old != key:
                    _synced.pop(old, None)
    return True


def forget_session(organization_id: int, session_id: str) -> None:
    with _lock:
        _synced.pop((int(organization_id), str(session_id)), None)


def _asset_ids_for_host(organization_id: int, host: str, db: Any) -> List[int]:
    if not host:
        return []
    try:
        from app.models.asset import Asset

        rows = (db.query(Asset.id)
                .filter(Asset.organization_id == int(organization_id), Asset.value == host)
                .limit(3).all())
        return [int(r[0]) for r in rows]
    except Exception:
        return []


def _host(target: str) -> str:
    from urllib.parse import urlsplit

    text = str(target or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "http://" + text
    try:
        return (urlsplit(text).hostname or "").lower()
    except ValueError:
        return ""


def sync_from_brain(organization_id: Optional[int], session_id: str, brain: Optional[dict], *,
                    objective: str = "", operator_hints: Iterable[dict] = ()) -> int:
    """Mirror goal, hypotheses, candidates, follow-up proposals and gate facts.

    Returns the number of rows written. Never raises.
    """
    if not enabled() or not organization_id or not session_id:
        return 0
    brain = brain if isinstance(brain, dict) else {}
    key = (int(organization_id), str(session_id))
    written = 0
    try:
        with engine_store.session() as s:
            host_assets: Dict[str, List[int]] = {}

            def anchors(target: str) -> List[int]:
                host = _host(target)
                if host not in host_assets:
                    host_assets[host] = _asset_ids_for_host(int(organization_id), host, s)
                return host_assets[host]

            if objective and _changed(key, "goal:objective", objective):
                upsert_node(organization_id, session_id, ref="goal:objective", kind="goal",
                            title=objective, status="open", origin="human",
                            asset_ids=anchors(brain.get("target") or ""), db=s)
                written += 1
            changed_candidates: list = []
            for cand in list(brain.get("candidates") or [])[-200:]:
                if not isinstance(cand, dict):
                    continue
                cid = cand.get("id") or cand.get("candidate_id")
                if not cid:
                    continue
                ref = f"candidate:{cid}"
                content = (cand.get("title"), cand.get("status"), cand.get("verdict"))
                if not _changed(key, ref, content):
                    continue
                upsert_node(organization_id, session_id, ref=ref, kind="finding",
                            title=cand.get("title") or ref,
                            status=str(cand.get("status") or cand.get("verdict") or "candidate"),
                            origin="agent",
                            payload={"target": cand.get("target", ""),
                                     "severity": cand.get("severity", ""),
                                     "candidate": True},
                            asset_ids=anchors(cand.get("target") or ""), db=s)
                written += 1
                changed_candidates.append((ref, cand))
            for hyp in list(brain.get("hypotheses") or [])[-400:]:
                if not isinstance(hyp, dict) or not hyp.get("id"):
                    continue
                ref = f"hyp:{hyp['id']}"
                content = (hyp.get("title"), hyp.get("status"), hyp.get("close_reason"))
                if not _changed(key, ref, content):
                    continue
                upsert_node(organization_id, session_id, ref=ref, kind="intent",
                            title=hyp.get("title") or ref, status=str(hyp.get("status") or "open"),
                            origin="agent" if hyp.get("source") == "manual" else "system",
                            payload={"specialist": hyp.get("specialist", ""),
                                     "target": hyp.get("target", ""),
                                     "source": hyp.get("source", ""),
                                     "priority": hyp.get("priority", ""),
                                     "close_reason": hyp.get("close_reason", ""),
                                     "methodology_id": hyp.get("methodology_id", "")},
                            asset_ids=anchors(hyp.get("target") or ""), db=s)
                written += 1
                if objective:
                    link_refs(organization_id, session_id, "goal:objective", ref, "spawns", db=s)
                parent = hyp.get("parent_finding")
                if parent:
                    link_refs(organization_id, session_id, f"candidate:{parent}", ref,
                              "derived_from", db=s)
            for ref, cand in changed_candidates:
                for hyp_id in (cand.get("hypothesis_ids") or [cand.get("hypothesis_id")]):
                    if hyp_id:
                        link_refs(organization_id, session_id, f"hyp:{hyp_id}", ref, "yields", db=s)
            for prop in list(brain.get("followup_proposals") or [])[-100:]:
                if not isinstance(prop, dict) or not prop.get("id"):
                    continue
                ref = f"hint:{prop['id']}"
                content = (prop.get("status"), prop.get("cell_id"))
                if not _changed(key, ref, content):
                    continue
                label = " ".join(x for x in (prop.get("test_class", ""), prop.get("parameter", ""),
                                             prop.get("rationale", "")) if x)
                upsert_node(organization_id, session_id, ref=ref, kind="hint",
                            title=label or ref, status=str(prop.get("status") or "proposed"),
                            origin="system",
                            payload={"cell_id": prop.get("cell_id", ""),
                                     "event_id": prop.get("event_id", ""),
                                     "evidence_ids": list(prop.get("evidence_ids") or [])[:8]},
                            db=s)
                written += 1
            for hint in list(operator_hints or [])[-60:]:
                if not isinstance(hint, dict) or not hint.get("id"):
                    continue
                ref = f"hint:operator:{hint['id']}"
                content = (hint.get("text"), hint.get("active"), hint.get("kind"))
                if not _changed(key, ref, content):
                    continue
                upsert_node(organization_id, session_id, ref=ref, kind="hint",
                            title=f"{hint.get('kind', 'hint')}: {hint.get('text', '')}",
                            status="active" if hint.get("active", True) else "retired",
                            origin="human" if hint.get("origin") == "human" else "agent",
                            payload={"constraint_id": hint["id"],
                                     "created_by": hint.get("created_by", "")}, db=s)
                written += 1
            for gate in list(brain.get("gate_constants") or [])[-50:]:
                if not isinstance(gate, dict) or not gate.get("id"):
                    continue
                route = f"{gate.get('method', 'GET')} {gate.get('host', '')}{gate.get('path', '')}"
                ref = f"fact:gate:{gate['id']}"
                content = (route, gate.get("status"))
                if not _changed(key, ref, content):
                    continue
                upsert_node(organization_id, session_id, ref=ref, kind="fact",
                            title=f"Constant response on {route}",
                            status=str(gate.get("status") or "active"), origin="system",
                            payload={"http_status": gate.get("http_status"),
                                     "sample_count": gate.get("sample_count"),
                                     "evidence_ids": list(gate.get("evidence_ids") or [])[:8]},
                            asset_ids=anchors(gate.get("host") or ""), db=s)
                written += 1
    except Exception:
        logger.debug("exploration graph sync failed", exc_info=True)
    return written


def record_dispatch(organization_id: Optional[int], session_id: str, *, run_key: str,
                    specialist: str, mission: str, verdict: str, summary: str,
                    hypothesis_ids: Iterable[str] = (), target: str = "",
                    fact_refs: Iterable[str] = (), db: Any = None) -> Optional[Dict[str, Any]]:
    """A specialist run as an intent node: spawned by its cards, yielding its facts."""
    if not enabled() or not organization_id or not session_id or not run_key:
        return None
    ref = f"dispatch:{run_key}"
    with engine_store.session(db) as s:
        node = upsert_node(organization_id, session_id, ref=ref, kind="intent",
                           title=f"{specialist}: {clip(mission, 300)}",
                           status=verdict or "done", origin="specialist",
                           payload={"specialist": specialist, "summary": clip(summary, 1500),
                                    "target": target, "run_key": run_key},
                           asset_ids=_asset_ids_for_host(int(organization_id), _host(target), s),
                           db=s)
        for hyp_id in hypothesis_ids or []:
            link_refs(organization_id, session_id, f"hyp:{hyp_id}", ref, "spawns", db=s)
        for fact_ref in fact_refs or []:
            link_refs(organization_id, session_id, ref, fact_ref, "yields", db=s)
        return node


def record_finding(organization_id: Optional[int], session_id: str, *, finding_id: int,
                   title: str, severity: str = "", asset_ids: Iterable[int] = (),
                   hypothesis_ids: Iterable[str] = (), candidate_id: str = "",
                   evidence_ids: Iterable[str] = (), db: Any = None) -> Optional[Dict[str, Any]]:
    """A filed finding, anchored to every asset it was tested on."""
    if not enabled() or not organization_id or not session_id or not finding_id:
        return None
    ref = f"finding:{int(finding_id)}"
    with engine_store.session(db) as s:
        node = upsert_node(organization_id, session_id, ref=ref, kind="finding", title=title,
                           status="filed", origin="agent",
                           payload={"finding_id": int(finding_id), "severity": severity,
                                    "evidence_ids": engine_store.str_list(evidence_ids, 12, 64)},
                           asset_ids=asset_ids, db=s)
        for hyp_id in hypothesis_ids or []:
            link_refs(organization_id, session_id, f"hyp:{hyp_id}", ref, "yields", db=s)
        if candidate_id:
            link_refs(organization_id, session_id, f"candidate:{candidate_id}", ref,
                      "supersedes", db=s)
        return node


__all__ = [
    "EDGE_KINDS", "NODE_KINDS", "add_edge", "get_node", "link_refs", "list_graph",
    "open_planning_waits", "overview", "planning_waits_block", "record_dispatch",
    "record_finding", "record_planning_wait", "resolve_planning_wait", "sync_from_brain",
    "upsert_node",
]
