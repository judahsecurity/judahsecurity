"""The planner's ledgers: hypotheses, capabilities, and discovery coverage.

ARTEX's ideas, our implementation:

* **Hypothesis ledger.** Every intent tests a hypothesis node. When its
  intents come back, a hypothesis is *supported* (an intent proved it) or
  *refuted* (every intent killed it); the planner may also close one with a
  reason. A settled hypothesis is not retried, and neither is a variant of
  it (near-identical wording), unless the planner **reopens** it citing
  new evidence (fact/finding nodes recorded after it closed) and a reason.
  This stops the loop "try X, fail, rephrase X, try again".
* **Capability ledger.** Intents declare what they ``consume`` (needs held,
  e.g. ``session:user``) and what they ``gain``. A capability is *held* once
  an intent that gains it is proven, or a fact names it. In ``shadow`` mode
  (the default) a gap is only recorded on the intent; in ``enforce`` mode an
  intent with a gap is not claimed until the gap closes.
* **Discovery checklist.** Before a run may conclude that there is nothing
  more to test, five discovery checks must be visible in recorded activity:
  a wordlist pass, nested paths, parameter discovery, a method matrix, and a
  docs/JavaScript review. Missing checks become a discovery intent.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy.orm import Session

from app.models.david_exploration import DavidActivity
from app.services.agent.david import graph_store as gs
from app.services.agent.david import state as S

VARIANT_SIMILARITY = 0.8
CAPABILITY_MODES = ("off", "shadow", "enforce")

# --- hypotheses -------------------------------------------------------------


def _words(text: str) -> Set[str]:
    return set(re.findall(r"[a-z0-9]+", (text or "").lower()))


def similarity(a: str, b: str) -> float:
    """Jaccard similarity of the two statements' word sets."""
    wa, wb = _words(a), _words(b)
    if not wa or not wb:
        return 0.0
    return len(wa & wb) / len(wa | wb)


def hypotheses(db: Session, run_id: str, states: Optional[List[str]] = None) -> List[Any]:
    return gs.nodes_by_kind(db, run_id, S.KIND_HYPOTHESIS, states)


def find_variant(db: Session, run_id: str, statement: str) -> Optional[Any]:
    """The most similar existing hypothesis at or above the variant threshold."""
    best, best_score = None, 0.0
    for h in hypotheses(db, run_id):
        score = similarity(statement, str((h.payload or {}).get("statement") or ""))
        if score >= VARIANT_SIMILARITY and score > best_score:
            best, best_score = h, score
    return best


def open_hypothesis(
    db: Session, run_id: str, statement: str, *, vuln_class: str = "", host: str = "",
) -> Tuple[Optional[Any], str]:
    """Open (or reuse) a hypothesis. Returns (node, '') or (None, why refused)."""
    statement = statement.strip()[:500]
    if not statement:
        return None, "a hypothesis needs a statement"
    existing = find_variant(db, run_id, statement)
    if existing is not None:
        if existing.state in S.HYP_SETTLED:
            reason = (existing.payload or {}).get("close_reason") or existing.state
            return None, (
                f"hypothesis {existing.id} ({existing.state}: {str(reason)[:120]}) already covers "
                f"this; reopen it with new_evidence and a reason to try again"
            )
        return existing, ""
    node = gs.add_node(
        db, run_id, kind=S.KIND_HYPOTHESIS, state=S.HYP_OPEN,
        payload=S.HypothesisPayload(statement=statement, vuln_class=vuln_class[:40], host=host[:255]).to_dict(),
        origin="planner", vuln_class=vuln_class[:40],
    )
    return node, ""


def close_hypothesis(
    db: Session, run_id: str, hyp_id: str, reason: str, *, state: str = S.HYP_CLOSED,
) -> str:
    """Close with a reason. Returns '' on success, else why not."""
    node = gs.get_node(db, run_id, hyp_id)
    if node is None or node.kind != S.KIND_HYPOTHESIS:
        return f"no hypothesis {hyp_id!r}"
    if not reason.strip():
        return "closing a hypothesis needs a reason"
    if node.state in S.HYP_SETTLED:
        return ""
    gs.update_node_state(db, run_id, hyp_id, state, payload_updates={
        "close_reason": reason.strip()[:500], "closed_at": gs.utcnow().isoformat(),
    })
    return ""


def reopen_hypothesis(
    db: Session, run_id: str, hyp_id: str, reason: str, new_evidence: Iterable[str],
) -> str:
    """Reopen a settled hypothesis. Needs a reason and evidence newer than the close."""
    node = gs.get_node(db, run_id, hyp_id)
    if node is None or node.kind != S.KIND_HYPOTHESIS:
        return f"no hypothesis {hyp_id!r}"
    if node.state not in S.HYP_SETTLED:
        return f"hypothesis {hyp_id} is {node.state}, not closed"
    if not reason.strip():
        return "reopening needs a reason"
    closed_at = str((node.payload or {}).get("closed_at") or "")
    fresh: List[str] = []
    for nid in list(new_evidence)[:10]:
        ev = gs.get_node(db, run_id, str(nid))
        if ev is None or ev.kind not in (S.KIND_FACT, S.KIND_FINDING):
            continue
        if closed_at and ev.created_at.isoformat() <= closed_at:
            continue
        fresh.append(ev.id)
    if not fresh:
        return ("reopening needs new_evidence: fact or finding ids recorded after the "
                "hypothesis closed")
    payload = dict(node.payload or {})
    gs.update_node_state(db, run_id, hyp_id, S.HYP_OPEN, payload_updates={
        "reopen_reason": reason.strip()[:500], "new_evidence": fresh,
        "reopened": int(payload.get("reopened") or 0) + 1, "close_reason": "", "closed_at": "",
    })
    return ""


def sync_hypotheses(db: Session, run_id: str) -> int:
    """Settle open hypotheses from their tested intents. Returns how many changed."""
    changed = 0
    for h in hypotheses(db, run_id, [S.HYP_OPEN]):
        intents = [
            n for n in gs.nodes_by_kind(db, run_id, S.KIND_INTENT)
            if (n.payload or {}).get("hypothesis_id") == h.id
        ]
        if not intents:
            continue
        verdicts = [str(((n.payload or {}).get("outcome") or {}).get("verdict") or "") for n in intents]
        if "proven" in verdicts:
            gs.update_node_state(db, run_id, h.id, S.HYP_SUPPORTED)
            changed += 1
        elif all(n.state in S.INTENT_TERMINAL for n in intents) and verdicts and all(v == "killed" for v in verdicts):
            summaries = "; ".join(
                str(((n.payload or {}).get("outcome") or {}).get("summary") or "")[:120] for n in intents
            )
            close_hypothesis(db, run_id, h.id, f"refuted by its intents: {summaries}", state=S.HYP_REFUTED)
            changed += 1
    return changed


# --- capabilities -----------------------------------------------------------


def _clean_caps(values: Any) -> List[str]:
    if not isinstance(values, list):
        return []
    out: List[str] = []
    for v in values[:10]:  # pyright: ignore[reportUnknownVariableType]
        cap = re.sub(r"[^a-z0-9:_\-.]", "", str(v).strip().lower())[:60]  # pyright: ignore[reportUnknownArgumentType]
        if cap and cap not in out:
            out.append(cap)
    return out


def held_capabilities(db: Session, run_id: str) -> Set[str]:
    held: Set[str] = set()
    for n in gs.nodes_by_kind(db, run_id, S.KIND_INTENT, [S.INTENT_DONE]):
        p = n.payload or {}
        if str((p.get("outcome") or {}).get("verdict") or "") == "proven":
            held.update(_clean_caps(p.get("gains")))
    for f in gs.nodes_by_kind(db, run_id, S.KIND_FACT, ["confirmed"]):
        cap = (f.payload or {}).get("capability")
        if cap and (f.payload or {}).get("confidence") == S.CONFIDENCE_OBSERVED:
            held.update(_clean_caps([cap]))
    return held


def capability_gaps(consumes: List[str], held: Set[str]) -> List[str]:
    return [c for c in consumes if c not in held]


# --- discovery checklist ----------------------------------------------------

WORDLIST_TOOLS = frozenset({"execute_ffuf", "execute_feroxbuster", "execute_kiterunner"})
PARAM_TOOLS = frozenset({"get_parameter_inventory", "discover_parameters", "execute_arjun"})
DOCS_TOOLS = frozenset({"extract_js_endpoints", "fetch_lazy_chunks", "fingerprint_api",
                        "get_api_operation_inventory"})
_DOC_PATH = re.compile(r"(\.js$|swagger|openapi|api-docs|graphql|\.map$)", re.I)

DISCOVERY_CHECKS = {
    "wordlist": "a bounded wordlist pass over paths (execute_ffuf / execute_feroxbuster), "
                "or at least 50 distinct paths requested",
    "nested_paths": "requests below the top level (paths at least two segments deep)",
    "parameters": "parameter discovery (get_parameter_inventory / discover_parameters / execute_arjun)",
    "method_matrix": "at least three HTTP methods tried on one path",
    "docs_js": "API docs or JavaScript review (extract_js_endpoints, fetch_lazy_chunks, "
               "fingerprint_api, or a .js / swagger / openapi fetch)",
}


def discovery_status(db: Session, run_id: str) -> Dict[str, bool]:
    rows = db.query(DavidActivity.tool, DavidActivity.method, DavidActivity.path, DavidActivity.ok) \
        .filter(DavidActivity.run_id == run_id).all()
    tools = {r.tool for r in rows if r.ok}
    paths = {r.path for r in rows if r.path}
    methods: Dict[str, Set[str]] = {}
    for r in rows:
        if r.path and r.method:
            methods.setdefault(r.path, set()).add(r.method)
    return {
        "wordlist": bool(tools & WORDLIST_TOOLS) or len(paths) >= 50,
        "nested_paths": any(len([seg for seg in p.split("/") if seg]) >= 2 for p in paths),
        "parameters": bool(tools & PARAM_TOOLS),
        "method_matrix": any(len(m) >= 3 for m in methods.values()),
        "docs_js": bool(tools & DOCS_TOOLS) or any(_DOC_PATH.search(p) for p in paths),
    }


def missing_discovery(db: Session, run_id: str) -> List[str]:
    return [k for k, done in discovery_status(db, run_id).items() if not done]
