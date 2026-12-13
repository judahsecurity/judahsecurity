"""Planner knowledge lookup: built-in procedure packs, shown next round.

The planner can ask for methodology procedure packs by id or by vulnerability
class (``"lookup": ["web_ssti", "idor"]``). The packs are reference text
shipped with the platform (trusted, not target content). A lookup is shown
once, in the next round's context, then dropped so it does not keep costing
tokens; the planner can look it up again.
"""

from __future__ import annotations

from typing import Any, List, Tuple

from sqlalchemy.orm import Session

from app.services.agent.david import graph_store as gs

LOOKUP_MAX = 3
LOOKUP_CHARS = 5000


def resolve(ref: str) -> List[str]:
    """Procedure ids for one reference: an exact id, or a vuln class."""
    from app.services.agent.david.vocab import normalize_class
    from app.services.agent.methodology_procedures import list_procedure_ids, topic_ids_for_test_type

    ids = list_procedure_ids()
    r = (ref or "").strip().lower()[:80]
    if not r:
        return []
    if r in ids:
        return [r]
    cls = normalize_class(r) or r
    found = list(topic_ids_for_test_type(cls)) or list(topic_ids_for_test_type(r))
    if not found:
        found = [i for i in ids if cls in i or r in i]
    return found[:2]


def request(db: Session, run_id: str, refs: Any) -> Tuple[List[str], List[str]]:
    """Queue packs for the next round. Returns (ids queued, refs refused)."""
    if not isinstance(refs, list):
        refs = [refs] if isinstance(refs, str) else []
    kept: List[str] = []
    refused: List[str] = []
    for ref in refs[:LOOKUP_MAX]:
        got = resolve(str(ref))
        if not got:
            refused.append(str(ref)[:60])
        for i in got:
            if i not in kept:
                kept.append(i)
    kept = kept[:LOOKUP_MAX]
    if kept:
        gs.save_run_context(db, run_id, lookup_pending=kept)
    return kept, refused


def available() -> str:
    from app.services.agent.methodology_procedures import list_procedure_ids

    return ", ".join(list_procedure_ids())


def render(db: Session, run_id: str) -> str:
    """The pending packs, once. Clears the request."""
    from app.services.agent.methodology_procedures import format_procedures_for_prompt

    rc = gs.run_context(db, run_id)
    pending = [str(x) for x in rc.get("lookup_pending") or []]
    if not pending:
        return ""
    text = format_procedures_for_prompt(pending, limit=LOOKUP_MAX)[:LOOKUP_CHARS]
    seen = [str(x) for x in rc.get("lookup_seen") or []]
    gs.save_run_context(db, run_id, lookup_pending=[], lookup_seen=(seen + [p for p in pending if p not in seen])[-50:])
    return text
