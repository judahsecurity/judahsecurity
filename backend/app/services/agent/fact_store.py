"""Facts with provenance and observation scope (E13).

A fact is one conclusion the run reached, positive or negative. Two things
make it trustworthy later:

* **Provenance.** ``source`` is a closed enum chosen by the writer
  (``target_response``, ``tool_output``, ``third_party_intel``,
  ``operator_input``, ``inference``). ``origin`` (``agent``, ``specialist``,
  ``dreamer``, ``ingest``, ``human``) is set by the server from the calling
  context; a model cannot claim to be the operator.
* **Observation scope.** The concrete conditions it was seen under: host,
  path, method, actor (identity or auth state), status code and the
  dimensions that were *not* tested. A negative recorded without an actor or
  method is stored but flagged, and every negative is rendered as "observed
  as X on METHOD path" with an explicit warning not to generalise it to other
  identities, methods or paths.

Rows live in ``agent_facts``; each is mirrored as a ``fact`` node in the
exploration graph, and the newest are kept in the engagement brain
(``facts``) so they reach the planner's brain digest.

Idea borrowed from ARTEX (agent/fact_input.go, agent/fact_scope.go);
independent implementation.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional

from app.services.agent import engine_store
from app.services.agent.engine_store import clip, iso, now

logger = logging.getLogger(__name__)

SOURCES = ("target_response", "tool_output", "third_party_intel", "operator_input", "inference")
ORIGINS = ("agent", "specialist", "dreamer", "ingest", "human")
OUTCOMES = ("positive", "negative", "neutral")
CONFIDENCES = ("observed", "inferred")
SCOPE_FIELDS = ("host", "path", "method", "actor", "status_code", "untested_dimensions")
MAX_FACTS_PER_SESSION = 3000
BRAIN_FACTS = 60

GENERALISE_WARNING = (
    "Scoped negative: true only for the actor, method and path it was observed under. "
    "Do not treat the endpoint as closed for other identities, methods, content types or "
    "paths until those are tested."
)


def _model():
    from app.models.agent_engine_memory import AgentFact

    return AgentFact


class FactError(ValueError):
    pass


def clean_scope(scope: Any) -> Dict[str, Any]:
    """Validate ``observation_scope``. Unknown keys are refused (they hide typos)."""
    if scope in (None, "", {}):
        return {}
    if not isinstance(scope, dict):
        raise FactError("observation_scope must be an object")
    unknown = sorted(set(scope) - set(SCOPE_FIELDS))
    if unknown:
        raise FactError(f"unknown observation_scope field(s): {', '.join(unknown)}; "
                        f"allowed: {', '.join(SCOPE_FIELDS)}")
    out: Dict[str, Any] = {}
    host = str(scope.get("host") or "").strip().lower()[:253]
    if "://" in host:
        from urllib.parse import urlsplit

        host = (urlsplit(host).hostname or "")[:253]
    if host:
        out["host"] = host
    path = str(scope.get("path") or "").strip()[:512]
    if path:
        out["path"] = path if path.startswith("/") or path == "*" else "/" + path
    method = str(scope.get("method") or "").strip().upper()[:16]
    if method:
        if not method.replace("-", "").replace("_", "").isalnum():
            raise FactError("observation_scope.method must be a method name such as GET")
        out["method"] = method
    actor = str(scope.get("actor") or "").strip()[:128]
    if actor:
        out["actor"] = actor
    status = scope.get("status_code")
    if status not in (None, ""):
        try:
            status = int(status)
        except (TypeError, ValueError):
            raise FactError("observation_scope.status_code must be an integer")
        if not 100 <= status <= 599:
            raise FactError("observation_scope.status_code must be 100-599")
        out["status_code"] = status
    dims = engine_store.str_list(scope.get("untested_dimensions"), limit=10, width=120)
    if dims:
        out["untested_dimensions"] = dims
    return out


def scope_phrase(fact: Dict[str, Any]) -> str:
    """"as anonymous on GET api.x/admin (403); untested: POST, admin role"."""
    bits = []
    if fact.get("actor"):
        bits.append(f"as {fact['actor']}")
    route = " ".join(x for x in (fact.get("method") or "",
                                 f"{fact.get('host') or ''}{fact.get('path') or ''}") if x)
    if route:
        bits.append(f"on {route}")
    if fact.get("status_code"):
        bits.append(f"({fact['status_code']})")
    text = " ".join(bits)
    dims = fact.get("untested_dimensions") or []
    if dims:
        text = f"{text}; untested: {', '.join(dims[:6])}" if text else f"untested: {', '.join(dims[:6])}"
    return text


def to_dict(row: Any) -> Dict[str, Any]:
    out = {
        "id": row.id,
        "summary": row.summary,
        "detail": row.detail or "",
        "outcome": row.outcome,
        "source": row.source,
        "origin": row.origin,
        "origin_detail": row.origin_detail or "",
        "confidence": row.confidence,
        "verified": bool(row.verified),
        "host": row.host or "",
        "path": row.path or "",
        "method": row.method or "",
        "actor": row.actor or "",
        "status_code": row.status_code,
        "untested_dimensions": list(row.untested_dimensions or []),
        "evidence_ids": list(row.evidence_ids or []),
        "asset_ids": list(row.asset_ids or []),
        "intent_ref": row.intent_ref or "",
        "created_at": iso(row.created_at),
    }
    out["scope"] = scope_phrase(out)
    return out


def _warnings(outcome: str, scope: Dict[str, Any]) -> List[str]:
    if outcome != "negative":
        return []
    out = [GENERALISE_WARNING]
    missing = [name for name in ("actor", "method", "path") if not scope.get(name)]
    if missing:
        out.append("This negative has no " + ", ".join(missing) + " in observation_scope, so "
                   "it cannot be pruned against; record the exact conditions next time.")
    return out


def record_fact(organization_id: int, session_id: str, *, summary: str, source: str = "inference",
                outcome: str = "neutral", detail: str = "", confidence: str = "",
                observation_scope: Any = None, evidence_ids: Any = None, asset_ids: Any = None,
                intent_ref: str = "", origin: str = "agent", origin_detail: str = "",
                verified: bool = False, db: Any = None) -> Dict[str, Any]:
    """Store one fact. Returns ``{"fact": ..., "duplicate": bool, "warnings": [...]}``."""
    summary = clip(summary, 500)
    if not summary:
        raise FactError("summary is required")
    source = str(source or "inference").strip().lower()
    if source not in SOURCES:
        raise FactError(f"source must be one of {', '.join(SOURCES)}")
    if origin not in ORIGINS:
        raise FactError(f"origin must be one of {', '.join(ORIGINS)}")
    outcome = str(outcome or "neutral").strip().lower()
    if outcome not in OUTCOMES:
        raise FactError(f"outcome must be one of {', '.join(OUTCOMES)}")
    confidence = str(confidence or "").strip().lower() or (
        "observed" if source in ("target_response", "tool_output") else "inferred")
    if confidence not in CONFIDENCES:
        raise FactError(f"confidence must be one of {', '.join(CONFIDENCES)}")
    scope = clean_scope(observation_scope)
    if origin == "dreamer":
        # Reflection never observed the target itself.
        verified = False
        confidence = "inferred"
    evidence = engine_store.str_list(evidence_ids, limit=12, width=64)
    assets = engine_store.int_list(asset_ids, limit=20)
    key = engine_store.digest(summary, outcome, scope.get("host"), scope.get("path"),
                              scope.get("method"), scope.get("actor"))
    model = _model()
    with engine_store.session(db) as s:
        existing = (s.query(model)
                    .filter(model.organization_id == int(organization_id),
                            model.session_id == str(session_id),
                            model.dedupe_key == key).first())
        if existing is not None:
            changed = False
            merged = list(existing.evidence_ids or [])
            for item in evidence:
                if item not in merged:
                    merged.append(item)
                    changed = True
            if changed:
                existing.evidence_ids = merged[:24]
                s.commit()
            return {"fact": to_dict(existing), "duplicate": True,
                    "warnings": _warnings(outcome, scope)}
        count = (s.query(model).filter(model.organization_id == int(organization_id),
                                       model.session_id == str(session_id)).count())
        if count >= MAX_FACTS_PER_SESSION:
            raise FactError("fact limit reached for this session")
        row = model(
            organization_id=int(organization_id), session_id=str(session_id), summary=summary,
            detail=(str(detail or "")[:4000] or None), outcome=outcome, source=source,
            origin=origin, origin_detail=clip(origin_detail, 120) or None,
            confidence=confidence, verified=bool(verified),
            host=scope.get("host"), path=scope.get("path"), method=scope.get("method"),
            actor=scope.get("actor"), status_code=scope.get("status_code"),
            untested_dimensions=scope.get("untested_dimensions") or None,
            evidence_ids=evidence or None, asset_ids=assets or None,
            intent_ref=clip(intent_ref, 160) or None, dedupe_key=key, created_at=now(),
        )
        s.add(row)
        s.commit()
        s.refresh(row)
        fact = to_dict(row)
        try:
            _mirror_to_graph(organization_id, session_id, fact, s)
        except Exception:
            logger.debug("fact graph mirror failed", exc_info=True)
        return {"fact": fact, "duplicate": False, "warnings": _warnings(outcome, scope)}


def _mirror_to_graph(organization_id: int, session_id: str, fact: Dict[str, Any], db: Any) -> None:
    from app.services.agent import exploration_graph

    if not exploration_graph.enabled():
        return
    origin = fact["origin"] if fact["origin"] in exploration_graph.ORIGINS else "agent"
    title = fact["summary"] + (f" [{fact['scope']}]" if fact["scope"] else "")
    exploration_graph.upsert_node(
        organization_id, session_id, ref=f"fact:{fact['id']}", kind="fact", title=title,
        status=fact["outcome"], origin=origin,
        payload={"source": fact["source"], "confidence": fact["confidence"],
                 "verified": fact["verified"], "evidence_ids": fact["evidence_ids"],
                 "scope": fact["scope"]},
        asset_ids=fact["asset_ids"], db=db)
    if fact["intent_ref"]:
        exploration_graph.link_refs(organization_id, session_id, fact["intent_ref"],
                                    f"fact:{fact['id']}", "yields", db=db)


def list_facts(organization_id: int, session_id: str, *, outcome: str = "", q: str = "",
               origin: str = "", limit: int = 100, db: Any = None) -> List[Dict[str, Any]]:
    model = _model()
    terms = [t for t in str(q or "").lower().split() if t][:8]
    with engine_store.session(db) as s:
        query = s.query(model).filter(model.organization_id == int(organization_id),
                                      model.session_id == str(session_id))
        if outcome:
            query = query.filter(model.outcome == outcome)
        if origin:
            query = query.filter(model.origin == origin)
        rows = query.order_by(model.id.desc()).limit(1000 if terms else max(1, min(int(limit), 500))).all()
    out = []
    for row in rows:
        fact = to_dict(row)
        if terms:
            hay = " ".join([fact["summary"], fact["detail"], fact["scope"]]).lower()
            if not all(t in hay for t in terms):
                continue
        out.append(fact)
        if len(out) >= limit:
            break
    return out


def brain_entry(fact: Dict[str, Any]) -> Dict[str, Any]:
    return {k: fact[k] for k in ("id", "summary", "outcome", "source", "origin", "confidence",
                                  "scope", "evidence_ids")}


def remember_in_brain(brain: Dict[str, Any], fact: Dict[str, Any]) -> None:
    """Keep the newest facts on the engagement brain dict (bounded)."""
    rows = [r for r in (brain.get("facts") or []) if isinstance(r, dict) and r.get("id") != fact["id"]]
    rows.append(brain_entry(fact))
    brain["facts"] = rows[-BRAIN_FACTS:]


def format_facts_for_prompt(facts: Iterable[Dict[str, Any]], limit: int = 12) -> str:
    rows = list(facts or [])[-limit:]
    if not rows:
        return ""
    lines = []
    for fact in rows:
        scope = f" [{fact['scope']}]" if fact.get("scope") else ""
        tag = f"{fact.get('outcome', 'neutral')}/{fact.get('source', '?')}"
        if fact.get("origin") == "dreamer":
            tag += "/dreamer-unverified"
        lines.append(f"- ({tag}) {clip(fact.get('summary'), 220)}{scope}")
    text = "Facts (provenance/scope):\n" + "\n".join(lines)
    if any(f.get("outcome") == "negative" for f in rows):
        text += "\n  Negatives hold only for their scope; other actors/methods stay untested."
    return text


def ingest_specialist_facts(organization_id: Optional[int], session_id: str, specialist: str,
                            facts: Iterable[Any], *, intent_ref: str = "",
                            evidence_ids: Iterable[str] = ()) -> List[str]:
    """Store a specialist report's ``facts`` (raw conclusions). Returns graph refs."""
    if not organization_id or not session_id:
        return []
    refs = []
    for item in list(facts or [])[:12]:
        if not isinstance(item, dict):
            item = {"summary": str(item)}
        summary = item.get("summary") or item.get("fact") or item.get("text")
        if not summary:
            continue
        confidence = str(item.get("confidence") or "inferred").lower()
        outcome = str(item.get("outcome") or "").lower()
        if outcome not in OUTCOMES:
            outcome = "negative" if item.get("negative") else "neutral"
        scope = item.get("observation_scope") if isinstance(item.get("observation_scope"), dict) else None
        try:
            scope = clean_scope(scope)
        except FactError:
            scope = {}
        try:
            result = record_fact(
                organization_id, session_id, summary=summary, outcome=outcome,
                source="tool_output" if confidence == "observed" else "inference",
                confidence="observed" if confidence == "observed" else "inferred",
                observation_scope=scope, detail=str(item.get("detail") or ""),
                evidence_ids=item.get("evidence_ids") or list(evidence_ids)[:6],
                intent_ref=intent_ref, origin="specialist", origin_detail=specialist)
            refs.append(f"fact:{result['fact']['id']}")
        except FactError:
            continue
        except Exception:
            logger.debug("specialist fact ingest failed", exc_info=True)
    return refs


__all__ = [
    "CONFIDENCES", "FactError", "GENERALISE_WARNING", "ORIGINS", "OUTCOMES", "SOURCES",
    "clean_scope", "format_facts_for_prompt", "ingest_specialist_facts", "list_facts",
    "record_fact", "remember_in_brain", "scope_phrase",
]
