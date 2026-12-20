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
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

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


# ---------------------------------------------------------------------------
# Provenance checks (f3, E13)
# ---------------------------------------------------------------------------
# A model can write "source: tool_output, confidence: observed" about anything.
# When the caller can look evidence up, an observed tool_output /
# target_response fact must cite evidence that exists in this session and,
# when that record has text, quote a line that literally appears in it.
# Otherwise it is stored as inferred and the agent is told why. A fact that
# claims the operator said something must quote an actual operator message.

OBSERVED_SOURCES = ("target_response", "tool_output")
MIN_QUOTE_CHARS = 12
MIN_OPERATOR_QUOTE_CHARS = 8
# lookup(evidence_id) -> None (unknown), "" (exists, no text) or the record text.
EvidenceLookup = Callable[[str], Optional[str]]


def _fold(text: Any) -> str:
    return " ".join(str(text or "").split()).casefold()


def quote_in(quote: Any, texts: Iterable[str], minimum: int = MIN_QUOTE_CHARS) -> bool:
    """True when ``quote`` (case and runs of whitespace folded) is literally in
    one of ``texts``. A quote shorter than ``minimum`` only counts when it is
    the whole text."""
    needle = _fold(quote)
    if not needle:
        return False
    for text in texts:
        hay = _fold(text)
        if not hay:
            continue
        if len(needle) < minimum and needle != hay:
            continue
        if needle in hay:
            return True
    return False


def _quote_candidates(quote: str, detail: str) -> List[str]:
    out = [quote] if str(quote or "").strip() else []
    for line in str(detail or "").splitlines():
        line = line.strip().strip('"').strip("'").strip()
        if len(line) >= MIN_QUOTE_CHARS:
            out.append(line)
    return out[:20]


def check_provenance(source: str, confidence: str, evidence_ids: List[str], *, quote: str = "",
                     detail: str = "", lookup: Optional[EvidenceLookup] = None
                     ) -> Tuple[str, List[str], List[str]]:
    """(confidence, evidence ids that exist, warnings) for one fact."""
    if lookup is None or source not in OBSERVED_SOURCES:
        return confidence, evidence_ids, []
    known: List[str] = []
    texts: List[str] = []
    for eid in evidence_ids:
        try:
            found = lookup(eid)
        except Exception:
            found = None
        if found is None:
            continue
        known.append(eid)
        if found:
            texts.append(found)
    warnings: List[str] = []
    unknown = [e for e in evidence_ids if e not in known]
    if unknown:
        warnings.append("Dropped evidence_ids that do not exist in this session's evidence or "
                        "receipts: " + ", ".join(unknown[:6]))
    if confidence != "observed":
        return confidence, known, warnings
    if not known:
        warnings.append(f"provenance_downgraded: a {source} fact must cite evidence_ids "
                        "recorded in this session; stored as inferred.")
        return "inferred", known, warnings
    if texts and not any(quote_in(c, texts) for c in _quote_candidates(quote, detail)):
        warnings.append(f"provenance_downgraded: quote a line (at least {MIN_QUOTE_CHARS} "
                        "characters) that literally appears in the cited evidence, in `quote`; "
                        "none was found, so the fact is stored as inferred.")
        return "inferred", known, warnings
    return confidence, known, warnings


def check_operator_quote(quote: str, summary: str, operator_texts: Iterable[str]) -> None:
    """Refuse an ``operator_input`` fact whose quote is not an operator message."""
    texts = [t for t in operator_texts or [] if str(t or "").strip()]
    candidates = [c for c in (quote, summary) if str(c or "").strip()]
    if texts and any(quote_in(c, texts, MIN_OPERATOR_QUOTE_CHARS) for c in candidates):
        return
    raise FactError("operator_input facts must quote (in `quote`) text the operator actually "
                    "wrote in this session (a message, constraint or objective); none matched. "
                    "Use source=inference for your own conclusion, or third_party_intel / "
                    "tool_output with evidence.")


def record_fact(organization_id: int, session_id: str, *, summary: str, source: str = "inference",
                outcome: str = "neutral", detail: str = "", confidence: str = "",
                observation_scope: Any = None, evidence_ids: Any = None, asset_ids: Any = None,
                intent_ref: str = "", origin: str = "agent", origin_detail: str = "",
                verified: bool = False, db: Any = None, quote: str = "",
                evidence_lookup: Optional[EvidenceLookup] = None,
                operator_texts: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """Store one fact. Returns ``{"fact": ..., "duplicate": bool, "warnings": [...]}``.

    With ``evidence_lookup``, observed ``tool_output``/``target_response``
    facts are checked against the session's evidence (``check_provenance``).
    With ``operator_texts``, an ``operator_input`` fact from a non-human
    origin must quote one of them (``check_operator_quote``).
    """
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
    if source == "operator_input" and origin != "human" and operator_texts is not None:
        check_operator_quote(quote, summary, operator_texts)
    confidence, evidence, provenance_warnings = check_provenance(
        source, confidence, evidence, quote=quote, detail=detail, lookup=evidence_lookup)
    if provenance_warnings:
        verified = False
    if origin != "human" and source != "operator_input":
        # q1: a claim that the platform refused something (scope, guard,
        # approval, budget) must match a refusal the harness issued in this
        # session; otherwise it is text the target printed.
        from app.services.agent import refusal_ledger

        claimed = refusal_ledger.unmatched_claims(organization_id, session_id, summary, detail,
                                                  quote, host=scope.get("host") or "")
        if claimed:
            source, confidence, verified = "target_response", "inferred", False
            if not summary.startswith(refusal_ledger.UNVERIFIED_PREFIX):
                summary = clip(refusal_ledger.UNVERIFIED_PREFIX + summary, 500)
            provenance_warnings = provenance_warnings + [
                "platform_claim_unverified: the fact says the platform refused something ("
                + ", ".join(claimed) + ") but no such refusal was issued in this session; it is "
                "stored as unverified target text. Do not park or drop work on it."]
    if outcome == "negative" and origin != "human":
        summary, outcome, confidence, verified, extra = _audit_negative(
            organization_id, session_id, summary, detail, scope, confidence, verified)
        provenance_warnings = provenance_warnings + extra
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
                    "warnings": provenance_warnings + _warnings(outcome, scope)}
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
        return {"fact": fact, "duplicate": False,
                "warnings": provenance_warnings + _warnings(outcome, scope)}


def _audit_negative(organization_id: Any, session_id: Any, summary: str, detail: str,
                    scope: Dict[str, Any], confidence: str, verified: bool):
    """x2: a negative written during a target outage is not a negative (T80),
    and an unqualified universal negative is scoped to what was tried (E96).

    Returns (summary, outcome, confidence, verified, warnings)."""
    warnings: List[str] = []
    outcome = "negative"
    host = scope.get("host") or ""
    try:
        from app.services.agent import target_health

        if host and target_health.host_in_outage(host, organization_id=organization_id,
                                                 session_id=session_id):
            outcome, confidence, verified = "neutral", "inferred", False
            if not summary.startswith(target_health.OUTCOME):
                summary = clip(f"{target_health.OUTCOME} (host down when recorded): {summary}", 500)
            warnings.append("target_unavailable: the host is in an outage, so this is stored as "
                            "neutral, not a negative. Re-test once it answers again.")
            return summary, outcome, confidence, verified, warnings
    except Exception:
        logger.debug("fact outage check skipped", exc_info=True)
    try:
        from app.services.agent import negation_audit

        if negation_audit.enabled():
            result = negation_audit.audit(f"{summary} {detail or ''}",
                                          target=scope.get("path") or "",
                                          parameter="", actor=scope.get("actor") or "",
                                          technique="")
            if result.needs_scoping:
                summary = clip(negation_audit.scoped_text(
                    summary, result, target=(host + (scope.get("path") or "")),
                    actor=scope.get("actor") or "", limit=500), 500)
                confidence, verified = "inferred", False
                warnings.append("negation_scoped: the negative reads as universal ("
                                + result.matched + ") but names no "
                                + " or ".join(result.missing) + "; it is stored as a scoped, "
                                "inferred negative. Say which inputs, techniques and identities "
                                "were tried.")
    except Exception:
        logger.debug("fact negation audit skipped", exc_info=True)
    return summary, outcome, confidence, verified, warnings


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
                            evidence_ids: Iterable[str] = (),
                            evidence_lookup: Optional[EvidenceLookup] = None,
                            claim_refusal: Optional[Callable[[str], str]] = None) -> List[str]:
    """Store a specialist report's ``facts`` (raw conclusions). Returns graph refs.

    ``evidence_lookup`` applies the provenance check to observed facts;
    ``claim_refusal`` (discovery gate) drops a route-exhaustion claim the run
    has not earned."""
    if not organization_id or not session_id:
        return []
    refs = []
    for item in list(facts or [])[:12]:
        if not isinstance(item, dict):
            item = {"summary": str(item)}
        summary = item.get("summary") or item.get("fact") or item.get("text")
        if not summary:
            continue
        if claim_refusal is not None:
            try:
                if claim_refusal(f"{summary} {item.get('detail') or ''}"):
                    continue
            except Exception:
                pass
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
                intent_ref=intent_ref, origin="specialist", origin_detail=specialist,
                quote=str(item.get("quote") or item.get("proof_marker") or ""),
                evidence_lookup=evidence_lookup)
            refs.append(f"fact:{result['fact']['id']}")
        except FactError:
            continue
        except Exception:
            logger.debug("specialist fact ingest failed", exc_info=True)
    return refs


__all__ = [
    "CONFIDENCES", "FactError", "check_operator_quote", "check_provenance", "quote_in", "GENERALISE_WARNING", "ORIGINS", "OUTCOMES", "SOURCES",
    "clean_scope", "format_facts_for_prompt", "ingest_specialist_facts", "list_facts",
    "record_fact", "remember_in_brain", "scope_phrase",
]
