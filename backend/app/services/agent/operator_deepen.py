"""Analyst "deepen this finding" requests (E10).

The analyst picks a finding (a confirmed brain finding, a candidate, or any
title/evidence they type) and asks the run to dig deeper. The request is
stored durably and drained at the next think turn of that session (the same
drain point as steers and the candidate inbox), where it becomes:

* the chain cards ``queue_followups_for_finding`` already knows for the
  finding's class (the machinery the agent's ``queue_finding_followups`` tool
  uses), promoted to ``critical``; and
* one ``critical`` operator card that names the finding and the analyst's
  note, so a finding whose class has no chain cards still gets a follow-up.

``critical`` sorts ahead of every agent-seeded card in ``claim_next`` /
``ready_wave``. A request made while no run is live waits for the next run or
resume of the session.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

MAX_PENDING = 20

# Finding class -> specialist for the operator card (fallback: explorer).
# Order matters: the first row with a matching key wins, so the SSO/OAuth row
# sits before the generic auth row ("oauth" contains "auth"). Each key matches
# at the start of a word only ("rce" is not "force"/"source", "race" is not
# "trace", "sso" is not "lesson"); see ``_KEY_PATTERNS``.
_SPECIALIST_BY_CLASS = (
    (("sqli", "sql injection", "sql_injection"), "sqli"),
    (("xss", "cross-site scripting", "cross site scripting"), "xss"),
    (("ssrf", "server-side request"), "ssrf"),
    (("idor", "bola", "bfla", "authorization", "access control", "authz"), "api_authz"),
    # v4: credentialed CORS goes where cors cells and the probe tool are.
    (("cors", "cross-origin"), "api_authz"),
    (("saml", "sso", "oauth", "oidc", "openid"), "saml_sso"),
    (("auth", "unauth", "login", "session", "jwt", "password", "credential"), "auth_logic"),
    (("graphql",), "graphql_api"),
    (("upload",), "file_upload"),
    (("ssti", "template injection", "command injection", "rce", "deserial", "xxe"), "server_injection"),
    (("host header", "tenant", "host_header"), "host_tenant"),
    (("secret", "api key", "token leak", "js_secrets"), "secrets_hunter"),
    (("takeover",), "takeover"),
    (("smuggl", "desync", "cache poison"), "http_protocol"),
    (("business", "race", "price", "workflow"), "business_logic"),
)

# A key matches where a word starts: after a non-letter (space, "_", "-",
# "/") or at the start. "unauthenticated" reaches auth_logic through the
# "unauth" key, not through "auth" inside it.
_KEY_PATTERNS = tuple(
    (re.compile("|".join(r"(?<![a-z])" + re.escape(key) for key in keys)), specialist)
    for keys, specialist in _SPECIALIST_BY_CLASS
)


def _session():
    from app.db.database import SessionLocal

    return SessionLocal()


def _model():
    from app.models.agent_operator_control import AgentDeepenRequest

    return AgentDeepenRequest


def _view(row: Any) -> Dict[str, Any]:
    return {
        "id": row.id,
        "session_id": row.session_id,
        "title": row.title,
        "vuln_type": row.vuln_type or "",
        "target": row.target or "",
        "note": row.note or "",
        "finding_ref": row.finding_ref or "",
        "status": row.status,
        "result": row.result or {},
        "created_by": row.created_by or "",
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "applied_at": row.applied_at.isoformat() if row.applied_at else None,
    }


def queue_deepen(organization_id: int, session_id: str, *, title: str, vuln_type: str = "",
                 target: str = "", evidence: str = "", note: str = "", finding_ref: str = "",
                 created_by: str = "", db: Any = None) -> Dict[str, Any]:
    title = " ".join(str(title or "").split())[:300]
    if not title:
        raise ValueError("title is required")
    model = _model()
    own = db is None
    db = db or _session()
    try:
        pending = (db.query(model)
                   .filter(model.organization_id == int(organization_id),
                           model.session_id == str(session_id), model.status == "pending")
                   .count())
        if pending >= MAX_PENDING:
            raise ValueError(f"at most {MAX_PENDING} pending deepen requests per session")
        row = model(organization_id=int(organization_id), session_id=str(session_id), title=title,
                    vuln_type=(vuln_type or "")[:64], target=(target or "")[:500],
                    evidence=(evidence or "")[:4000], note=(note or "")[:1000],
                    finding_ref=(finding_ref or "")[:128], status="pending",
                    created_by=(created_by or "")[:200], created_at=datetime.utcnow())
        db.add(row)
        db.commit()
        db.refresh(row)
        return _view(row)
    finally:
        if own:
            db.close()


def list_deepen(organization_id: int, session_id: str, db: Any = None) -> List[Dict[str, Any]]:
    model = _model()
    own = db is None
    db = db or _session()
    try:
        rows = (db.query(model)
                .filter(model.organization_id == int(organization_id),
                        model.session_id == str(session_id))
                .order_by(model.id.desc()).limit(50).all())
        return [_view(r) for r in rows]
    finally:
        if own:
            db.close()


def pending_deepen(organization_id: int, session_id: str) -> List[Dict[str, Any]]:
    model = _model()
    with _session() as db:
        rows = (db.query(model)
                .filter(model.organization_id == int(organization_id),
                        model.session_id == str(session_id), model.status == "pending")
                .order_by(model.id).limit(MAX_PENDING).all())
        out = []
        for r in rows:
            item = _view(r)
            item["evidence"] = r.evidence or ""
            out.append(item)
        return out


def mark_applied(organization_id: int, session_id: str, results: Dict[int, Dict[str, Any]]) -> None:
    if not results:
        return
    model = _model()
    with _session() as db:
        for row in (db.query(model)
                    .filter(model.organization_id == int(organization_id),
                            model.session_id == str(session_id),
                            model.id.in_(list(results)))
                    .all()):
            result = results[row.id]
            row.status = "failed" if result.get("error") else "applied"
            row.result = result
            row.applied_at = datetime.utcnow()
        db.commit()


def _specialist_for(vuln_type: str, title: str) -> str:
    blob = f"{vuln_type} {title}".lower()
    for pattern, specialist in _KEY_PATTERNS:
        if pattern.search(blob):
            return specialist
    return "explorer"


def apply_deepen(brain: Any, request: Dict[str, Any]) -> Dict[str, Any]:
    """Queue follow-up cards for one request into ``brain``. Returns a result dict."""
    from app.services.agent.engagement_brain import (
        Hypothesis,
        _hyp_id,
        classify_finding_type,
        queue_followups_for_finding,
    )

    title = str(request.get("title") or "")
    evidence = str(request.get("evidence") or "")
    note = str(request.get("note") or "")
    target = str(request.get("target") or "") or brain.target
    vtype = str(request.get("vuln_type") or "") or classify_finding_type(title=title,
                                                                         description=evidence)
    chained = queue_followups_for_finding(brain, vuln_type=vtype, title=title, target=target,
                                          evidence=evidence)
    for hyp in chained:
        hyp.priority = "critical"
        hyp.source = hyp.source or "finding"
    specialist = _specialist_for(vtype, title)
    hid = _hyp_id(brain.target, "operator-deepen", title, str(request.get("id") or ""))
    created_ids = [h.id for h in chained]
    if not any(h.id == hid for h in brain.hypotheses):
        test = (f"The analyst asked for a deeper look at this finding: {title}. "
                "Establish its real impact: other parameters, methods, identities and "
                "endpoints with the same flaw, what data or actions it reaches, and whether "
                "it chains into a higher-impact issue.")
        if note:
            test += f" Analyst note: {note[:600]}"
        brain.hypotheses.append(Hypothesis(
            id=hid,
            title=f"Operator deepen: {title}"[:300],
            assumption="The confirmed behaviour has more impact or reach than the first proof shows.",
            test=test,
            pass_criteria="New evidence-backed impact, variant or chain beyond the original proof.",
            kill_criteria="Disciplined variants on related inputs and identities show no further impact.",
            specialist=specialist,
            priority="critical",
            target=target,
            evidence=evidence[:2000],
            source="operator",
            parent_finding=title[:300],
        ))
        created_ids.append(hid)
    from app.services.agent.engagement_brain import _derive_next_steps
    from app.services.agent.penetration_task_graph import sync_graph_from_brain

    sync_graph_from_brain(brain)
    brain.next_steps = _derive_next_steps(brain)
    return {"classified_as": vtype, "specialist": specialist, "hypothesis_ids": created_ids}


def drain_into_brain(organization_id: Optional[int], session_id: Optional[str],
                     brain_dict: Optional[Dict[str, Any]]) -> tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Apply pending requests (blocking DB; call via ``asyncio.to_thread``).

    Returns ``(updated_brain_dict or None, applied_requests)``. The caller
    saves the run snapshot first and then calls :func:`settle` so a crash in
    between re-applies the requests (cards are de-duplicated by id).
    """
    if not organization_id or not session_id:
        return None, []
    try:
        pending = pending_deepen(int(organization_id), str(session_id))
    except Exception:
        logger.warning("deepen requests read failed", exc_info=True)
        return None, []
    if not pending:
        return None, []
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    brain = engagement_brain_from_dict(brain_dict)
    results: Dict[int, Dict[str, Any]] = {}
    for request in pending:
        try:
            results[request["id"]] = apply_deepen(brain, request)
        except Exception as exc:
            logger.warning("deepen request %s failed", request.get("id"), exc_info=True)
            results[request["id"]] = {"error": type(exc).__name__}
    applied = [{**r, "result": results.get(r["id"], {})} for r in pending]
    return brain.to_dict(), applied


def settle(organization_id: Optional[int], session_id: Optional[str],
           applied: List[Dict[str, Any]]) -> None:
    if not organization_id or not session_id or not applied:
        return
    try:
        mark_applied(int(organization_id), str(session_id),
                     {int(r["id"]): r.get("result") or {} for r in applied})
    except Exception:
        logger.warning("deepen requests not marked applied", exc_info=True)
