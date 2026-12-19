"""Automatic replay of identity-matrix cells (parity m1, finishing k1 / G3).

k1 materializes one ``authz`` cell per actor (anonymous plus every registered
identity) on each authorization-relevant operation and hands the plan to the
``api_authz`` specialist (v2; ``auth_logic`` before). When the baseline request for that operation was
already recorded in this run, the first step of that plan is mechanical:
send the same request as the baseline identity and as the actor and compare.
This module does that step before a fireteam wave, through the same
machinery the model would use:

* the request is the recorded one (``replay_vault`` raw request, else the
  stored exchange), without its credential headers;
* ``compare_requests`` sends it as the baseline and as the actor (scope,
  method policy, DELETE rule, request ceiling and write ledger all apply in
  ``_http_exchange``). When the baseline identity cannot be replayed (a
  capture label no registered identity holds), only the actor request is
  sent and compared with the recorded baseline exchange;
* ``identity_diff.diff_identity`` compares the two exchanges offline.

What it records on the cell (``matrix_replay``) and does next:

* **clean deny** (401/403, a login redirect or a recognized deny body) while
  the baseline succeeded: the cell closes ``tested_clean`` with the actor's
  exchange as evidence (the actor's identity is on it, so the k1 evidence
  rule holds);
* **the actor sees the owner's private fields** (values under private-looking
  keys in the baseline JSON that come back in the actor's 2xx response and
  were not in the request): a proof escalation is queued and a pending
  ``authorization`` candidate is submitted through ``submit_candidate``. The
  authorization validator only confirms with proof receipts from
  ``run_authorization_proof``, which needs an operator-approved plan, so
  nothing here can publish or bypass that plan;
* anything else (bodies differ, a write was accepted, both denied): the
  result is recorded and the cell stays open for the model.

Never replayed automatically: DELETE, and writes unless ``AGENT_ALLOW_WRITES``
is on *and* the run's write rules (``write_ledger.allow_writes``) allow them.
Such cells are marked ``needs_model`` (still open) instead of skipped.

Bounded: ``AGENT_IDENTITY_MATRIX_REPLAY_PER_WAVE`` cells per wave and
``AGENT_IDENTITY_MATRIX_REPLAY_MAX`` per run, and never past the request
ceiling. Each cell is replayed at most once automatically.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from copy import deepcopy
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote_plus, urlsplit

logger = logging.getLogger(__name__)

DEFAULT_PER_WAVE = 8
DEFAULT_MAX = 60
_SKIP_HEADERS = frozenset({"host", "content-length", "cookie", "authorization", "connection",
                           "accept-encoding", "transfer-encoding", "proxy-authorization",
                           "x-api-key", "api-key", "x-auth-token"})
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_DENY_BODY = re.compile(
    r"(?i)\b(?:access[ _-]?denied|forbidden|not[ _-]?authori[sz]ed|unauthori[sz]ed|"
    r"permission[ _-]?denied|insufficient[ _-]?(?:privileges?|permissions?|rights|scopes?)|"
    r"not[ _-]?permitted|requires? (?:an? )?(?:admin|administrator|elevated)\w*|"
    r"(?:login|authentication|sign[ -]?in)[ _-]?required|you must (?:be logged in|log in|sign in))")
_LOGIN_LOCATION = re.compile(r"(?i)/(?:login|log-in|signin|sign-in|sign_in|auth|sso|account/login)\b")
# Keys whose values belong to a person or an account, not to the route.
_PRIVATE_KEY = re.compile(
    r"(?i)(?:^|_|-)(?:e?mail|email_?address|phone|mobile|msisdn|address|street|postcode|postal|zip|"
    r"ssn|social_?security|national_?id|passport|dob|birth\w*|salary|iban|card_?number|pan|"
    r"account_?number|routing|owner(?:_?id)?|user_?id|userid|customer_?id|username|login|"
    r"first_?name|last_?name|full_?name|api_?key|token|secret|password|tax_?id)$")
MAX_PRIVATE_VALUES = 40


def _settings() -> Any:
    from app.core.config import settings

    return settings


def enabled() -> bool:
    from app.services.agent import identity_matrix

    return identity_matrix.enabled() and bool(
        getattr(_settings(), "AGENT_IDENTITY_MATRIX_AUTO_REPLAY", True))


def per_wave() -> int:
    return max(0, int(getattr(_settings(), "AGENT_IDENTITY_MATRIX_REPLAY_PER_WAVE",
                              DEFAULT_PER_WAVE) or 0))


def run_max() -> int:
    return max(0, int(getattr(_settings(), "AGENT_IDENTITY_MATRIX_REPLAY_MAX", DEFAULT_MAX) or 0))


def _text(value: Any) -> str:
    return str(value or "").strip()


# ---------------------------------------------------------------------------
# Response classification (shared with the role-mismatch rule)
# ---------------------------------------------------------------------------

def _norm_body(body: str) -> str:
    text = " ".join(str(body or "")[:2000].split())
    text = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "#", text, flags=re.I)
    return re.sub(r"\d+", "#", text)[:600]


def deny_signature(status: Any, body: str = "", location: str = "") -> str:
    """A stable signature of an authorization deny, or "" when this is not one."""
    try:
        code = int(status)
    except (TypeError, ValueError):
        return ""
    deny = False
    if code in (401, 403):
        deny = True
    elif 300 <= code < 400 and _LOGIN_LOCATION.search(location or ""):
        deny = True
    elif code in (200, 400, 404, 409, 422) and len(body or "") <= 4000 and _DENY_BODY.search(body or ""):
        deny = True
    if not deny:
        return ""
    digest = hashlib.sha256(_norm_body(body).encode()).hexdigest()[:12]
    return f"{code}:{digest}"


def private_values(body: str) -> List[Tuple[str, str]]:
    """(key, value) pairs under private-looking keys in a JSON body (bounded)."""
    try:
        data = json.loads(body or "")
    except (TypeError, ValueError):
        return []
    found: List[Tuple[str, str]] = []

    def walk(value: Any, depth: int) -> None:
        if len(found) >= MAX_PRIVATE_VALUES or depth > 6:
            return
        if isinstance(value, dict):
            for key, inner in value.items():
                if isinstance(inner, (dict, list)):
                    walk(inner, depth + 1)
                elif _PRIVATE_KEY.search(str(key)) and not isinstance(inner, bool) and inner is not None:
                    text = str(inner).strip()
                    if len(text) >= 4 and text.lower() not in ("null", "none", "true", "false"):
                        found.append((str(key)[:64], text[:300]))
                if len(found) >= MAX_PRIVATE_VALUES:
                    return
        elif isinstance(value, list):
            for inner in value[:50]:
                walk(inner, depth + 1)

    walk(data, 0)
    return found


def leaked_fields(baseline_body: str, actor_body: str, request_text: str) -> List[str]:
    """Names of the baseline's private fields whose values the actor's response carries."""
    sent = unquote_plus(request_text or "")
    names = []
    for key, value in private_values(baseline_body):
        if value in sent:
            continue  # an echo of what the request carried is not a leak
        if "[redacted]" in value:
            # v3 fix: stored bodies are redacted (token, secret, password, api_key
            # keys), so two principals' own secrets both read "[redacted]" and
            # matched as a "leak" of the baseline's value.
            continue
        if value in (actor_body or "") or json.dumps(value)[1:-1] in (actor_body or ""):
            names.append(key)
    return list(dict.fromkeys(names))


# ---------------------------------------------------------------------------
# Finding the recorded baseline
# ---------------------------------------------------------------------------

def _payload(record: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    return request, response


def _status(response: Dict[str, Any]) -> int:
    try:
        return int(response.get("status") or 0)
    except (TypeError, ValueError):
        return 0


def find_baseline(manager: Any, cell: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The newest exchange this run recorded for the cell's operation as its baseline.

    Only this run's own records count (not ones reloaded from disk, not
    verifier replays). A successful response is preferred.
    """
    from app.services.agent.evidence_store import evidence_store

    operation_id = _text(cell.get("operation_id"))
    baseline = _text(cell.get("matrix_baseline_identity"))
    if not operation_id or not baseline:
        return None
    store = evidence_store(manager)
    best_id = ""
    best_ok = False
    lock = getattr(store, "_lock", None)
    rows = getattr(store, "_records", {}) or {}
    historical = getattr(store, "_historical_ids", set()) or set()
    try:
        if lock is not None:
            lock.acquire()
        items = list(rows.items())
    finally:
        if lock is not None:
            lock.release()
    for artifact_id, record in items:
        if artifact_id in historical or not isinstance(record, dict):
            continue
        if record.get("kind") != "http_exchange" or record.get("verifier_run_id"):
            continue
        if _text(record.get("operation_id")) != operation_id:
            continue
        if (_text(record.get("identity")) or "anonymous") != baseline:
            continue
        ok = 0 < _status(_payload(record)[1]) < 400
        if ok or not best_ok:
            best_id, best_ok = artifact_id, ok or best_ok
    if not best_id:
        return None
    record = store._get_record(best_id)
    return deepcopy(record) if record else None


def replay_request(manager: Any, record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The recorded request, ready to send again, without credentials."""
    from app.services.agent.replay_vault import raw_requests

    raw = raw_requests(manager).get(_text(record.get("id")))
    request = raw if isinstance(raw, dict) else _payload(record)[0]
    url = _text(request.get("url"))
    if not url.startswith(("http://", "https://")):
        return None
    body = request.get("body")
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    # The baseline's own session headers were merged into the recorded
    # request; the actor's identity supplies its own.
    skip = set(_SKIP_HEADERS) | _session_header_names(manager)
    headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
    return {
        "method": (_text(request.get("method")) or "GET").upper(),
        "url": url,
        "headers": {str(k): str(v) for k, v in headers.items() if str(k).lower() not in skip},
        "body": "" if body is None else str(body),
    }


def _session_header_names(manager: Any) -> set:
    """Header names any registered identity's session sets (never their values)."""
    names: set = set()
    registry = getattr(manager, "_identity_registry", None)
    for session in (getattr(registry, "identities", None) or {}).values():
        if isinstance(session, dict):
            names |= {str(k).lower() for k in (session.get("headers") or {})}
    auth = getattr(manager, "_auth_session", None) or {}
    if isinstance(auth, dict):
        names |= {str(k).lower() for k in (auth.get("headers") or {})}
    return names


def write_refusal(manager: Any, method: str, url: str) -> str:
    """Why this method may not be replayed automatically; "" when it may."""
    method = (method or "GET").upper()
    if method in _READ_METHODS:
        return ""
    if method == "DELETE":
        return "DELETE is never replayed automatically (a person approves each delete)"
    if not bool(getattr(_settings(), "AGENT_ALLOW_WRITES", False)):
        return f"{method} replay needs AGENT_ALLOW_WRITES; replay it by hand if the run allows writes"
    from app.services.agent.write_ledger import allow_writes

    if not allow_writes(manager):
        return f"{method} replay is not open under this run's write policy"
    from app.services.agent.assessment_scope import assert_method_allowed

    try:
        assert_method_allowed(manager, url, method)
    except ValueError as exc:
        return str(exc)[:200]
    return ""


# ---------------------------------------------------------------------------
# Selecting and recording
# ---------------------------------------------------------------------------

def _brain(manager: Any):
    from app.services.agent.engagement_brain import engagement_brain_from_dict

    return engagement_brain_from_dict(getattr(manager, "_engagement_brain", None))


def eligible_cells(brain: Any) -> List[Dict[str, Any]]:
    from app.services.agent.identity_matrix import SOURCE

    out = []
    for cell in getattr(brain, "coverage_cells", None) or []:
        if not isinstance(cell, dict) or cell.get("source") != SOURCE:
            continue
        if cell.get("status") != "untested" or cell.get("lease_id") or cell.get("matrix_replay"):
            continue
        if cell.get("candidate_id") or cell.get("finding_id"):
            continue
        out.append(cell)
    out.sort(key=lambda c: (int(c.get("priority_rank", 2)),
                            0 if c.get("identity") == "anonymous" else 1,
                            c.get("surface_key", ""), c.get("identity", "")))
    return out


def _save_cell(manager: Any, cell_id: str, update: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Re-read the brain after I/O and apply ``update`` to the named cell."""
    brain = _brain(manager)
    for cell in brain.coverage_cells:
        if cell.get("id") == cell_id:
            evidence = update.pop("_evidence_ids", None)
            cell.update(update)
            if evidence:
                cell["evidence_ids"] = list(dict.fromkeys(
                    [*(cell.get("evidence_ids") or []), *[e for e in evidence if e]]))
            cell["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            manager._engagement_brain = brain.to_dict()
            return cell
    return None


def _budget_low() -> bool:
    try:
        from app.services.agent import request_budget

        budget = request_budget.active()
        return bool(budget is not None and budget.used + 2 > budget._cap())
    except Exception:
        return False


def _body_text(store: Any, evidence_id: str) -> Tuple[str, Dict[str, Any], Dict[str, Any]]:
    from app.services.agent.identity_diff import _body

    record = store._get_record(evidence_id) if evidence_id else None
    if not record:
        return "", {}, {}
    request, response = _payload(record)
    text, _complete, _note = _body(response)
    return text or "", request, response


def _location(response: Dict[str, Any]) -> str:
    headers = response.get("headers") or {}
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "location":
                return str(value)
    return ""


async def replay_cell(manager: Any, cell: Dict[str, Any]) -> Dict[str, Any]:
    """Replay one open matrix cell; returns the ``matrix_replay`` record written."""
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.identity_diff import diff_identity
    from app.services.agent.identity_matrix import roster

    cell_id = _text(cell.get("id"))
    actor = _text(cell.get("matrix_actor") or cell.get("identity")) or "anonymous"
    baseline = _text(cell.get("matrix_baseline_identity"))
    record = find_baseline(manager, cell)
    if record is None:
        return {}
    request = replay_request(manager, record)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if request is None:
        result = {"status": "needs_model", "reason": "recorded baseline has no replayable URL",
                  "baseline_evidence_id": record.get("id", ""), "at": now}
        _save_cell(manager, cell_id, {"matrix_replay": result})
        return result
    refusal = write_refusal(manager, request["method"], request["url"])
    if refusal:
        result = {"status": "needs_model", "reason": refusal,
                  "baseline_evidence_id": record.get("id", ""), "at": now}
        _save_cell(manager, cell_id, {"matrix_replay": result})
        return result

    active = {row["name"] for row in roster(_brain(manager)) if row.get("status") == "active"}
    replay_baseline = baseline == "anonymous" or baseline in active
    actor_identity = None if actor == "anonymous" else actor
    store = evidence_store(manager)
    base_id = actor_id = ""
    error = ""
    try:
        if replay_baseline:
            spec = {k: request[k] for k in ("method", "url", "headers", "body")}
            raw = await manager.compare_requests(
                baseline={**spec, "identity": None if baseline == "anonymous" else baseline},
                mutant={**spec, "identity": actor_identity},
                use_auth_session=False,
                hypothesis_id=_text(cell.get("hypothesis_id")),
                coverage_cell_id=cell_id,
            )
            out = json.loads(raw) if isinstance(raw, str) else {}
            if out.get("error"):
                error = _text(out["error"])[:300]
            else:
                base_id = _text((out.get("baseline") or {}).get("evidence_id"))
                actor_id = _text((out.get("mutant") or {}).get("evidence_id"))
        else:
            sent = await manager._http_exchange(
                method=request["method"], url=request["url"], headers=request["headers"],
                body=request["body"] or None, identity=actor_identity,
                use_auth_session=False, follow_redirects=False, map_traffic=False,
                hypothesis_id=_text(cell.get("hypothesis_id")), coverage_cell_id=cell_id)
            base_id = _text(record.get("id"))
            actor_id = _text(sent.get("evidence_id"))
    except Exception as exc:  # scope, method policy, ceiling: recorded, never raised
        error = f"{type(exc).__name__}: {exc}"[:300]
    if error or not (base_id and actor_id):
        result = {"status": "error", "reason": error or "replay produced no evidence",
                  "baseline_evidence_id": record.get("id", ""), "at": now}
        _save_cell(manager, cell_id, {"matrix_replay": result})
        return result

    base_body, base_req, base_resp = _body_text(store, base_id)
    actor_body, _actor_req, actor_resp = _body_text(store, actor_id)
    base_status, actor_status = _status(base_resp), _status(actor_resp)
    diff = diff_identity(store, base_id, actor_id)
    deny = deny_signature(actor_status, actor_body, _location(actor_resp))
    base_deny = deny_signature(base_status, base_body, _location(base_resp))
    request_text = request["url"] + "\n" + (request["body"] or "")
    leaked = leaked_fields(base_body, actor_body, request_text) if (
        200 <= base_status < 300 and 200 <= actor_status < 300 and not deny and not base_deny) else []
    result: Dict[str, Any] = {
        "status": "replayed",
        "baseline_identity": baseline,
        "baseline_replayed": replay_baseline,
        "baseline_evidence_id": base_id,
        "actor_evidence_id": actor_id,
        "baseline_status": base_status,
        "actor_status": actor_status,
        "deny_signature": deny,
        "body_equal": diff.get("body_equal"),
        "changed_json_fields": list(diff.get("changed_json_fields") or [])[:10],
        "at": now,
    }
    update: Dict[str, Any] = {"_evidence_ids": [actor_id]}
    role = _role_needed(manager, cell)
    if deny and role:
        # Every actor may be denied because none holds the role this route
        # needs: apply_role_mismatch closes the operation once all are in.
        result["outcome"] = "denied"
        result["role_needed"] = role
        update["reason"] = (f"Identity matrix replay: {actor} denied ({actor_status}); the route "
                            f"needs role '{role}', which no registered identity has")[:500]
    elif deny and not base_deny and 0 < base_status < 400:
        result["outcome"] = "denied"
        update.update(status="tested_clean",
                      reason=(f"Identity matrix replay: {actor} denied ({actor_status}) where "
                              f"{baseline} got {base_status}")[:500])
    elif leaked:
        result["outcome"] = "private_fields_exposed"
        result["leaked_fields"] = leaked[:10]
        candidate_id, escalation = _submit_candidate(manager, cell, request, actor, baseline,
                                                     base_id, actor_id, leaked)
        result["candidate_id"] = candidate_id
        update.update(status="in_focus", candidate_id=candidate_id,
                      reason=(f"Identity matrix replay: {actor} received {baseline}'s private "
                              f"fields ({', '.join(leaked[:4])}); candidate {candidate_id} awaits "
                              "the authorization proof")[:500])
        if escalation:
            update["proof_escalation_id"] = escalation
    else:
        if deny and base_deny:
            result["outcome"] = "both_denied"
        elif request["method"] not in _READ_METHODS and 200 <= actor_status < 300:
            result["outcome"] = "write_accepted"
        else:
            result["outcome"] = "needs_interpretation"
        update["reason"] = (f"Identity matrix replay recorded ({result['outcome']}: {baseline} "
                            f"{base_status}, {actor} {actor_status}); interpret with diff_identity "
                            "and close the cell")[:500]
    update["matrix_replay"] = result
    _save_cell(manager, cell_id, update)
    return result


def _role_needed(manager: Any, cell: Dict[str, Any]) -> str:
    from app.services.agent.identity_matrix import required_role, role_skip_enabled

    if not role_skip_enabled():
        return ""
    brain = _brain(manager)
    operation = next((op for op in (brain.application_operations or [])
                      if isinstance(op, dict) and op.get("id") == cell.get("operation_id")), None)
    return required_role(brain, operation) if operation else ""


def _submit_candidate(manager: Any, cell: Dict[str, Any], request: Dict[str, Any], actor: str,
                      baseline: str, base_id: str, actor_id: str,
                      leaked: List[str]) -> Tuple[str, str]:
    """Queue the proof escalation and a pending authorization candidate (never published)."""
    from app.services.agent.independent_verify import submit_candidate
    from app.services.agent.signal_escalation import queue_signal_escalation

    brain = _brain(manager)
    cell_id = _text(cell.get("id"))
    escalation = queue_signal_escalation(
        brain, verdict="LIKELY_IMPACT",
        signals=["cross_identity_private_fields", f"interest_field_deltas={leaked[:6]}"],
        evidence_ids=[base_id, actor_id], target=request["url"],
        source_tool="identity_matrix_replay", coverage_cell_id=cell_id,
        hypothesis_id=_text(cell.get("hypothesis_id")),
        operation_id=_text(cell.get("operation_id")), identity=actor,
        tenant=_text(cell.get("tenant")), parameter=_text(cell.get("parameter")),
        test_type="authz") or {}
    path = urlsplit(request["url"]).path or "/"
    who = "An anonymous request" if actor == "anonymous" else f"Identity {actor}"
    candidate = submit_candidate(
        brain,
        title=f"{who} reads {baseline}'s private fields on {request['method']} {path}"[:300],
        description=(f"Identity-matrix replay: the request recorded as {baseline} was sent again as "
                     f"{actor}. The response carried {baseline}'s values for "
                     f"{', '.join(leaked[:6])}. This is a differential only; confirmation needs "
                     "run_authorization_proof with an operator-approved plan."),
        severity="medium", target=request["url"],
        evidence=f"baseline evidence {base_id}, actor evidence {actor_id}",
        hypothesis_id=_text(cell.get("hypothesis_id")), specialist="api_authz",
        operation_id=_text(cell.get("operation_id")), identity=actor,
        tenant=_text(cell.get("tenant")), parameter=_text(cell.get("parameter")),
        test_type="authz", coverage_cell_id=cell_id, evidence_ids=[base_id, actor_id],
        proof_escalation_id=_text(escalation.get("id")), vulnerability_class="authorization",
        claimed_request=f"{request['method']} {request['url']}"[:2000],
    )
    manager._engagement_brain = brain.to_dict()
    return candidate.id, _text(escalation.get("id"))


async def replay_open_cells(manager: Any, limit: Optional[int] = None) -> Dict[str, Any]:
    """Replay up to ``limit`` open matrix cells (bounded per wave and per run)."""
    if not enabled():
        return {"replayed": 0, "skipped": "disabled"}
    done = int(getattr(manager, "_matrix_replays_done", 0) or 0)
    room = max(0, run_max() - done)
    batch = min(room, per_wave() if limit is None else max(0, int(limit)))
    summary: Dict[str, Any] = {"replayed": 0, "outcomes": {}, "candidates": []}
    if batch <= 0:
        summary["skipped"] = "run limit reached" if room <= 0 else "batch is 0"
        return summary
    for cell in eligible_cells(_brain(manager)):
        if summary["replayed"] >= batch:
            break
        if _budget_low():
            summary["stopped"] = "request ceiling"
            break
        try:
            result = await replay_cell(manager, cell)
        except Exception:
            logger.debug("identity matrix replay failed", exc_info=True)
            continue
        if not result:
            continue  # no recorded baseline yet: left for a later wave
        summary["replayed"] += 1
        manager._matrix_replays_done = int(getattr(manager, "_matrix_replays_done", 0) or 0) + 1
        key = result.get("outcome") or result.get("status") or "unknown"
        summary["outcomes"][key] = summary["outcomes"].get(key, 0) + 1
        if result.get("candidate_id"):
            summary["candidates"].append(result["candidate_id"])
        if "RequestBudgetExhausted" in _text(result.get("reason")) or "ceiling" in _text(
                result.get("reason")).lower():
            summary["stopped"] = "request ceiling"
            break
    if summary["replayed"]:
        from app.services.agent.identity_matrix import apply_role_mismatch

        brain = _brain(manager)
        if apply_role_mismatch(brain):
            manager._engagement_brain = brain.to_dict()
    try:
        fed = feed_operation_verdicts(manager)
    except Exception:
        logger.debug("identity matrix verdict feed failed", exc_info=True)
        fed = []
    if fed:
        summary["verdicts"] = fed
    return summary


def _replay_denied(cell: Dict[str, Any]) -> bool:
    replay = cell.get("matrix_replay") or {}
    return (cell.get("status") == "tested_clean" and replay.get("outcome") == "denied"
            and bool(replay.get("actor_evidence_id")))


def feed_operation_verdicts(manager: Any) -> List[str]:
    """Give the operation hypothesis the verdict its replay-closed matrix cells reached.

    The replay closes a matrix cell ``tested_clean`` on a clean deny, but the
    ``operation-<id>`` hypothesis those cells belong to only learns verdicts
    from a specialist report, so a negative closed by replay alone stayed "not
    attempted" (the benchmark scored it ``negative_not_evidenced``). Here the
    clean replays are folded in as one evidence-backed negative, through the
    graph's own ``apply_executor_summary`` (weak-negative re-check included),
    and only when:

    * every matrix cell of the hypothesis is closed (``tested_clean`` or
      ``skipped`` with its reason), none carries a signal (``in_focus``,
      ``finding``, a candidate), and at least one was closed by a replay deny;
    * the graph node is the hypothesis's own, not terminal and not leased;
    * the replay results were not fed before (``matrix_verdict_fed`` on the
      cells), so a weak-negative re-check is not undone by feeding the same
      receipts twice.

    Returns the hypothesis ids that received a verdict.
    """
    from app.services.agent.identity_matrix import SOURCE
    from app.services.agent.penetration_task_graph import (
        _TERMINAL,
        ExecutorSummary,
        apply_executor_summary,
        sync_graph_from_brain,
    )

    brain = _brain(manager)
    by_hypothesis: Dict[str, List[Dict[str, Any]]] = {}
    for cell in getattr(brain, "coverage_cells", None) or []:
        if isinstance(cell, dict) and cell.get("source") == SOURCE and cell.get("hypothesis_id"):
            by_hypothesis.setdefault(_text(cell["hypothesis_id"]), []).append(cell)
    ready: Dict[str, List[Dict[str, Any]]] = {}
    for hypothesis_id, cells in by_hypothesis.items():
        if any(cell.get("status") not in ("tested_clean", "skipped") or cell.get("candidate_id")
               or cell.get("finding_id") for cell in cells):
            continue
        denied = [cell for cell in cells if _replay_denied(cell)]
        if denied and not all(cell.get("matrix_verdict_fed") for cell in denied):
            ready[hypothesis_id] = denied
    if not ready:
        return []
    graph = sync_graph_from_brain(brain)
    fed: List[str] = []
    for hypothesis_id, denied in ready.items():
        node = graph.nodes.get(hypothesis_id)
        if node is None or node.status in _TERMINAL or node.lease_id:
            continue
        evidence_ids: List[str] = []
        lines: List[str] = []
        for cell in denied:
            replay = cell["matrix_replay"]
            evidence_ids += [_text(replay.get("baseline_evidence_id")),
                             _text(replay.get("actor_evidence_id"))]
            lines.append(f"{replay.get('baseline_identity') or cell.get('matrix_baseline_identity')} "
                         f"{replay.get('baseline_status')} vs {cell.get('identity')} "
                         f"{replay.get('actor_status')} (denied)")
        evidence_ids = [e for e in dict.fromkeys(evidence_ids) if e]
        evidence = (f"Identity matrix replay on {denied[0].get('method')} {denied[0].get('path')}: "
                    + "; ".join(lines))[:2000]
        apply_executor_summary(graph, brain, ExecutorSummary(
            specialist=node.specialist, hypothesis_ids=[hypothesis_id], verdict="killed",
            evidence=evidence, tools_run=["compare_requests"],
            summary="identity matrix replay: every actor denied",
            hypothesis_results=[{"hypothesis_id": hypothesis_id, "verdict": "killed",
                                 "evidence_ids": evidence_ids, "evidence": evidence}],
            assigned_hypothesis_id=hypothesis_id, stop_reason="done"))
        # update_hypothesis may rebuild the cell ledger: mark by id.
        fed_ids = {cell.get("id") for cell in denied}
        for cell in brain.coverage_cells:
            if isinstance(cell, dict) and cell.get("id") in fed_ids:
                cell["matrix_verdict_fed"] = True
        fed.append(hypothesis_id)
    if fed:
        manager._engagement_brain = brain.to_dict()
    return fed


__all__ = ["deny_signature", "enabled", "feed_operation_verdicts", "find_baseline",
           "leaked_fields", "private_values", "replay_cell", "replay_open_cells",
           "write_refusal"]
