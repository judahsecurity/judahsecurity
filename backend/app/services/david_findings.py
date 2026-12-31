"""What Judah keeps of a finding reported by David, the Rust agent.

David confirms a finding only after its own code sent the proof again and a
harmless control request behaved differently. With the finding it sends both
requests and responses. They are bound to the finding the way the platform
agent's evidence is (``finding_evidence``), so the Validate button can replay
them, and a ``david retest`` lands in the same retest history.

Any holder of an ingestion key can send these fields. They are therefore only
data: a replay goes no further than the finding's own asset, and only with
methods that change nothing (``finding_revalidation_service``).
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional

from app.models.vulnerability import Vulnerability, VulnerabilityStatus

logger = logging.getLogger(__name__)

SOURCE = "david"
CONFIRMED_PREFIX = "[CONFIRMED] "
MAX_EVIDENCE = 8
DECOY_TAG = "suspected-decoy"
DOUBT = "This may be a decoy and not a weakness of the application: "
_VERDICTS = {"reproduced", "fixed", "inconclusive"}


def is_david(finding: Any) -> bool:
    return (finding.source or "").strip().lower() == SOURCE


def _raw(finding: Any) -> Mapping[str, Any]:
    return finding.raw_data if isinstance(finding.raw_data, Mapping) else {}


def _confirmed(finding: Any) -> bool:
    verification = _raw(finding).get("verification")
    return isinstance(verification, Mapping) and verification.get("status") == "verified"


def titles(title: Optional[str]) -> List[str]:
    """The titles one finding can have: David marks it once it is confirmed."""
    bare = (title or "Unknown").removeprefix(CONFIRMED_PREFIX)
    return [bare, CONFIRMED_PREFIX + bare]


def retest_of(finding: Any) -> Optional[Mapping[str, Any]]:
    """The retest this report is about, or None for a finding from a run."""
    retest = _raw(finding).get("retest")
    if isinstance(retest, Mapping) and retest.get("verdict") in _VERDICTS:
        return retest
    return None


def _bind(meta: Dict[str, Any], items: List[Mapping[str, Any]]) -> Dict[str, Any]:
    from app.services.agent.content_shield import redact_sensitive
    from app.services.agent.evidence_store import redact_artifact
    from app.services.agent.finding_evidence import bind_evidence
    from app.services.agent.replay_vault import raw_request, seal

    records: Dict[str, Any] = {}
    originals: Dict[str, Any] = {}
    refs: List[Dict[str, str]] = []
    for item in items[:MAX_EVIDENCE]:
        request, response = item.get("request"), item.get("response")
        role = item.get("role")
        if not (isinstance(request, Mapping) and isinstance(response, Mapping)
                and role in ("proof", "baseline") and item.get("id")):
            continue
        key = str(item["id"])
        payload = redact_artifact({"request": dict(request), "response": dict(response)})
        for part in ("request", "response"):
            payload[part]["body"] = redact_sensitive(str(payload[part].get("body") or ""))[0]
        indicator = str(item.get("indicator") or "")[:300].strip()
        if indicator not in payload["response"]["body"]:
            indicator = ""  # redacted; the replay compares whole responses instead
        records[key] = {
            "id": key,
            "kind": "http",
            "target": str(request.get("url") or ""),
            "identity": str(item.get("identity") or "anonymous"),
            "created_at": item.get("captured_at") or 0,
            "payload": payload,
            "truncated": bool(item.get("truncated")),
        }
        originals[key] = raw_request(request.get("method"), request.get("url"),
                                     request.get("headers"), request.get("body"))
        refs.append({"evidence_id": key, "role": role, "note": "", "indicator": indicator})
    if not any(r["role"] == "proof" for r in refs):
        return meta
    # The newest proof replaces David's earlier one: two would be replayed as one.
    state = dict(meta.get("evidence") or {})
    state["bindings"] = [b for b in state.get("bindings") or [] if b.get("bound_by") != SOURCE]
    bound, _added, errors = bind_evidence({**meta, "evidence": state}, records, refs,
                                          bound_by=SOURCE, raw_requests=originals, sealer=seal)
    if errors:
        logger.warning("David evidence was not bound: %s", "; ".join(errors[:3]))
        return meta
    return bound


def apply_details(vuln: Vulnerability, finding: Any) -> None:
    """Stores what David reported beyond the common fields. A finding that was
    confirmed once stays confirmed, with the evidence that confirmed it."""
    raw = _raw(finding)
    confirmed = _confirmed(finding)
    known = (vuln.metadata_ or {}).get("david") or {}
    if known.get("confirmed") and not confirmed:
        return
    text = lambda key: str(raw.get(key) or "").strip() or None  # noqa: E731
    # The proof repeated, but everything it rests on may come from a decoy.
    doubt = text("doubt")
    vuln.description = text("summary") or vuln.description
    if doubt and not (vuln.description or "").startswith(DOUBT):
        vuln.description = f"{DOUBT}{doubt}\n\n{vuln.description or ''}".strip()
    vuln.steps_to_reproduce = text("reproduction") or vuln.steps_to_reproduce
    vuln.remediation = text("remediation") or vuln.remediation
    poc = raw.get("poc") if isinstance(raw.get("poc"), Mapping) else {}
    if poc.get("request_raw"):
        from app.services.agent.content_shield import redact_sensitive

        vuln.proof_of_concept = redact_sensitive(
            f"{poc['request_raw']}\n\n{poc.get('response_snippet') or ''}")[0]
    meta = dict(vuln.metadata_ or {})
    if confirmed:
        vuln.title = titles(vuln.title)[0 if doubt else 1][:500]
        vuln.tags = [t for t in vuln.tags or [] if t not in ("unverified", DECOY_TAG)]
        vuln.tags += [t for t in finding.tags or [] if t not in vuln.tags]
        if not doubt:
            vuln.detection_confidence = "exploit_confirmed"
            vuln.verification_level = "exploit_verified"
        elif known.get("confirmed") and not known.get("doubt"):
            # Only what David's own earlier report had set.
            vuln.detection_confidence = "unknown"
            vuln.verification_level = None
        evidence = raw.get("evidence")
        meta = _bind(meta, [e for e in evidence or [] if isinstance(e, Mapping)]
                     if isinstance(evidence, list) else [])
    meta["david"] = {
        "run_id": raw.get("run_id"),
        "finding": finding.id,
        "confirmed": confirmed,
        "doubt": doubt,
        "verification": raw.get("verification"),
        "proof": raw.get("proof"),
    }
    vuln.metadata_ = meta


def record_retest(vuln: Vulnerability, retest: Mapping[str, Any]) -> bool:
    """Adds a retest to the finding's history. False if it is there already.
    The status changes only where AGENT_RETEST_UPDATES_STATUS allows it, and
    never away from a decision a person made (accepted, false positive)."""
    from app.services.agent.finding_retest import (
        RetestOutcome, record_outcome, retest_updates_status, status_change,
    )

    at = str(retest.get("at") or "")
    meta = vuln.metadata_ or {}
    if any(isinstance(r, Mapping) and r.get("david_at") == at for r in meta.get("retests") or []):
        return False
    verdict = str(retest["verdict"])
    meta = record_outcome(meta, RetestOutcome(verdict=verdict, by="david_retest"))
    checks = [c for c in retest.get("checks") or [] if isinstance(c, Mapping)]
    meta["retests"][-1].update({
        "summary": str(retest.get("reason") or "")[:4000],
        "basis": "replay",
        "david_at": at,
        "requested_by": str(retest.get("by") or "")[:200],
        "replays": [{k: c.get(k) for k in ("role", "request", "repeat", "status", "outcome", "note")}
                    for c in checks][:10],
    })
    vuln.metadata_ = meta
    current = str(getattr(vuln.status, "value", vuln.status) or "")
    new_status = status_change(current, verdict) if retest_updates_status() else None
    if new_status:
        vuln.status = VulnerabilityStatus(new_status)
        vuln.resolved_at = datetime.utcnow() if new_status == "resolved" else None
    return True
