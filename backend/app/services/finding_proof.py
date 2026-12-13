"""Proof strength of a finding: proof-of-exploit level, staleness, export fields.

``derive_poe`` grades how strongly a finding is proven, from what is stored
on it, deterministically (the same finding always gets the same level):

* **0 none**: no claim material at all (no evidence text, PoC, steps,
  scanner/agent detection or bound evidence).
* **1 claim only**: the finding asserts the issue (text, scanner match,
  recorded chain) but no intact HTTP response is bound to it.
* **2 bound response**: an intact HTTP response is bound with role proof,
  verification, retest or supporting.
* **3 bound proof with indicator found**: a ``proof`` binding whose indicator
  text appears in its bound response body.
* **4 independently verified / replay reproduced**: a retest replayed the
  original proof and it reproduced, or the independent verifier confirmed
  it (``exploit_verified``) and its replay is bound as ``verification``.

Evidence that fails its hash check counts for nothing above level 1. The
level is computed on read and stored in ``metadata_["poe"]`` whenever the
evidence or retests change (``refresh_poe``).

``stale_reasons`` says why a report reader should not trust the evidence as
current: the finding's content was edited after its newest evidence, or its
latest retest says fixed or inconclusive.

Idea borrowed from ARTEX's finding verification and report quality notes
(github.com/BaaRai/ARTEX, server/finding_verification.go, report/quality.go);
independent implementation.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional

from app.services.agent.finding_evidence import (
    evidence_digest,
    evidence_state,
    indicator_found,
    is_http,
    verify_bindings,
)

POE_LABELS = {
    0: "none",
    1: "claim only",
    2: "bound response",
    3: "proof with indicator",
    4: "independently verified",
}
REPORT_STATES = ("none", "submitted", "accepted", "rejected", "duplicate", "paid")
# Content edits that make older evidence stale (status/assignment do not).
CONTENT_FIELDS = (
    "title", "description", "severity", "cvss_score", "cvss_vector", "cve_id", "cwe_id",
    "evidence", "proof_of_concept", "impact", "affected_component", "steps_to_reproduce",
)
_RESPONSE_ROLES = {"proof", "verification", "retest", "supporting"}
_REPLAY_BASES = {"replay", "original_request"}
_STALE_GRACE_SECONDS = 60
MAX_REASONING_CHARS = 4000


def _get(finding: Any, key: str) -> Any:
    if isinstance(finding, Mapping):
        return finding.get(key)
    return getattr(finding, key, None)


def _meta(finding: Any, metadata: Optional[Mapping[str, Any]]) -> Mapping[str, Any]:
    if metadata is not None:
        return metadata if isinstance(metadata, Mapping) else {}
    raw = _get(finding, "metadata_")
    if raw is None and isinstance(finding, Mapping):
        raw = finding.get("metadata")
    return raw if isinstance(raw, Mapping) else {}


def _has_claim(finding: Any, meta: Mapping[str, Any]) -> bool:
    for key in ("evidence", "proof_of_concept", "steps_to_reproduce", "template_id"):
        if str(_get(finding, key) or "").strip():
            return True
    detection = meta.get("agent_detection")
    if isinstance(detection, Mapping) and detection.get("chain"):
        return True
    if meta.get("nuclei_matched_at") or meta.get("verification"):
        return True
    if evidence_state(meta)["bindings"]:
        return True
    # Imported provider records; read only from prepared dicts (an ORM
    # relationship here would cost one query per row in list views).
    return isinstance(finding, Mapping) and bool(finding.get("source_evidence"))


def _reproduced_by_replay(meta: Mapping[str, Any]) -> Optional[Mapping[str, Any]]:
    for retest in reversed(list(meta.get("retests") or [])):
        if not isinstance(retest, Mapping) or retest.get("verdict") != "reproduced":
            continue
        if retest.get("basis") in _REPLAY_BASES or retest.get("by") == "validate_replay":
            return retest
    return None


def derive_poe(finding: Any, metadata: Optional[Mapping[str, Any]] = None, *,
               verify_hashes: bool = True) -> Dict[str, Any]:
    """``{"level": 0-4, "label": str, "basis": str}``."""
    meta = _meta(finding, metadata)
    bindings = evidence_state(meta)["bindings"]

    def result(level: int, basis: str) -> Dict[str, Any]:
        return {"level": level, "label": POE_LABELS[level], "basis": basis}

    if not _has_claim(finding, meta):
        return result(0, "no evidence, proof of concept or detection is recorded")
    if verify_hashes and bindings and verify_bindings(meta):
        return result(1, "bound evidence failed its hash check")
    http_bindings = [b for b in bindings if is_http(b.get("snapshot") or {})]
    retest = _reproduced_by_replay(meta)
    if retest and any(b.get("role") == "proof" for b in http_bindings):
        return result(4, f"a retest replayed the original proof and it reproduced ({retest.get('basis') or retest.get('by')})")
    verified = str(_get(finding, "verification_level") or meta.get("verification_level") or "") == "exploit_verified"
    if verified and any(b.get("role") == "verification" for b in http_bindings):
        return result(4, "the independent verifier reproduced it and its replay is bound")
    if any(b.get("role") == "proof" and indicator_found(b) for b in http_bindings):
        return result(3, "a bound proof response contains the stated indicator")
    if any(b.get("role") in _RESPONSE_ROLES for b in http_bindings):
        return result(2, "an HTTP response is bound, without a confirmed indicator")
    if verified:
        return result(1, "marked exploit_verified, but no verifier response is bound")
    return result(1, "claimed without a bound HTTP response")


def refresh_poe(metadata: Optional[Mapping[str, Any]], finding: Any) -> Dict[str, Any]:
    """Store the current level in ``metadata["poe"]``; unchanged levels keep their timestamp."""
    meta = dict(metadata or {})
    poe = derive_poe(finding, meta)
    stored = meta.get("poe") if isinstance(meta.get("poe"), Mapping) else {}
    if stored.get("level") != poe["level"] or stored.get("basis") != poe["basis"]:
        meta["poe"] = {"level": poe["level"], "basis": poe["basis"], "computed_at": time.time()}
    return meta


def last_retest(meta: Mapping[str, Any]) -> Optional[Mapping[str, Any]]:
    retests = [r for r in meta.get("retests") or [] if isinstance(r, Mapping)]
    return retests[-1] if retests else None


def _epoch(value: Any) -> Optional[float]:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    try:
        text = str(value).replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        return None


def _iso(epoch: Optional[float]) -> Optional[str]:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def newest_evidence_at(meta: Mapping[str, Any]) -> Optional[float]:
    times = []
    for binding in evidence_state(meta)["bindings"]:
        for value in (binding.get("bound_at"), (binding.get("snapshot") or {}).get("captured_at")):
            epoch = _epoch(value)
            if epoch:
                times.append(epoch)
    return max(times) if times else None


def stale_reasons(finding: Any, metadata: Optional[Mapping[str, Any]] = None) -> List[str]:
    meta = _meta(finding, metadata)
    reasons: List[str] = []
    edited = _epoch(meta.get("content_edited_at"))
    newest = newest_evidence_at(meta)
    if edited and newest and edited > newest + _STALE_GRACE_SECONDS:
        reasons.append(f"The finding was edited ({_iso(edited)}) after its newest evidence ({_iso(newest)}).")
    retest = last_retest(meta)
    if retest and retest.get("verdict") in ("fixed", "inconclusive"):
        when = _iso(_epoch(retest.get("at")))
        reasons.append(f"The latest retest{f' ({when})' if when else ''} says {retest.get('verdict')}.")
    return reasons


def mark_content_edited(metadata: Optional[Mapping[str, Any]], changed: List[str]) -> Dict[str, Any]:
    meta = dict(metadata or {})
    if changed:
        meta["content_edited_at"] = datetime.now(timezone.utc).isoformat()
        meta["content_edited_fields"] = sorted(set(changed))[:20]
    return meta


def report_state(finding: Any) -> str:
    value = str(_get(finding, "report_state") or "").strip().lower()
    return value if value in REPORT_STATES else "none"


def _text(value: Any) -> Optional[str]:
    if value in (None, "", [], {}):
        return None
    if isinstance(value, (list, tuple)):
        value = "\n".join(f"- {item}" for item in value if str(item).strip())
    elif isinstance(value, Mapping):
        value = "\n".join(f"{k}: {v}" for k, v in value.items())
    return str(value)[:MAX_REASONING_CHARS] or None


def proof_fields(finding: Any, metadata: Optional[Mapping[str, Any]] = None, *,
                 verify_hashes: bool = True) -> Dict[str, Any]:
    """Fields for API responses, CSV/PDF/DOCX exports."""
    meta = _meta(finding, metadata)
    poe = derive_poe(finding, meta, verify_hashes=verify_hashes)
    retest = last_retest(meta)
    return {
        "verification_level": _get(finding, "verification_level") or meta.get("verification_level"),
        "poe_level": poe["level"],
        "poe_label": poe["label"],
        "poe_basis": poe["basis"],
        "last_replay_verdict": retest.get("verdict") if retest else None,
        "last_replay_at": _iso(_epoch(retest.get("at"))) if retest else None,
        "evidence_count": len(evidence_state(meta)["bindings"]),
        "evidence_digest": evidence_digest(meta),
        "evidence_stale": stale_reasons(finding, meta),
        "report_state": report_state(finding),
        "confidence_rationale": _text(meta.get("confidence_rationale")),
        "counterevidence": _text(meta.get("counterevidence")),
    }


def coverage_summary(findings: List[Mapping[str, Any]]) -> Dict[str, Any]:
    """Report-level proof coverage from prepared finding dicts (``proof_fields`` merged)."""
    levels = {level: 0 for level in POE_LABELS}
    gaps, stale = [], []
    for item in findings:
        level = int(item.get("poe_level") or 0)
        levels[level] = levels.get(level, 0) + 1
        severity = str(item.get("severity") or "").lower()
        if severity in ("critical", "high", "medium") and level < 2:
            gaps.append({"id": item.get("id"), "title": item.get("title"), "severity": severity,
                         "poe_level": level})
        if item.get("evidence_stale"):
            stale.append({"id": item.get("id"), "title": item.get("title"),
                          "reasons": item.get("evidence_stale")})
    return {
        "levels": [{"level": k, "label": POE_LABELS[k], "count": levels[k]} for k in sorted(levels)],
        "gaps": gaps,
        "stale": stale,
    }


__all__ = [
    "CONTENT_FIELDS",
    "POE_LABELS",
    "REPORT_STATES",
    "coverage_summary",
    "derive_poe",
    "mark_content_edited",
    "proof_fields",
    "refresh_poe",
    "report_state",
    "stale_reasons",
]
