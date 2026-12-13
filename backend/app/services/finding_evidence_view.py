"""Analyst-facing views of a finding's bound evidence, and evidence bundles.

* ``evidence_view``: what the finding detail panel shows: each bound snapshot
  with its role, note, indicator check, per-snapshot hash status and the
  (already redacted) request and response, bodies capped for display; the
  proof-of-exploit level, retest history and the binding audit trail.
* ``finding_bundle``: the single-finding ZIP (``finding_evidence.build_bundle``)
  with the finding's proof fields in ``finding.json``.
* ``batch_bundle``: many findings in one ZIP: each finding's own bundle,
  unchanged, under ``findings/`` plus a top-level ``manifest.json`` with each
  bundle's SHA-256, so every inner bundle still verifies offline on its own.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from app.services.agent.finding_evidence import (
    _zip,
    build_bundle,
    decoded_response_body,
    evidence_state,
    indicator_found,
    is_http,
    references_to,
    snapshot_digest,
    verify_bindings,
)
from app.services.finding_proof import derive_poe, proof_fields

DISPLAY_BODY_CHARS = 32 * 1024
BATCH_FORMAT = "prowl-evidence-batch/1"


def _clip(text: Any) -> Tuple[str, bool]:
    value = "" if text is None else str(text)
    return (value[:DISPLAY_BODY_CHARS], True) if len(value) > DISPLAY_BODY_CHARS else (value, False)


def _binding_view(meta: Mapping[str, Any], binding: Mapping[str, Any], position: int) -> Dict[str, Any]:
    snapshot = binding.get("snapshot") or {}
    item: Dict[str, Any] = {
        "position": position,
        "snapshot_sha256": snapshot.get("sha256"),
        "evidence_id": snapshot.get("evidence_id"),
        "role": binding.get("role"),
        "note": binding.get("note") or "",
        "indicator": binding.get("indicator") or "",
        "indicator_found": indicator_found(binding),
        "indicator_reason": binding.get("indicator_reason"),
        "indicator_override": binding.get("indicator_override"),
        "bound_by": binding.get("bound_by"),
        "bound_at": binding.get("bound_at"),
        "kind": snapshot.get("kind"),
        "target": snapshot.get("target"),
        "identity": snapshot.get("identity"),
        "captured_at": snapshot.get("captured_at"),
        "truncated": bool(snapshot.get("truncated")),
        "hash_verified": snapshot_digest(snapshot) == snapshot.get("sha256"),
        "exact_replay_available": bool(binding.get("replay")),
        "referenced_by": references_to(meta, binding),
    }
    if is_http(snapshot):
        request = snapshot["content"].get("request") or {}
        response = snapshot["content"].get("response") or {}
        req_body, req_cut = _clip(request.get("body"))
        decoded, note = decoded_response_body(snapshot)
        resp_body, resp_cut = _clip(decoded if decoded is not None else response.get("body"))
        item["request"] = {"method": request.get("method"), "url": request.get("url"),
                           "headers": request.get("headers") or {}, "body": req_body,
                           "body_clipped": req_cut}
        item["response"] = {"status": response.get("status"), "url": response.get("url"),
                            "headers": response.get("headers") or {}, "body": resp_body,
                            "body_clipped": resp_cut, "length": response.get("length"),
                            "decoding": note}
    else:
        content, cut = _clip(json.dumps(snapshot.get("content"), default=str, indent=1))
        item["content"] = content
        item["content_clipped"] = cut
    return item


def evidence_view(vuln: Any) -> Dict[str, Any]:
    meta = vuln.metadata_ if isinstance(getattr(vuln, "metadata_", None), dict) else {}
    state = evidence_state(meta)
    problems = verify_bindings(meta)
    bindings = [_binding_view(meta, b, i) for i, b in enumerate(state["bindings"])]
    fields = proof_fields(vuln, meta)
    return {
        "finding_id": vuln.id,
        "version": state["version"],
        "count": len(bindings),
        "roles": sorted({b.get("role") or "" for b in state["bindings"]}),
        "intact": not problems,
        "problems": problems,
        "bindings": bindings,
        "poe": derive_poe(vuln, meta),
        **{k: fields[k] for k in ("verification_level", "last_replay_verdict", "last_replay_at",
                                  "evidence_digest", "evidence_stale", "report_state",
                                  "confidence_rationale", "counterevidence")},
        "retest_status": meta.get("retest_status"),
        "retests": [dict(r) for r in (meta.get("retests") or []) if isinstance(r, Mapping)][-20:],
        "history": list(reversed(state.get("history") or []))[:100],
        "removed": [{k: v for k, v in r.items() if k != "snapshot"} | {
            "snapshot_sha256": (r.get("snapshot") or {}).get("sha256"),
            "evidence_id": (r.get("snapshot") or {}).get("evidence_id")}
            for r in reversed(state.get("removed") or [])],
        "session_id": ((meta.get("agent_detection") or {}).get("session_id")
                       if isinstance(meta.get("agent_detection"), Mapping) else None),
        "report_state_history": list(reversed(meta.get("report_state_history") or []))[:20],
    }


def bundle_finding_dict(vuln: Any, asset_value: Optional[str]) -> Dict[str, Any]:
    meta = vuln.metadata_ if isinstance(getattr(vuln, "metadata_", None), dict) else {}
    fields = proof_fields(vuln, meta)
    return {
        "id": vuln.id,
        "title": vuln.title,
        "severity": str(getattr(vuln.severity, "value", vuln.severity)),
        "status": str(getattr(vuln.status, "value", vuln.status)),
        "asset": asset_value,
        "verification_level": getattr(vuln, "verification_level", None),
        "description": vuln.description,
        "impact": getattr(vuln, "impact", None),
        "retest_status": meta.get("retest_status"),
        "poe_level": fields["poe_level"],
        "poe_basis": fields["poe_basis"],
        "last_replay_verdict": fields["last_replay_verdict"],
        "report_state": fields["report_state"],
        "confidence_rationale": fields["confidence_rationale"],
        "counterevidence": fields["counterevidence"],
    }


def finding_bundle(vuln: Any, asset_value: Optional[str]) -> bytes:
    return build_bundle(bundle_finding_dict(vuln, asset_value), vuln.metadata_ or {})


def batch_bundle(items: Iterable[Tuple[Any, Optional[str]]], *, max_bytes: int) -> Tuple[bytes, Dict[str, Any]]:
    """ZIP of per-finding bundles plus a manifest. Findings whose evidence fails
    its hash check, or that would exceed ``max_bytes``, are listed as skipped."""
    files: Dict[str, bytes] = {}
    entries: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    total = 0
    for vuln, asset_value in items:
        meta = vuln.metadata_ or {}
        problems = verify_bindings(meta)
        if problems:
            skipped.append({"finding_id": vuln.id, "reason": "stored evidence failed its hash check",
                            "problems": problems[:5]})
            continue
        data = finding_bundle(vuln, asset_value)
        if total + len(data) > max_bytes:
            skipped.append({"finding_id": vuln.id, "reason": "batch size limit reached"})
            continue
        total += len(data)
        name = f"findings/finding-{vuln.id}-evidence.zip"
        files[name] = data
        fields = proof_fields(vuln, meta, verify_hashes=False)
        entries.append({"finding_id": vuln.id, "file": name, "sha256": hashlib.sha256(data).hexdigest(),
                        "bytes": len(data), "evidence_count": fields["evidence_count"],
                        "evidence_digest": fields["evidence_digest"], "poe_level": fields["poe_level"],
                        "last_replay_verdict": fields["last_replay_verdict"]})
    manifest = {"format": BATCH_FORMAT, "findings": entries, "skipped": skipped,
                "note": "Each findings/*.zip is a complete single-finding bundle; verify it with "
                        "backend/scripts/verify_evidence_bundle.py and compare its SHA-256 here."}
    return _zip({"manifest.json": json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"), **files}), manifest


__all__ = ["BATCH_FORMAT", "batch_bundle", "bundle_finding_dict", "evidence_view", "finding_bundle"]
