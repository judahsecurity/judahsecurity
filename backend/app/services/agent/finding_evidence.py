"""Tamper-evident evidence snapshots bound to filed findings.

The run's evidence store is short-lived: artifacts are evicted after 512
records and pruned from disk after a day, so a finding that only cites evidence
ids loses its proof. When a finding is filed, the cited execution records are
copied into the finding itself as immutable snapshots:

* the **snapshot** (kind, target, identity, capture time, the redacted request
  and response, the source record's hash) is hashed with SHA-256 over its
  canonical JSON. The hash is its identity: any edit is detectable;
* the **binding** (role and note) says what the snapshot proves and may be
  changed without touching the snapshot. Roles: ``baseline`` (normal control),
  ``proof`` (the vulnerability), ``verification`` (independent replay),
  ``retest`` (a later recheck) and ``supporting``.

``metadata_["evidence"]`` holds ``{"version": n, "bindings": [...]}``. Binding
is all-or-nothing: one unknown id rejects the whole request. Re-binding a
snapshot already present changes nothing.

``build_bundle`` exports a finding and its snapshots as a ZIP with
``request.http`` / ``response.http`` renderings and a manifest of SHA-256
digests. ``verify_bundle`` checks such a ZIP offline, with nothing but the
file; ``backend/scripts/verify_evidence_bundle.py`` wraps it as a CLI. A pass
means the bundled files agree with their recorded hashes. It does not judge the
finding, and without a digest received through a separate trusted channel it
cannot show that nothing was left out.

Idea borrowed from ARTEX's finding traffic evidence and offline verifier
(github.com/BaaRai/ARTEX, docs/vulnerability-traffic-evidence.md);
independent implementation.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import time
import zipfile
import zlib
from copy import deepcopy
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

ROLES = ("baseline", "proof", "verification", "retest", "supporting")
MAX_BINDINGS = 24
MAX_BODY_CHARS = 256 * 1024
MAX_NOTE_CHARS = 500
MAX_INDICATOR_CHARS = 300
BUNDLE_FORMAT = "prowl-evidence-bundle/1"

# Fields that make up a snapshot's identity. Role, note and indicator are
# binding metadata and stay outside the hash.
_SNAPSHOT_FIELDS = (
    "evidence_id", "kind", "target", "identity", "captured_at",
    "source_sha256", "content", "truncated",
)


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str,
                      ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def snapshot_digest(snapshot: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_json({k: snapshot.get(k) for k in _SNAPSHOT_FIELDS}))


def _cap(text: Any) -> Tuple[str, bool]:
    value = text if isinstance(text, str) else ("" if text is None else str(text))
    if len(value) > MAX_BODY_CHARS:
        return value[:MAX_BODY_CHARS], True
    return value, False


def _bounded_content(payload: Any) -> Tuple[Any, bool]:
    """Keep request/response shape; cap bodies. Other payloads are capped JSON."""
    if isinstance(payload, Mapping) and isinstance(payload.get("response"), Mapping):
        request = payload.get("request") if isinstance(payload.get("request"), Mapping) else {}
        response = payload["response"]
        req_body, t1 = _cap(request.get("body"))
        resp_body, t2 = _cap(response.get("body") if response.get("body") is not None
                             else response.get("body_preview"))
        content = {
            "request": {
                "method": str(request.get("method") or "GET").upper(),
                "url": str(request.get("url") or ""),
                "headers": dict(request.get("headers") or {}),
                "body": req_body,
            },
            "response": {
                "status": response.get("status"),
                "url": str(response.get("url") or ""),
                "headers": dict(response.get("headers") or {}),
                "body": resp_body,
                "length": response.get("length"),
            },
        }
        return content, (t1 or t2)
    encoded = json.dumps(payload, default=str, sort_keys=True)
    if len(encoded) > MAX_BODY_CHARS:
        return {"json_preview": encoded[:MAX_BODY_CHARS]}, True
    return deepcopy(payload), False


def snapshot_from_record(record: Mapping[str, Any]) -> Dict[str, Any]:
    """Immutable copy of one evidence-store record."""
    content, truncated = _bounded_content(record.get("payload"))
    snapshot = {
        "evidence_id": str(record.get("id") or ""),
        "kind": str(record.get("kind") or ""),
        "target": str(record.get("target") or ""),
        "identity": str(record.get("identity") or "anonymous"),
        "captured_at": float(record.get("created_at") or 0.0),
        "source_sha256": str(record.get("sha256") or ""),
        "content": content,
        "truncated": bool(truncated or record.get("truncated")),
    }
    snapshot["sha256"] = snapshot_digest(snapshot)
    return snapshot


def is_http(snapshot: Mapping[str, Any]) -> bool:
    content = snapshot.get("content")
    return isinstance(content, Mapping) and isinstance(content.get("response"), Mapping)


def evidence_state(metadata: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """Bindings plus the audit trail (``history``) and unbound copies (``removed``)."""
    raw = (metadata or {}).get("evidence") if isinstance(metadata, Mapping) else None
    if not isinstance(raw, Mapping):
        return {"version": 0, "bindings": []}
    state: Dict[str, Any] = {
        "version": int(raw.get("version") or 0),
        "bindings": [dict(b) for b in raw.get("bindings") or [] if isinstance(b, Mapping)],
    }
    for key in ("history", "removed"):
        if raw.get(key):
            state[key] = [dict(item) for item in raw.get(key) or [] if isinstance(item, Mapping)]
    return state


# ---------------------------------------------------------------------------
# Indicator check: does the claimed text appear in the bound response body?
# ---------------------------------------------------------------------------

MIN_INDICATOR_CHARS = 4
MAX_DECODED_BYTES = 4 * 1024 * 1024
_B64 = re.compile(r"^[A-Za-z0-9+/=\s]+$")


def _content_encoding(headers: Any) -> str:
    for key, value in (headers or {}).items() if isinstance(headers, Mapping) else []:
        if str(key).strip().lower() == "content-encoding":
            codings = [c.strip().lower() for c in str(value).split(",") if c.strip()]
            codings = [c for c in codings if c != "identity"]
            return codings[-1] if len(codings) == 1 else ("stacked" if codings else "")
    return ""


def _inflate_bounded(raw: bytes, coding: str,
                     max_bytes: int = MAX_DECODED_BYTES) -> Tuple[Optional[bytes], bool]:
    """One layer of gzip or deflate (zlib-wrapped or raw), capped at ``max_bytes``.

    Returns ``(bytes, complete)``; ``(None, False)`` when it does not decode.
    ``complete`` is False when the output was cut at the cap.
    """
    attempts = (16 + zlib.MAX_WBITS,) if coding == "gzip" else (zlib.MAX_WBITS, -zlib.MAX_WBITS)
    for wbits in attempts:
        try:
            decoder = zlib.decompressobj(wbits)
            out = decoder.decompress(raw, max_bytes)
            if out or decoder.eof:
                return out, bool(decoder.eof) and not decoder.unconsumed_tail
        except zlib.error:
            continue
    return None, False


def _unbrotli_bounded(raw: bytes, max_bytes: int = MAX_DECODED_BYTES
                      ) -> Tuple[Optional[bytes], bool]:
    """One layer of Brotli, capped at ``max_bytes`` (q1). ``(None, False)``
    when it does not decode or the ``brotli`` module is missing."""
    try:
        import brotli
    except ImportError:
        return None, False
    try:
        decoder = brotli.Decompressor()
        out = decoder.process(raw, output_buffer_limit=max_bytes)
        if len(out) >= max_bytes:
            return out[:max_bytes], False
        if not decoder.is_finished():
            # Stored text that merely carries a "br" header, or a cut stream:
            # partial output from it is not the body.
            return None, False
        return out, True
    except Exception:  # brotli.error, or a body that is not Brotli at all
        return None, False


def _inflate(raw: bytes, coding: str) -> Optional[bytes]:
    """One layer of gzip or deflate (zlib or bare), capped; None when it does not decode."""
    return _inflate_bounded(raw, coding)[0]


def _raw_candidates(text: str) -> List[bytes]:
    """The bytes a stored compressed body may be: base64, or latin-1 text."""
    candidates: List[bytes] = []
    compact = re.sub(r"\s+", "", text)
    if compact and _B64.match(text) and len(compact) % 4 == 0:
        try:
            candidates.append(base64.b64decode(compact, validate=True))
        except ValueError:
            pass
    try:
        candidates.append(text.encode("latin-1"))
    except UnicodeEncodeError:
        pass
    return candidates


def decode_stored_body(body: Any, headers: Any,
                       max_bytes: int = MAX_DECODED_BYTES) -> Tuple[Optional[str], str, bool]:
    """``(text, note, complete)`` of a stored HTTP body with gzip/deflate/br undone.

    Capture pipelines usually store the already-decoded text but keep the
    ``Content-Encoding`` header, so a body that does not decompress is used as
    stored. A compressed body may be stored base64 or as latin-1 text; deflate
    is tried zlib-wrapped and raw. The output is capped at ``max_bytes``
    (``complete`` is then False). Binary content (NUL bytes) yields ``None``.
    """
    text = body if isinstance(body, str) else ("" if body is None else str(body))
    coding = _content_encoding(headers)
    looks_gzip = text[:2] == "\x1f\x8b"
    if coding == "br":
        for raw in _raw_candidates(text):
            out, complete = _unbrotli_bounded(raw, max_bytes)
            if out is not None:
                decoded = out.decode("utf-8", "replace")
                if "\x00" in decoded:
                    return None, "br body is binary", complete
                return decoded, "br decoded" + ("" if complete else " (cut at the size cap)"), complete
        note = "stored decoded"
    elif coding in ("gzip", "deflate", "x-gzip") or looks_gzip:
        coding = "gzip" if coding in ("x-gzip", "") else coding
        candidates: List[bytes] = []
        compact = re.sub(r"\s+", "", text)
        if compact and _B64.match(text) and len(compact) % 4 == 0:
            try:
                candidates.append(base64.b64decode(compact, validate=True))
            except ValueError:
                pass
        try:
            candidates.append(text.encode("latin-1"))
        except UnicodeEncodeError:
            pass
        for raw in candidates:
            out, complete = _inflate_bounded(raw, coding, max_bytes)
            if out is not None:
                decoded = out.decode("utf-8", "replace")
                if "\x00" in decoded:
                    return None, f"{coding} body is binary", complete
                return decoded, f"{coding} decoded" + ("" if complete else " (cut at the size cap)"), complete
        note = "stored decoded"
    elif coding and coding not in ("gzip", "deflate", "br"):
        note = f"content-encoding {coding} not decoded; checked as stored"
    else:
        note = ""
    if "\x00" in text:
        return None, "binary body", True
    return text, note, True


def decoded_response_body(snapshot: Mapping[str, Any]) -> Tuple[Optional[str], str]:
    """(text, note) of the bound response body with gzip/deflate undone
    (see ``decode_stored_body``)."""
    if not is_http(snapshot):
        return None, "not an HTTP exchange"
    response = snapshot["content"]["response"]
    text, note, _complete = decode_stored_body(response.get("body"), response.get("headers"))
    return text, note


def _normalize(text: str) -> str:
    return " ".join(str(text or "").split())


def check_indicator(snapshot: Mapping[str, Any], indicator: str) -> Dict[str, Any]:
    """``{"found": True|False|None, "reason": str}``; None when there is nothing to check."""
    needle = _normalize(indicator)
    if not needle:
        return {"found": None, "reason": "no indicator"}
    if not is_http(snapshot):
        return {"found": False, "reason": "the bound snapshot has no HTTP response"}
    if len(needle) < MIN_INDICATOR_CHARS:
        return {"found": False, "reason": f"indicator shorter than {MIN_INDICATOR_CHARS} characters proves nothing"}
    text, note = decoded_response_body(snapshot)
    if text is None:
        return {"found": False, "reason": note or "response body is not text"}
    if needle in _normalize(text):
        return {"found": True, "reason": "found in the response body" + (f" ({note})" if note else "")}
    reason = "not in the response body" + (f" ({note})" if note else "")
    if snapshot.get("truncated"):
        reason += "; the stored body was truncated, so it may lie beyond the cap"
    return {"found": False, "reason": reason}


def indicator_found(binding: Mapping[str, Any]) -> Optional[bool]:
    """Stored result, or computed for bindings made before the check existed."""
    if not str(binding.get("indicator") or "").strip():
        return None
    if isinstance(binding.get("indicator_found"), bool):
        return binding["indicator_found"]
    return check_indicator(binding.get("snapshot") or {}, binding.get("indicator") or "")["found"]


def normalize_refs(refs: Any, *, default_role: str = "proof") -> Tuple[List[Dict[str, str]], List[str]]:
    """Accept ids, {"evidence_id", "role", "note", "indicator"} objects or JSON."""
    if isinstance(refs, str):
        text = refs.strip()
        if not text:
            return [], []
        try:
            refs = json.loads(text)
        except ValueError:
            refs = [part.strip() for part in text.split(",") if part.strip()]
    if isinstance(refs, Mapping):
        refs = [refs]
    out: List[Dict[str, str]] = []
    errors: List[str] = []
    for item in refs or []:
        if isinstance(item, str):
            item = {"evidence_id": item}
        if not isinstance(item, Mapping):
            errors.append(f"unreadable evidence ref: {str(item)[:80]}")
            continue
        evidence_id = str(item.get("evidence_id") or item.get("id") or "").strip()
        role = str(item.get("role") or default_role).strip().lower()
        if not evidence_id:
            errors.append("evidence ref without evidence_id")
            continue
        if role not in ROLES:
            errors.append(f"{evidence_id}: role must be one of {', '.join(ROLES)}")
            continue
        out.append({
            "evidence_id": evidence_id,
            "role": role,
            "note": str(item.get("note") or "")[:MAX_NOTE_CHARS],
            "indicator": str(item.get("indicator") or "")[:MAX_INDICATOR_CHARS],
        })
    return out, errors


def bind_evidence(
    metadata: Optional[Mapping[str, Any]],
    records: Mapping[str, Any],
    refs: Iterable[Mapping[str, str]],
    *,
    bound_by: str = "agent",
    raw_requests: Optional[Mapping[str, Any]] = None,
    sealer: Any = None,
    strict_indicator: bool = False,
    force_reason: str = "",
    audit: bool = False,
) -> Tuple[Dict[str, Any], int, List[str]]:
    """Return (new metadata, number added, errors). Errors mean nothing changed.

    With ``raw_requests`` and ``sealer`` (replay_vault), a proof or baseline
    binding also keeps a sealed copy of the exact request for replay. It is
    outside the snapshot hash and never exported.

    A binding with an ``indicator`` records ``indicator_found`` (the text is
    in the bound response body, gzip/deflate undone). With
    ``strict_indicator`` a ``proof`` whose indicator is absent is refused
    unless ``force_reason`` explains why; the override is recorded. With
    ``audit`` each added binding is written to the evidence history.
    """
    meta = dict(metadata or {})
    state = evidence_state(meta)
    existing = {b.get("snapshot", {}).get("sha256") for b in state["bindings"]}
    staged: List[Dict[str, Any]] = []
    errors: List[str] = []
    for ref in refs:
        record = records.get(ref["evidence_id"]) if hasattr(records, "get") else None
        if not record:
            errors.append(f"{ref['evidence_id']}: not an execution record in this run")
            continue
        snapshot = snapshot_from_record(record)
        if snapshot["sha256"] in existing:
            continue
        existing.add(snapshot["sha256"])
        binding = {
            "role": ref["role"],
            "note": ref.get("note", ""),
            "indicator": ref.get("indicator", ""),
            "bound_by": bound_by,
            "bound_at": time.time(),
            "snapshot": snapshot,
        }
        if binding["indicator"]:
            check = check_indicator(snapshot, binding["indicator"])
            binding["indicator_found"] = bool(check["found"])
            binding["indicator_reason"] = check["reason"]
            if strict_indicator and ref["role"] == "proof" and not check["found"]:
                if not str(force_reason or "").strip():
                    errors.append(f"{ref['evidence_id']}: proof indicator {check['reason']}; "
                                  "fix the indicator or force with a reason")
                    continue
                binding["indicator_override"] = {"reason": str(force_reason)[:MAX_NOTE_CHARS],
                                                 "by": bound_by, "at": binding["bound_at"]}
        raw = (raw_requests or {}).get(ref["evidence_id"]) if raw_requests is not None else None
        if raw and sealer and ref["role"] in ("proof", "baseline"):
            try:
                binding["replay"] = sealer(raw, snapshot["sha256"])
            except Exception:
                pass  # replay falls back to the redacted snapshot
        staged.append(binding)
    if errors:
        return dict(metadata or {}), 0, errors
    if len(state["bindings"]) + len(staged) > MAX_BINDINGS:
        return dict(metadata or {}), 0, [f"a finding holds at most {MAX_BINDINGS} evidence snapshots"]
    if not staged:
        return meta, 0, []
    state["bindings"].extend(staged)
    state["version"] += 1
    if audit:
        for binding in staged:
            _log(state, "bind", bound_by, binding,
                 forced=bool(binding.get("indicator_override")))
    meta["evidence"] = state
    return meta, len(staged), []


# ---------------------------------------------------------------------------
# Analyst edits: unbind, edit binding metadata, reorder. Snapshots never change.
# ---------------------------------------------------------------------------

MAX_HISTORY = 200
MAX_REMOVED = 24


def _log(state: Dict[str, Any], action: str, by: str, binding: Mapping[str, Any], **extra: Any) -> None:
    snapshot = binding.get("snapshot") or {}
    entry = {"action": action, "by": by, "at": time.time(),
             "snapshot_sha256": snapshot.get("sha256"), "evidence_id": snapshot.get("evidence_id"),
             "role": binding.get("role")}
    entry.update({k: v for k, v in extra.items() if v not in (None, "", [], {})})
    state["history"] = (list(state.get("history") or []) + [entry])[-MAX_HISTORY:]


def _find(state: Mapping[str, Any], snapshot_sha256: str) -> int:
    for index, binding in enumerate(state["bindings"]):
        if (binding.get("snapshot") or {}).get("sha256") == snapshot_sha256:
            return index
    return -1


def references_to(metadata: Optional[Mapping[str, Any]], binding: Mapping[str, Any]) -> List[str]:
    """Retests and verification receipts that cite this snapshot."""
    meta = metadata if isinstance(metadata, Mapping) else {}
    snapshot = binding.get("snapshot") or {}
    eid, sha = snapshot.get("evidence_id"), snapshot.get("sha256")
    refs: List[str] = []
    for retest in meta.get("retests") or []:
        if not isinstance(retest, Mapping):
            continue
        cited = eid and eid in (retest.get("evidence_ids") or [])
        cited = cited or any(isinstance(r, Mapping) and r.get("snapshot_sha256") == sha
                             for r in retest.get("results") or [])
        if cited:
            refs.append(f"retest {retest.get('verdict')} at {retest.get('at')}")
    verification = meta.get("verification")
    if isinstance(verification, Mapping) and eid and eid in (verification.get("evidence_ids") or []):
        refs.append("independent verification receipt")
    if binding.get("role") == "verification" and "independent verification receipt" not in refs:
        refs.append("verification binding")
    return refs


def unbind_evidence(metadata: Optional[Mapping[str, Any]], snapshot_sha256: str, *, by: str,
                    reason: str) -> Tuple[Dict[str, Any], List[str]]:
    """Remove one binding. The removed binding is kept under ``removed`` and the
    history records who, why, and which retests or verifications cited it."""
    reason = str(reason or "").strip()
    if len(reason) < 5:
        return dict(metadata or {}), ["a reason (at least 5 characters) is required to unbind evidence"]
    meta = dict(metadata or {})
    state = evidence_state(meta)
    index = _find(state, snapshot_sha256)
    if index < 0:
        return dict(metadata or {}), [f"{snapshot_sha256}: not bound to this finding"]
    binding = state["bindings"].pop(index)
    referenced = references_to(meta, binding)
    kept = {k: v for k, v in binding.items() if k != "replay"}
    kept.update({"unbound_by": by, "unbound_at": time.time(), "unbind_reason": reason[:MAX_NOTE_CHARS]})
    state["removed"] = (list(state.get("removed") or []) + [kept])[-MAX_REMOVED:]
    _log(state, "unbind", by, binding, reason=reason[:MAX_NOTE_CHARS], referenced_by=referenced)
    state["version"] += 1
    meta["evidence"] = state
    return meta, []


def edit_binding(metadata: Optional[Mapping[str, Any]], snapshot_sha256: str, *, by: str,
                 role: Optional[str] = None, note: Optional[str] = None,
                 indicator: Optional[str] = None, force_reason: str = "") -> Tuple[Dict[str, Any], List[str]]:
    """Change role, note or indicator (outside the snapshot hash).

    A proof whose indicator is not in the bound response is refused unless
    ``force_reason`` says why."""
    meta = dict(metadata or {})
    state = evidence_state(meta)
    index = _find(state, snapshot_sha256)
    if index < 0:
        return dict(metadata or {}), [f"{snapshot_sha256}: not bound to this finding"]
    binding = dict(state["bindings"][index])
    before = {k: binding.get(k) for k in ("role", "note", "indicator")}
    if role is not None:
        role = str(role).strip().lower()
        if role not in ROLES:
            return dict(metadata or {}), [f"role must be one of {', '.join(ROLES)}"]
        binding["role"] = role
    if note is not None:
        binding["note"] = str(note)[:MAX_NOTE_CHARS]
    if indicator is not None:
        binding["indicator"] = str(indicator)[:MAX_INDICATOR_CHARS]
    after = {k: binding.get(k) for k in ("role", "note", "indicator")}
    if after == before:
        return meta, []
    for key in ("indicator_found", "indicator_reason"):
        binding.pop(key, None)
    if binding.get("indicator"):
        check = check_indicator(binding.get("snapshot") or {}, binding["indicator"])
        binding["indicator_found"] = bool(check["found"])
        binding["indicator_reason"] = check["reason"]
    proof_unbacked = binding["role"] == "proof" and binding.get("indicator") and not binding.get("indicator_found")
    indicator_touched = before["indicator"] != after["indicator"] or before["role"] != after["role"]
    if proof_unbacked and indicator_touched:
        if not str(force_reason or "").strip():
            return dict(metadata or {}), [f"proof indicator {binding.get('indicator_reason')}; "
                                          "fix the indicator or force with a reason"]
        binding["indicator_override"] = {"reason": str(force_reason)[:MAX_NOTE_CHARS], "by": by, "at": time.time()}
    elif not proof_unbacked:
        binding.pop("indicator_override", None)
    state["bindings"][index] = binding
    changed = {k: {"from": before[k], "to": after[k]} for k in before if before[k] != after[k]}
    _log(state, "edit", by, binding, changes=changed, forced=bool(binding.get("indicator_override")))
    state["version"] += 1
    meta["evidence"] = state
    return meta, []


def reorder_bindings(metadata: Optional[Mapping[str, Any]], order: List[str], *,
                     by: str) -> Tuple[Dict[str, Any], List[str]]:
    """Put bindings in ``order`` (snapshot hashes); it must name every binding once."""
    meta = dict(metadata or {})
    state = evidence_state(meta)
    current = [(b.get("snapshot") or {}).get("sha256") for b in state["bindings"]]
    order = [str(x) for x in order or []]
    if sorted(order) != sorted(current) or len(set(order)) != len(order):
        return dict(metadata or {}), ["order must list every bound snapshot hash exactly once"]
    if order == current:
        return meta, []
    by_sha = {(b.get("snapshot") or {}).get("sha256"): b for b in state["bindings"]}
    state["bindings"] = [by_sha[sha] for sha in order]
    state["history"] = (list(state.get("history") or []) + [
        {"action": "reorder", "by": by, "at": time.time(), "order": order}])[-MAX_HISTORY:]
    state["version"] += 1
    meta["evidence"] = state
    return meta, []


def evidence_digest(metadata: Optional[Mapping[str, Any]]) -> Optional[str]:
    """SHA-256 over the ordered snapshot hashes: names exactly which evidence is bound.

    Recorded in the bundle manifest and in exports, so a report row can be tied
    to the bundle that carries the same evidence."""
    hashes = [(b.get("snapshot") or {}).get("sha256") for b in evidence_state(metadata)["bindings"]]
    if not hashes:
        return None
    return sha256_hex(canonical_json({"format": BUNDLE_FORMAT, "snapshots": hashes}))


_PROOF_SEVERITIES = {"medium", "high", "critical"}


def proof_required() -> bool:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return True
    return bool(getattr(settings, "AGENT_REQUIRE_FINDING_PROOF", True))


def missing_required_proof(metadata: Optional[Mapping[str, Any]], *, target: str, severity: str,
                           verification_level: str = "", exempt: bool = False) -> str:
    """Error text when a web finding of medium+ would be filed without proof; else ""."""
    if exempt or not proof_required():
        return ""
    if (severity or "").strip().lower() not in _PROOF_SEVERITIES:
        return ""
    if not str(target or "").strip().lower().startswith(("http://", "https://")):
        return ""
    if str(verification_level or "").strip().lower() == "source_verified":
        return ""
    roles = {b.get("role") for b in evidence_state(metadata)["bindings"]}
    if roles & {"proof", "verification"}:
        return ""
    return (
        "PROOF REQUIRED: a web finding of medium severity or higher must carry the request and "
        "response that prove it, so it can be judged and retested later. Nothing was filed. Pass "
        'evidence_refs=[{"evidence_id": "<id from this run>", "role": "proof", "indicator": '
        '"<text in the response that shows the issue>"}] (add a role baseline control if you '
        "have one). Find ids with search_evidence / read_evidence; never guess them. If the "
        "evidence was evicted, re-run the proving request first."
    )


def verify_bindings(metadata: Optional[Mapping[str, Any]]) -> List[str]:
    """Problems found re-hashing every stored snapshot; [] means intact."""
    problems = []
    for index, binding in enumerate(evidence_state(metadata)["bindings"]):
        snapshot = binding.get("snapshot") or {}
        if snapshot_digest(snapshot) != snapshot.get("sha256"):
            problems.append(f"binding {index} ({snapshot.get('evidence_id')}): snapshot hash mismatch")
    return problems


def summary(metadata: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    state = evidence_state(metadata)
    return {
        "version": state["version"],
        "count": len(state["bindings"]),
        "roles": sorted({b.get("role", "") for b in state["bindings"]}),
        "intact": not verify_bindings(metadata),
        "bindings": [
            {"index": i, "role": b.get("role"), "note": b.get("note"),
             "indicator": b.get("indicator") or "", "indicator_found": indicator_found(b),
             "kind": (b.get("snapshot") or {}).get("kind"),
             "snapshot_sha256": (b.get("snapshot") or {}).get("sha256"),
             "captured_at": (b.get("snapshot") or {}).get("captured_at"),
             "status": (((b.get("snapshot") or {}).get("content") or {}).get("response") or {}).get("status")
             if is_http(b.get("snapshot") or {}) else None}
            for i, b in enumerate(state["bindings"])
        ],
    }


# ---------------------------------------------------------------------------
# HTTP rendering and the exported bundle
# ---------------------------------------------------------------------------

def render_request(snapshot: Mapping[str, Any]) -> str:
    request = (snapshot.get("content") or {}).get("request") or {}
    lines = [f"{request.get('method', 'GET')} {request.get('url', '')} HTTP/1.1"]
    lines += [f"{k}: {v}" for k, v in (request.get("headers") or {}).items()]
    return "\r\n".join(lines) + "\r\n\r\n" + str(request.get("body") or "")


def render_response(snapshot: Mapping[str, Any]) -> str:
    response = (snapshot.get("content") or {}).get("response") or {}
    lines = [f"HTTP/1.1 {response.get('status', '')}"]
    lines += [f"{k}: {v}" for k, v in (response.get("headers") or {}).items()]
    return "\r\n".join(lines) + "\r\n\r\n" + str(response.get("body") or "")


def build_bundle(finding: Mapping[str, Any], metadata: Optional[Mapping[str, Any]]) -> bytes:
    """ZIP: finding.json, evidence/<n>-<role>/{snapshot.json,request.http,response.http}, manifest.json."""
    state = evidence_state(metadata)
    files: Dict[str, bytes] = {}
    files["finding.json"] = json.dumps(
        {**dict(finding), "evidence_version": state["version"]}, indent=2, default=str,
    ).encode("utf-8")
    entries = []
    for index, binding in enumerate(state["bindings"]):
        snapshot = binding.get("snapshot") or {}
        folder = f"evidence/{index:02d}-{binding.get('role', 'supporting')}"
        names = {f"{folder}/snapshot.json": canonical_json(snapshot)}
        if is_http(snapshot):
            names[f"{folder}/request.http"] = render_request(snapshot).encode("utf-8")
            names[f"{folder}/response.http"] = render_response(snapshot).encode("utf-8")
        files.update(names)
        entries.append({
            "folder": folder,
            "role": binding.get("role"),
            "note": binding.get("note"),
            "indicator": binding.get("indicator"),
            "snapshot_sha256": snapshot.get("sha256"),
            "files": {name.rsplit("/", 1)[1]: sha256_hex(data) for name, data in names.items()},
        })
    manifest = {
        "format": BUNDLE_FORMAT,
        "finding_id": finding.get("id"),
        "evidence_version": state["version"],
        "finding_sha256": sha256_hex(files["finding.json"]),
        "evidence_digest": evidence_digest(metadata),
        "bindings": entries,
    }
    return _zip({"manifest.json": json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"),
                 **files})


def _zip(files: Mapping[str, bytes]) -> bytes:
    """Deterministic ZIP: fixed timestamps, so the same content has the same digest."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return buffer.getvalue()


MAX_BUNDLE_BYTES = 256 * 1024 * 1024
MAX_BUNDLE_ENTRIES = 2000
MAX_ENTRY_BYTES = 64 * 1024 * 1024


def verify_bundle(data: bytes, expected_sha256: str = "") -> Dict[str, Any]:
    """Offline check of an exported bundle. Standard library only."""
    result: Dict[str, Any] = {
        "archive_sha256": sha256_hex(data),
        "digest": "absent",
        "bindings_checked": 0,
        "problems": [],
    }
    problems: List[str] = result["problems"]
    if expected_sha256:
        result["digest"] = ("matched" if expected_sha256.strip().lower() == result["archive_sha256"]
                            else "MISMATCHED")
        if result["digest"] == "MISMATCHED":
            problems.append("archive digest does not match the digest from the sender")
    if len(data) > MAX_BUNDLE_BYTES:
        problems.append("archive exceeds the size limit")
        result["ok"] = False
        return result
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        problems.append("not a ZIP archive")
        result["ok"] = False
        return result
    with archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        if len(infos) > MAX_BUNDLE_ENTRIES:
            problems.append("too many entries")
        if len(names) != len(set(names)):
            problems.append("duplicate entries")
        if any(info.file_size > MAX_ENTRY_BYTES for info in infos):
            problems.append("an entry exceeds the size limit")
        if problems and result["digest"] != "MISMATCHED":
            result["ok"] = False
            return result

        def read(name: str) -> Optional[bytes]:
            try:
                return archive.read(name)
            except KeyError:
                return None

        raw_manifest = read("manifest.json")
        try:
            manifest = json.loads(raw_manifest or b"")
        except ValueError:
            manifest = None
        if not isinstance(manifest, dict) or manifest.get("format") != BUNDLE_FORMAT:
            problems.append("missing or unsupported manifest.json")
            result["ok"] = False
            return result
        finding = read("finding.json")
        if finding is None or sha256_hex(finding) != manifest.get("finding_sha256"):
            problems.append("finding.json does not match the manifest")
        expected_names = {"manifest.json", "finding.json"}
        for entry in manifest.get("bindings") or []:
            folder = str(entry.get("folder") or "")
            for filename, digest in (entry.get("files") or {}).items():
                name = f"{folder}/{filename}"
                expected_names.add(name)
                body = read(name)
                if body is None:
                    problems.append(f"{name}: missing")
                elif sha256_hex(body) != digest:
                    problems.append(f"{name}: SHA-256 does not match the manifest")
            snapshot_raw = read(f"{folder}/snapshot.json")
            try:
                snapshot = json.loads(snapshot_raw or b"")
            except ValueError:
                snapshot = None
            if not isinstance(snapshot, dict):
                problems.append(f"{folder}: unreadable snapshot.json")
            else:
                if snapshot_digest(snapshot) != snapshot.get("sha256"):
                    problems.append(f"{folder}: snapshot content does not match its own hash")
                if snapshot.get("sha256") != entry.get("snapshot_sha256"):
                    problems.append(f"{folder}: snapshot hash does not match the manifest")
                if is_http(snapshot):
                    for filename, render in (("request.http", render_request),
                                             ("response.http", render_response)):
                        body = read(f"{folder}/{filename}")
                        if body is not None and body != render(snapshot).encode("utf-8"):
                            problems.append(f"{folder}/{filename}: does not render from snapshot.json")
            result["bindings_checked"] += 1
        unexpected = sorted(set(names) - expected_names)
        if unexpected:
            problems.append(f"unexpected entries: {', '.join(unexpected[:5])}")
    result["ok"] = not problems
    return result


__all__ = [
    "ROLES",
    "check_indicator",
    "decoded_response_body",
    "edit_binding",
    "evidence_digest",
    "indicator_found",
    "references_to",
    "reorder_bindings",
    "unbind_evidence",
    "missing_required_proof",
    "bind_evidence",
    "build_bundle",
    "evidence_state",
    "is_http",
    "normalize_refs",
    "render_request",
    "render_response",
    "snapshot_digest",
    "snapshot_from_record",
    "summary",
    "verify_bindings",
    "verify_bundle",
]
