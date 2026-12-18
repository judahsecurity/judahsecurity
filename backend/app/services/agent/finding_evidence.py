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

import hashlib
import io
import json
import time
import zipfile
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
    raw = (metadata or {}).get("evidence") if isinstance(metadata, Mapping) else None
    if not isinstance(raw, Mapping):
        return {"version": 0, "bindings": []}
    return {"version": int(raw.get("version") or 0),
            "bindings": [dict(b) for b in raw.get("bindings") or [] if isinstance(b, Mapping)]}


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
            "indicator": str(item.get("indicator") or "").strip()[:MAX_INDICATOR_CHARS],
        })
    return out, errors


def indicator_missing(snapshot: Mapping[str, Any], indicator: str) -> str:
    """Why ``indicator`` is not proven by ``snapshot``; "" when it appears verbatim.

    A retest calls the finding fixed when the indicator is absent from the
    replay (finding_retest.judge_replay), so an indicator the proof response
    never contained would report a live issue as fixed. The indicator must be
    quoted from the recorded response itself, as ARTEX requires of evidence
    quotes (server/finding_verification.go).
    """
    if not indicator:
        return ""
    if is_http(snapshot):
        haystack = str((snapshot["content"].get("response") or {}).get("body") or "")
    else:
        haystack = json.dumps(snapshot.get("content"), default=str, ensure_ascii=False)
    if indicator in haystack:
        return ""
    hint = " (the stored body is truncated; quote from its first 256 KiB)" if snapshot.get("truncated") else ""
    return (
        f"{snapshot.get('evidence_id')}: the indicator does not appear verbatim in the "
        f"recorded proof response{hint}. Quote text the response actually contains."
    )


def bind_evidence(
    metadata: Optional[Mapping[str, Any]],
    records: Mapping[str, Any],
    refs: Iterable[Mapping[str, str]],
    *,
    bound_by: str = "agent",
    raw_requests: Optional[Mapping[str, Any]] = None,
    sealer: Any = None,
) -> Tuple[Dict[str, Any], int, List[str]]:
    """Return (new metadata, number added, errors). Errors mean nothing changed.

    With ``raw_requests`` and ``sealer`` (replay_vault), a proof or baseline
    binding also keeps a sealed copy of the exact request for replay. It is
    outside the snapshot hash and never exported.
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
        if ref["role"] == "proof":
            missing = indicator_missing(snapshot, ref.get("indicator", ""))
            if missing:
                errors.append(missing)
                continue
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
    meta["evidence"] = state
    return meta, len(staged), []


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
        "bindings": entries,
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True))
        for name, data in files.items():
            archive.writestr(name, data)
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
