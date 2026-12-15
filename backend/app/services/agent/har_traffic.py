"""HAR import, export and identity-substituted replay for a Prowl run.

Modelled on ARTEX ``traffic/har.go`` (HAR 1.2 import/export with bounded
entries, placeholder timings instead of fabricated measurements) and
``traffic/replay.go`` (replay of a recorded exchange). Independent Python
implementation for Prowl's evidence model.

Import (``import_har``)
    Each entry is normalized by ``operator_capture`` (text bodies only,
    bounded sizes), then checked against the run's network scope. In-scope
    entries become redacted ``http_exchange`` evidence (``source=har_import``,
    searchable through the traffic index), their non-credential request is kept
    in the replay vault for faithful replay, the requests are mapped into
    application operations, and API-shaped requests are added to the capability
    map's ``api_samples`` so ``list_captured_requests`` / ``mutate_captured_request``
    (``sample_ref=<evidence_id>`` also works) can use them. Out-of-scope entries
    are never recorded as traffic: they are listed (method, host, path; no
    query, headers or bodies) in one ``har_import`` evidence record as skipped.

    Imported traffic does not enter the execution-owned ``RequestCaptureStore``
    directly (that store only admits requests this platform itself sent).
    ``replay_har_entry`` sends an entry through the scoped transport as a named
    identity; a 2xx replay is then recorded by the transport as an ordinary
    execution-owned capture, which the authorization-proof tools accept.

Export (``build_har``)
    Recorded ``http_exchange`` evidence as HAR 1.2. Evidence is redacted at
    record time (credentials, personal data), so the export never contains the
    secrets the run used.

Replay (``replay_request``)
    The recorded request with credential and routing headers removed; the named
    identity's session (identity registry) is applied by the transport, which
    also enforces scope, write rules and the request budget.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlsplit

MAX_IMPORT_ENTRIES = 2000
MAX_API_SAMPLES = 60
MAX_EXPORT_ENTRIES = 1000
MAX_EXPORT_BYTES = 20 * 1024 * 1024
MAX_SKIPPED_LISTED = 500
SOURCE = "har_import"

# Never replayed from a HAR: credentials come from the identity registry and
# routing/framing headers from the transport.
STRIP_REPLAY_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token",
    "x-csrf-token", "x-xsrf-token", "x-aegis-verify", "host", "content-length",
    "connection", "keep-alive", "transfer-encoding", "te", "upgrade", "accept-encoding",
    "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
})
_STATIC_SUFFIXES = (".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                    ".ico", ".woff", ".woff2", ".ttf", ".webp", ".avif", ".mp4", ".pdf")
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _header(headers: Dict[str, Any], name: str) -> str:
    name = name.lower()
    return next((str(v) for k, v in (headers or {}).items() if str(k).lower() == name), "")


def replay_headers(headers: Dict[str, Any]) -> Dict[str, str]:
    return {str(k): str(v) for k, v in (headers or {}).items()
            if str(k).lower() not in STRIP_REPLAY_HEADERS and not str(k).startswith(":")}


def _api_shaped(request: Dict[str, Any], response: Dict[str, Any]) -> bool:
    path = (urlsplit(request.get("url") or "").path or "/").lower()
    if path.endswith(_STATIC_SUFFIXES):
        return False
    content = (_header(response.get("headers") or {}, "content-type")
               + _header(request.get("headers") or {}, "content-type")).lower()
    return (request.get("method") != "GET" or "json" in content or "xml" in content
            or "/api" in path or "graphql" in path or bool(urlsplit(request.get("url") or "").query))


def parse_har(raw: Any) -> List[Dict[str, Any]]:
    """Raw HAR entries in the extension shape (operator_capture.har_entries)."""
    from app.services.agent.operator_capture import CaptureError, har_entries

    try:
        return har_entries(raw)
    except CaptureError as exc:
        raise ValueError(exc.detail) from None


async def import_har(manager: Any, raw: Any, *, identity: str = "anonymous",
                     register_session: bool = False, artifact: Optional[Dict[str, Any]] = None,
                     max_entries: int = MAX_IMPORT_ENTRIES) -> Dict[str, Any]:
    """Record the in-scope entries of a HAR as evidence; list the rest as skipped."""
    from app.services.agent.assessment_scope import assert_url_in_scope
    from app.services.agent.assessment_sessions import identity_registry
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.operator_capture import (
        _session_material, normalize_entry, validate_identity,
    )
    from app.services.agent.replay_vault import raw_request, remember

    identity = str(identity or "anonymous").strip() or "anonymous"
    if identity != "anonymous":
        identity = validate_identity(identity)
    entries = parse_har(raw)
    store = evidence_store(manager)
    summary: Dict[str, Any] = {
        "entries": len(entries), "recorded": 0, "skipped_out_of_scope": 0,
        "skipped_unsupported": 0, "skipped_over_limit": max(0, len(entries) - max_entries),
        "api_samples_added": 0, "identity": identity, "identity_registered": False,
        "evidence_ids": [],
    }
    skipped: List[Dict[str, Any]] = []
    in_scope: List[Dict[str, Any]] = []
    for index, raw_entry in enumerate(entries[:max_entries]):
        entry = normalize_entry(raw_entry)
        if entry is None:
            summary["skipped_unsupported"] += 1
            if len(skipped) < MAX_SKIPPED_LISTED:
                skipped.append({"index": index, "reason": "unsupported (binary body, bad URL)"})
            continue
        url = entry["request"]["url"]
        try:
            assert_url_in_scope(manager, url)
        except ValueError:
            summary["skipped_out_of_scope"] += 1
            parts = urlsplit(url)
            if len(skipped) < MAX_SKIPPED_LISTED:
                skipped.append({"index": index, "reason": "out_of_scope",
                                "method": entry["request"]["method"],
                                "host": (parts.hostname or "")[:253], "path": parts.path[:300]})
            continue
        entry["har_index"] = index
        in_scope.append(entry)

    if register_session and identity != "anonymous" and in_scope:
        cookies, headers = _session_material(in_scope)
        origins = {f"{urlsplit(e['request']['url']).scheme}://{urlsplit(e['request']['url']).netloc}"
                   for e in in_scope}
        for origin in sorted(origins)[:5]:
            if cookies or headers:
                try:
                    identity_registry(manager).register(identity, origin, cookies=cookies,
                                                        headers=headers)
                    summary["identity_registered"] = True
                except ValueError as exc:
                    summary["identity_error"] = str(exc)[:200]

    samples: List[Dict[str, Any]] = []
    mapped: List[Dict[str, Any]] = []
    for entry in in_scope:
        request, response = entry["request"], entry["response"]
        status = int(response.get("status") or 0)
        evidence_id = store.record(
            "http_exchange", {**entry, "source": SOURCE,
                              "artifact_id": (artifact or {}).get("artifact_id", "")},
            target=request["url"], identity=identity, test_type=SOURCE,
            success=0 < status < 400,
        )
        remember(manager, evidence_id, raw_request(request["method"], request["url"],
                                                   replay_headers(request["headers"]),
                                                   request.get("body")))
        summary["recorded"] += 1
        summary["evidence_ids"].append(evidence_id)
        clean = {"method": request["method"], "url": request["url"],
                 "headers": replay_headers(request["headers"]), "body": request.get("body") or ""}
        mapped.append(clean)
        if _api_shaped(request, response) and len(samples) < MAX_API_SAMPLES:
            samples.append({**clean, "status": status, "source": SOURCE,
                            "evidence_id": evidence_id, "artifact_id": evidence_id})

    if mapped:
        mapper = getattr(manager, "map_application_traffic", None)
        if callable(mapper):
            try:
                await mapper(mapped[:500], identity=identity, source=SOURCE)
            except Exception as exc:  # mapping is a hint; the evidence is recorded
                summary["mapping_error"] = str(exc)[:200]
    if samples:
        summary["api_samples_added"] = _add_api_samples(manager, samples)

    summary_id = store.record("har_import", {
        "artifact": {k: (artifact or {}).get(k) for k in ("artifact_id", "filename", "sha256", "size")},
        "identity": identity,
        "counts": {k: v for k, v in summary.items() if isinstance(v, int) and not isinstance(v, bool)},
        "skipped": skipped,
    }, test_type=SOURCE, identity=identity)
    summary["summary_evidence_id"] = summary_id
    summary["skipped"] = skipped[:20]
    summary["evidence_ids"] = summary["evidence_ids"][-50:]
    return summary


def _add_api_samples(manager: Any, samples: List[Dict[str, Any]]) -> int:
    from app.services.agent.request_mutate import sample_reference

    cmap = getattr(manager, "_capability_map", None)
    if not isinstance(cmap, dict):
        cmap = {}
    cmap = dict(cmap)
    if not cmap.get("target"):
        first = urlsplit(samples[0]["url"])
        cmap["target"] = f"{first.scheme}://{first.netloc}"
    existing = list(cmap.get("api_samples") or [])
    seen = set()
    for row in existing:
        try:
            seen.add(sample_reference(row, fallback_origin=cmap["target"]))
        except Exception:
            continue
    added = 0
    for sample in samples:
        try:
            ref = sample_reference(sample, fallback_origin=cmap["target"])
        except Exception:
            continue
        if ref in seen:
            continue
        seen.add(ref)
        existing.append(sample)
        added += 1
    cmap["api_samples"] = existing[-200:]
    manager._capability_map = cmap
    return added


# ---------------------------------------------------------------------------
# export
# ---------------------------------------------------------------------------

def _har_headers(headers: Any) -> List[Dict[str, str]]:
    if isinstance(headers, dict):
        return [{"name": str(k), "value": str(v)} for k, v in headers.items()]
    if isinstance(headers, list):
        return [{"name": str(h.get("name")), "value": str(h.get("value"))}
                for h in headers if isinstance(h, dict)]
    return []


def _iso(ts: Any) -> str:
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OSError):
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def har_entry(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """One redacted ``http_exchange`` evidence record as a HAR 1.2 entry."""
    payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
    request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    url = str(request.get("url") or record.get("target") or "")
    if not url.startswith(("http://", "https://")):
        return None
    req_headers = _har_headers(request.get("headers"))
    resp_headers = _har_headers(response.get("headers"))
    body = request.get("body")
    if body is not None and not isinstance(body, str):
        body = json.dumps(body, default=str)
    text = response.get("body")
    if text is None:
        text = response.get("body_preview")
    if text is not None and not isinstance(text, str):
        text = json.dumps(text, default=str)
    mime = next((h["value"] for h in resp_headers if h["name"].lower() == "content-type"), "")
    entry = {
        "startedDateTime": _iso(record.get("created_at")),
        "time": 0,
        "request": {
            "method": str(request.get("method") or "GET").upper(), "url": url,
            "httpVersion": "HTTP/1.1", "cookies": [], "headers": req_headers,
            "queryString": [{"name": k, "value": v}
                            for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)],
            "headersSize": -1, "bodySize": len(body.encode()) if body else 0,
        },
        "response": {
            "status": int(response.get("status") or 0), "statusText": "",
            "httpVersion": "HTTP/1.1", "cookies": [], "headers": resp_headers,
            "content": {"size": int(response.get("length") or len(text or "")),
                        "mimeType": mime, "text": text or ""},
            "redirectURL": _header(response.get("headers") or {}, "location"),
            "headersSize": -1, "bodySize": -1,
        },
        "cache": {},
        "timings": {"send": -1, "wait": -1, "receive": -1},
        "_prowl": {"evidence_id": record.get("id"), "identity": record.get("identity"),
                   "test_type": record.get("test_type"), "source": payload.get("source")},
    }
    if body:
        entry["request"]["postData"] = {
            "mimeType": next((h["value"] for h in req_headers if h["name"].lower() == "content-type"), ""),
            "text": body,
        }
    return entry


def build_har(records: List[Dict[str, Any]], *, max_entries: int = MAX_EXPORT_ENTRIES,
              max_bytes: int = MAX_EXPORT_BYTES) -> Dict[str, Any]:
    """HAR 1.2 document from evidence records (oldest first), bounded."""
    entries: List[Dict[str, Any]] = []
    total = 0
    truncated = False
    for record in sorted(records, key=lambda r: float(r.get("created_at") or 0)):
        if record.get("kind") != "http_exchange":
            continue
        entry = har_entry(record)
        if entry is None:
            continue
        size = len(json.dumps(entry, default=str))
        if len(entries) >= max_entries or total + size > max_bytes:
            truncated = True
            break
        total += size
        entries.append(entry)
    return {"log": {
        "version": "1.2",
        "creator": {"name": "Judah Prowl", "version": "1"},
        "pages": [],
        "entries": entries,
        "comment": ("Redacted evidence export (credentials and personal data replaced)."
                    + (" Truncated at the export limit." if truncated else "")),
    }}


def run_records(store: Any, *, host: str = "", limit: int = MAX_EXPORT_ENTRIES) -> List[Dict[str, Any]]:
    """Every http_exchange the run recorded (traffic index first, then memory)."""
    ids: List[str] = []
    try:
        ids = store.index().recent_ids(limit=limit * 2, host=host)
    except Exception:
        ids = []
    seen = set(ids)
    ids.extend(i for i in list(store.records) if i not in seen)
    out = []
    for artifact_id in ids:
        try:
            record = store.records[artifact_id]
        except KeyError:
            continue
        if record.get("kind") != "http_exchange":
            continue
        if host:
            try:
                if (urlsplit(str((record.get("payload") or {}).get("request", {}).get("url")
                                 or record.get("target"))).hostname or "").lower() != host.lower():
                    continue
            except ValueError:
                continue
        out.append(record)
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------------------
# replay
# ---------------------------------------------------------------------------

def replay_request(manager: Any, evidence_id: str) -> Dict[str, Any]:
    """The request behind a recorded exchange, credentials removed."""
    from app.services.agent.evidence_store import evidence_store
    from app.services.agent.replay_vault import raw_requests

    evidence_id = str(evidence_id or "").strip()
    evidence_id = evidence_id[4:] if evidence_id.startswith("req-") else evidence_id
    try:
        record = evidence_store(manager).records[evidence_id]
    except KeyError:
        raise ValueError("unknown or expired evidence_id (use the ids import_har returned, "
                         "or search_evidence)") from None
    if record.get("kind") != "http_exchange":
        raise ValueError("evidence_id is not an HTTP exchange")
    raw = raw_requests(manager).get(evidence_id)
    if not isinstance(raw, dict):
        request = (record.get("payload") or {}).get("request") or {}
        raw = {"method": request.get("method"), "url": request.get("url"),
               "headers": request.get("headers") or {}, "body": request.get("body") or ""}
        redacted = "[redacted" in json.dumps(raw.get("body") or "")
    else:
        redacted = False
    response = (record.get("payload") or {}).get("response") or {}
    return {
        "method": str(raw.get("method") or "GET").upper(),
        "url": str(raw.get("url") or ""),
        "headers": replay_headers(raw.get("headers") or {}),
        "body": raw.get("body") or None,
        "original_status": response.get("status"),
        "original_length": response.get("length"),
        "original_identity": record.get("identity"),
        "body_redacted": redacted,
    }


async def replay_entry(manager: Any, evidence_id: str, *, identity: str = "anonymous",
                       allow_state_change: bool = False, timeout: int = 25) -> Dict[str, Any]:
    """Resend one recorded exchange as ``identity`` through the scoped transport."""
    spec = replay_request(manager, evidence_id)
    if spec["method"] not in SAFE_METHODS and not allow_state_change:
        return {"ok": False, "error": (f"{spec['method']} changes state; pass allow_state_change=true "
                                       "only when the operator's write rules allow it")}
    if spec["body_redacted"]:
        return {"ok": False, "error": ("the recorded body was redacted and the exact original is no "
                                       "longer held; use mutate_captured_request with sample_ref="
                                       f"{evidence_id} and supply the field values")}
    identity = str(identity or "anonymous").strip() or "anonymous"
    started = time.time()
    exchange = await manager._http_exchange(
        method=spec["method"], url=spec["url"], headers=spec["headers"], body=spec["body"],
        use_auth_session=False, timeout=timeout, follow_redirects=False,
        identity=None if identity == "anonymous" else identity,
    )
    exchange.pop("_body_text", None)
    response = exchange.get("response") or {}
    return {
        "ok": True,
        "source_evidence_id": evidence_id,
        "replay_evidence_id": exchange.get("evidence_id"),
        "identity": identity,
        "original_identity": spec["original_identity"],
        "method": spec["method"], "url": spec["url"],
        "original": {"status": spec["original_status"], "length": spec["original_length"]},
        "replay": {"status": response.get("status"), "length": response.get("length")},
        "same_status": response.get("status") == spec["original_status"],
        "capture": exchange.get("capture"),
        "elapsed_ms": int((time.time() - started) * 1000),
        "next": ("A difference between identities is a lead, not a finding: compare bodies with "
                 "read_evidence, then prove with the authorization tools."),
    }


__all__ = ["build_har", "har_entry", "import_har", "parse_har", "replay_entry",
           "replay_headers", "replay_request", "run_records"]
