"""Analyst traffic workbench: browse, tail, export and replay a session's traffic.

Every HTTP exchange an agent session sends (or an operator captures) is
recorded as redacted ``http_exchange`` evidence and indexed per session in
``traffic_index.py``. Until now only the agent could search it. This module
gives people the same view:

* **browse**: filtered pages over the session's traffic index (host, method,
  status or status class, path substring, full-text query, identity, source,
  time range), a detail view with the redacted request and response, and
  distinct hosts with counts;
* **tail**: rows indexed after a cursor, for a server-sent-event stream;
* **HAR 1.2 export**: redacted, each entry carrying its evidence id in
  ``_prowl_evidence_id`` so an exported file imports back through the HAR
  upload with its provenance;
* **replay** (Repeater): resend an edited copy of a recorded exchange through
  the session's own network scope, the organization's Rules of Engagement and
  the assessment transport (proxy, egress governor, write recording) the agent
  uses. Credentials come only from a registered test identity, never from the
  redacted record. The result is recorded as new evidence.

Where the store lives: a session whose runtime is in this process uses its
live store (memory and, with AEGIS_EVIDENCE_DIR, disk). Otherwise the
persisted copy under AEGIS_EVIDENCE_DIR is opened read-on-demand. Replay needs
the live runtime, because that is where the session's scope and identities are.

Idea from ARTEX's traffic API, HAR export and replay (server/traffic_*.go,
traffic/replay.go, traffic/har.go); independent implementation.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from importlib import import_module
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import parse_qsl, urlsplit

from app.services.agent.evidence_store import EvidenceStore, session_namespace
from app.services.agent.signing_hooks import SigningRefused
from app.services.agent.traffic_shaping import PinMismatch, provenance_of

DEFAULT_BODY_CHARS = 256 * 1024
MAX_BODY_CHARS = 2 * 1024 * 1024
MAX_HAR_ENTRIES = 2000
MAX_REPLAY_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REPLAY_BODY_CHARS = 1024 * 1024
REPLAY_TIMEOUT_SECONDS = 25
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
REPLAY_METHODS = SAFE_METHODS | {"POST", "PUT", "PATCH", "DELETE"}
REDACTED_MARK = "[redacted]"
# Never taken from an edited request: credentials come from a registered
# identity, and transport headers are the client's to set.
_DROPPED_HEADERS = frozenset({
    "cookie", "authorization", "proxy-authorization", "host", "content-length",
    "connection", "transfer-encoding", "keep-alive", "upgrade", "te", "trailer",
    "x-aegis-verify",
})
_DISK_CACHE_SIZE = 16


class TrafficError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# --------------------------------------------------------------------------
# locating a session's store
# --------------------------------------------------------------------------

def _live_manager() -> Any:
    """The in-process tool manager, without starting an orchestrator."""
    try:
        module = import_module("app.services.agent.orchestrator")
    except Exception:
        return None
    return getattr(getattr(module, "_orchestrator", None), "tool_manager", None)


def live_bucket(organization_id: int, session_id: str, manager: Any = None) -> Optional[dict]:
    manager = manager if manager is not None else _live_manager()
    if manager is None:
        return None
    runtime = getattr(manager, "__dict__", {}).get("_session_runtime") or {}
    bucket = runtime.get((organization_id, session_id))
    return bucket if isinstance(bucket, dict) else None


_disk_cache: "OrderedDict[str, tuple]" = OrderedDict()
_disk_lock = threading.Lock()


def _disk_store(namespace: str, organization_id: Any = None) -> Optional[EvidenceStore]:
    directory = (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()
    if not directory:
        return None
    from app.services.agent.traffic_index import INDEX_FILE

    root = Path(directory) / namespace
    index_path = root / INDEX_FILE
    try:
        if root.is_symlink() or not root.is_dir() or not index_path.is_file():
            stat = None
        else:
            stat = index_path.stat()
    except OSError:
        stat = None
    key = f"{directory}\0{namespace}"
    with _disk_lock:
        cached = _disk_cache.pop(key, None)
        if cached is not None:
            store, inode = cached
            if stat is not None and stat.st_ino == inode:
                _disk_cache[key] = cached
                return store
            if store._index is not None:  # purged or recreated: drop the stale handle
                store._index.close()
        if stat is None:
            return None
        store = EvidenceStore(namespace=namespace, preload=False,
                              organization_id=organization_id)
        _disk_cache[key] = (store, stat.st_ino)
        while len(_disk_cache) > _DISK_CACHE_SIZE:
            _, (old, _inode) = _disk_cache.popitem(last=False)
            if old._index is not None:
                old._index.close()
        return store


def session_store(organization_id: int, session_id: str, manager: Any = None) -> Optional[EvidenceStore]:
    """The session's evidence store, live if its runtime is here, else from disk."""
    bucket = live_bucket(organization_id, session_id, manager)
    store = bucket.get("_evidence_store") if bucket else None
    if isinstance(store, EvidenceStore):
        return store
    return _disk_store(session_namespace(organization_id, session_id), organization_id)


@contextlib.contextmanager
def session_context(organization_id: int, session_id: str) -> Iterator[None]:
    """Act as the session for SessionValue-scoped manager state."""
    from app.services.agent.tools import current_organization_id, current_session_id

    org_token = current_organization_id.set(organization_id)
    sid_token = current_session_id.set(session_id)
    try:
        yield
    finally:
        current_session_id.reset(sid_token)
        current_organization_id.reset(org_token)


# --------------------------------------------------------------------------
# browse
# --------------------------------------------------------------------------

def _clean_filters(filters: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key in ("query", "host", "method", "path_contains", "identity", "source"):
        value = str(filters.get(key) or "").strip()
        if value:
            out[key] = value[:500]
    status = filters.get("status")
    if status not in (None, ""):
        text = str(status).strip().lower()
        if text.isdigit():
            out["status"] = int(text)
        elif len(text) == 3 and text[0] in "12345" and text[1:] == "xx":
            out["status"] = text
        else:
            raise TrafficError(422, "status must be a code such as 404 or a class such as 4xx")
    rewritten = filters.get("rewritten")
    if rewritten not in (None, ""):
        out["rewritten"] = str(rewritten).strip().lower() in ("1", "true", "yes")
    for key in ("since", "until"):
        if filters.get(key) not in (None, ""):
            try:
                out[key] = float(filters[key])
            except (TypeError, ValueError):
                raise TrafficError(422, f"{key} must be a unix timestamp") from None
    return out


def list_exchanges(store: Optional[EvidenceStore], *, limit: int = 50, offset: int = 0,
                   **filters: Any) -> Dict[str, Any]:
    clean = _clean_filters(filters)
    if store is None:
        return {"total": 0, "items": [], "cursor": 0}
    index = store.index()
    page = index.browse(limit=limit, offset=offset, **clean)
    return {**page, "cursor": index.latest_cursor()}


ORG_LIST_MAX_SESSIONS = 300
ORG_LIST_MAX_WINDOW = 5000


def org_list(organization_id: int, sessions: List[Dict[str, Any]], *, limit: int = 50,
             offset: int = 0, **filters: Any) -> Dict[str, Any]:
    """f7: traffic of every session of one organization, newest first.

    ``sessions`` must come from a query filtered by the caller's
    organization id (the route does that); each session's store is opened
    under that same organization (namespace and at-rest key), so nothing of
    another tenant can be read even for a session id that exists elsewhere.
    Rows carry their ``session_id`` and the session title. Pages are merged
    from each session's index (bounded: ``ORG_LIST_MAX_SESSIONS`` most recent
    sessions, offset + limit at most ``ORG_LIST_MAX_WINDOW``)."""
    clean = _clean_filters(filters)
    limit = max(1, min(int(limit or 50), 200))
    offset = max(0, int(offset or 0))
    window = offset + limit
    if window > ORG_LIST_MAX_WINDOW:
        raise TrafficError(422, f"offset + limit may not exceed {ORG_LIST_MAX_WINDOW}; narrow the filters")
    total = 0
    merged: List[Dict[str, Any]] = []
    searched = 0
    for session in sessions[:ORG_LIST_MAX_SESSIONS]:
        session_id = str(session.get("session_id") or "")
        if not session_id:
            continue
        store = session_store(organization_id, session_id)
        if store is None:
            continue
        searched += 1
        page = store.index().browse(limit=window, offset=0, **clean)
        total += int(page["total"])
        for row in page["items"]:
            row.pop("cursor", None)
            row["session_id"] = session_id
            row["session_title"] = str(session.get("title") or "")[:200]
            merged.append(row)
    merged.sort(key=lambda r: (float(r.get("created_at") or 0), r.get("evidence_id") or ""),
                reverse=True)
    return {"total": total, "items": merged[offset:window], "sessions_searched": searched,
            "sessions_truncated": len(sessions) > ORG_LIST_MAX_SESSIONS}


def tail(store: Optional[EvidenceStore], cursor: int, *, limit: int = 100,
         **filters: Any) -> Dict[str, Any]:
    """Exchanges indexed after ``cursor``, oldest first, and the new cursor."""
    if store is None:
        return {"items": [], "cursor": cursor}
    clean = _clean_filters(filters)
    page = store.index().browse(limit=limit, oldest_first=True, after_rowid=int(cursor), **clean)
    items = page["items"]
    return {"items": items, "cursor": items[-1]["cursor"] if items else int(cursor)}


def hosts(store: Optional[EvidenceStore]) -> Dict[str, Any]:
    if store is None:
        return {"hosts": [], "identities": [], "total": 0}
    index = store.index()
    return {"hosts": index.hosts(), "identities": index.identities(), "total": index.count()}


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _body_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, default=str)
    return str(value)


def _cap(text: str, limit: int) -> tuple:
    return (text[:limit], len(text) > limit)


def exchange_detail(store: Optional[EvidenceStore], evidence_id: str, *,
                    max_body: int = DEFAULT_BODY_CHARS) -> Dict[str, Any]:
    record = store.records.get(evidence_id) if store is not None else None
    if not record or record.get("kind") != "http_exchange":
        raise TrafficError(404, "Exchange not found or expired")
    limit = max(1024, min(int(max_body or DEFAULT_BODY_CHARS), MAX_BODY_CHARS))
    payload = _dict(record.get("payload"))
    request = _dict(payload.get("request"))
    response = _dict(payload.get("response"))
    req_body, req_cut = _cap(_body_text(request.get("body")), limit)
    full = response.get("body")
    resp_text = _body_text(full if full is not None else response.get("body_preview"))
    resp_body, resp_cut = _cap(resp_text, limit)
    stored_partial = (full is None and bool(response.get("body_preview"))) or bool(
        response.get("truncated"))
    length = response.get("length")
    if isinstance(length, int) and length > len(resp_text):
        stored_partial = True
    return {
        "evidence_id": record["id"],
        "created_at": record.get("created_at"),
        "identity": record.get("identity") or "",
        "source": payload.get("source") or "",
        "test_type": record.get("test_type") or "",
        "hypothesis_id": record.get("hypothesis_id") or "",
        "finding_id": record.get("finding_id") or "",
        "replay_of": payload.get("replay_of") or "",
        "success": bool(record.get("success")),
        "sha256": record.get("sha256"),
        "record_truncated": bool(record.get("truncated")),
        "timing": {"elapsed_s": response.get("elapsed_s"), "created_at": record.get("created_at")},
        "request": {
            "method": str(request.get("method") or "GET").upper(),
            "url": str(request.get("url") or record.get("target") or ""),
            "headers": _dict(request.get("headers")),
            "body": req_body,
            "body_length": request.get("body_len") if isinstance(request.get("body_len"), int)
            else len(_body_text(request.get("body"))),
            "truncated": req_cut,
        },
        "response": {
            "status": response.get("status"),
            "url": str(response.get("url") or ""),
            "headers": _dict(response.get("headers")),
            "body": resp_body,
            "length": length if isinstance(length, int) else len(resp_text),
            "truncated": resp_cut or stored_partial,
            "full_body_stored": bool(response.get("full_body_stored"))
            and store.body_info(evidence_id) is not None,
        },
        "rewritten_by": list(payload.get("rewritten_by") or []),
        "signed_by": list(payload.get("signed_by") or []),
        "rewrite_trace": [t for t in (payload.get("rewrite_trace") or []) if isinstance(t, dict)][:100],
        **({"bot_checkpoint": payload["bot_checkpoint"]}
           if isinstance(payload.get("bot_checkpoint"), dict) else {}),
        "signing_errors": list(payload.get("signing_errors") or []),
        "websocket": _websocket_view(payload.get("websocket")),
        "tcp": _tcp_view(payload.get("tcp"), store, evidence_id),
        "udp": _udp_view(payload.get("udp")),
        "sse_events": _stream_events(response.get("stream"))
        or _sse_events(_dict(response.get("headers")), resp_text),
        "stream": _stream_view(response.get("stream")),
    }


def _stream_events(value: Any) -> Optional[List[Dict[str, Any]]]:
    """s2: events the relay recorded one by one while streaming (with timing)."""
    if not isinstance(value, dict) or not isinstance(value.get("events"), list):
        return None
    keep = ("event", "data", "id", "retry", "t_ms", "at", "size", "truncated")
    events = [{k: e[k] for k in keep if k in e} for e in value["events"] if isinstance(e, dict)]
    return events[:MAX_SSE_EVENTS] or None


def _stream_view(value: Any) -> Optional[Dict[str, Any]]:
    """s2: how a streamed response ended (mode, end reason, sizes)."""
    if not isinstance(value, dict):
        return None
    out = {k: value.get(k) for k in ("mode", "end_reason", "bytes_down", "duration_s",
                                     "body_truncated")}
    out["events"] = len(value.get("events") or []) if isinstance(value.get("events"), list) else 0
    out["events_dropped"] = int(value.get("events_dropped") or 0)
    return out


_WS_STATS = ("end_reason", "close_code", "opened_at", "closed_at", "duration_s", "bytes_up",
             "bytes_down", "frames_up", "frames_down", "compressed", "tool", "origin")


def _websocket_view(value: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(value, dict):
        return None
    frames = [f for f in (value.get("frames") or []) if isinstance(f, dict)][:2000]
    out = {"url": str(value.get("url") or ""), "frames": frames,
           "frames_dropped": int(value.get("frames_dropped") or 0),
           "closed": bool(value.get("closed")), "error": str(value.get("error") or "")}
    # f7: sandbox tunnels carry connection statistics too.
    out.update({k: value[k] for k in _WS_STATS if k in value})
    return out


def _tcp_view(value: Any, store: Any, evidence_id: str) -> Optional[Dict[str, Any]]:
    """f7 (T11): a captured raw TCP stream (bytes are fetched separately)."""
    if not isinstance(value, dict):
        return None
    capture = _dict(value.get("capture"))
    out = {k: value.get(k) for k in ("host", "port", "ip", "bytes_up", "bytes_down",
                                     "duration_s", "opened_at", "tool")}
    if capture:
        stored = (store.body_info(evidence_id) is not None) if capture.get("blob") else True
        out["capture"] = {"up_bytes": int(capture.get("up_bytes") or 0),
                          "down_bytes": int(capture.get("down_bytes") or 0),
                          "up_truncated": bool(capture.get("up_truncated")),
                          "down_truncated": bool(capture.get("down_truncated")),
                          "available": stored}
    return out


def _udp_view(value: Any) -> Optional[Dict[str, Any]]:
    """s2 (T12): a SOCKS UDP flow with its (redacted, capped) datagram previews."""
    if not isinstance(value, dict):
        return None
    out = {k: value.get(k) for k in ("host", "port", "ip", "datagrams_up", "datagrams_down",
                                     "bytes_up", "bytes_down", "first_at", "last_at",
                                     "previews_dropped", "tool")}
    out["datagrams"] = [d for d in (value.get("datagrams") or []) if isinstance(d, dict)][:200]
    return out


TCP_PREVIEW_BYTES = 64 * 1024


def tcp_capture(store: Optional[EvidenceStore], evidence_id: str, direction: str) -> bytes:
    """One direction of a captured TCP stream (f7, T11)."""
    from app.services.agent.sandbox_streams import capture_slice

    record = store.records.get(evidence_id) if store is not None else None
    if not record or record.get("kind") != "http_exchange":
        raise TrafficError(404, "Exchange not found or expired")
    try:
        return capture_slice(store, evidence_id, direction)
    except ValueError as exc:
        if "direction" in str(exc):
            raise TrafficError(422, str(exc)) from None
        raise TrafficError(410, "the captured bytes do not verify") from None
    except (LookupError, FileNotFoundError):
        raise TrafficError(404, "No raw TCP capture is stored for this exchange") from None


def capture_preview(data: bytes, limit: int = TCP_PREVIEW_BYTES) -> Dict[str, Any]:
    """Text when the bytes are mostly printable, else hex; capped."""
    head = data[:limit]
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
    out: Dict[str, Any] = {"bytes": len(data), "truncated": len(data) > limit}
    if head and printable / len(head) >= 0.7:
        out["text"] = head.decode("latin-1")
    else:
        out["hex"] = head.hex()
    return out


MAX_SSE_EVENTS = 500


def _sse_events(headers: Dict[str, Any], body: str) -> Optional[List[Dict[str, Any]]]:
    """Server-sent events parsed from a text/event-stream response (T14)."""
    content_type = next((str(v) for k, v in headers.items()
                         if str(k).lower() == "content-type"), "")
    if "text/event-stream" not in content_type.lower():
        return None
    events: List[Dict[str, Any]] = []
    current: Dict[str, Any] = {}
    for line in body.replace("\r\n", "\n").split("\n"):
        if not line:
            if current:
                events.append(current)
                current = {}
                if len(events) >= MAX_SSE_EVENTS:
                    break
            continue
        if line.startswith(":"):
            continue
        name, _, value = line.partition(":")
        value = value[1:] if value.startswith(" ") else value
        if name == "data":
            current["data"] = (current["data"] + "\n" + value) if "data" in current else value
        elif name in ("event", "id", "retry"):
            current[name] = value
    if current and len(events) < MAX_SSE_EVENTS:
        events.append(current)
    return events


# --------------------------------------------------------------------------
# HAR 1.2 export
# --------------------------------------------------------------------------

def _har_headers(headers: Dict[str, Any]) -> List[Dict[str, str]]:
    return [{"name": str(k), "value": str(v)} for k, v in headers.items()]


def _header_value(headers: Dict[str, Any], name: str) -> str:
    name = name.lower()
    return next((str(v) for k, v in headers.items() if str(k).lower() == name), "")


def _iso(ts: Any) -> str:
    try:
        moment = datetime.fromtimestamp(float(ts), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        moment = datetime.now(tz=timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def har_entry(detail: Dict[str, Any]) -> Dict[str, Any]:
    request, response = detail["request"], detail["response"]
    try:
        query = [{"name": k, "value": v}
                 for k, v in parse_qsl(urlsplit(request["url"]).query, keep_blank_values=True)]
    except ValueError:
        query = []
    elapsed = detail["timing"].get("elapsed_s")
    wait_ms = round(float(elapsed) * 1000, 1) if isinstance(elapsed, (int, float)) else 0
    entry: Dict[str, Any] = {
        "startedDateTime": _iso(detail["created_at"]),
        "time": wait_ms,
        "request": {
            "method": request["method"], "url": request["url"], "httpVersion": "HTTP/1.1",
            "headers": _har_headers(request["headers"]), "queryString": query, "cookies": [],
            "headersSize": -1, "bodySize": len(request["body"].encode("utf-8", "replace")),
        },
        "response": {
            "status": int(response["status"] or 0), "statusText": "", "httpVersion": "HTTP/1.1",
            "headers": _har_headers(response["headers"]), "cookies": [],
            "content": {"size": int(response["length"] or 0),
                        "mimeType": _header_value(response["headers"], "content-type"),
                        "text": response["body"]},
            "redirectURL": _header_value(response["headers"], "location"),
            "headersSize": -1, "bodySize": len(response["body"].encode("utf-8", "replace")),
        },
        "cache": {},
        "timings": {"send": 0, "wait": wait_ms, "receive": 0},
        "_prowl_evidence_id": detail["evidence_id"],
        "_prowl_identity": detail["identity"],
        "_prowl_source": detail["source"] or detail["test_type"],
    }
    if request["body"]:
        entry["request"]["postData"] = {
            "mimeType": _header_value(request["headers"], "content-type"), "text": request["body"]}
    if response["truncated"]:
        entry["response"]["content"]["comment"] = "body truncated"
    return entry


def har_document(store: Optional[EvidenceStore], *, limit: int = MAX_HAR_ENTRIES,
                 **filters: Any) -> Dict[str, Any]:
    clean = _clean_filters(filters)
    entries: List[Dict[str, Any]] = []
    total = 0
    if store is not None:
        limit = max(1, min(int(limit or MAX_HAR_ENTRIES), MAX_HAR_ENTRIES))
        page = store.index().browse(limit=limit, oldest_first=True, **clean)
        total = page["total"]
        for row in page["items"]:
            if row.get("method") in ("TCP", "UDP"):
                continue  # f7/s2: raw TCP streams and UDP flows are not HTTP; HAR has no place for them
            try:
                entries.append(har_entry(exchange_detail(store, row["evidence_id"],
                                                         max_body=MAX_BODY_CHARS)))
            except TrafficError:
                continue  # expired since it was indexed
    return {"log": {
        "version": "1.2",
        "creator": {"name": "Prowl", "version": "1"},
        "comment": (f"Redacted Prowl traffic; {len(entries)} of {total} matching exchanges. "
                    "Credentials are replaced by [redacted]."),
        "entries": entries,
    }}


# --------------------------------------------------------------------------
# replay (Repeater)
# --------------------------------------------------------------------------

def sanitize_headers(headers: Any) -> tuple:
    """(kept headers, dropped names). Credentials and transport headers go, as
    does anything still carrying a redaction marker."""
    kept: Dict[str, str] = {}
    dropped: List[str] = []
    if not isinstance(headers, dict):
        return kept, dropped
    for name, value in list(headers.items())[:100]:
        name = str(name or "").strip()
        value = str(value if value is not None else "")
        if not name or name.startswith(":") or "\n" in name or "\r" in name or "\n" in value \
                or "\r" in value:
            dropped.append(name or "<empty>")
            continue
        if name.lower() in _DROPPED_HEADERS or REDACTED_MARK in value.lower():
            dropped.append(name)
            continue
        kept[name[:100]] = value[:8000]
    return kept, dropped


async def replay_exchange(
    *,
    organization_id: int,
    session_id: str,
    original_id: str,
    method: str,
    url: str,
    headers: Optional[Dict[str, Any]],
    body: Optional[str],
    identity: str = "",
    allow_state_change: bool = False,
    roe_check: Any = None,
    actor: str = "",
    manager: Any = None,
) -> Dict[str, Any]:
    """Send an edited copy of a recorded exchange; returns the new record's detail.

    ``roe_check(url) -> (allowed, reason)`` applies the organization's Rules
    of Engagement. Raises TrafficError on any refusal; nothing is sent then.
    """
    import httpx

    from app.services.agent.assessment_proxy import (
        AssessmentProxyAnswered, assessment_httpx_options, pin_assessment_options,
    )
    from app.services.agent.assessment_proxy_bootstrap import ensure_assessment_proxy_ready
    from app.services.agent.assessment_scope import assert_url_in_scope
    from app.services.agent.assessment_sessions import cookie_jar, identity_registry
    from app.services.agent.evidence_store import evidence_store, origin

    manager = manager if manager is not None else _live_manager()
    bucket = live_bucket(organization_id, session_id, manager)
    if bucket is None:
        raise TrafficError(409, "This session's runtime is not loaded, so its network scope and "
                                "identities are unavailable. Resume the session to replay.")
    method = str(method or "GET").upper().strip()
    if method not in REPLAY_METHODS:
        raise TrafficError(422, f"Method {method or '?'} cannot be replayed")
    if method not in SAFE_METHODS and not allow_state_change:
        raise TrafficError(403, f"{method} can change state on the target: confirm with "
                                "allow_state_change")
    url = str(url or "").strip()
    try:
        origin(url)
    except ValueError as exc:
        raise TrafficError(422, str(exc)) from None
    body_text = "" if body is None else str(body)
    if len(body_text) > MAX_REPLAY_BODY_CHARS:
        raise TrafficError(413, "Request body is too large to replay")
    kept, dropped = sanitize_headers(headers)
    if roe_check is not None:
        allowed, reason = roe_check(url)
        if not allowed:
            raise TrafficError(403, f"Blocked by the Rules of Engagement: {reason}")

    with session_context(organization_id, session_id):
        store = evidence_store(manager)
        original = store.records.get(original_id)
        if not original or original.get("kind") != "http_exchange":
            raise TrafficError(404, "Exchange not found or expired")
        try:
            assert_url_in_scope(manager, url)
        except ValueError as exc:
            raise TrafficError(403, str(exc)) from None
        label = str(identity or "").strip() or "anonymous"
        session: Dict[str, Any] = {}
        if label != "anonymous":
            try:
                session = identity_registry(manager).resolve(label, url)
            except (ValueError, KeyError) as exc:
                raise TrafficError(422, str(exc).strip("'\"") or "Unknown test identity") from None
        send_headers = {**kept, **_dict(session.get("headers"))}
        jar = cookie_jar(url, session.get("cookies") or [])
        await ensure_assessment_proxy_ready(url)
        start = time.monotonic()
        truncated = False
        try:
            async with httpx.AsyncClient(cookies=jar, follow_redirects=False,
                                         timeout=REPLAY_TIMEOUT_SECONDS,
                                         **pin_assessment_options(assessment_httpx_options())) as client:
                req = client.build_request(method, url, headers=send_headers,
                                           content=body_text.encode() if body_text else None)
                req.headers.pop("cookie", None)
                jar.set_cookie_header(req)
                resp = await client.send(req, stream=True)
                chunks: List[bytes] = []
                size = 0
                try:
                    async for chunk in resp.aiter_bytes():
                        room = MAX_REPLAY_RESPONSE_BYTES - size
                        if room <= 0:
                            truncated = True
                            break
                        chunks.append(chunk[:room])
                        size += min(len(chunk), room)
                        if len(chunk) > room:
                            truncated = True
                            break
                finally:
                    await resp.aclose()
                resp._content = b"".join(chunks)
        except AssessmentProxyAnswered as exc:
            raise TrafficError(502, str(exc)) from None
        except (SigningRefused, PinMismatch) as exc:
            raise TrafficError(409, str(exc)[:500]) from None
        except httpx.HTTPError as exc:
            raise TrafficError(502, f"Replay failed: {type(exc).__name__}: {exc}"[:500]) from None
        text = resp.text or ""
        exchange = {
            "request": {"method": method, "url": url, "identity": label,
                        "headers": dict(req.headers), "body": body_text,
                        "body_len": len(body_text)},
            "response": {"status": resp.status_code, "url": str(resp.url),
                         "headers": dict(resp.headers), "body": text,
                         "body_preview": text[:4000], "length": len(resp.content),
                         "truncated": truncated,
                         "elapsed_s": round(time.monotonic() - start, 3)},
            "source": "analyst_replay",
            "replay_of": original_id,
            "replayed_by": actor,
            "dropped_headers": dropped,
            **provenance_of(resp),
        }
        evidence_id = await asyncio.to_thread(
            store.record, "http_exchange", exchange, target=url, identity=label,
            test_type="analyst_replay", success=resp.status_code < 400)
        detail = exchange_detail(store, evidence_id)
    detail["dropped_headers"] = dropped
    return detail


# --------------------------------------------------------------------------
# d4: deletion, org purge by host, full bodies
# --------------------------------------------------------------------------

def bound_evidence_ids(organization_id: int) -> set:
    """Evidence ids the org's findings cite (never deleted unless forced)."""
    from app.services.agent.evidence_store import _bound_evidence_ids

    return _bound_evidence_ids(organization_id)


def delete_session_traffic(organization_id: int, session_id: str, *, host: str = "",
                           force: bool = False, bound: Optional[set] = None) -> Dict[str, Any]:
    """Delete a session's recorded exchanges (all, or one host's).

    Evidence bound to a finding (cited by a finding, or recorded with a
    finding id) is kept unless ``force``. Returns counts and the kept ids."""
    host = (host or "").strip().lower().rstrip(".")
    store = session_store(organization_id, session_id)
    if store is None:
        return {"deleted": 0, "kept": [], "matched": 0}
    ids = store.exchange_ids(host=host)
    keep = set() if force else (bound if bound is not None else bound_evidence_ids(organization_id))
    result = store.delete_exchanges(ids, keep=keep, keep_finding_records=not force)
    return {"deleted": result["deleted"], "kept": result["kept"][:200],
            "kept_count": len(result["kept"]), "matched": len(ids)}


def org_namespaces(organization_id: int, session_ids: List[str]) -> Dict[str, Optional[str]]:
    """namespace -> session id (None when only known from the disk owner file)."""
    from app.services.agent.evidence_store import namespace_owner

    out: Dict[str, Optional[str]] = {session_namespace(organization_id, sid): sid
                                     for sid in session_ids if sid}
    directory = (os.environ.get("AEGIS_EVIDENCE_DIR") or "").strip()
    if directory and Path(directory).is_dir():
        for path in Path(directory).iterdir():
            if path.is_symlink() or not path.is_dir() or path.name in out:
                continue
            if str(namespace_owner(path)) == str(organization_id):
                out[path.name] = None
    return out


def purge_org_host(organization_id: int, host: str, session_ids: List[str], *,
                   force: bool = False) -> Dict[str, Any]:
    """Delete every recorded exchange with this host across the org's sessions."""
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        raise TrafficError(422, "host is required")
    bound = set() if force else bound_evidence_ids(organization_id)
    totals = {"deleted": 0, "kept_count": 0, "sessions": 0, "matched": 0}
    for namespace, session_id in org_namespaces(organization_id, session_ids).items():
        if session_id is not None:
            result = delete_session_traffic(organization_id, session_id, host=host,
                                            force=force, bound=bound)
        else:
            store = _disk_store(namespace, organization_id)
            if store is None:
                continue
            ids = store.exchange_ids(host=host)
            res = store.delete_exchanges(ids, keep=bound, keep_finding_records=not force)
            result = {"deleted": res["deleted"], "kept_count": len(res["kept"]), "matched": len(ids)}
        if result.get("matched"):
            totals["sessions"] += 1
        totals["deleted"] += int(result.get("deleted") or 0)
        totals["kept_count"] += int(result.get("kept_count") or 0)
        totals["matched"] += int(result.get("matched") or 0)
    return totals


def full_body(store: Optional[EvidenceStore], evidence_id: str):
    """(header, chunk iterator) of an exchange's stored full body."""
    record = store.records.get(evidence_id) if store is not None else None
    if not record or record.get("kind") != "http_exchange":
        raise TrafficError(404, "Exchange not found or expired")
    info = store.body_info(evidence_id)
    if info is None:
        raise TrafficError(404, "No full body is stored for this exchange")
    return info, store.iter_body(evidence_id)
