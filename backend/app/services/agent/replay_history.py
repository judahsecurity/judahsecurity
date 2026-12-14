"""Repeater history and exchange diff for the traffic workbench (G3, T5 depth).

* ``record`` keeps one row per successful analyst replay and prunes the
  session to the newest ``AGENT_REPLAY_HISTORY_MAX``. Headers the replay
  dropped are not stored; the rest pass through the evidence redaction, so a
  re-opened tab never carries a credential (they come from a test identity).
* ``diff_exchanges`` compares two recorded exchanges side by side: request
  line, headers (added / removed / changed), status, length and a unified diff
  of the (already redacted) bodies. It sends no traffic.
"""

from __future__ import annotations

import difflib
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

MAX_BODY_STORED = 64 * 1024
MAX_DIFF_INPUT = 200 * 1024
MAX_DIFF_LINES = 400


def _model():
    from app.models.agent_replay_history import AgentReplayHistory

    return AgentReplayHistory


def keep_max() -> int:
    from app.core.config import settings

    return max(1, min(int(getattr(settings, "AGENT_REPLAY_HISTORY_MAX", 50) or 50), 500))


def view(row: Any) -> Dict[str, Any]:
    return {
        "id": row.id, "session_id": row.session_id,
        "original_evidence_id": row.original_evidence_id, "evidence_id": row.evidence_id,
        "method": row.method, "url": row.url, "headers": dict(row.request_headers or {}),
        "body": row.request_body or "", "identity": row.identity,
        "allow_state_change": bool(row.allow_state_change),
        "response_status": row.response_status, "response_length": row.response_length,
        "elapsed_s": row.elapsed_s, "label": row.label or "",
        "created_by": row.created_by or "",
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def record(db: Any, organization_id: int, session_id: str, *, original_id: str, result: Dict[str, Any],
           headers: Dict[str, Any], body: Optional[str], identity: str, allow_state_change: bool,
           label: str = "", by: str = "") -> Dict[str, Any]:
    """Store one replay (blocking) and prune the session's history."""
    from app.services.agent.evidence_store import redact_artifact
    from app.services.agent.traffic_workbench import sanitize_headers

    model = _model()
    kept, _dropped = sanitize_headers(headers)
    clean = redact_artifact({"headers": kept, "body": (body or "")[:MAX_BODY_STORED]})
    request = result.get("request") or {}
    response = result.get("response") or {}
    row = model(
        organization_id=int(organization_id), session_id=str(session_id),
        original_evidence_id=str(original_id), evidence_id=str(result.get("evidence_id") or ""),
        method=str(request.get("method") or "GET")[:10], url=str(request.get("url") or "")[:8000],
        request_headers=clean.get("headers") or {}, request_body=clean.get("body") or "",
        identity=(identity or "anonymous")[:40], allow_state_change=bool(allow_state_change),
        response_status=response.get("status") if isinstance(response.get("status"), int) else None,
        response_length=response.get("length") if isinstance(response.get("length"), int) else None,
        elapsed_s=(result.get("timing") or {}).get("elapsed_s"),
        label=(label or "")[:120] or None, created_by=(by or "")[:255], created_at=datetime.utcnow())
    db.add(row)
    db.commit()
    db.refresh(row)
    stale = (db.query(model.id).filter(model.organization_id == int(organization_id),
                                        model.session_id == str(session_id))
             .order_by(model.id.desc()).offset(keep_max()).all())
    if stale:
        db.query(model).filter(model.id.in_([r[0] for r in stale])).delete(synchronize_session=False)
        db.commit()
    return view(row)


def list_history(db: Any, organization_id: int, session_id: str, limit: int = 50) -> List[Dict[str, Any]]:
    model = _model()
    rows = (db.query(model).filter(model.organization_id == int(organization_id),
                                   model.session_id == str(session_id))
            .order_by(model.id.desc()).limit(max(1, min(int(limit), keep_max()))).all())
    return [view(r) for r in rows]


def delete(db: Any, organization_id: int, session_id: str, entry_id: int) -> bool:
    model = _model()
    changed = (db.query(model).filter(model.id == int(entry_id),
                                      model.organization_id == int(organization_id),
                                      model.session_id == str(session_id))
               .delete(synchronize_session=False))
    db.commit()
    return bool(changed)


def _header_diff(a: Dict[str, Any], b: Dict[str, Any]) -> List[Dict[str, Any]]:
    la = {str(k).lower(): (k, str(v)) for k, v in (a or {}).items()}
    lb = {str(k).lower(): (k, str(v)) for k, v in (b or {}).items()}
    out = []
    for key in sorted(set(la) | set(lb)):
        if key not in lb:
            out.append({"name": la[key][0], "change": "removed", "a": la[key][1][:500], "b": None})
        elif key not in la:
            out.append({"name": lb[key][0], "change": "added", "a": None, "b": lb[key][1][:500]})
        elif la[key][1] != lb[key][1]:
            out.append({"name": la[key][0], "change": "changed", "a": la[key][1][:500],
                        "b": lb[key][1][:500]})
    return out[:200]


def _pretty(text: str) -> str:
    stripped = (text or "").strip()
    if stripped[:1] in ("{", "["):
        try:
            return json.dumps(json.loads(stripped), indent=2, sort_keys=True)
        except ValueError:
            pass
    return text or ""


def _body_diff(a: str, b: str, name_a: str, name_b: str) -> Dict[str, Any]:
    cut = len(a) > MAX_DIFF_INPUT or len(b) > MAX_DIFF_INPUT
    pa, pb = _pretty(a[:MAX_DIFF_INPUT]), _pretty(b[:MAX_DIFF_INPUT])
    lines = list(difflib.unified_diff(pa.splitlines(), pb.splitlines(),
                                      fromfile=name_a, tofile=name_b, lineterm="", n=2))
    # JSON bodies are compared pretty-printed with sorted keys, so key order and
    # whitespace alone show as equal_normalized with no diff lines.
    return {"equal": a == b, "equal_normalized": pa == pb, "lines": lines[:MAX_DIFF_LINES],
            "lines_truncated": len(lines) > MAX_DIFF_LINES, "input_truncated": cut}


def diff_exchanges(store: Any, evidence_a: str, evidence_b: str) -> Dict[str, Any]:
    """Side-by-side comparison of two recorded exchanges (redacted views)."""
    from app.services.agent.traffic_workbench import TrafficError, exchange_detail

    if evidence_a == evidence_b:
        raise TrafficError(422, "Pick two different exchanges")
    da = exchange_detail(store, evidence_a)
    db_ = exchange_detail(store, evidence_b)
    ra, rb = da["request"], db_["request"]
    pa, pb = da["response"], db_["response"]
    return {
        "a": {"evidence_id": evidence_a, "method": ra["method"], "url": ra["url"],
              "identity": da["identity"], "status": pa["status"], "length": pa["length"],
              "elapsed_s": da["timing"]["elapsed_s"], "source": da["source"]},
        "b": {"evidence_id": evidence_b, "method": rb["method"], "url": rb["url"],
              "identity": db_["identity"], "status": pb["status"], "length": pb["length"],
              "elapsed_s": db_["timing"]["elapsed_s"], "source": db_["source"]},
        "request_line_equal": (ra["method"], ra["url"]) == (rb["method"], rb["url"]),
        "status_equal": pa["status"] == pb["status"],
        "request_headers": _header_diff(ra["headers"], rb["headers"]),
        "response_headers": _header_diff(pa["headers"], pb["headers"]),
        "request_body": _body_diff(ra["body"], rb["body"], "a/request", "b/request"),
        "response_body": _body_diff(pa["body"], pb["body"], "a/response", "b/response"),
        "truncated": bool(ra["truncated"] or rb["truncated"] or pa["truncated"] or pb["truncated"]),
        "note": "Redacted views of recorded traffic; no request was sent.",
    }


__all__ = ["record", "list_history", "delete", "diff_exchanges", "view", "keep_max"]
