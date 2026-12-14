"""Recorded worker activity: every tool call a David worker makes.

The recording is the evidence base for the rest of the core:

* a fact is ``observed`` only when its evidence line appears verbatim in a
  recorded activity's output (``goal_gate.fact_proves``);
* a finding is bound to the activities it cites, and every quote it makes
  must appear verbatim in one of their responses;
* the stall detectors and the per-host mutation rules read the HTTP
  signature (method, host, path, status, body length and hash).

Outputs are stored capped; nothing here interprets target text as
instructions. Callers frame it before any model reads it.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.models.david_exploration import DavidActivity

OUTPUT_CAP = 64_000
READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Tools that send state-changing traffic whatever their arguments say.
ALWAYS_MUTATING_TOOLS = frozenset({
    "run_intruder_batch",
    "test_race_condition",
    "test_credential_spray",
    "scoped_race_assigned",
    "scoped_csrf_assigned",
    "scoped_stored_xss_assigned",
    "sandbox_shell",
    "run_custom_probe",
})
# Tools whose ``method`` argument decides whether they mutate.
METHOD_TOOLS = frozenset({"replay_http_request", "compare_requests", "mutate_captured_request"})


@dataclass(frozen=True)
class ResponseSig:
    """What a response looked like, for comparing calls."""

    method: str = ""
    host: str = ""
    path: str = ""
    status: Optional[int] = None
    body_len: Optional[int] = None
    body_sha: str = ""

    @property
    def shape(self) -> tuple[Optional[int], Optional[int], str]:
        return (self.status, self.body_len, self.body_sha)


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def host_of(value: str) -> str:
    v = (value or "").strip()
    if not v:
        return ""
    if "://" not in v:
        v = "http://" + v
    return (urlsplit(v).hostname or "").lower()


def target_url(args: Dict[str, Any]) -> str:
    """The URL a tool call addresses, from its usual argument names."""
    for key in ("url", "target", "target_url", "base_url", "endpoint"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for key in ("targets", "urls"):
        val = args.get(key)
        if isinstance(val, list) and val and isinstance(val[0], str):
            return str(val[0])
    return ""


def call_method(tool: str, args: Dict[str, Any]) -> str:
    if tool in METHOD_TOOLS:
        return str(args.get("method") or "GET").upper()
    return ""


def is_mutating(tool: str, args: Dict[str, Any]) -> bool:
    if tool in ALWAYS_MUTATING_TOOLS:
        return True
    if tool == "browser":
        from app.services.agent.david.browser import is_mutating_action

        return is_mutating_action(str(args.get("action") or ""))
    method = call_method(tool, args)
    return bool(method) and method not in READ_ONLY_METHODS


def _as_dict(output: Any) -> Dict[str, Any]:
    if isinstance(output, dict):
        return dict(output)  # type: ignore[arg-type]
    if isinstance(output, str):
        try:
            data = json.loads(output)
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}  # type: ignore[return-value]
    return {}


def response_sig(tool: str, args: Dict[str, Any], output: Any) -> ResponseSig:
    """The HTTP signature of a call, when its output carries one."""
    url = target_url(args)
    data = _as_dict(output)
    resp = data.get("response")
    method = call_method(tool, args)
    if isinstance(resp, dict):
        r: Dict[str, Any] = resp  # type: ignore[assignment]
        body = str(r.get("body_preview") or r.get("body") or "")
        status = r.get("status")
        length = r.get("length")
        resp_url = str(r.get("url") or url)
        parts = urlsplit(resp_url if "://" in resp_url else "http://" + resp_url)
        return ResponseSig(
            method=method or "GET",
            host=(parts.hostname or "").lower(),
            path=parts.path or "/",
            status=int(status) if isinstance(status, int) else None,
            body_len=int(length) if isinstance(length, int) else len(body),
            body_sha=sha(body),
        )
    parts = urlsplit(url if "://" in url else "http://" + url) if url else None
    return ResponseSig(
        method=method,
        host=(parts.hostname or "").lower() if parts else "",
        path=(parts.path or "/") if parts else "",
    )


def output_text(result: Any) -> str:
    """The text a tool returned, from the chokepoint's result shape."""
    if isinstance(result, dict):
        r: Dict[str, Any] = result  # type: ignore[assignment]
        out = r.get("output")
        if out is None:
            out = r.get("error", "")
        return out if isinstance(out, str) else json.dumps(out, default=str)
    return result if isinstance(result, str) else json.dumps(result, default=str)


def evidence_id_of(output: str) -> str:
    data = _as_dict(output)
    ev = data.get("evidence_id")
    return str(ev)[:64] if ev else ""


def record(
    db: Session,
    run_id: str,
    intent_id: str,
    tool: str,
    args: Dict[str, Any],
    result: Any,
) -> DavidActivity:
    """Store one call and return the row (its id is the citation key)."""
    text = output_text(result)
    ok = bool(result.get("success")) if isinstance(result, dict) else bool(text)  # type: ignore[union-attr]
    sig = response_sig(tool, args, text)
    row = DavidActivity(
        id="act_" + uuid.uuid4().hex[:20],
        run_id=run_id,
        intent_id=intent_id or "",
        tool=tool[:80],
        args=_safe_args(args),
        ok=1 if ok else 0,
        output=text[:OUTPUT_CAP],
        output_sha=sha(text),
        evidence_id=evidence_id_of(text),
        method=sig.method[:12],
        host=sig.host[:255],
        path=sig.path[:500],
        status=sig.status,
        body_len=sig.body_len,
        body_sha=sig.body_sha if sig.status is not None else "",
        mutating=1 if is_mutating(tool, args) else 0,
    )
    db.add(row)
    db.commit()
    return row


# Tool name on rows that record one HTTP exchange a probe sent through the
# recording proxy (sandbox_shell, run_custom_probe). Each is citable proof.
PROBE_EXCHANGE_TOOL = "probe_exchange"
PROBE_TOOLS = frozenset({"sandbox_shell", "run_custom_probe"})
PROBE_EXCHANGES_MAX = 20


def exchange_text(method: str, url: str, request_body: str, status: Optional[int],
                  headers: Dict[str, Any], body: str) -> str:
    """A readable HTTP transcript: quotes from the body match it verbatim."""
    lines = [f"{method} {url}"]
    if request_body:
        lines += ["", request_body]
    lines += ["", f"HTTP {status if status is not None else '?'}"]
    lines += [f"{k}: {v}" for k, v in list(headers.items())[:40]]
    lines += ["", body]
    return "\n".join(lines)


def record_exchange(
    db: Session, run_id: str, intent_id: str, *, via: str, parent_id: str,
    evidence_id: str, method: str, url: str, status: Optional[int],
    headers: Dict[str, Any], body: str, request_body: str = "",
) -> DavidActivity:
    """Store one proxied probe exchange as its own activity row."""
    method = (method or "GET").upper()
    text = exchange_text(method, url, request_body, status, headers, body)
    parts = urlsplit(url if "://" in url else "http://" + url)
    row = DavidActivity(
        id="act_" + uuid.uuid4().hex[:20],
        run_id=run_id,
        intent_id=intent_id or "",
        tool=PROBE_EXCHANGE_TOOL,
        args={"via": via, "parent_activity": parent_id, "method": method, "url": url[:2000]},
        ok=1 if isinstance(status, int) and status > 0 else 0,
        output=text[:OUTPUT_CAP],
        output_sha=sha(text),
        evidence_id=(evidence_id or "")[:64],
        method=method[:12],
        host=(parts.hostname or "").lower()[:255],
        path=(parts.path or "/")[:500],
        status=status if isinstance(status, int) and status > 0 else None,
        body_len=len(body),
        body_sha=sha(body) if isinstance(status, int) and status > 0 else "",
        mutating=0 if method in READ_ONLY_METHODS else 1,
    )
    db.add(row)
    db.commit()
    return row


def record_browser(
    db: Session, run_id: str, intent_id: str, args: Dict[str, Any], *,
    ok: bool, text: str, url: str, status: Optional[int], mutating: bool,
) -> DavidActivity:
    """Store one run-browser action: its page URL and document status make it citable."""
    parts = urlsplit(url if "://" in url else "http://" + url) if url else None
    action = str(args.get("action") or "").lower()
    row = DavidActivity(
        id="act_" + uuid.uuid4().hex[:20],
        run_id=run_id,
        intent_id=intent_id or "",
        tool="browser",
        args=_safe_args(args),
        ok=1 if ok else 0,
        output=text[:OUTPUT_CAP],
        output_sha=sha(text),
        evidence_id="",
        method=("BROWSER" if mutating else "GET")[:12] if action else "",
        host=((parts.hostname or "").lower() if parts else "")[:255],
        path=((parts.path or "/") if parts else "")[:500],
        status=status if ok and isinstance(status, int) and status > 0 else None,
        body_len=len(text),
        body_sha=sha(text),
        mutating=1 if mutating else 0,
    )
    db.add(row)
    db.commit()
    return row


def _safe_args(args: Dict[str, Any]) -> Dict[str, Any]:
    try:
        return json.loads(json.dumps(args, default=str)[:8000])
    except Exception:
        return {"_unserializable": True}


def get(db: Session, run_id: str, activity_id: str) -> Optional[DavidActivity]:
    return (
        db.query(DavidActivity)
        .filter(DavidActivity.run_id == run_id, DavidActivity.id == activity_id)
        .first()
    )


def for_intent(db: Session, run_id: str, intent_id: str, limit: int = 200) -> List[DavidActivity]:
    return (
        db.query(DavidActivity)
        .filter(DavidActivity.run_id == run_id, DavidActivity.intent_id == intent_id)
        .order_by(DavidActivity.created_at.asc())
        .limit(limit)
        .all()
    )


QUOTE_MIN_CHARS = 4
QUOTE_MAX_LINES = 20


def _squash(text: str) -> str:
    return " ".join((text or "").split())


def quote_in(text: str, quote: str, *, min_chars: int = QUOTE_MIN_CHARS) -> bool:
    """A quote counts only if it is long enough and appears verbatim.

    Whitespace is normalized on both sides (a line wrapped or re-indented by
    a tool is the same text); nothing else is: case, punctuation and markup
    must match exactly. A quote of more than ``QUOTE_MAX_LINES`` lines is
    a pasted block, not a citation, and is refused.
    """
    q = (quote or "").strip()
    if len(q.splitlines()) > QUOTE_MAX_LINES:
        return False
    sq = _squash(q)
    return len(sq) >= min_chars and (q in (text or "") or sq in _squash(text))
