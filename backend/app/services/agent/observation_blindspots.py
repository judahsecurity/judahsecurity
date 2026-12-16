"""Open observation blind spots for the planner (h1).

``record_fact`` stores an ``observation_scope`` with the dimensions that were
*not* tested ("POST", "admin role", "JSON body"). The planner's fact list only
shows the newest facts, so a scoped negative recorded early in a run scrolls
out of view and its untested dimensions are forgotten. This module keeps them
visible as one bounded block in the planner's per-turn input:

* **Deduped by scope.** One entry per (host, path, method, actor). Host and
  method compare case-insensitively; path and actor keep their case (two
  actors that differ only in case are different identities). A scope with
  neither host nor path is indeterminate: it keeps its own entry and can never
  be resolved or superseded.
* **Resolved only by a confirmed positive.** An open blind spot closes when a
  newer ``positive`` fact on the same scope is confirmed (``verified`` or
  ``confidence=observed``) and lists no untested dimensions of its own.
  Negative, neutral or inferred facts without dimensions never close one.
* **Superseded by a newer conclusive update.** A newer confirmed positive or
  observed negative on the same scope that carries its own
  ``untested_dimensions`` replaces the older list. A neutral or inferred fact
  with dimensions is shown, but older entries for the scope stay visible.
* **Redacted and bounded.** Credentials in a URL authority, query strings,
  fragments, bearer/basic/cookie actor values and key-like dimension values are
  removed before rendering. Items, dimensions per item, field length and the
  total body size are capped, and any cut is stated in a truncation note.
* **Framed as data.** The body is wrapped in the nonce-tagged untrusted-data
  frame (``content_shield.DataEnvelope``): facts quote target content.
* **Fail safe.** Any error yields no block; it never stops a turn.

Idea from ARTEX (agent/observation_blindspots.go, agent/fact_scope.go);
independent implementation.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

SCAN_LIMIT = 500
MAX_ITEMS = 12
MAX_DIMS = 8
MAX_HOST_CHARS = 80
MAX_PATH_CHARS = 96
MAX_ACTOR_CHARS = 48
MAX_DIM_CHARS = 48
MAX_BODY_BYTES = 1600
_FOOTER_RESERVE = 96
REDACTED = "[redacted]"

HEADER = (
    "## Open observation blind spots\n"
    "Untested dimensions declared in record_fact observation_scope (newest per host, path, "
    "method and actor; from up to {scan} recent facts; at most {items} items, {dims} "
    "dimensions each, {cap} bytes). A blind spot closes only when a confirmed positive "
    "fact on the same scope lists no untested dimensions. It is not reconciled with the "
    "coverage ledger: check before re-testing."
)


@dataclass
class BlindSpot:
    fact_id: Any
    outcome: str
    host: str = ""
    path: str = ""
    method: str = ""
    actor: str = ""
    status_code: Optional[int] = None
    dims: List[str] = field(default_factory=list)
    omitted_dims: int = 0


# ---------------------------------------------------------------------------
# scope comparison
# ---------------------------------------------------------------------------


def scope_key(fact: Dict[str, Any]) -> Optional[str]:
    """Internal dedupe key, or None when the scope is indeterminate.

    Built from the raw (unredacted) fields so two scopes that only redact to
    the same text never collide."""
    host = str(fact.get("host") or "").strip().lower()
    path = str(fact.get("path") or "").strip()
    if not host and not path:
        return None
    method = str(fact.get("method") or "").strip().upper()
    actor = str(fact.get("actor") or "").strip()
    return "\x00".join((host, path, method, actor))


def _confirmed(fact: Dict[str, Any]) -> bool:
    return bool(fact.get("verified")) or str(fact.get("confidence") or "") == "observed"


def _resolves(fact: Dict[str, Any]) -> bool:
    return str(fact.get("outcome") or "") == "positive" and _confirmed(fact)


def _supersedes(fact: Dict[str, Any]) -> bool:
    outcome = str(fact.get("outcome") or "")
    if outcome == "positive":
        return _confirmed(fact)
    if outcome == "negative":
        return str(fact.get("confidence") or "") == "observed" or bool(fact.get("verified"))
    return False


# ---------------------------------------------------------------------------
# redaction
# ---------------------------------------------------------------------------

_AUTH_SCHEME = re.compile(r"^\s*(bearer|basic|token|digest|negotiate|apikey|api-key)\b[\s:=]+\S.*$",
                          re.IGNORECASE)
_COOKIE_PREFIX = re.compile(r"^\s*(cookie|set-cookie|authorization|x-api-key|api-key)\s*[:=]\s*\S",
                            re.IGNORECASE)
_PAIR = re.compile(r"([A-Za-z0-9_.\-]{1,40})\s*([=:])\s*([^\s;,&]+)")
_KEYISH_NAME = re.compile(
    r"(?:pass(?:word|wd)?|secret|token|api[_-]?key|apikey|key|auth|session|sess|sid|cookie|"
    r"jwt|bearer|credential|signature|sig|otp|code)", re.IGNORECASE)
_LONG_TOKEN = re.compile(r"\b[A-Za-z0-9_\-+/=.]{24,}\b")
_JWTISH = re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]*)?")


def _strip_userinfo(text: str) -> str:
    """Drop ``user:pass@`` from a host or from a URL embedded in a field."""
    def _url(match: re.Match) -> str:
        url = match.group(0)
        try:
            parts = urlsplit(url)
        except ValueError:
            return REDACTED
        netloc = parts.netloc.rsplit("@", 1)[-1] if "@" in parts.netloc else parts.netloc
        rebuilt = f"{parts.scheme}://{netloc}{parts.path}"
        if parts.query:
            rebuilt += "?" + REDACTED
        if parts.fragment:
            rebuilt += "#" + REDACTED
        return rebuilt

    text = re.sub(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s]+", _url, text)
    return text


def _generic(text: str) -> str:
    """Typed secret/PII redaction shared with the rest of the agent."""
    try:
        from app.services.agent.content_shield import redact_sensitive

        text, _ = redact_sensitive(text)
    except Exception:
        pass
    text = _JWTISH.sub(REDACTED, text)
    return text


def safe_host(value: Any) -> str:
    host = str(value or "").strip()
    if "://" in host:
        try:
            host = urlsplit(host).netloc
        except ValueError:
            host = ""
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    host = host.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    return _generic(host.lower())


def safe_path(value: Any) -> str:
    path = _strip_userinfo(str(value or "").strip())
    if "://" in path:
        return _generic(path)
    out = path.split("?", 1)[0].split("#", 1)[0]
    if "?" in path:
        out += "?" + REDACTED
    elif "#" in path:
        out += "#" + REDACTED
    # Matrix params and inline key=value segments (";jsessionid=...").
    out = re.sub(r";[^/?#]*", ";" + REDACTED, out)
    return _generic(out)


def _redact_pair(match: re.Match) -> str:
    """``name=value``: drop the value when the name is key-like or the value is long."""
    name, sep, val = match.group(1), match.group(2), match.group(3)
    if _KEYISH_NAME.search(name) or len(val) >= 16:
        return f"{name}{sep}{REDACTED}"
    return match.group(0)


def safe_actor(value: Any) -> str:
    actor = str(value or "").strip()
    if not actor:
        return ""
    scheme = _AUTH_SCHEME.match(actor)
    if scheme:
        return f"{scheme.group(1)} {REDACTED}"
    if _COOKIE_PREFIX.match(actor):
        name = actor.split(":", 1)[0].split("=", 1)[0].strip()
        return f"{name}: {REDACTED}"
    actor = _strip_userinfo(actor)
    actor = _PAIR.sub(_redact_pair, actor)
    actor = _LONG_TOKEN.sub(REDACTED, actor)
    return _generic(actor)


def safe_dimension(value: Any) -> str:
    dim = _strip_userinfo(str(value or "").strip())
    if not dim:
        return ""

    dim = _PAIR.sub(_redact_pair, dim)
    scheme = re.search(r"\b(bearer|basic)\s+\S+", dim, re.IGNORECASE)
    if scheme:
        dim = dim[:scheme.start()] + f"{scheme.group(1)} {REDACTED}" + dim[scheme.end():]
    dim = _LONG_TOKEN.sub(REDACTED, dim)
    return _generic(dim)


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[:limit - 3].rstrip() + "..."


def _clip_bytes(text: str, limit: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    if limit <= 3:
        return "..."[:max(0, limit)]
    cut = raw[:limit - 3].decode("utf-8", errors="ignore")
    return cut.rstrip(" ;,") + "..."


# ---------------------------------------------------------------------------
# collection
# ---------------------------------------------------------------------------


def collect(facts: Iterable[Dict[str, Any]], limit: int = MAX_ITEMS) -> Tuple[List[BlindSpot], int]:
    """Open blind spots from facts ordered **newest first**.

    Returns ``(items, omitted)`` where ``omitted`` counts open blind spots past
    ``limit``."""
    resolved: set = set()
    out: List[BlindSpot] = []
    omitted = 0
    for fact in facts or []:
        if not isinstance(fact, dict):
            continue
        dims = [str(d) for d in (fact.get("untested_dimensions") or []) if str(d or "").strip()]
        key = scope_key(fact)
        if not dims:
            if key is not None and _resolves(fact):
                resolved.add(key)
            continue
        if key is not None:
            if key in resolved:
                continue
            if _supersedes(fact):
                resolved.add(key)
        safe_dims = [d for d in (safe_dimension(x) for x in dims) if d]
        if not safe_dims:
            continue
        if len(out) >= limit:
            omitted += 1
            continue
        status = fact.get("status_code")
        out.append(BlindSpot(
            fact_id=fact.get("id"),
            outcome=str(fact.get("outcome") or ""),
            host=safe_host(fact.get("host")),
            path=safe_path(fact.get("path")),
            method=str(fact.get("method") or "").strip().upper()[:16],
            actor=safe_actor(fact.get("actor")),
            status_code=status if isinstance(status, int) else None,
            dims=safe_dims[:MAX_DIMS],
            omitted_dims=max(0, len(safe_dims) - MAX_DIMS),
        ))
    return out, omitted


def _line(item: BlindSpot) -> str:
    scope = []
    if item.host:
        scope.append("host=" + _clip(item.host, MAX_HOST_CHARS))
    if item.path:
        scope.append("path=" + _clip(item.path, MAX_PATH_CHARS))
    if item.method:
        scope.append("method=" + item.method)
    if item.actor:
        scope.append("actor=" + _clip(item.actor, MAX_ACTOR_CHARS))
    if item.status_code is not None:
        scope.append(f"status={item.status_code}")
    if item.outcome in ("positive", "negative", "neutral"):
        scope.append("outcome=" + item.outcome)
    dims = [_clip(d, MAX_DIM_CHARS) for d in item.dims[:MAX_DIMS]]
    extra = item.omitted_dims + max(0, len(item.dims) - MAX_DIMS)
    line = f"- fact {item.fact_id}"
    if scope:
        line += " (" + ", ".join(scope) + ")"
    line += ": untested: " + "; ".join(dims)
    if extra:
        line += f" (+{extra} more dimensions)"
    return line


def render(items: List[BlindSpot], omitted: int = 0, env: Any = None) -> str:
    """The planner block, or "" when there is nothing open."""
    if not items:
        return ""
    from app.services.agent.content_shield import DataEnvelope, neutralize_markers

    env = env or DataEnvelope()
    omitted = max(0, int(omitted or 0))
    lines: List[str] = []
    for item in items:
        if len(lines) >= MAX_ITEMS:
            omitted += 1
            continue
        # Neutralise before measuring so the frame cannot grow past the cap.
        lines.append(neutralize_markers(_line(item)))
    soft = MAX_BODY_BYTES - _FOOTER_RESERVE
    kept: List[str] = []
    used = 0
    truncated = False
    for index, line in enumerate(lines):
        size = len(line.encode("utf-8"))
        if not kept:
            if size > soft:
                line = _clip_bytes(line, soft)
                truncated = True
                size = len(line.encode("utf-8"))
            kept.append(line)
            used = size
            continue
        if used + 1 + size > soft:
            truncated = True
            omitted += len(lines) - index
            break
        kept.append(line)
        used += 1 + size
    if omitted:
        kept.append(f"... (+{omitted} more open blind spots not shown; capped at {MAX_ITEMS} "
                    f"items / {MAX_BODY_BYTES} bytes; use list_facts for the rest)")
    elif truncated:
        kept.append(f"... (truncated to the {MAX_BODY_BYTES}-byte cap)")
    header = HEADER.format(scan=SCAN_LIMIT, items=MAX_ITEMS, dims=MAX_DIMS, cap=MAX_BODY_BYTES)
    return f"{header}\n{env.intro()}\n{env.wrap(chr(10).join(kept), 'observation_blindspots')}"


# ---------------------------------------------------------------------------
# session entry points
# ---------------------------------------------------------------------------


def enabled() -> bool:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return True
    return bool(getattr(settings, "AGENT_PLANNER_BLINDSPOTS", True))


def recent_facts(organization_id: int, session_id: str, limit: int = SCAN_LIMIT,
                 db: Any = None) -> List[Dict[str, Any]]:
    """Newest facts of the session that carry any observation scope (blocking)."""
    from app.services.agent import engine_store
    from app.services.agent.fact_store import _model, to_dict

    model = _model()
    with engine_store.session(db) as s:
        rows = (s.query(model)
                .filter(model.organization_id == int(organization_id),
                        model.session_id == str(session_id))
                .order_by(model.id.desc())
                .limit(max(1, min(int(limit), SCAN_LIMIT))).all())
        return [to_dict(r) for r in rows]


def collect_for_session(organization_id: Any, session_id: Any,
                        db: Any = None) -> Tuple[List[BlindSpot], int]:
    """(items, omitted) for a session; ([], 0) on any error (blocking)."""
    if not organization_id or not session_id:
        return [], 0
    try:
        return collect(recent_facts(int(organization_id), str(session_id), db=db))
    except Exception:
        logger.debug("observation blind spots skipped", exc_info=True)
        return [], 0


def block_for_session(organization_id: Any, session_id: Any, db: Any = None) -> str:
    """The rendered block for a session, "" when off, empty or on error (blocking)."""
    if not enabled():
        return ""
    try:
        items, omitted = collect_for_session(organization_id, session_id, db=db)
        return render(items, omitted)
    except Exception:
        logger.debug("observation blind spot block skipped", exc_info=True)
        return ""


__all__ = ["BlindSpot", "block_for_session", "collect", "collect_for_session", "enabled",
           "recent_facts", "render", "safe_actor", "safe_dimension", "safe_host", "safe_path",
           "scope_key"]
