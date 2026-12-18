"""Scoped negatives and closed-hypothesis discipline (ARTEX phase 7b).

After ARTEX's ``fact_scope.go``, ``observation_blindspots.go`` and
``hypothesis.go`` (ideas only):

* A kill can carry an ``observation_scope``: the host, path, method and
  identity it was observed under, the status code, and the dimensions it did
  not test (``untested_dimensions``, e.g. ``identity:admin``, ``method:POST``).
  It then rules out only that tuple: coverage records the kill for that
  identity and method, and a kill with untested dimensions is listed as a
  *blindspot* in the commander's brain view instead of silently closing the
  surface.
* A kill records a ``close_reason`` category.
* A card created after a kill that repeats the killed direction (same target,
  specialist, parameter and identity; methodology equal or unset) is closed as
  ``variant_of_killed`` unless it carries new evidence (a parent finding, a
  chain, a manual card) or the kill left untested dimensions. Reopening a
  killed card needs a ``reopen_reason`` and ``new_evidence``.
  ``AGENT_KILLED_VARIANT_GUARD`` (default on) turns the variant check off.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

CLOSE_REASONS = (
    "negative_sweep",   # the technique was run across the surface and was clean
    "waf_block",        # a WAF or edge filter answered, not the application
    "auth_wall",        # an authentication/authorization wall stopped the test
    "not_present",      # the feature, parameter or component is not there
    "state_changed",    # the target changed under the test (data, session, deploy)
    "out_of_scope",     # continuing would leave the authorized scope
    "variant_of_killed",  # set by the guard below
    "unspecified",
)

_MAX_DIMENSIONS = 8
# A card from these sources brings its own evidence and is never a mere variant.
_EVIDENCED_SOURCES = {"finding", "chain", "manual"}


def normalize_close_reason(value: Any) -> str:
    text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    return text if text in CLOSE_REASONS else "unspecified"


def normalize_observation_scope(raw: Any) -> Dict[str, Any]:
    """A clean observation_scope dict, or {} when nothing usable was given."""
    if not isinstance(raw, dict):
        return {}
    out: Dict[str, Any] = {}
    target = str(raw.get("url") or raw.get("path") or "").strip()
    host = str(raw.get("host") or "").strip().lower()
    path = target
    if target.startswith(("http://", "https://")):
        parts = urlsplit(target)
        host = host or (parts.netloc or "").lower()
        path = parts.path or "/"
    if path and not path.startswith("/"):
        path = "/" + path
    if host:
        out["host"] = host[:200]
    if path:
        out["path"] = path.split("?", 1)[0][:300]
    method = str(raw.get("method") or "").strip().upper()
    if method:
        out["method"] = method[:10]
    identity = str(raw.get("identity") or raw.get("actor") or "").strip()
    if identity:
        out["identity"] = identity[:80]
    try:
        code = int(raw.get("status_code")) if raw.get("status_code") not in (None, "") else None
    except (TypeError, ValueError):
        code = None
    if code is not None:
        out["status_code"] = code
    dims = raw.get("untested_dimensions") or []
    if isinstance(dims, str):
        dims = [dims]
    clean = [str(d).strip()[:80] for d in dims if str(d or "").strip()]
    if clean:
        out["untested_dimensions"] = list(dict.fromkeys(clean))[:_MAX_DIMENSIONS]
    return out


def describe_scope(scope: Dict[str, Any]) -> str:
    """'anonymous GET host/path (403)' for a scope dict."""
    bits = [scope.get("identity") or "", scope.get("method") or "",
            f"{scope.get('host', '')}{scope.get('path', '')}"]
    text = " ".join(b for b in bits if b)
    if scope.get("status_code") is not None:
        text += f" ({scope['status_code']})"
    return text or "unscoped"


def _get(h: Any, name: str, default: Any = "") -> Any:
    if isinstance(h, dict):
        return h.get(name, default)
    return getattr(h, name, default)


def blindspots(brain: Any, limit: int = 8) -> List[Dict[str, Any]]:
    """Killed cards whose scope still names untested dimensions, newest first."""
    rows = []
    for h in _get(brain, "hypotheses", []) or []:
        if _get(h, "status") != "killed":
            continue
        scope = _get(h, "observation_scope", {}) or {}
        dims = scope.get("untested_dimensions") if isinstance(scope, dict) else None
        if not dims:
            continue
        rows.append({
            "id": _get(h, "id"),
            "title": str(_get(h, "title"))[:100],
            "tested": describe_scope(scope),
            "untested": list(dims),
            "closed_at": _get(h, "closed_at") or _get(h, "updated_at"),
        })
    rows.sort(key=lambda r: str(r["closed_at"] or ""), reverse=True)
    return rows[:limit]


def format_blindspots(brain: Any) -> List[str]:
    rows = blindspots(brain)
    if not rows:
        return []
    lines = ["Blindspots (killed only for the tested scope; the rest is still open):"]
    for r in rows:
        lines.append(f"  - id={r['id']} {r['title']} — tested {r['tested']}; "
                     f"untested: {', '.join(r['untested'])}")
    return lines


def _norm_target(value: str) -> str:
    text = str(value or "").strip().lower()
    if text.startswith(("http://", "https://")):
        parts = urlsplit(text)
        text = (parts.netloc or "") + (parts.path or "/")
    return text.split("?", 1)[0].rstrip("/") or "/"


def _variant_of(card: Any, killed: Any) -> bool:
    if _norm_target(_get(card, "target")) != _norm_target(_get(killed, "target")):
        return False
    for name in ("specialist", "parameter", "identity"):
        if str(_get(card, name) or "").strip().lower() != str(_get(killed, name) or "").strip().lower():
            return False
    a, b = _get(card, "methodology_id") or "", _get(killed, "methodology_id") or ""
    return not a or not b or a == b


def variant_guard_enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_KILLED_VARIANT_GUARD", True))
    except Exception:
        return True


def suppress_killed_variants(brain: Any) -> List[str]:
    """Close open cards created after a kill that only repeat it. Returns their ids."""
    if not variant_guard_enabled():
        return []
    hyps = list(_get(brain, "hypotheses", []) or [])
    killed = [
        h for h in hyps
        if _get(h, "status") == "killed"
        and _get(h, "close_reason") != "variant_of_killed"
        and not ((_get(h, "observation_scope", {}) or {}).get("untested_dimensions"))
    ]
    if not killed:
        return []
    closed: List[str] = []
    now = datetime.now(timezone.utc).isoformat()
    for card in hyps:
        if _get(card, "status") != "open" or _get(card, "reopen_reason"):
            continue
        if _get(card, "parent_finding") or _get(card, "source") in _EVIDENCED_SOURCES:
            continue
        created = str(_get(card, "created_at") or "")
        for k in killed:
            if _get(k, "id") == _get(card, "id"):
                continue
            closed_at = str(_get(k, "closed_at") or _get(k, "updated_at") or "")
            if not closed_at or created <= closed_at or not _variant_of(card, k):
                continue
            note = (f"Not run: repeats killed card {_get(k, 'id')} "
                    f"({_get(k, 'close_reason') or 'unspecified'}). Reopen with "
                    "update_hypothesis(status='open', reopen_reason=..., new_evidence=...) "
                    "if something material changed.")
            if isinstance(card, dict):
                card.update(status="killed", close_reason="variant_of_killed",
                            evidence=note, closed_at=now, updated_at=now)
            else:
                card.status = "killed"
                card.close_reason = "variant_of_killed"
                card.evidence = note
                card.closed_at = now
                card.updated_at = now
            closed.append(str(_get(card, "id")))
            logger.info("killed-variant guard closed %s (repeats %s)",
                        _get(card, "id"), _get(k, "id"))
            break
    return closed


def reopen_error(card: Any, status: str, reopen_reason: str, new_evidence: str) -> Optional[str]:
    """Why a status change may not reopen this card, or None."""
    if _get(card, "status") != "killed" or status not in ("open", "in_progress"):
        return None
    if str(reopen_reason or "").strip() and str(new_evidence or "").strip():
        return None
    return ("Reopening a killed hypothesis needs reopen_reason (why its close_reason "
            f"'{_get(card, 'close_reason') or 'unspecified'}' no longer holds) and new_evidence "
            "(the new fact, finding or evidence id). Rephrasing or 'one more try' is not new.")
