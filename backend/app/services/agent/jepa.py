"""Record and score HTTP exchanges for the world-model sidecar (shadow mode).

ARTEX's optional JEPA sidecar (github.com/BaaRai/ARTEX, docs/jepa.md) learns
which requests change nothing or get refused, from secret-free descriptions
of recorded exchanges. Prowl's counterpart:

* ``canonical(record)`` reduces one recorded HTTP exchange to typed values
  only: method, a hash of the route template (ids collapsed), parameter count,
  probe kind, identity kind, status, length and latency buckets, content
  family. No URL, header value, cookie, token or body text.
* Each exchange is paired with the previous exchange on the same route; the
  pair is the training example (``context`` -> ``target``).
* With ``AGENT_JEPA_RECORD`` on, pairs are appended to a JSONL archive under
  ``AGENT_JEPA_ARCHIVE_DIR`` (one file per run) for ``jepa_sidecar/train.py``.
* With ``AGENT_JEPA_MODE=shadow`` and ``AGENT_JEPA_URL`` set, pairs are sent to
  the scorer, and only calibration is kept (``brain["jepa"]``): Brier scores
  of the refused / no-change predictions against what happened, and mean
  surprise. Nothing the agent does changes.

``active`` (ARTEX's hint nodes and held calls) is not implemented; it is
treated as ``shadow``. Calls to the scorer have a short deadline and a 30 s
circuit breaker, so a slow or dead sidecar never slows a run.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

logger = logging.getLogger(__name__)

MAX_PAIRS_PER_PASS = 200
BREAKER_SECONDS = 30.0
HIGH_SURPRISE = 3.0
_ID_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.I)
_breaker_until = 0.0


def _setting(name: str, default: Any) -> Any:
    try:
        from app.core.config import settings

        return getattr(settings, name, default)
    except Exception:
        return default


def mode() -> str:
    raw = str(_setting("AGENT_JEPA_MODE", "off") or "off").strip().lower()
    if raw == "active":
        return "shadow"  # active mode is not implemented; never act on predictions
    return raw if raw in ("off", "shadow") else "off"


def recording() -> bool:
    return bool(_setting("AGENT_JEPA_RECORD", False))


def _bucket(value: float) -> int:
    return 0 if value <= 0 else min(20, int(math.log2(value + 1)))


def _route(host: str, path: str) -> str:
    template = "/".join("{id}" if _ID_SEGMENT.match(seg) else seg
                        for seg in (path or "/").split("/"))
    return hashlib.sha256(f"{host.lower()}{template}".encode()).hexdigest()[:12]


def _content(headers: Any) -> str:
    ctype = ""
    if isinstance(headers, Mapping):
        ctype = str(next((v for k, v in headers.items() if str(k).lower() == "content-type"), ""))
    ctype = ctype.lower()
    for family in ("html", "json", "xml"):
        if family in ctype:
            return family
    if ctype.startswith("text/"):
        return "text"
    return "other" if ctype else "none"


def canonical(record: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Typed, secret-free description of one recorded exchange, or None."""
    payload = record.get("payload")
    if not isinstance(payload, Mapping):
        return None
    request, response = payload.get("request"), payload.get("response")
    if not isinstance(request, Mapping) or not isinstance(response, Mapping):
        return None
    url = str(request.get("url") or record.get("target") or "")
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return None
    try:
        status = int(response.get("status"))
    except (TypeError, ValueError):
        return None
    length = response.get("length")
    if not isinstance(length, (int, float)):
        body = response.get("body") if response.get("body") is not None else response.get("body_preview")
        length = len(body) if isinstance(body, str) else 0
    try:
        elapsed_ms = float(response.get("elapsed_s") or 0) * 1000
    except (TypeError, ValueError):
        elapsed_ms = 0.0
    identity = str(record.get("identity") or request.get("identity") or "anonymous")
    probe = str(record.get("test_type") or "")
    return {
        "method": str(request.get("method") or "GET").upper()[:8],
        "route": _route(parts.netloc, parts.path),
        "params": len(parse_qsl(parts.query, keep_blank_values=True)),
        "body": bool(request.get("body") or request.get("body_len")),
        "probe": hashlib.sha256(probe.encode()).hexdigest()[:8] if probe else "none",
        "identity": "anonymous" if identity in ("", "anonymous") else "authenticated",
        "status": status,
        "length_bucket": _bucket(float(length)),
        "latency_bucket": _bucket(elapsed_ms),
        "content": _content(response.get("headers")),
    }


def pairs_from(records: Iterable[Mapping[str, Any]], last: Dict[str, Dict[str, Any]]
               ) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """(previous exchange on the route, this exchange) for each new record.

    ``last`` maps route -> its latest canonical exchange and is updated."""
    out = []
    for record in records:
        features = canonical(record)
        if features is None:
            continue
        route = features["route"]
        if route in last:
            out.append((last[route], features))
        last[route] = features
    return out


def _archive_path(run_key: str) -> Path:
    root = Path(str(_setting("AGENT_JEPA_ARCHIVE_DIR", "") or "")
                or os.environ.get("AGENT_JEPA_ARCHIVE_DIR", "")
                or Path.home() / ".aegis" / "jepa-archive")
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", run_key)[:80] or "run"
    return root / f"{safe}.jsonl"


def archive(run_key: str, pairs: List[Tuple[Dict[str, Any], Dict[str, Any]]]) -> int:
    if not pairs:
        return 0
    path = _archive_path(run_key)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            for context, target in pairs:
                handle.write(json.dumps({"context": context, "target": target},
                                        separators=(",", ":")) + "\n")
    except OSError:
        logger.debug("jepa archive write failed", exc_info=True)
        return 0
    return len(pairs)


def score(pairs: List[Tuple[Dict[str, Any], Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    """The scorer's answer, or None (off, breaker open, error, timeout)."""
    global _breaker_until
    url = str(_setting("AGENT_JEPA_URL", "") or "").strip()
    if not pairs or not url or time.monotonic() < _breaker_until:
        return None
    try:
        import httpx

        timeout = float(_setting("AGENT_JEPA_TIMEOUT_S", 2.0) or 2.0)
        token = str(_setting("AGENT_JEPA_TOKEN", "") or "")
        resp = httpx.post(url.rstrip("/") + "/score", timeout=timeout, trust_env=False,
                          headers={"Authorization": f"Bearer {token}"},
                          json={"pairs": [{"context": c, "target": t} for c, t in pairs]})
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("bad scorer reply")
        return data
    except Exception as exc:
        _breaker_until = time.monotonic() + BREAKER_SECONDS
        logger.info("jepa scorer unavailable (%s); retry in %ds", type(exc).__name__,
                    int(BREAKER_SECONDS))
        return None


# The same labels as jepa_sidecar/model.py (a test keeps them identical); the
# backend image does not ship the sidecar package.
_REFUSED = frozenset({401, 403, 406, 429})


def refused(features: Mapping[str, Any]) -> bool:
    try:
        return int(features.get("status") or 0) in _REFUSED
    except (TypeError, ValueError):
        return False


def unchanged(context: Mapping[str, Any], target: Mapping[str, Any]) -> bool:
    return (context.get("status") == target.get("status")
            and context.get("length_bucket") == target.get("length_bucket"))


def update_calibration(brain: Dict[str, Any], pairs, reply: Mapping[str, Any]) -> None:
    """Fold one scored batch into brain["jepa"] (calibration only)."""
    stats = dict(brain.get("jepa") or {})
    if reply.get("untrained"):
        stats["untrained_batches"] = int(stats.get("untrained_batches") or 0) + 1
        stats["seen"] = int(stats.get("seen") or 0) + len(pairs)
        brain["jepa"] = stats
        return
    for (context, target), row in zip(pairs, reply.get("results") or []):
        if not isinstance(row, Mapping):
            continue
        y_ref = 1.0 if refused(target) else 0.0
        y_unc = 1.0 if unchanged(context, target) else 0.0
        stats["scored"] = int(stats.get("scored") or 0) + 1
        stats["brier_refused_sum"] = float(stats.get("brier_refused_sum") or 0) + (
            float(row.get("p_refused") or 0) - y_ref) ** 2
        stats["brier_no_change_sum"] = float(stats.get("brier_no_change_sum") or 0) + (
            float(row.get("p_no_change") or 0) - y_unc) ** 2
        surprise = float(row.get("surprise") or 0)
        stats["surprise_sum"] = float(stats.get("surprise_sum") or 0) + surprise
        if surprise >= HIGH_SURPRISE:
            stats["high_surprise"] = int(stats.get("high_surprise") or 0) + 1
    stats["seen"] = int(stats.get("seen") or 0) + len(pairs)
    brain["jepa"] = stats


def calibration_summary(brain: Mapping[str, Any]) -> Dict[str, Any]:
    stats = brain.get("jepa") if isinstance(brain, Mapping) else None
    if not isinstance(stats, Mapping) or not stats:
        return {}
    n = int(stats.get("scored") or 0)
    out: Dict[str, Any] = {"seen": int(stats.get("seen") or 0), "scored": n,
                           "untrained_batches": int(stats.get("untrained_batches") or 0)}
    if n:
        out["brier_refused"] = round(float(stats.get("brier_refused_sum") or 0) / n, 4)
        out["brier_no_change"] = round(float(stats.get("brier_no_change_sum") or 0) / n, 4)
        out["mean_surprise"] = round(float(stats.get("surprise_sum") or 0) / n, 3)
        out["high_surprise"] = int(stats.get("high_surprise") or 0)
    return out


def observe(tools_manager: Any, brain: Dict[str, Any], records: Iterable[Mapping[str, Any]],
            run_key: str) -> bool:
    """One pass over new records: archive pairs and score them in shadow.

    Returns True when ``brain`` changed. Never raises."""
    if mode() == "off" and not recording():
        return False
    try:
        last = getattr(tools_manager, "_jepa_last", None)
        if not isinstance(last, dict):
            last = {}
            setattr(tools_manager, "_jepa_last", last)
        pairs = pairs_from(records, last)[-MAX_PAIRS_PER_PASS:]
        if not pairs:
            return False
        if recording():
            archive(run_key, pairs)
        if mode() == "shadow":
            reply = score(pairs)
            if reply is not None:
                update_calibration(brain, pairs, reply)
                return True
    except Exception:
        logger.debug("jepa observe failed", exc_info=True)
    return False


__all__ = ["canonical", "pairs_from", "archive", "score", "observe", "mode", "recording",
           "calibration_summary", "update_calibration"]
