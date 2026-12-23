"""Reassessment advisory: notice when the agent keeps attacking one route.

The most common way an autonomous pentest stalls is fixation: hypothesis
after hypothesis on the same route, each killed, while the rest of the
surface waits. The loop guard catches repeated *calls*; this catches
repeated *ideas*. Over the newest ``WINDOW`` killed hypotheses, a route that
holds ``THRESHOLD`` or more of them with no candidate finding on it is
reported, with orthogonal work: untested coverage cells and open hypotheses
on other routes. The advisory is a short block in the commander's brain
view; it changes nothing on its own.

Idea from ARTEX's reassessment advisory (github.com/BaaRai/ARTEX,
agent/reassessment.go, single-route fixation); independent implementation.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, List, Optional, Tuple
from urllib.parse import urlsplit

WINDOW = 8
THRESHOLD = 3
MAX_CHARS = 800
MAX_SUGGESTIONS = 5


def _route(target: str, fallback: str = "") -> Tuple[str, str]:
    value = str(target or fallback or "")
    parts = urlsplit(value if "://" in value else f"https://{value}")
    return ((parts.hostname or "").lower(), parts.path or "/")


def fixated_route(brain: Any, window: int = WINDOW,
                  threshold: int = THRESHOLD) -> Optional[Tuple[Tuple[str, str], int]]:
    """(route, killed count) when one route dominates the recent kills."""
    killed = [h for h in getattr(brain, "hypotheses", None) or []
              if getattr(h, "status", "") == "killed"]
    killed.sort(key=lambda h: str(getattr(h, "updated_at", "") or ""))
    recent = killed[-window:]
    if len(recent) < threshold:
        return None
    base = getattr(brain, "target", "") or ""
    counts = Counter(_route(h.target, base) for h in recent)
    route, count = counts.most_common(1)[0]
    if count < threshold:
        return None
    for cand in getattr(brain, "candidates", None) or []:
        if isinstance(cand, dict) and _route(str(cand.get("target") or ""), base) == route:
            return None  # the route is producing results: persistence is fine
    return route, count


def advisory(brain: Any) -> str:
    """The advisory block, or "" when there is no fixation."""
    hit = fixated_route(brain)
    if hit is None:
        return ""
    (host, path), count = hit
    base = getattr(brain, "target", "") or ""
    suggestions: List[str] = []
    for cell in getattr(brain, "coverage_cells", None) or []:
        if not isinstance(cell, dict) or str(cell.get("status") or "untested") != "untested":
            continue
        if (cell.get("path") or "/") == path:
            continue
        line = (f"{str(cell.get('method') or 'GET').upper()} {cell.get('path') or '/'} "
                f"{cell.get('parameter') or ''} [{cell.get('test_type') or 'any'}]")
        if line not in suggestions:
            suggestions.append(" ".join(line.split()))
        if len(suggestions) >= MAX_SUGGESTIONS:
            break
    for hyp in getattr(brain, "hypotheses", None) or []:
        if len(suggestions) >= MAX_SUGGESTIONS:
            break
        if getattr(hyp, "status", "") != "open" or _route(hyp.target, base) == (host, path):
            continue
        suggestions.append(f"hypothesis {hyp.id}: {str(hyp.title)[:80]}")
    lines = [
        "Reassessment: the last "
        f"{count} killed hypotheses were all on {path} ({host}) with no candidate there. "
        "Unless you have new evidence for that route, switch to untested work:",
    ]
    lines += [f"  - {s}" for s in suggestions] or ["  - (no untested cells recorded; "
                                                   "map more of the application)"]
    return "\n".join(lines)[:MAX_CHARS]


__all__ = ["advisory", "fixated_route"]
