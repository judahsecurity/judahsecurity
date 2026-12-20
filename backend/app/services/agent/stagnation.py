"""Stagnation pivot warning for the planner (q2, E90).

``loop_guard`` catches identical tool calls and the task graph caps attempts
per node, but nothing noticed that a host had swallowed many tasks with
nothing to show, or that the same direction (one specialist on one host) kept
coming back under different titles. This module computes, from what the run
already tracks, a short planner-only warning:

* **Host streak.** A host whose last ``host_attempts()`` finished tasks
  (hunt intents, or specialist attempts on the task graph) added no new fact,
  coverage or candidate.
* **Repeated direction.** The same specialist on the same host tried
  ``REPEAT`` or more times since that host last gained anything.

"Gain" is deliberately concrete: for hunt intents, a positive fact with
evidence or a new finding candidate from that task; for the commander, a
change in the host's proven hypotheses, candidates or closed coverage cells.

The warning tells the planner to pivot (another host, open coverage cells,
chain leads, blind spots) or to verify and close what it has. It never stops,
cancels or ends anything: the planner decides. Bounded to ``MAX_WARNINGS``
lines, framed as data, planner only.

Idea from ARTEX (information-gain stagnation in its chain perceptor);
independent implementation over Prowl's task graph and hunt intents.
"""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

REPEAT = 3
DEFAULT_HOST_ATTEMPTS = 6
MAX_WARNINGS = 6
MAX_TRACKERS = 64
HEADER = (
    "## Stagnation warning (planner only)\n"
    "Work that has stopped producing anything new. Pivot: another host or route, an open "
    "coverage cell, a chain lead or a blind spot; or verify and close what you already have. "
    "This is advice; it does not stop the run."
)


def enabled() -> bool:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return True
    return bool(getattr(settings, "AGENT_STAGNATION_WARNING", True))


def host_attempts() -> int:
    try:
        from app.core.config import settings

        return max(2, int(getattr(settings, "AGENT_STAGNATION_HOST_ATTEMPTS",
                                  DEFAULT_HOST_ATTEMPTS)))
    except Exception:  # pragma: no cover
        return DEFAULT_HOST_ATTEMPTS


def _host(target: Any) -> str:
    text = str(target or "").strip()
    if text and "://" not in text:
        text = "http://" + text
    try:
        return (urlsplit(text).hostname or "").lower()
    except ValueError:
        return ""


def analyze(attempts: Iterable[Dict[str, Any]], *, streak: Optional[int] = None,
            repeat: int = REPEAT) -> List[Dict[str, Any]]:
    """Warnings from finished attempts in time order: {host, direction, gained}."""
    streak = host_attempts() if streak is None else max(2, int(streak))
    per_host: "OrderedDict[str, List[Dict[str, Any]]]" = OrderedDict()
    for row in attempts:
        host = str(row.get("host") or "")
        if host:
            per_host.setdefault(host, []).append(row)
    warnings: List[Dict[str, Any]] = []
    for host, rows in per_host.items():
        since_gain: List[Dict[str, Any]] = []
        for row in rows:
            if row.get("gained"):
                since_gain = []
            else:
                since_gain.append(row)
        if len(since_gain) >= streak:
            warnings.append({"kind": "host_streak", "host": host, "count": len(since_gain),
                             "directions": sorted({str(r.get("direction") or "") for r in since_gain})[:4]})
        counts: Dict[str, int] = {}
        for row in since_gain:
            direction = str(row.get("direction") or "")
            if direction:
                counts[direction] = counts.get(direction, 0) + 1
        for direction, count in sorted(counts.items(), key=lambda item: -item[1]):
            if count >= repeat:
                warnings.append({"kind": "repeated_direction", "host": host,
                                 "direction": direction, "count": count})
    return warnings


def render(warnings: List[Dict[str, Any]], env: Any = None, *, open_work: str = "") -> str:
    if not warnings:
        return ""
    from app.services.agent.content_shield import DataEnvelope, neutralize_markers

    env = env or DataEnvelope()
    lines = []
    for row in warnings[:MAX_WARNINGS]:
        if row["kind"] == "host_streak":
            lines.append(f"host {row['host']}: the last {row['count']} finished task(s) added no "
                         f"new fact, coverage or candidate (directions: "
                         f"{', '.join(row.get('directions') or []) or '-'})")
        else:
            lines.append(f"host {row['host']}: {row['direction']} tried {row['count']} times "
                         "since the host last gained anything; change technique, parameter or "
                         "route, or close it with what was tried")
    if len(warnings) > MAX_WARNINGS:
        lines.append(f"... {len(warnings) - MAX_WARNINGS} more")
    if open_work:
        lines.append(open_work)
    body = neutralize_markers("\n".join(lines))[:2000]
    return f"{HEADER}\n{env.intro()}\n{env.wrap(body, 'stagnation')}"


# --------------------------------------------------------------------------
# hunt engine: finished intents in order
# --------------------------------------------------------------------------

def hunt_attempts(intents: Iterable[Any], facts: Iterable[Any]) -> List[Dict[str, Any]]:
    known = {getattr(f, "id", ""): f for f in facts}
    rows = []
    # x2 (T80): a task that ran into a target outage is neither progress nor waste.
    finished = [i for i in intents if getattr(i, "status", "") in ("done", "failed")
                and getattr(i, "verdict", "") != "target_unavailable"]
    finished.sort(key=lambda i: (getattr(i, "finished_at", 0) or 0))
    for intent in finished:
        positive = [known[f] for f in getattr(intent, "yields", []) or [] if f in known]
        gained = bool(getattr(intent, "gained", False)) or any(
            not getattr(f, "negative", False) and getattr(f, "confidence", "") == "observed"
            and getattr(f, "evidence_ids", None) for f in positive)
        rows.append({"host": _host(getattr(intent, "target", "")),
                     "direction": str(getattr(intent, "specialist", "") or ""),
                     "gained": gained})
    return rows


def hunt_block(intents: Iterable[Any], facts: Iterable[Any], env: Any = None) -> str:
    if not enabled():
        return ""
    try:
        return render(analyze(hunt_attempts(list(intents), list(facts))), env)
    except Exception:
        logger.debug("hunt stagnation warning skipped", exc_info=True)
        return ""


# --------------------------------------------------------------------------
# commander: task graph attempts against per-host gain, tracked across turns
# --------------------------------------------------------------------------

class Tracker:
    """Per-run baselines: attempts on a host/direction when it last gained."""

    def __init__(self) -> None:
        self.host_gain: Dict[str, Tuple[Any, ...]] = {}
        self.host_base: Dict[str, int] = {}
        self.direction_base: Dict[Tuple[str, str], int] = {}
        self.lock = threading.Lock()


_TRACKERS: "OrderedDict[Tuple[str, str], Tracker]" = OrderedDict()
_TRACKERS_LOCK = threading.Lock()


def tracker(organization_id: Any, session_id: Any) -> Tracker:
    key = (str(organization_id), str(session_id))
    with _TRACKERS_LOCK:
        found = _TRACKERS.get(key)
        if found is None:
            found = _TRACKERS[key] = Tracker()
            while len(_TRACKERS) > MAX_TRACKERS:
                _TRACKERS.popitem(last=False)
        else:
            _TRACKERS.move_to_end(key)
        return found


def _get(row: Any, name: str, default: Any = "") -> Any:
    if isinstance(row, dict):
        return row.get(name, default)
    return getattr(row, name, default)


def brain_state(brain: Any) -> Tuple[Dict[str, Tuple[int, int, int]], Dict[Tuple[str, str], int],
                                     Dict[str, int]]:
    """(host -> gain signature, (host, specialist) -> attempts, host -> attempts)."""
    hyps = _get(brain, "hypotheses", []) or []
    graph = _get(brain, "task_graph", {}) or {}
    nodes = graph.get("nodes") if isinstance(graph, dict) else {}
    nodes = nodes if isinstance(nodes, dict) else {}
    gain: Dict[str, List[int]] = {}
    direction: Dict[Tuple[str, str], int] = {}
    totals: Dict[str, int] = {}
    for hyp in hyps:
        host = _host(_get(hyp, "target"))
        if not host:
            continue
        if _get(hyp, "status") == "proven":
            gain.setdefault(host, [0, 0, 0])[0] += 1
        node = nodes.get(_get(hyp, "id"))
        tries = int((node or {}).get("attempts") or 0) if isinstance(node, dict) else 0
        if tries:
            specialist = str((node or {}).get("specialist") or _get(hyp, "specialist") or "")
            direction[(host, specialist)] = direction.get((host, specialist), 0) + tries
            totals[host] = totals.get(host, 0) + tries
    for cand in _get(brain, "candidates", []) or []:
        host = _host(_get(cand, "target"))
        if host and _get(cand, "status") not in ("rejected", "false_positive"):
            gain.setdefault(host, [0, 0, 0])[1] += 1
    for cell in _get(brain, "coverage_cells", []) or []:
        if not isinstance(cell, dict):
            continue
        host = str(cell.get("host") or "").split(":")[0].lower() or _host(cell.get("path"))
        if host and cell.get("status") in ("tested_clean", "finding"):
            gain.setdefault(host, [0, 0, 0])[2] += 1
    return {h: tuple(v) for h, v in gain.items()}, direction, totals


def commander_warnings(organization_id: Any, session_id: Any, brain: Any) -> List[Dict[str, Any]]:
    """Warnings for the commander turn. A host's baseline (its attempts and each
    direction's attempts) is reset whenever its gain signature changes; the
    first sight of a host is a baseline too, so a resumed run starts quiet."""
    gains, directions, totals = brain_state(brain)
    state = tracker(organization_id, session_id)
    streak = host_attempts()
    out: List[Dict[str, Any]] = []
    with state.lock:
        for host, attempts in totals.items():
            signature = gains.get(host, (0, 0, 0))
            if state.host_gain.get(host) != signature:
                state.host_gain[host] = signature
                state.host_base[host] = attempts
                for key, value in directions.items():
                    if key[0] == host:
                        state.direction_base[key] = value
            since = attempts - state.host_base.get(host, 0)
            if since >= streak:
                out.append({"kind": "host_streak", "host": host, "count": since,
                            "directions": sorted(s for (h, s) in directions if h == host)[:4]})
        for key, attempts in sorted(directions.items()):
            # A direction first seen after its host's baseline started from zero.
            since = attempts - state.direction_base.setdefault(key, 0)
            if since >= REPEAT:
                out.append({"kind": "repeated_direction", "host": key[0], "direction": key[1],
                            "count": since})
    return out


def commander_block(organization_id: Any, session_id: Any, brain: Any, env: Any = None) -> str:
    if not enabled() or not organization_id or not session_id:
        return ""
    try:
        return render(commander_warnings(organization_id, session_id, brain), env)
    except Exception:
        logger.debug("stagnation warning skipped", exc_info=True)
        return ""


def forget(organization_id: Any, session_id: Any) -> None:
    with _TRACKERS_LOCK:
        _TRACKERS.pop((str(organization_id), str(session_id)), None)


__all__ = ["HEADER", "analyze", "commander_block", "commander_warnings", "enabled", "forget",
           "hunt_attempts", "hunt_block", "render"]


def _purge_hook(ctx) -> None:
    forget(ctx.organization_id, ctx.session_id)


from app.services.agent.session_purge import register as _register_purge  # noqa: E402

_register_purge("stagnation", _purge_hook, durable=False)
