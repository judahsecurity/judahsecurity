"""Planner reassessment on fixation and shallow switching (x2, extends E90).

``stagnation.py`` warns when a host, or one specialist on a host, keeps
running without gain. Two planner failure modes slip past it:

* **Fixation.** The same route and vulnerability class tried again and again
  (under different specialists or titles) with nothing gained. Keyed by
  route (host + path, plus parameter) and class, not by specialist.
* **Shallow switching.** The planner hops: several different route/class
  directions each tried once, none gained, abandoned after one probe, while
  leads the workers reported (debrief pivots, lead facts, inferred negatives
  worth a re-check) stay unpursued.

Over the last ``WINDOW`` finished hunt tasks this module detects both and
renders a short advisory for the planner: what it is fixated on or hopping
between, what was already falsified (do not re-send without new evidence),
and up to three unpursued leads and open coverage cells on other routes.
It is advice only, shown at most ``MAX_SHOWS`` times per distinct trigger,
and it never cancels, stops or ends anything.

Idea from ARTEX (planner reassessment); independent implementation over
Prowl's hunt intents, facts and debriefs.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any, Dict, Iterable, List, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

WINDOW = 8
FIXATION_ATTEMPTS = 3
SHALLOW_DIRECTIONS = 4
MAX_SUGGESTIONS = 3
MAX_SHOWS = 2

HEADER = (
    "## Reassessment (planner only, advisory)\n"
    "Your recent tasks show a pattern that wastes budget. Reconsider before planning: "
    "change technique or class on a fixated route, or follow up a lead you dropped after "
    "one probe. This is advice; it never stops the run."
)


def enabled() -> bool:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return True
    return bool(getattr(settings, "AGENT_PLANNER_REASSESSMENT", True))


def _route(target: Any, parameter: Any = "") -> str:
    text = str(target or "").strip()
    if text and "://" not in text:
        text = "http://" + text.lstrip("/") if not text.startswith("/") else "http://_" + text
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
        path = (parts.path or "/").rstrip("/") or "/"
    except ValueError:
        host, path = "", "/"
    param = str(parameter or "").strip().lower()
    for prefix in ("query:", "body:", "path:", "header:"):
        if param.startswith(prefix):
            param = param[len(prefix):]
    return f"{host}{path}" + (f"?{param}" if param else "")


def _class(specialist: str) -> str:
    try:
        from app.services.agent.hunt_engine import SPECIALIST_CLASS

        mapped = SPECIALIST_CLASS.get(specialist)
    except Exception:  # pragma: no cover
        mapped = None
    return mapped or str(specialist or "")


def _gained(intent: Any, facts_by_id: Dict[str, Any]) -> bool:
    if getattr(intent, "gained", False):
        return True
    for fid in getattr(intent, "yields", []) or []:
        fact = facts_by_id.get(fid)
        if (fact is not None and not getattr(fact, "negative", False)
                and getattr(fact, "confidence", "") == "observed"
                and getattr(fact, "evidence_ids", None)
                and not str(getattr(fact, "summary", "")).startswith("Lead:")):
            return True
    debrief = getattr(intent, "debrief", None) or {}
    return any(row.get("evidence_ids") for row in debrief.get("deltas") or [])


def _finished(intents: Iterable[Any]) -> List[Any]:
    rows = [i for i in intents if getattr(i, "status", "") in ("done", "failed")
            and getattr(i, "verdict", "") != "target_unavailable"]
    rows.sort(key=lambda i: getattr(i, "finished_at", 0) or 0)
    return rows[-WINDOW:]


def unpursued_leads(intents: List[Any], facts: List[Any]) -> List[str]:
    """Leads workers reported that no task has taken up."""
    planned = {_route(getattr(i, "target", ""), "") for i in intents}
    out: List[str] = []
    for intent in intents:
        for row in (getattr(intent, "debrief", None) or {}).get("pivots") or []:
            target = row.get("target") or ""
            if target and _route(target) in planned:
                continue
            text = f"{target} {row.get('lead') or ''}".strip()
            if text and text not in out:
                out.append(text)
    for fact in facts:
        summary = str(getattr(fact, "summary", "") or "")
        target = str(getattr(fact, "target", "") or "")
        if summary.startswith("Lead:"):
            url = summary.split(" ", 3)[2] if len(summary.split(" ")) > 2 else ""
            if url and _route(url) in planned:
                continue
            row = f"{getattr(fact, 'id', '')} {summary[:160]}"
        elif (getattr(fact, "negative", False) and getattr(fact, "confidence", "") == "inferred"
              and getattr(fact, "source", "") == "task" and target):
            row = f"{getattr(fact, 'id', '')} inferred negative worth one re-check: {summary[:140]}"
        else:
            continue
        if row not in out:
            out.append(row)
    return out


def analyze(intents: Iterable[Any], facts: Iterable[Any]) -> List[Dict[str, Any]]:
    intents = list(intents)
    facts = list(facts)
    by_id = {getattr(f, "id", ""): f for f in facts}
    window = _finished(intents)
    if len(window) < FIXATION_ATTEMPTS:
        return []
    out: List[Dict[str, Any]] = []
    keyed: Dict[Tuple[str, str], List[Any]] = {}
    for intent in window:
        key = (_route(getattr(intent, "target", ""), getattr(intent, "parameter", "")),
               _class(getattr(intent, "specialist", "")))
        keyed.setdefault(key, []).append(intent)
    for (route, klass), rows in keyed.items():
        # Gain resets: count only the attempts after the last one that gained.
        since: List[Any] = []
        for intent in rows:
            since = [] if _gained(intent, by_id) else since + [intent]
        if len(since) >= FIXATION_ATTEMPTS:
            out.append({"kind": "fixation", "route": route, "class": klass or "-",
                        "count": len(since), "tasks": [getattr(i, "id", "") for i in since][-4:]})
    no_gain = [i for i in window if not _gained(i, by_id)]
    singles = [key for key, rows in keyed.items() if len(rows) == 1
               and not _gained(rows[0], by_id)]
    if len(no_gain) >= SHALLOW_DIRECTIONS and len(singles) >= SHALLOW_DIRECTIONS:
        leads = unpursued_leads(intents, facts)
        if leads:
            out.append({"kind": "shallow_switching", "directions": len(singles),
                        "routes": [f"{r} ({c or '-'})" for r, c in singles][-5:],
                        "leads": leads[:MAX_SUGGESTIONS]})
    return out


def _falsified(intents: List[Any]) -> List[str]:
    rows = []
    for intent in intents:
        for row in (getattr(intent, "debrief", None) or {}).get("falsification") or []:
            if row.get("result") == "falsified":
                rows.append(f"{getattr(intent, 'id', '')}: {row.get('claim')}")
    return rows[-MAX_SUGGESTIONS:]


def _open_cells(brain: Any, avoid: Iterable[str]) -> List[str]:
    avoid = set(avoid)
    out = []
    for cell in (brain or {}).get("coverage_cells") or [] if isinstance(brain, dict) else []:
        if not isinstance(cell, dict) or cell.get("status") not in ("untested", "inconclusive"):
            continue
        route = _route(cell.get("url") or cell.get("path"), cell.get("parameter"))
        if route in avoid or any(route.split("?")[0] == a.split("?")[0] for a in avoid):
            continue
        out.append(f"{cell.get('id') or '-'} {cell.get('method') or 'GET'} "
                   f"{cell.get('path') or '/'} {cell.get('parameter') or ''} "
                   f"[{cell.get('test_type') or '-'}]".strip())
        if len(out) >= MAX_SUGGESTIONS:
            break
    return out


def signature(findings: List[Dict[str, Any]]) -> str:
    blob = "|".join(sorted(f"{f['kind']}:{f.get('route') or ','.join(f.get('routes') or [])}"
                           for f in findings))
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def render(findings: List[Dict[str, Any]], intents: List[Any], brain: Any = None,
           env: Any = None) -> str:
    if not findings:
        return ""
    from app.services.agent.content_shield import DataEnvelope, neutralize_markers

    env = env or DataEnvelope()
    lines: List[str] = []
    fixated = []
    for row in findings:
        if row["kind"] == "fixation":
            fixated.append(row["route"])
            lines.append(f"fixation: {row['route']} class {row['class']} tried {row['count']} "
                         f"times without gain (tasks {', '.join(row['tasks'])}); change the "
                         "technique, the class or the route, or close it with what was tried")
        else:
            lines.append(f"shallow switching: {row['directions']} different directions each "
                         f"tried once without gain ({'; '.join(row['routes'])}) while leads "
                         "stay unpursued")
            for lead in row.get("leads") or []:
                lines.append(f"  unpursued lead: {lead}")
    for claim in _falsified(intents):
        lines.append(f"already falsified (re-send only with new evidence): {claim}")
    cells = _open_cells(brain, fixated)
    for cell in cells:
        lines.append(f"open coverage cell on another route: {cell}")
    body = neutralize_markers("\n".join(lines))[:2200]
    return f"{HEADER}\n{env.intro()}\n{env.wrap(body, 'reassessment')}"


class Reassessor:
    """Per-engine state: show each distinct trigger at most ``MAX_SHOWS`` times."""

    def __init__(self) -> None:
        self.shown: Dict[str, int] = {}
        self.emitted: List[Dict[str, Any]] = []

    def block(self, intents: Iterable[Any], facts: Iterable[Any], brain: Any = None,
              env: Any = None) -> str:
        if not enabled():
            return ""
        try:
            intents = list(intents)
            findings = analyze(intents, facts)
            if not findings:
                return ""
            key = signature(findings)
            if self.shown.get(key, 0) >= MAX_SHOWS:
                return ""
            self.shown[key] = self.shown.get(key, 0) + 1
            if len(self.shown) > 64:
                self.shown.pop(next(iter(self.shown)))
            self.emitted.append({"signature": key, "kinds": [f["kind"] for f in findings]})
            self.emitted = self.emitted[-20:]
            return render(findings, intents, brain, env)
        except Exception:
            logger.debug("reassessment skipped", exc_info=True)
            return ""


__all__ = ["HEADER", "Reassessor", "analyze", "enabled", "render", "unpursued_leads"]
