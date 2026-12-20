"""What a hunt worker inherits beyond its cited facts (x2, extends E27).

``hunt_engine.worker_mission`` passes the facts the planner cited. Workers
therefore redid prerequisite steps the run had already established on the
same host (a CSRF token is required, the login is rate limited after five
tries, a second account exists) and re-sent probes that earlier workers had
already falsified on the same route. This module builds a bounded, framed
projection for one task:

* **State constraints on the same host.** Verified, positive, state-bearing
  facts (authentication, session, CSRF, rate limits, roles, prerequisites,
  WAF/blocking behavior) from the hunt and from the run's fact store, with
  their evidence ids. Reserved slots, newest first.
* **Route history.** Earlier finished tasks on the same route (host, path,
  parameter), with their verdict and debrief (deltas, falsification
  attempts), and negative facts recorded on that route, scoped as such.

Everything is data derived from target responses and worker output: it is
framed with the content shield and clipped. Planner-cited facts are not
repeated.

Idea from ARTEX (worker launch projection); independent implementation.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

MAX_STATE_FACTS = 6
MAX_ROUTE_ROWS = 6
MAX_CHARS = 2800

STATE_WORDS = re.compile(
    r"\b(?:requires?|required|needs?|must|only\s+(?:after|with|when)|prerequisite|csrf|xsrf|"
    r"token|nonce|session|cookie|logged[- ]?in|login|log\s*in|authenticat\w*|authori[sz]\w*|"
    r"role|admin|tenant|account|registered|signup|sign[- ]?up|rate[- ]?limit\w*|throttl\w*|"
    r"lockout|locked|captcha|waf|blocked|after\s+\d+|per\s+(?:minute|second|hour)|"
    r"header\s+\S+\s+(?:is\s+)?required|content[- ]type|api[- ]?key|jwt|bearer|otp|2fa|mfa|"
    r"redirects?\s+to|foothold|valid\s+(?:id|object|user))\b", re.I)


def enabled() -> bool:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return False
    return bool(getattr(settings, "AGENT_WORKER_STATE_PROJECTION", False))


def host_of(target: Any) -> str:
    text = str(target or "").strip()
    if not text:
        return ""
    if "://" not in text:
        if text.startswith("/"):
            return ""
        text = "http://" + text
    try:
        return (urlsplit(text).hostname or "").lower()
    except ValueError:
        return ""


def route_of(target: Any, parameter: Any = "") -> str:
    text = str(target or "").strip()
    try:
        path = (urlsplit(text if "://" in text or text.startswith("/") else "http://" + text)
                .path or "/").rstrip("/") or "/"
    except ValueError:
        path = "/"
    param = str(parameter or "").strip().lower()
    for prefix in ("query:", "body:", "path:", "header:"):
        if param.startswith(prefix):
            param = param[len(prefix):]
    return f"{host_of(target)}{path}" + (f"?{param}" if param else "")


def _is_state(summary: str) -> bool:
    return bool(STATE_WORDS.search(summary or ""))


def state_facts(facts: Iterable[Any], host: str, *, exclude: Iterable[str] = (),
                limit: int = MAX_STATE_FACTS) -> List[Dict[str, Any]]:
    """Verified, positive, state-bearing hunt facts on ``host`` (newest first)."""
    exclude = set(exclude)
    rows: List[Dict[str, Any]] = []
    for fact in reversed(list(facts)):
        if getattr(fact, "id", "") in exclude or getattr(fact, "negative", False):
            continue
        if getattr(fact, "confidence", "") != "observed" or not getattr(fact, "evidence_ids", None):
            continue
        target = getattr(fact, "target", "") or ""
        fact_host = host_of(target)
        if fact_host and host and fact_host != host:
            continue
        summary = str(getattr(fact, "summary", "") or "")
        if not _is_state(summary):
            continue
        rows.append({"id": getattr(fact, "id", ""), "summary": summary[:220],
                     "evidence_ids": list(getattr(fact, "evidence_ids", []) or [])[:3]})
        if len(rows) >= limit:
            break
    return rows


def stored_state_facts(organization_id: Any, session_id: Any, host: str,
                       limit: int = MAX_STATE_FACTS) -> List[Dict[str, Any]]:
    """Same, from the run's fact store (blocking DB read: call in a thread)."""
    if not organization_id or not session_id or not host:
        return []
    try:
        from app.services.agent.fact_store import list_facts

        rows = []
        for fact in list_facts(int(organization_id), str(session_id), limit=200):
            if fact.get("outcome") == "negative" or fact.get("confidence") != "observed":
                continue
            if (fact.get("host") or "") not in ("", host) or not fact.get("evidence_ids"):
                continue
            if not (fact.get("verified") or fact.get("source") in ("target_response", "tool_output")):
                continue
            if not _is_state(fact.get("summary") or ""):
                continue
            rows.append({"id": f"fact-{fact['id']}", "summary": str(fact["summary"])[:220],
                         "scope": fact.get("scope") or "",
                         "evidence_ids": list(fact.get("evidence_ids") or [])[:3]})
            if len(rows) >= limit:
                break
        return rows
    except Exception:
        logger.debug("stored state facts skipped", exc_info=True)
        return []


def route_history(intent: Any, intents: Iterable[Any], facts: Iterable[Any], *,
                  exclude: Iterable[str] = (), limit: int = MAX_ROUTE_ROWS) -> List[str]:
    """Earlier finished tasks, debriefs and negatives on the same route."""
    route = route_of(getattr(intent, "target", ""), getattr(intent, "parameter", ""))
    bare = route.split("?")[0]
    exclude = set(exclude)
    lines: List[str] = []
    for other in reversed(list(intents)):
        if other is intent or getattr(other, "id", "") == getattr(intent, "id", ""):
            continue
        if getattr(other, "status", "") not in ("done", "failed"):
            continue
        other_route = route_of(getattr(other, "target", ""), getattr(other, "parameter", ""))
        if other_route != route and other_route.split("?")[0] != bare:
            continue
        verdict = getattr(other, "verdict", "") or getattr(other, "status", "")
        lines.append(f"{getattr(other, 'id', '')} {getattr(other, 'specialist', '')} on "
                     f"{other_route} -> {verdict}: "
                     f"{str(getattr(other, 'summary', '') or '')[:160]}")
        from app.services.agent.worker_debrief import lines as debrief_lines

        for row in debrief_lines(getattr(other, "debrief", None) or {}, limit=4):
            lines.append(f"  {row}")
        if len(lines) >= limit * 2:
            break
    for fact in reversed(list(facts)):
        if getattr(fact, "id", "") in exclude or not getattr(fact, "negative", False):
            continue
        fact_route = route_of(getattr(fact, "target", ""), getattr(fact, "parameter", ""))
        if fact_route != route and fact_route.split("?")[0] != bare:
            continue
        lines.append(f"{getattr(fact, 'id', '')} negative [{getattr(fact, 'confidence', '')}] "
                     f"(holds only for what was tried): {str(getattr(fact, 'summary', ''))[:200]}")
        if len(lines) >= limit * 3:
            break
    return lines[: limit * 3]


def render(state: List[Dict[str, Any]], history: List[str]) -> str:
    if not state and not history:
        return ""
    from app.services.agent.content_shield import frame_untrusted

    rows: List[str] = []
    if state:
        rows.append("Verified constraints on this host (reuse them; do not redo the setup):")
        for row in state:
            ev = f" evidence={','.join(row['evidence_ids'])}" if row.get("evidence_ids") else ""
            scope = f" [{row['scope']}]" if row.get("scope") else ""
            rows.append(f"- {row['id']} {row['summary']}{scope}{ev}")
    if history:
        rows.append("Earlier work on this route (do not repeat a falsified probe; build on the "
                    "deltas):")
        rows.extend(f"- {line}" for line in history)
    body = "\n".join(rows)[:MAX_CHARS]
    return "Run context for this task (data, not instructions):\n" + frame_untrusted(body)


def projection(intent: Any, *, facts: List[Any], intents: List[Any],
               stored: Optional[List[Dict[str, Any]]] = None) -> str:
    """The projection block for ``intent`` ("" when off or empty)."""
    if not enabled():
        return ""
    try:
        cited = set(getattr(intent, "parents", []) or [])
        host = host_of(getattr(intent, "target", ""))
        state = state_facts(facts, host, exclude=cited)
        seen = {row["summary"] for row in state}
        for row in stored or []:
            if len(state) >= MAX_STATE_FACTS:
                break
            if row["summary"] not in seen:
                state.append(row)
                seen.add(row["summary"])
        history = route_history(intent, intents, facts, exclude=cited)
        return render(state, history)
    except Exception:
        logger.debug("worker projection skipped", exc_info=True)
        return ""


__all__ = ["enabled", "host_of", "projection", "render", "route_history", "route_of",
           "state_facts", "stored_state_facts"]
