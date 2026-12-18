"""Chain leads pushed into the planner input, per host (q2, E89).

``capability_primitives`` already knows which proven capabilities combine into
impact, but only when the model calls ``suggest_capability_chains``, and it
pools primitives across every host of the run, so a file read on one host and
an admin panel on another could look like a chain. This module computes, each
planning turn and only from proven hypotheses and confirmed candidates:

* **complete chains**: every primitive a pattern needs is held on one host;
* **one step away**: a multi-primitive pattern missing exactly one primitive
  on that host;

and leaves out any pattern a chain hypothesis already covers for that host
(queued, running or closed). The block is bounded (``MAX_COMPLETE`` +
``MAX_NEAR`` rows), framed as data, and given to the planner only (the
commander turn and the hunt planner), never to specialists.

Idea from ARTEX (planner-side chain perception); Prowl's own patterns.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Set, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

MAX_COMPLETE = 6
MAX_NEAR = 6
HEADER = (
    "## Chain leads (per host, from proven results)\n"
    "Proven capabilities on the same host that combine into more impact. 'complete' means every "
    "step is already proven on that host; 'one step away' names the missing capability. Each "
    "step of a chain still needs its own evidence. Patterns already queued as chain hypotheses "
    "are left out."
)


def enabled() -> bool:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return True
    return bool(getattr(settings, "AGENT_PLANNER_CHAIN_LEADS", True))


def host_of(target: Any) -> str:
    text = str(target or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "http://" + text
    try:
        return (urlsplit(text).hostname or "").lower()
    except ValueError:
        return ""


def _brain(brain: Any) -> Any:
    if isinstance(brain, dict) or brain is None:
        from app.services.agent.engagement_brain import engagement_brain_from_dict

        return engagement_brain_from_dict(brain or {})
    return brain


def host_primitives(brain: Any) -> Dict[str, Dict[str, List[str]]]:
    """host -> primitive -> ids of the proven results giving it."""
    from app.services.agent.capability_primitives import (
        CREDENTIAL, _CLASS_PRIMITIVES, primitives_from_text,
    )

    held: Dict[str, Dict[str, List[str]]] = {}

    def _add(host: str, primitive: str, ref: str) -> None:
        if not host:
            return
        ids = held.setdefault(host, {}).setdefault(primitive, [])
        if ref not in ids:
            ids.append(ref)

    for hyp in getattr(brain, "hypotheses", []) or []:
        if getattr(hyp, "status", "") != "proven":
            continue
        for primitive in primitives_from_text(f"{hyp.title} {hyp.evidence}"):
            _add(host_of(hyp.target), primitive, hyp.id)
    for raw in getattr(brain, "candidates", []) or []:
        row = raw if isinstance(raw, dict) else getattr(raw, "__dict__", {})
        if row.get("status") != "confirmed" or not row.get("id"):
            continue
        found = set(_CLASS_PRIMITIVES.get(str(row.get("vulnerability_class") or "").lower(), ()))
        found |= primitives_from_text(f"{row.get('title') or ''} {row.get('verifier_evidence') or ''}")
        for primitive in found:
            _add(host_of(row.get("target")), primitive, f"candidate:{row['id']}")
    for index, cred in enumerate(getattr(brain, "credentials", []) or []):
        for place in getattr(cred, "valid_on", None) or []:
            _add(host_of(place), CREDENTIAL, f"credential:{index}")
    return held


def _queued(brain: Any) -> Set[Tuple[str, str]]:
    """(pattern id, host) already covered by a chain hypothesis ("" host = every host)."""
    out = set()
    for hyp in getattr(brain, "hypotheses", []) or []:
        marker = str(getattr(hyp, "methodology_id", "") or "")
        if marker.startswith("primitive_chain:"):
            out.add((marker.split(":", 1)[1], host_of(getattr(hyp, "target", ""))))
    return out


def perceive(brain: Any) -> Dict[str, List[Dict[str, Any]]]:
    from app.services.agent.capability_primitives import evaluate_patterns

    brain = _brain(brain)
    queued = _queued(brain)
    complete: List[Dict[str, Any]] = []
    near: List[Dict[str, Any]] = []
    by_host = host_primitives(brain)
    for host in sorted(by_host):
        held = by_host[host]
        done, almost = evaluate_patterns(held)
        for pattern in done:
            if (pattern.id, host) in queued or (pattern.id, "") in queued:
                continue
            complete.append({"host": host, "pattern": pattern.id, "impact": pattern.impact,
                             "specialist": pattern.specialist, "test": pattern.test,
                             "from": sorted({i for p in pattern.requires for i in held.get(p, [])})[:4]})
        for pattern, missing in almost:
            if (pattern.id, host) in queued or (pattern.id, "") in queued:
                continue
            near.append({"host": host, "pattern": pattern.id, "impact": pattern.impact,
                         "missing": missing, "have": sorted(pattern.requires - {missing}),
                         "specialist": pattern.specialist})
    return {"complete": complete, "near": near}


def render(found: Dict[str, List[Dict[str, Any]]], env: Any = None) -> str:
    complete = found.get("complete") or []
    near = found.get("near") or []
    if not complete and not near:
        return ""
    from app.services.agent.content_shield import DataEnvelope, neutralize_markers

    env = env or DataEnvelope()
    lines = []
    for row in complete[:MAX_COMPLETE]:
        lines.append(f"complete {row['host']} {row['pattern']} -> {row['impact']} "
                     f"(specialist {row['specialist']}; from {', '.join(row['from'])}). "
                     f"Next: {row['test']}")
    for row in near[:MAX_NEAR]:
        lines.append(f"one step away {row['host']} {row['pattern']}: have "
                     f"{', '.join(row['have'])}, missing {row['missing']} -> {row['impact']}")
    more = max(0, len(complete) - MAX_COMPLETE) + max(0, len(near) - MAX_NEAR)
    if more:
        lines.append(f"... {more} more chain lead(s) not shown")
    body = neutralize_markers("\n".join(lines))[:3000]
    return f"{HEADER}\n{env.intro()}\n{env.wrap(body, 'chain_leads')}"


def block_for_brain(brain: Any, env: Any = None) -> str:
    """The planner block for this brain, or "" when off, empty or on error."""
    if not enabled():
        return ""
    try:
        return render(perceive(brain), env)
    except Exception:
        logger.debug("chain perceptor skipped", exc_info=True)
        return ""


def has_proven(brain: Any) -> bool:
    if isinstance(brain, dict):
        hyps = brain.get("hypotheses") or []
        cands = brain.get("candidates") or []
        return (any(isinstance(h, dict) and h.get("status") == "proven" for h in hyps)
                or any(isinstance(c, dict) and c.get("status") == "confirmed" for c in cands))
    return True


__all__ = ["HEADER", "block_for_brain", "enabled", "has_proven", "host_of", "host_primitives",
           "perceive", "render"]
