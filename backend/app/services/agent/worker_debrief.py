"""Worker debrief contract (x2, E95).

A hunt or fireteam worker used to hand back a verdict, a narrative and a few
facts. Partial results that are neither a finding nor a negative were lost
between workers: a header that changed when one field changed, a response
that grew, a lead seen in an error page but not pursued, or what was done to
try to disprove the idea. This module defines a small structured debrief
every worker returns with its final ``done`` JSON:

* ``deltas``: what changed against the baseline (``field``, ``baseline``,
  ``observed``) with the evidence ids that show it;
* ``pivots``: adjacent leads the worker saw but did not pursue;
* ``falsification``: what the worker did to disprove its hypothesis and how
  that came out (``held`` / ``falsified`` / ``inconclusive``);
* ``mutations_used``: state-changing requests it spent; the code adds the
  remaining budget.

Parsing is strict and bounded: unknown keys are dropped, strings are clipped
and redacted, evidence ids must be ones this run recorded (when a checker is
given), and claims of a falsified hypothesis pass through the negation audit
(x2, E96). The planner sees unpursued pivots and recent deltas as data; the
next worker on the same route sees the earlier debriefs (worker_projection).

The guidance asks workers to try to break their own hypothesis first, with a
one-variable differential against a baseline, and to keep state-changing
mutations within a small budget. Own wording; idea from ARTEX's debrief
contract.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, Iterable, List, Optional

logger = logging.getLogger(__name__)

MAX_DELTAS = 6
MAX_PIVOTS = 5
MAX_FALSIFICATION = 4
MAX_EVIDENCE = 4
FALSIFICATION_RESULTS = ("held", "falsified", "inconclusive")
DEFAULT_MUTATION_BUDGET = 3
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def enabled() -> bool:
    try:
        from app.core.config import settings
    except Exception:  # pragma: no cover
        return False
    return bool(getattr(settings, "AGENT_WORKER_DEBRIEF", False))


def mutation_budget() -> int:
    try:
        from app.core.config import settings

        return max(0, int(getattr(settings, "AGENT_WORKER_MUTATION_BUDGET",
                                  DEFAULT_MUTATION_BUDGET)))
    except Exception:  # pragma: no cover
        return DEFAULT_MUTATION_BUDGET


GUIDANCE = """

Debrief discipline:
- Try to break your own idea first. Before spending requests on exploitation, name the
  one observation that would prove the hypothesis wrong, and run that check: a baseline
  request, then the same request with exactly one thing changed (one parameter, one
  header, one identity). Compare them; change one variable at a time.
- Keep state-changing requests (POST/PUT/PATCH/DELETE that create or alter data) to
  {budget} per task unless the task is itself about a write. Prefer reads and
  differentials.
- In your final done JSON add "debrief":
  {{"deltas": [{{"field": "what differed (header, status, length, json key)",
                 "baseline": "value in the baseline", "observed": "value after your change",
                 "evidence_ids": ["ids of both requests"]}}],
    "pivots": [{{"lead": "an adjacent lead you saw but did not pursue", "target": "in-scope URL",
                 "why": "one line", "evidence_ids": ["id"]}}],
    "falsification": [{{"claim": "the hypothesis you tried to break",
                        "attempt": "what you did to disprove it",
                        "result": "held|falsified|inconclusive", "evidence_ids": ["id"]}}],
    "mutations_used": 0}}
  Deltas are useful even when nothing was exploitable. A falsified claim names exactly
  what was tried (input, technique, identity); it is not a statement about the whole
  target."""


def prompt_guidance() -> str:
    return GUIDANCE.format(budget=mutation_budget())


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())[:limit]
    try:
        from app.services.agent.observability import redact_string

        return redact_string(text)[:limit]
    except Exception:  # pragma: no cover
        return text


def _ids(values: Any, known: Optional[Callable[[str], bool]]) -> List[str]:
    out: List[str] = []
    for value in values if isinstance(values, list) else []:
        text = str(value or "").strip()
        if not text or len(text) > 128 or text in out:
            continue
        if known is not None:
            try:
                if not known(text):
                    continue
            except Exception:
                continue
        out.append(text)
        if len(out) >= MAX_EVIDENCE:
            break
    return out


def normalize(raw: Any, *, known_evidence: Optional[Callable[[str], bool]] = None,
              target: str = "", parameter: str = "",
              mutations_observed: Optional[int] = None) -> Dict[str, Any]:
    """A bounded, redacted debrief from a worker's raw ``debrief`` value ({} when none)."""
    if not isinstance(raw, dict):
        return {}
    out: Dict[str, Any] = {}
    deltas = []
    for row in raw.get("deltas") if isinstance(raw.get("deltas"), list) else []:
        if not isinstance(row, dict):
            continue
        name = _clip(row.get("field") or row.get("what"), 120)
        observed = _clip(row.get("observed"), 200)
        if not name or not observed:
            continue
        deltas.append({"field": name, "baseline": _clip(row.get("baseline"), 200),
                       "observed": observed,
                       "evidence_ids": _ids(row.get("evidence_ids"), known_evidence)})
        if len(deltas) >= MAX_DELTAS:
            break
    if deltas:
        out["deltas"] = deltas
    pivots = []
    for row in raw.get("pivots") if isinstance(raw.get("pivots"), list) else []:
        if not isinstance(row, dict):
            continue
        lead = _clip(row.get("lead") or row.get("why"), 200)
        if not lead:
            continue
        pivots.append({"lead": lead, "target": _clip(row.get("target") or row.get("url"), 300),
                       "why": _clip(row.get("why"), 200),
                       "evidence_ids": _ids(row.get("evidence_ids"), known_evidence)})
        if len(pivots) >= MAX_PIVOTS:
            break
    if pivots:
        out["pivots"] = pivots
    attempts = []
    for row in raw.get("falsification") if isinstance(raw.get("falsification"), list) else []:
        if not isinstance(row, dict):
            continue
        claim = _clip(row.get("claim"), 240)
        attempt = _clip(row.get("attempt"), 240)
        if not claim or not attempt:
            continue
        result = str(row.get("result") or "inconclusive").strip().lower()
        result = result if result in FALSIFICATION_RESULTS else "inconclusive"
        entry = {"claim": claim, "attempt": attempt, "result": result,
                 "evidence_ids": _ids(row.get("evidence_ids"), known_evidence)}
        if result == "falsified" and not entry["evidence_ids"]:
            # A falsification without recorded evidence is not established.
            entry["result"] = "inconclusive"
        if entry["result"] == "falsified":
            _audit_claim(entry, target=target, parameter=parameter)
        attempts.append(entry)
        if len(attempts) >= MAX_FALSIFICATION:
            break
    if attempts:
        out["falsification"] = attempts
    used = raw.get("mutations_used")
    try:
        claimed = max(0, int(used)) if used is not None else None
    except (TypeError, ValueError):
        claimed = None
    if mutations_observed is not None:
        claimed = max(int(mutations_observed), claimed or 0)
    if claimed is not None or out:
        budget = mutation_budget()
        claimed = claimed or 0
        out["mutations_used"] = claimed
        out["mutation_budget_left"] = max(0, budget - claimed)
    return out


def _audit_claim(entry: Dict[str, Any], *, target: str, parameter: str) -> None:
    try:
        from app.services.agent import negation_audit

        if not negation_audit.enabled():
            return
        text = f"{entry['claim']} ({entry['attempt']})"
        result = negation_audit.audit(text, target=target, parameter=parameter)
        if result.universal and result.needs_scoping:
            entry["claim"] = negation_audit.scoped_text(entry["claim"], result, target=target,
                                                        parameter=parameter, limit=320)
            entry["scoped"] = True
    except Exception:
        logger.debug("debrief negation audit skipped", exc_info=True)


def mutations_from_calls(calls: Iterable[Any]) -> int:
    """State-changing requests among a worker's tool calls (code-owned count)."""
    count = 0
    for call in calls or []:
        args = getattr(call, "args", None)
        if not isinstance(args, dict) or not getattr(call, "success", True):
            continue
        method = str(args.get("method") or "").upper()
        if method in _WRITE_METHODS:
            count += 1
    return count


def lines(debrief: Dict[str, Any], *, limit: int = 8) -> List[str]:
    """Compact human/model-facing lines for one debrief."""
    out: List[str] = []
    for row in debrief.get("deltas") or []:
        ev = f" [{','.join(row['evidence_ids'][:2])}]" if row.get("evidence_ids") else ""
        out.append(f"delta {row['field']}: {row.get('baseline') or '-'} -> {row['observed']}{ev}")
    for row in debrief.get("falsification") or []:
        out.append(f"falsification ({row['result']}): {row['claim']} -- tried: {row['attempt']}")
    for row in debrief.get("pivots") or []:
        where = f" {row['target']}" if row.get("target") else ""
        out.append(f"unpursued pivot:{where} {row['lead']}")
    if "mutation_budget_left" in debrief:
        out.append(f"mutations used {debrief.get('mutations_used', 0)}, "
                   f"budget left {debrief['mutation_budget_left']}")
    return out[:limit]


def planner_block(intents: Iterable[Any], env: Any = None, *, max_rows: int = 12) -> str:
    """Planner-only data block: recent deltas and pivots no later task took up."""
    rows: List[str] = []
    finished = [i for i in intents if getattr(i, "debrief", None)]
    taken = {str(getattr(i, "target", "") or "").split("#")[0].rstrip("/")
             for i in intents if getattr(i, "status", "") in ("waiting", "queued", "running", "done")}
    for intent in finished[-8:]:
        debrief = intent.debrief
        for row in (debrief.get("pivots") or []):
            target = str(row.get("target") or "").split("#")[0].rstrip("/")
            if target and target in taken:
                continue
            rows.append(f"{intent.id} pivot (unpursued): {row.get('target') or '-'} "
                        f"{row['lead']}")
        for row in (debrief.get("deltas") or [])[:2]:
            rows.append(f"{intent.id} delta {row['field']}: {row.get('baseline') or '-'} -> "
                        f"{row['observed']}")
        for row in (debrief.get("falsification") or []):
            if row.get("result") == "falsified":
                rows.append(f"{intent.id} falsified: {row['claim']} (tried: {row['attempt']})")
    if not rows:
        return ""
    from app.services.agent.content_shield import DataEnvelope, neutralize_markers

    env = env or DataEnvelope()
    body = neutralize_markers("\n".join(rows[:max_rows]))[:2500]
    header = ("## Worker debriefs (planner only)\n"
              "Deltas and unpursued pivots from finished tasks. Prefer a pivot or a delta "
              "with evidence over re-sending a direction a worker already falsified; a "
              "falsified claim holds only for what was tried.")
    return f"{header}\n{env.intro()}\n{env.wrap(body, 'debriefs')}"


__all__ = ["GUIDANCE", "enabled", "lines", "mutation_budget", "mutations_from_calls",
           "normalize", "planner_block", "prompt_guidance"]
