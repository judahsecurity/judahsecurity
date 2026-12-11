"""Goal intake: turn an operator's request into goals and constraints.

Three jobs, borrowed in spirit from ARTEX's goals role:

1. **Ambiguity gate.** A goal must be concrete enough to test: long enough to
   mean something and naming a target (URL, domain, IP or path), unless the
   operator explicitly marks it targetless.
2. **Decomposition.** Split the request into goals, each a *final deliverable*
   (a proven vulnerability or a proven absence), never a recon step like
   "enumerate subdomains".
3. **Constraint extraction.** Pull allow/deny rules out of the request so the
   engine can put them at the top of every planner and worker prompt.

The ambiguity gate and constraint extraction are deterministic and pure.
Decomposition calls the model; if it returns nothing structured, the engine
falls back to a single goal built from the raw request.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.services.agent.tools import extract_seed_target

MIN_GOAL_CHARS = 24
TARGETLESS_MARKER = "[targetless]"

# Recon verbs that must not stand alone as a goal: they are means, not ends.
_RECON_ONLY = re.compile(
    r"^\s*(enumerate|discover|list|scan|crawl|map|fingerprint|recon|gather|find)\b",
    re.IGNORECASE,
)

_DENY_CUES = (
    "do not", "don't", "never", "out of scope", "off limits", "avoid",
    "exclude", "no ", "must not",
)
_ALLOW_CUES = (
    "you may", "allowed to", "in scope", "feel free", "authorized to", "ok to",
)


@dataclass
class Constraint:
    kind: str   # "allow" | "deny"
    text: str
    origin: str = "goals"


@dataclass
class GoalSpec:
    statement: str
    vuln_class: str = ""


@dataclass
class GoalIntake:
    goals: List[GoalSpec] = field(default_factory=list)
    constraints: List[Constraint] = field(default_factory=list)
    target: str = ""
    ambiguity_reason: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.goals) and not self.ambiguity_reason


def goal_ambiguity_reason(text: str) -> str:
    """Return why a goal is too vague to accept, or "" when it is concrete."""
    raw = (text or "").strip()
    body = raw.replace(TARGETLESS_MARKER, "").strip()
    if len(body) < MIN_GOAL_CHARS:
        return f"goal is too short to be testable (min {MIN_GOAL_CHARS} characters)"
    if TARGETLESS_MARKER in raw:
        return ""
    if not extract_seed_target(body):
        return "goal names no target (URL, domain, IP or path); add one or mark it [targetless]"
    if _RECON_ONLY.search(body):
        return "goal is a recon step, not a deliverable; state what you want proven"
    return ""


def extract_constraints(text: str) -> List[Constraint]:
    """Pull allow/deny sentences out of free text, deterministically.

    One constraint per sentence that carries a cue. Deny wins when a sentence
    carries both, because the safe reading of a mixed instruction is the
    narrower scope.
    """
    out: List[Constraint] = []
    # Split on sentence and clause boundaries so one rule does not swallow the
    # rest of the paragraph.
    for chunk in re.split(r"[.;\n]+", text or ""):
        s = chunk.strip()
        if not s:
            continue
        low = s.lower()
        has_deny = any(cue in low for cue in _DENY_CUES)
        has_allow = any(cue in low for cue in _ALLOW_CUES)
        if has_deny:
            out.append(Constraint(kind="deny", text=s))
        elif has_allow:
            out.append(Constraint(kind="allow", text=s))
    return out


_DECOMPOSE_SYSTEM = """You split an authorized penetration-testing request into GOALS.

A goal is a final deliverable: a specific vulnerability proven on a specific
asset, or a specific class proven absent. A goal is NEVER a recon step
(enumerate, scan, crawl, map). Register the SMALLEST scope the request names —
do not widen a subdomain to its parent domain.

Reply with ONLY a JSON object:
{"goals": [{"statement": "...", "vuln_class": "<optional class>"}],
 "constraints": [{"kind": "deny|allow", "text": "..."}]}

vuln_class, when set, is one of: exposure, sql_injection, xss, authorization,
ssrf, xxe, command_injection, path_traversal, csrf, known_cve,
account_enumeration. Keep goals few and sharp (1-4)."""


def _parse_decomposition(text: str) -> Optional[Dict[str, Any]]:
    if not text:
        return None
    t = text.strip()
    if t.startswith("```"):
        t = t.strip("`")
        nl = t.find("\n")
        if nl >= 0:
            t = t[nl + 1 :]
        if t.endswith("```"):
            t = t[:-3]
    a, b = t.find("{"), t.rfind("}")
    if a < 0 or b <= a:
        return None
    try:
        return json.loads(t[a : b + 1])
    except Exception:
        return None


def fallback_intake(question: str) -> GoalIntake:
    """A single goal straight from the request, used when the model is no help."""
    target = extract_seed_target(question)
    reason = goal_ambiguity_reason(question)
    goals = [] if reason else [GoalSpec(statement=question.strip())]
    return GoalIntake(
        goals=goals,
        constraints=extract_constraints(question),
        target=target,
        ambiguity_reason=reason,
    )


async def derive_goals(llm: Any, question: str) -> GoalIntake:
    """Ask the model to decompose the request; fall back to one goal.

    The ambiguity gate runs first on the raw request: a vague request is
    rejected without spending a model call.
    """
    reason = goal_ambiguity_reason(question)
    if reason:
        return GoalIntake(
            constraints=extract_constraints(question),
            target=extract_seed_target(question),
            ambiguity_reason=reason,
        )

    if llm is None:
        return fallback_intake(question)

    from langchain_core.messages import HumanMessage, SystemMessage

    from app.services.agent.orchestrator import _ledger_llm_call

    messages = [
        SystemMessage(content=_DECOMPOSE_SYSTEM),
        HumanMessage(content=question.strip()),
    ]
    try:
        response = await _ledger_llm_call(
            llm, messages, kind="david_goal_intake", target=extract_seed_target(question)
        )
    except Exception:
        return fallback_intake(question)
    from app.services.agent.david.usage import record_response

    record_response(response, task="david_goal_intake", llm=llm)

    parsed = _parse_decomposition(getattr(response, "content", "") or "")
    if not parsed or not isinstance(parsed.get("goals"), list):
        return fallback_intake(question)

    goals: List[GoalSpec] = []
    for g in parsed["goals"]:
        if not isinstance(g, dict):
            continue
        statement = str(g.get("statement") or "").strip()
        if not statement:
            continue
        goals.append(GoalSpec(statement=statement, vuln_class=str(g.get("vuln_class") or "").strip()))

    # Constraints: model's, plus any the deterministic pass found that the
    # model missed. Deduplicated on (kind, lowered text).
    constraints: List[Constraint] = []
    seen = set()
    model_constraints = parsed.get("constraints")
    if isinstance(model_constraints, list):
        for c in model_constraints:
            if not isinstance(c, dict):
                continue
            kind = "deny" if str(c.get("kind")).lower() == "deny" else "allow"
            ctext = str(c.get("text") or "").strip()
            if not ctext:
                continue
            key = (kind, ctext.lower())
            if key not in seen:
                seen.add(key)
                constraints.append(Constraint(kind=kind, text=ctext))
    for c in extract_constraints(question):
        key = (c.kind, c.text.lower())
        if key not in seen:
            seen.add(key)
            constraints.append(c)

    if not goals:
        return fallback_intake(question)

    return GoalIntake(
        goals=goals,
        constraints=constraints,
        target=extract_seed_target(question),
        ambiguity_reason="",
    )


def constraints_prompt_block(constraints: List[Constraint]) -> str:
    """Render constraints as the top-priority block of a worker/planner prompt."""
    if not constraints:
        return ""
    deny = [c.text for c in constraints if c.kind == "deny"]
    allow = [c.text for c in constraints if c.kind == "allow"]
    lines = ["OPERATOR CONSTRAINTS (highest priority, never override):"]
    for d in deny:
        lines.append(f"  DENY: {d}")
    for a in allow:
        lines.append(f"  ALLOW: {a}")
    return "\n".join(lines)
