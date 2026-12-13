"""Deciding when a goal is proven — strict, and failing closed.

A goal closes only when something in the graph *proves* it. Two things can:

* a **finding** node that is verified and bound to proof evidence whose host
  matches the finding, and whose disposition is not a dismissal
  (false_positive / duplicate / ignored); or
* a **fact** node that was actually observed (``confidence == observed``),
  recorded from activity or operator input (not merely asserted), whose
  source is not the attacker-reachable target response, and whose one-line
  evidence quote appears verbatim in the tool output it cites.

Anything short of that leaves the goal open. Target-controlled text can say
anything, so it can never prove a goal by itself; that is the rule a
compromised or deceptive target is most likely to lean on.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

from app.services.agent.david import state as S

# Finding dispositions that can never prove a goal.
DISMISSED_FINDING_STATUSES = frozenset(
    {"false_positive", "duplicate", "ignored", "risk_accepted"}
)


@dataclass
class ProofVerdict:
    ok: bool
    reason: str

    def __bool__(self) -> bool:  # lets callers write `if verdict:`
        return self.ok


def _quote_is_verbatim(quote: str, tool_output: str) -> bool:
    """The evidence quote must appear inside the cited output.

    The same rule the worker applies when it records the fact (whitespace
    normalized, everything else exact, long enough to mean something), so a
    fact recorded as observed is not then refused here.
    """
    from app.services.agent.david.activity import quote_in
    from app.services.agent.david.agent_worker import FACT_QUOTE_MIN_CHARS

    return quote_in(tool_output, quote, min_chars=FACT_QUOTE_MIN_CHARS)


def fact_proves(
    payload: Dict[str, Any],
    *,
    cited_output: str,
    target_host: str = "",
    fact_host: str = "",
) -> ProofVerdict:
    """Whether a fact payload meets the bar to close a goal.

    ``cited_output`` is the exact tool result the fact was drawn from; the
    engine passes it from the worker's recorded activity, never from model
    narration.
    """
    confidence = payload.get("confidence")
    if confidence != S.CONFIDENCE_OBSERVED:
        return ProofVerdict(False, f"fact confidence is {confidence!r}, not observed")
    provenance = payload.get("provenance")
    if provenance not in (S.PROVENANCE_RECORDED, S.PROVENANCE_OPERATOR):
        return ProofVerdict(False, f"fact provenance {provenance!r} is not recorded activity or operator input")
    source = payload.get("source")
    if source == S.SOURCE_TARGET_RESPONSE:
        return ProofVerdict(False, "target-response facts cannot prove a goal on their own")
    if not _quote_is_verbatim(payload.get("evidence_quote", ""), cited_output):
        return ProofVerdict(False, "evidence quote does not appear verbatim in the cited tool output")
    if target_host and fact_host and target_host != fact_host:
        return ProofVerdict(False, f"fact host {fact_host!r} is not the goal's asset {target_host!r}")
    return ProofVerdict(True, "observed, recorded, verbatim fact")


def finding_proves(
    payload: Dict[str, Any],
    *,
    finding_status: str = "",
    verified: Optional[bool] = None,
    has_bound_proof: bool = False,
    target_host: str = "",
    finding_host: str = "",
) -> ProofVerdict:
    """Whether a finding node meets the bar to close a goal."""
    status = (finding_status or "").lower()
    if status in DISMISSED_FINDING_STATUSES:
        return ProofVerdict(False, f"finding disposition {status!r} cannot prove a goal")
    is_verified = payload.get("verified") if verified is None else verified
    if not is_verified:
        return ProofVerdict(False, "finding is not verified")
    if not has_bound_proof:
        return ProofVerdict(False, "finding has no bound proof evidence")
    if target_host and finding_host and target_host != finding_host:
        return ProofVerdict(False, f"finding host {finding_host!r} is not the goal's asset {target_host!r}")
    return ProofVerdict(True, "verified finding with bound proof")


def run_is_complete(open_goal_count: int, work_in_flight: bool) -> bool:
    """A run is done when no goal is open and the intent frontier has drained.

    A run that was created with goals is complete once every one is met or
    abandoned. A run must not be called complete while intents are still
    claimable or running: a late worker could still produce the proof.
    """
    return open_goal_count == 0 and not work_in_flight
