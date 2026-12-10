"""Vocabulary and payload shapes for David's exploration graph.

The database columns are in ``app/models/david_exploration.py``; this module
is the single source of truth for the *values* those columns may hold and
for the typed payloads stored in ``DavidNode.payload``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List

# --- node kinds -------------------------------------------------------------

KIND_BEGIN = "begin"
KIND_GOAL = "goal"
KIND_INTENT = "intent"
KIND_FACT = "fact"
KIND_FINDING = "finding"
KIND_HINT = "hint"

NODE_KINDS = (KIND_BEGIN, KIND_GOAL, KIND_INTENT, KIND_FACT, KIND_FINDING, KIND_HINT)

# --- node states, per kind --------------------------------------------------

# Intent lifecycle: open (claimable) → running (leased) → done | blocked |
# exhausted | stopped. ``paused`` is set while an intent waits on the operator.
INTENT_OPEN = "open"
INTENT_RUNNING = "running"
INTENT_PAUSED = "paused"
INTENT_DONE = "done"
INTENT_BLOCKED = "blocked"
INTENT_EXHAUSTED = "exhausted"
INTENT_STOPPED = "stopped"

# Goal lifecycle: open → met | abandoned.
GOAL_OPEN = "open"
GOAL_MET = "met"
GOAL_ABANDONED = "abandoned"

NODE_STATES: Dict[str, tuple] = {
    KIND_BEGIN: ("open",),
    KIND_GOAL: (GOAL_OPEN, GOAL_MET, GOAL_ABANDONED),
    KIND_INTENT: (
        INTENT_OPEN,
        INTENT_RUNNING,
        INTENT_PAUSED,
        INTENT_DONE,
        INTENT_BLOCKED,
        INTENT_EXHAUSTED,
        INTENT_STOPPED,
    ),
    KIND_FACT: ("confirmed", "dismissed", "origin"),
    KIND_FINDING: ("confirmed", "dismissed"),
    KIND_HINT: ("active", "consumed"),
}

# Terminal intent states: the planner never reclaims these, and a run with no
# open goal is done once every intent is terminal (the frontier has drained).
INTENT_TERMINAL = (INTENT_DONE, INTENT_BLOCKED, INTENT_EXHAUSTED, INTENT_STOPPED)

# --- edge types -------------------------------------------------------------

EDGE_SPAWNS = "spawns"          # planner intent → child intent
EDGE_DERIVED_FROM = "derived_from"  # intent → the fact/finding it was built on
EDGE_YIELDS = "yields"          # intent → fact/finding it produced
EDGE_PROVES = "proves"          # finding/fact → goal it closes

EDGE_TYPES = (EDGE_SPAWNS, EDGE_DERIVED_FROM, EDGE_YIELDS, EDGE_PROVES)

# --- fact provenance --------------------------------------------------------

# Where a fact's evidence came from. ``target_response`` is attacker-reachable
# and can never close a goal on its own (see goal_gate.py).
SOURCE_TARGET_RESPONSE = "target_response"
SOURCE_TOOL_OUTPUT = "tool_output"
SOURCE_THIRD_PARTY = "third_party_intel"
SOURCE_OPERATOR = "operator_input"
SOURCE_INFERENCE = "inference"

FACT_SOURCES = (
    SOURCE_TARGET_RESPONSE,
    SOURCE_TOOL_OUTPUT,
    SOURCE_THIRD_PARTY,
    SOURCE_OPERATOR,
    SOURCE_INFERENCE,
)

# Confidence an observation carries. Only ``observed`` can prove a goal.
CONFIDENCE_OBSERVED = "observed"
CONFIDENCE_INFERRED = "inferred"

# How a fact was recorded. Only recorded activity or operator input proves.
PROVENANCE_RECORDED = "recorded_activity"
PROVENANCE_OPERATOR = "operator_input"
PROVENANCE_UNVERIFIED = "unverified"


# --- payload shapes ---------------------------------------------------------


def legend() -> Dict[str, Any]:
    """The full vocabulary, for the read API and the frontend renderer.

    The client builds its style map from this rather than hardcoding kinds, so
    a kind or state added here shows up without a frontend change — and the
    exhaustiveness test keys off the same tuples.
    """
    return {
        "node_kinds": list(NODE_KINDS),
        "node_states": {kind: list(states) for kind, states in NODE_STATES.items()},
        "edge_types": list(EDGE_TYPES),
        "intent_terminal": list(INTENT_TERMINAL),
    }


@dataclass
class GoalPayload:
    """A goal is a final deliverable, never a recon step."""

    statement: str
    vuln_class: str = ""
    # Set when the goal is closed, for the audit trail.
    proven_by_node_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class IntentPayload:
    """One unit of work for a worker: a single hypothesis to test."""

    summary: str
    specialist: str = ""          # fireteam specialist to run it, if chosen
    hypothesis: str = ""
    asset_ids: List[int] = field(default_factory=list)
    # Capabilities this intent needs held / will grant, for chain ordering.
    consumes: List[str] = field(default_factory=list)
    gains: List[str] = field(default_factory=list)
    not_before: str = ""          # ISO time; the planner may defer an intent

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FactPayload:
    """An observation written back by a worker."""

    summary: str
    detail: str = ""
    evidence_quote: str = ""      # one line that must appear verbatim in output
    confidence: str = CONFIDENCE_INFERRED
    source: str = SOURCE_TOOL_OUTPUT
    provenance: str = PROVENANCE_UNVERIFIED
    provenance_activity_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FindingPayload:
    """A platform finding (``vulnerabilities`` row) surfaced into the graph."""

    title: str
    severity: str = "medium"
    vuln_class: str = ""
    finding_id: str = ""          # vulnerabilities.id once filed
    candidate_id: str = ""        # engagement-brain candidate id while verifying
    target: str = ""              # affected URL, as filed (proof host match)
    verified: bool = False        # True only once a vulnerabilities row exists

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
