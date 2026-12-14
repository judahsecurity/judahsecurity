"""Vocabulary and payload shapes for David's exploration graph.

The database columns are in ``app/models/david_exploration.py``; this module
is the single source of truth for the *values* those columns may hold and
for the typed payloads stored in ``DavidNode.payload``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any, Dict, List

# --- node kinds -------------------------------------------------------------

KIND_BEGIN = "begin"
KIND_GOAL = "goal"
KIND_INTENT = "intent"
KIND_FACT = "fact"
KIND_FINDING = "finding"
KIND_HINT = "hint"
KIND_HYPOTHESIS = "hypothesis"
# A view-layer summary of cold nodes (see memory.compact). Digests never
# fold, never prove anything, and covered nodes stay in the graph.
KIND_DIGEST = "digest"

NODE_KINDS = (KIND_BEGIN, KIND_GOAL, KIND_INTENT, KIND_FACT, KIND_FINDING, KIND_HINT, KIND_HYPOTHESIS,
              KIND_DIGEST)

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

# Hypothesis ledger: open → supported | refuted | closed. A closed (or
# refuted) hypothesis is not retried unless the planner reopens it with new
# evidence and a reason (see planner.apply_hypothesis_ops).
HYP_OPEN = "open"
HYP_SUPPORTED = "supported"
HYP_REFUTED = "refuted"
HYP_CLOSED = "closed"
HYP_SETTLED = (HYP_REFUTED, HYP_CLOSED)

# Digest lifecycle: active while it covers only cold nodes; retired when a
# covered node turns hot again (it is then shown in full).
DIGEST_ACTIVE = "active"
DIGEST_RETIRED = "retired"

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
    KIND_HYPOTHESIS: (HYP_OPEN, HYP_SUPPORTED, HYP_REFUTED, HYP_CLOSED),
    KIND_DIGEST: (DIGEST_ACTIVE, DIGEST_RETIRED),
}

# Terminal intent states: the planner never reclaims these, and a run with no
# open goal is done once every intent is terminal (the frontier has drained).
INTENT_TERMINAL = (INTENT_DONE, INTENT_BLOCKED, INTENT_EXHAUSTED, INTENT_STOPPED)

# --- edge types -------------------------------------------------------------

EDGE_SPAWNS = "spawns"          # planner intent → child intent
EDGE_DERIVED_FROM = "derived_from"  # intent → the fact/finding it was built on
EDGE_YIELDS = "yields"          # intent → fact/finding it produced
EDGE_PROVES = "proves"          # finding/fact → goal it closes
EDGE_TESTS = "tests"            # intent → the hypothesis it tests
EDGE_COVERS = "covers"          # digest → a cold node it summarizes (view layer)

EDGE_TYPES = (EDGE_SPAWNS, EDGE_DERIVED_FROM, EDGE_YIELDS, EDGE_PROVES, EDGE_TESTS, EDGE_COVERS)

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

# What a finding's ``verified`` rests on.
PROOF_BOUND_TRAFFIC = "bound_traffic"   # cited activities + verbatim quotes
PROOF_PLATFORM = "platform"             # an independently verified platform finding


# --- typed vocabularies -----------------------------------------------------
#
# The string constants above stay for storage and the legend; these enums give
# the code a closed set to match on (``match`` + ``assert_never``), so an
# unhandled verdict or state is a type error rather than a silent fall-through.


class IntentState(StrEnum):
    OPEN = INTENT_OPEN
    RUNNING = INTENT_RUNNING
    PAUSED = INTENT_PAUSED
    DONE = INTENT_DONE
    BLOCKED = INTENT_BLOCKED
    EXHAUSTED = INTENT_EXHAUSTED
    STOPPED = INTENT_STOPPED


class Verdict(StrEnum):
    """How a worker says its intent ended."""

    PROVEN = "proven"          # the hypothesis is true, with evidence
    KILLED = "killed"          # the hypothesis is false, with evidence
    BLOCKED = "blocked"        # could not test (guard, scope, error)
    RETRY = "retry"            # try again differently
    INCONCLUSIVE = "inconclusive"

    @classmethod
    def parse(cls, value: Any) -> "Verdict":
        try:
            return cls(str(value or "").strip().lower())
        except ValueError:
            return cls.INCONCLUSIVE


class StopReason(StrEnum):
    DONE = "done"
    EXHAUSTED = "exhausted"     # ran out of ideas or budget
    BLOCKED = "blocked"
    ERROR = "error"
    DETECTOR = "detector"       # a stall detector aborted the worker
    OPERATOR = "operator"       # paused for, or stopped by, the operator
    TIMEOUT = "timeout"
    REFUSAL = "refusal"         # the model provider refused (safety stop)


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
    goal_id: str = ""
    # Fact/finding nodes this intent builds on (validated by the planner).
    parent_ids: List[str] = field(default_factory=list)
    hypothesis_id: str = ""
    # Host whose mutation lease this intent needs: not claimed while another
    # intent holds it.
    wait_for_lease: str = ""
    vuln_class: str = ""
    # Capability ledger (shadow mode): consumes not yet held when queued.
    capability_gaps: List[str] = field(default_factory=list)
    # Share of the run budget this intent may use (seed intent: 0.2).
    budget_fraction: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HypothesisPayload:
    """A claim the planner is testing, with its open/close history."""

    statement: str
    vuln_class: str = ""
    host: str = ""
    close_reason: str = ""
    closed_at: str = ""
    reopen_reason: str = ""
    new_evidence: List[str] = field(default_factory=list)
    reopened: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WorkerReport:
    """What a worker hands back for one intent, whatever ran it."""

    summary: str = ""
    key_findings: List[str] = field(default_factory=list)
    verdict: str = Verdict.INCONCLUSIVE.value
    stop_reason: str = ""
    error: str = ""
    rewrite_hint: str = ""
    tool_calls: List[Any] = field(default_factory=list)
    token_usage: Dict[str, Any] = field(default_factory=dict)
    turns: int = 0  # model turns (generic worker); 0 = count tool calls
    # Set when the worker paused to ask the operator a question.
    question: str = ""
    # Facts and findings the worker already wrote to the graph itself.
    facts_written: int = 0
    findings_written: int = 0
    # The worker ran settlement turns after its turn cap or budget.
    wrapped_up: bool = False
    # Model calls that failed and were retried.
    model_retries: int = 0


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
    # A negative result ("X is not vulnerable") only holds under the
    # conditions it was observed in; recorded so it is not over-generalized.
    negative: bool = False
    scope: Dict[str, str] = field(default_factory=dict)   # actor, method, path, host
    scope_warning: str = ""
    # Continuations: how far the work got. ``outcome`` is one of
    # FACT_OUTCOMES; an ``incomplete`` fact carries a ``checkpoint``
    # (what was done, what remains) and a ``blocked`` one the outside
    # ``revisit_condition`` that would unblock it. The planner pages
    # through these instead of re-planning work from scratch.
    outcome: str = ""
    checkpoint: Dict[str, str] = field(default_factory=dict)   # done, remaining
    revisit_condition: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


FACT_VERIFIED, FACT_NEGATIVE, FACT_BLOCKED, FACT_INCOMPLETE = "verified", "negative", "blocked", "incomplete"
FACT_OUTCOMES = (FACT_VERIFIED, FACT_NEGATIVE, FACT_BLOCKED, FACT_INCOMPLETE)


@dataclass
class FindingPayload:
    """A platform finding (``vulnerabilities`` row) surfaced into the graph."""

    title: str
    severity: str = "medium"
    vuln_class: str = ""
    finding_id: str = ""          # vulnerabilities.id once filed
    candidate_id: str = ""        # engagement-brain candidate id while verifying
    target: str = ""              # affected URL, as filed (proof host match)
    # True once the finding meets its proof bar: bound traffic with verbatim
    # quotes (core), or a platform vulnerabilities row (Judah publish layer).
    verified: bool = False
    proof: str = ""               # bound_traffic | platform
    activity_ids: List[str] = field(default_factory=list)
    quotes: List[str] = field(default_factory=list)
    verify_reason: str = ""
    parameter: str = ""           # the affected parameter, when there is one
    fingerprint: str = ""         # vocab.finding_fingerprint ("" = never deduped)
    poe_level: int = 0            # declared proof of exploitation, 0-4 (L3+ to verify)
    # Evidence bindings in reproduction order: {activity_id, role, note};
    # role is baseline / proof / verification / supporting.
    traffic: List[Dict[str, str]] = field(default_factory=list)
    counterevidence: str = ""     # what was tried that did not work (optional)
    confidence_rationale: str = ""  # why the conclusion holds (optional)
    # Advisory: verified findings with the same fingerprint in earlier runs.
    possible_duplicates: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
