"""David agent: per-run exploration graph.

David is a goal-driven planner/worker pentest agent. It keeps two graphs
apart, the ARTEX way:

* the **shared asset graph** is the platform's existing ``assets`` /
  Neo4j topology — what is known to exist about a target, owned by the
  organization and reused across runs;
* the **per-run exploration graph** (these tables) is what *this* run
  tried, what it produced, and why. Nodes are goals, intents, facts,
  findings and hints; edges record how one followed from another; anchors
  tie an exploration node to a shared asset.

Keeping the exploration graph in its own tables (rather than folding it
into a run snapshot) means it is queryable, survives a restart, and can
drive a graph view without replaying the run. Everything is scoped to a
``david_runs`` row, which cascades on delete.
"""

from datetime import datetime
from typing import Any, Dict, Optional

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


class DavidRun(Base):
    """One David run. Mirrors a single ``/agent`` session in ``david`` mode."""

    __tablename__ = "david_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    organization_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    objective: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # running | settling | done | needs_attention | error | stopped
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="running")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    round_no: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Fingerprint of the open-goal set from the last planner round, for quiet
    # mode: an unchanged fingerprint with work still in flight skips the round.
    goal_signature: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    # Consecutive planner rounds that produced no graph change, for backoff.
    no_progress_rounds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow
    )
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    __table_args__ = (Index("ix_david_runs_org_session", "organization_id", "session_id"),)


class DavidNode(Base):
    """A node in a run's exploration graph."""

    __tablename__ = "david_nodes"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("david_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # begin | goal | intent | fact | finding | hint
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    # State vocabulary depends on kind (see state.NODE_STATES).
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    payload: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    # Who put it here: planner | worker | operator | system | goals
    origin: Mapped[str] = mapped_column(String(16), nullable=False, default="system")
    # Specialist/worker that holds an open intent, if any.
    owner: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    blocked_reason: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    vuln_class: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    # Worker lease (intents only): a heartbeat TTL plus a random token so a
    # late write from an abandoned claim is rejected.
    heartbeat: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    unclaim_token: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_round: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow
    )

    __table_args__ = (
        Index("ix_david_nodes_run_kind_state", "run_id", "kind", "state"),
    )


class DavidEdge(Base):
    """A directed edge between two exploration nodes.

    type ∈ spawns | derived_from | yields | proves. ``src`` → ``dst``.
    """

    __tablename__ = "david_edges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("david_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    src_id: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_id: Mapped[str] = mapped_column(String(64), nullable=False)
    type: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        UniqueConstraint("run_id", "src_id", "dst_id", "type", name="uq_david_edge"),
        Index("ix_david_edges_run_src", "run_id", "src_id"),
        Index("ix_david_edges_run_dst", "run_id", "dst_id"),
    )


class DavidAnchor(Base):
    """Link an exploration node to a shared asset (the two-graph join)."""

    __tablename__ = "david_anchors"

    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("david_runs.id", ondelete="CASCADE"), primary_key=True
    )
    node_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)


class DavidActivity(Base):
    """One tool call a worker made: the recorded evidence behind facts.

    A fact proves a goal only by quoting a line that appears verbatim in a
    recorded activity's output, and a finding is bound to the activities it
    cites. The HTTP signature columns (method, host, path, status, body hash)
    feed the stall detectors and the per-host mutation rules.
    """

    __tablename__ = "david_activities"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("david_runs.id", ondelete="CASCADE"), nullable=False
    )
    intent_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    tool: Mapped[str] = mapped_column(String(80), nullable=False)
    args: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    ok: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output: Mapped[str] = mapped_column(Text, nullable=False, default="")
    output_sha: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    # Platform evidence id (evidence_store) when the tool recorded one.
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    method: Mapped[str] = mapped_column(String(12), nullable=False, default="")
    host: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    path: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    status: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    body_len: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    body_sha: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    mutating: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        Index("ix_david_activities_run_intent", "run_id", "intent_id"),
        Index("ix_david_activities_run_host", "run_id", "host"),
    )


class DavidHostState(Base):
    """Per (run, host): the read-only baseline and the mutation lease.

    A state-changing request to a host is refused until a read-only request
    to it has completed, and only one intent at a time may hold the host's
    mutation lease (renewed by each call, stale after its TTL).
    """

    __tablename__ = "david_host_state"

    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("david_runs.id", ondelete="CASCADE"), primary_key=True
    )
    host: Mapped[str] = mapped_column(String(255), primary_key=True)
    baseline_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    lease_intent_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    lease_token: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    lease_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class DavidLesson(Base):
    """A cross-run lesson: what an earlier run proved about a host.

    Lessons are evidence-gated (each needs at least one live evidence row),
    scoped to one organization and one host, and never change a prompt by
    themselves: ``AGENT_DAVID_LESSONS`` decides whether they are only
    logged (shadow) or shown to the planner and workers (inject).
    """

    __tablename__ = "david_lessons"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    organization_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    vuln_class: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    # positive | negative | caution
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    cue: Mapped[str] = mapped_column(String(300), nullable=False)
    action: Mapped[str] = mapped_column(String(400), nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(64), nullable=False)
    support: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # candidate | retired (adoption is an owner decision, never automatic)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="candidate")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow
    )

    __table_args__ = (
        UniqueConstraint("organization_id", "host", "kind", "dedupe_key", name="uq_david_lesson"),
        Index("ix_david_lessons_org_host", "organization_id", "host"),
    )


class DavidLessonEvidence(Base):
    """One source a lesson rests on. Withdrawn, not deleted, when it flips."""

    __tablename__ = "david_lesson_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    lesson_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("david_lessons.id", ondelete="CASCADE"), nullable=False
    )
    # finding | retest
    source_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    # "<run_id>:<node_id>" (the run may later be deleted; the text survives)
    source_id: Mapped[str] = mapped_column(String(160), nullable=False)
    run_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    withdrawn_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        UniqueConstraint("lesson_id", "source_kind", "source_id", name="uq_david_lesson_evidence"),
    )


class DavidCoverageCell(Base):
    """One (surface, risk class) cell of a run's coverage ledger.

    ``status`` is "" while uncovered, else reported | no_issue_found |
    ruled_out | not_applicable | needs_follow_up | waived. See
    services/agent/david/coverage.py for what each needs.
    """

    __tablename__ = "david_coverage"

    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("david_runs.id", ondelete="CASCADE"), primary_key=True
    )
    surface: Mapped[str] = mapped_column(String(300), primary_key=True)
    risk_class: Mapped[str] = mapped_column(String(40), primary_key=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="")
    evidence: Mapped[Any] = mapped_column(JSON, nullable=False, default=list)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    intent_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    # seed | activity | finding | worker | operator
    origin: Mapped[str] = mapped_column(String(16), nullable=False, default="seed")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow
    )


class DavidCredential(Base):
    """A test identity for one run (operator-declared or agent-registered).

    The session material (cookies, headers, storage state) is stored
    encrypted with the platform cipher and never returned by any read API;
    only the name, target, role and tenant are shown.
    """

    __tablename__ = "david_credentials"

    run_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("david_runs.id", ondelete="CASCADE"), primary_key=True
    )
    name: Mapped[str] = mapped_column(String(80), primary_key=True)
    target: Mapped[str] = mapped_column(String(500), nullable=False)
    role: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    tenant: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    # operator | agent
    origin: Mapped[str] = mapped_column(String(16), nullable=False, default="operator")
    secret: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)


# Every David table, in creation order (for tests and tooling).
DAVID_MODELS = (
    DavidRun, DavidNode, DavidEdge, DavidAnchor, DavidActivity, DavidHostState,
    DavidLesson, DavidLessonEvidence, DavidCoverageCell, DavidCredential,
)
