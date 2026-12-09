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

from sqlalchemy import (
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)

from app.db.database import Base


class DavidRun(Base):
    """One David run. Mirrors a single ``/agent`` session in ``david`` mode."""

    __tablename__ = "david_runs"

    id = Column(String(64), primary_key=True)
    session_id = Column(String(64), nullable=False, index=True)
    organization_id = Column(
        Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    objective = Column(Text, nullable=False, default="")
    # running | settling | done | needs_attention | error | stopped
    status = Column(String(24), nullable=False, default="running")
    reason = Column(Text, nullable=False, default="")
    round_no = Column(Integer, nullable=False, default=0)
    # Fingerprint of the open-goal set from the last planner round, for quiet
    # mode: an unchanged fingerprint with work still in flight skips the round.
    goal_signature = Column(String(64), nullable=False, default="")
    # Consecutive planner rounds that produced no graph change, for backoff.
    no_progress_rounds = Column(Integer, nullable=False, default=0)
    started_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(
        DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow
    )
    ended_at = Column(DateTime, nullable=True)

    __table_args__ = (Index("ix_david_runs_org_session", "organization_id", "session_id"),)


class DavidNode(Base):
    """A node in a run's exploration graph."""

    __tablename__ = "david_nodes"

    id = Column(String(64), primary_key=True)
    run_id = Column(
        String(64), ForeignKey("david_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # begin | goal | intent | fact | finding | hint
    kind = Column(String(16), nullable=False)
    # State vocabulary depends on kind (see state.NODE_STATES).
    state = Column(String(16), nullable=False, default="open")
    payload = Column(JSON, nullable=False, default=dict)
    priority = Column(Integer, nullable=False, default=5)
    # Who put it here: planner | worker | operator | system | goals
    origin = Column(String(16), nullable=False, default="system")
    # Specialist/worker that holds an open intent, if any.
    owner = Column(String(64), nullable=False, default="")
    blocked_reason = Column(String(300), nullable=False, default="")
    vuln_class = Column(String(40), nullable=False, default="")
    # Worker lease (intents only): a heartbeat TTL plus a random token so a
    # late write from an abandoned claim is rejected.
    heartbeat = Column(DateTime, nullable=True)
    unclaim_token = Column(String(64), nullable=False, default="")
    created_round = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(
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

    id = Column(Integer, primary_key=True)
    run_id = Column(
        String(64), ForeignKey("david_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    src_id = Column(String(64), nullable=False)
    dst_id = Column(String(64), nullable=False)
    type = Column(String(16), nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        UniqueConstraint("run_id", "src_id", "dst_id", "type", name="uq_david_edge"),
        Index("ix_david_edges_run_src", "run_id", "src_id"),
        Index("ix_david_edges_run_dst", "run_id", "dst_id"),
    )


class DavidAnchor(Base):
    """Link an exploration node to a shared asset (the two-graph join)."""

    __tablename__ = "david_anchors"

    run_id = Column(
        String(64), ForeignKey("david_runs.id", ondelete="CASCADE"), primary_key=True
    )
    node_id = Column(String(64), primary_key=True)
    asset_id = Column(Integer, primary_key=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
