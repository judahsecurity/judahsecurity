"""Engine memory for agent runs (parity phase P13a).

* ``AgentFact``: one conclusion with provenance (closed ``source`` enum,
  server-set ``origin``) and the observation scope it was seen under
  (actor, method, host, path, status), so a scoped negative such as
  "403 as anonymous on GET /admin" is never read as "/admin is closed".
* ``AgentGraphNode`` / ``AgentGraphEdge``: the per-session exploration graph.
  Nodes are goals, intents (hypotheses, specialist dispatches), facts,
  findings, hints, capabilities and planning waits; edges are spawns,
  derived_from, yields, proves and supersedes. A node anchors to any number of
  asset ids.
* ``AgentSpecialistTrace``: specialist tool results and end-of-run reports,
  persisted so the commander can search them after a restart.
* ``AgentCapability``: held / required / closed capabilities
  (holder, verb, object, precondition) with proving evidence ids.
* ``AgentCoverageWaiver``: an operator excluded an in-scope asset from the
  coverage frontier, with a reason (audited).
* ``AgentLessonUsage``: which lessons were selected for which run, in which
  mode (shadow or inject) and for which audience.
* ``AgentDreamerState``: per-session Dreamer switch, lease, cursor and
  daily budget.
"""

from datetime import datetime

from sqlalchemy import (
    Boolean, Column, DateTime, Integer, JSON, String, Text, UniqueConstraint,
)

from app.db.database import Base


class AgentFact(Base):
    __tablename__ = "agent_facts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    summary = Column(String(500), nullable=False)
    detail = Column(Text, nullable=True)
    # positive | negative | neutral
    outcome = Column(String(16), nullable=False, default="neutral")
    # target_response | tool_output | third_party_intel | operator_input | inference
    source = Column(String(32), nullable=False, default="inference")
    # agent | specialist | dreamer | ingest | human (set by the server)
    origin = Column(String(16), nullable=False, default="agent")
    origin_detail = Column(String(120), nullable=True)
    # observed | inferred
    confidence = Column(String(16), nullable=False, default="inferred")
    verified = Column(Boolean, nullable=False, default=False)
    host = Column(String(253), nullable=True)
    path = Column(String(512), nullable=True)
    method = Column(String(16), nullable=True)
    actor = Column(String(128), nullable=True)
    status_code = Column(Integer, nullable=True)
    untested_dimensions = Column(JSON, nullable=True)
    evidence_ids = Column(JSON, nullable=True)
    asset_ids = Column(JSON, nullable=True)
    intent_ref = Column(String(160), nullable=True)
    dedupe_key = Column(String(64), nullable=False, index=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentGraphNode(Base):
    __tablename__ = "agent_graph_nodes"
    __table_args__ = (
        UniqueConstraint("organization_id", "session_id", "ref", name="uq_agent_graph_node_ref"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    # stable key per session, e.g. hyp:<id>, dispatch:<run>, fact:<id>, finding:<id>
    ref = Column(String(160), nullable=False)
    # goal | intent | fact | finding | hint | capability | wait
    kind = Column(String(16), nullable=False, index=True)
    title = Column(String(500), nullable=False)
    status = Column(String(32), nullable=True)
    origin = Column(String(16), nullable=False, default="system")
    payload = Column(JSON, nullable=True)
    asset_ids = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentGraphEdge(Base):
    __tablename__ = "agent_graph_edges"
    __table_args__ = (
        UniqueConstraint("session_id", "src_id", "dst_id", "kind", name="uq_agent_graph_edge"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    src_id = Column(Integer, nullable=False, index=True)
    dst_id = Column(Integer, nullable=False, index=True)
    # spawns | derived_from | yields | proves | supersedes
    kind = Column(String(16), nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentSpecialistTrace(Base):
    __tablename__ = "agent_specialist_traces"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    run_key = Column(String(64), nullable=False, index=True)
    specialist = Column(String(64), nullable=False)
    # tool | report
    kind = Column(String(8), nullable=False, default="tool")
    tool = Column(String(120), nullable=True)
    args = Column(Text, nullable=True)
    success = Column(Boolean, nullable=False, default=True)
    summary = Column(Text, nullable=True)
    error = Column(Text, nullable=True)
    evidence_ids = Column(JSON, nullable=True)
    meta = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)


class AgentCapability(Base):
    __tablename__ = "agent_capabilities"
    __table_args__ = (
        UniqueConstraint("organization_id", "session_id", "key", name="uq_agent_capability_key"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    key = Column(String(64), nullable=False)
    # held | required | closed
    status = Column(String(16), nullable=False)
    holder = Column(String(128), nullable=False)
    verb = Column(String(64), nullable=False)
    object = Column(String(300), nullable=False)
    precondition = Column(String(500), nullable=True)
    evidence = Column(Text, nullable=True)
    close_reason = Column(String(500), nullable=True)
    proving_ids = Column(JSON, nullable=True)
    verified = Column(Boolean, nullable=False, default=False)
    origin = Column(String(16), nullable=False, default="agent")
    history = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentCoverageWaiver(Base):
    __tablename__ = "agent_coverage_waivers"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    # NULL: the waiver applies to every session of the organization
    session_id = Column(String(64), nullable=True, index=True)
    asset_id = Column(Integer, nullable=False, index=True)
    asset_value = Column(String(500), nullable=True)
    reason = Column(Text, nullable=False)
    created_by = Column(String(200), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(String(200), nullable=True)


class AgentLessonUsage(Base):
    __tablename__ = "agent_lesson_usage"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=True, index=True)
    # shadow | inject
    mode = Column(String(8), nullable=False)
    # commander | specialist
    audience = Column(String(16), nullable=False, default="commander")
    specialist = Column(String(64), nullable=True)
    lesson_key = Column(String(64), nullable=False, index=True)
    kind = Column(String(16), nullable=False)
    category = Column(String(64), nullable=True)
    cue = Column(String(300), nullable=True)
    evidence = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)


class AgentDreamerState(Base):
    __tablename__ = "agent_dreamer_state"
    __table_args__ = (
        UniqueConstraint("organization_id", "session_id", name="uq_agent_dreamer_session"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    enabled = Column(Boolean, nullable=False, default=False)
    # bumped on every toggle: a pass started under an older generation is discarded
    generation = Column(Integer, nullable=False, default=0)
    lease_owner = Column(String(64), nullable=True)
    lease_until = Column(DateTime, nullable=True)
    last_run_at = Column(DateTime, nullable=True)
    day = Column(String(10), nullable=True)
    runs_today = Column(Integer, nullable=False, default=0)
    total_runs = Column(Integer, nullable=False, default=0)
    cursor_trace_id = Column(Integer, nullable=False, default=0)
    cursor_fact_id = Column(Integer, nullable=False, default=0)
    last_error = Column(String(500), nullable=True)
    last_output = Column(JSON, nullable=True)
    updated_by = Column(String(200), nullable=True)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)
