"""Operator control of a live agent run (parity phase P5).

* ``AgentOperatorConstraint``: durable allow/deny constraints and operator
  hints for one session. Rendered into the commander and every specialist
  prompt as a code-owned block.
* ``AgentDeepenRequest``: an analyst asked the run to dig deeper into one
  finding; drained into the session's task graph at the next think turn.
* ``AgentSideQuestion``: a question about a running session answered from a
  read-only snapshot. Never written into the run's own messages.
* ``AgentSessionCredential``: a test identity stored encrypted at rest and
  loaded into the run's identity registry when a run starts.
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, LargeBinary, String, Text

from app.db.database import Base


class AgentOperatorConstraint(Base):
    """``kind``: allow | deny | hint. ``origin``: human | agent."""

    __tablename__ = "agent_operator_constraints"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    kind = Column(String(8), nullable=False, default="deny")
    text = Column(Text, nullable=False)
    origin = Column(String(8), nullable=False, default="human")
    created_by = Column(String(200), nullable=True)
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentDeepenRequest(Base):
    """``status``: pending | applied | failed."""

    __tablename__ = "agent_deepen_requests"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    title = Column(String(300), nullable=False)
    vuln_type = Column(String(64), nullable=True)
    target = Column(String(500), nullable=True)
    evidence = Column(Text, nullable=True)
    note = Column(Text, nullable=True)
    finding_ref = Column(String(128), nullable=True)
    status = Column(String(16), nullable=False, default="pending")
    result = Column(JSON, nullable=True)
    created_by = Column(String(200), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    applied_at = Column(DateTime, nullable=True)


class AgentSideQuestion(Base):
    """``status``: queued | running | answered | failed | cancelled | interrupted.

    f4b: ``request_id`` is the public handle of an async request (SSE stream,
    cancel); ``client_request_id`` makes a submit idempotent; ``seq`` grows
    with every stored change of the cumulative answer; ``target`` names the
    specialist asked about (empty: the run); ``generation`` is the side
    conversation's generation at submit (a clear makes the row stale).
    """

    __tablename__ = "agent_side_questions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    user_id = Column(Integer, nullable=True)
    question = Column(Text, nullable=False)
    answer = Column(Text, nullable=True)
    status = Column(String(16), nullable=False, default="answered")
    model = Column(String(200), nullable=True)
    snapshot_meta = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    request_id = Column(String(40), nullable=True, index=True)
    client_request_id = Column(String(64), nullable=True)
    target = Column(String(120), nullable=True)
    seq = Column(Integer, nullable=False, default=0)
    generation = Column(Integer, nullable=False, default=0)
    updated_at = Column(DateTime, nullable=True)


class AgentSessionCredential(Base):
    """``status``: active | pending_approval. ``origin``: human | agent.

    ``secret_blob`` is AES-GCM sealed JSON (username, password, cookies,
    headers); ``masked`` is the only view the API ever returns.
    """

    __tablename__ = "agent_session_credentials"

    id = Column(String(32), primary_key=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    name = Column(String(40), nullable=False)
    target = Column(String(500), nullable=False)
    role = Column(String(100), nullable=True)
    tenant = Column(String(100), nullable=True)
    status = Column(String(20), nullable=False, default="active")
    origin = Column(String(8), nullable=False, default="human")
    version = Column(Integer, nullable=False, default=1)
    secret_blob = Column(LargeBinary, nullable=False)
    masked = Column(JSON, nullable=False, default=dict)
    created_by = Column(String(200), nullable=True)
    approved_by = Column(String(200), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)
