"""Approval history and per-session run controls (turbo, session rules).

Organization-wide interception rules live in the agent settings module
(``interception_rules``), which the confirmation gate already loads.
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text

from app.db.database import Base


class AgentApprovalDecision(Base):
    """Durable record of one approval request and who decided it.

    ``decided_by_kind``: human | rule | model | system | turbo.
    """

    __tablename__ = "agent_approval_decisions"

    token = Column(String(64), primary_key=True)
    organization_id = Column(Integer, nullable=True, index=True)
    session_id = Column(String(64), nullable=True, index=True)
    tool_name = Column(String(128), nullable=False)
    args_preview = Column(JSON, nullable=False, default=dict)
    status = Column(String(16), nullable=False, default="pending")
    decided_by_kind = Column(String(16), nullable=True)
    decided_by = Column(String(200), nullable=True)
    reason = Column(Text, nullable=True)
    rule_id = Column(String(32), nullable=True)
    risk = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    decided_at = Column(DateTime, nullable=True)


class AgentSessionControl(Base):
    """Runtime switches an operator can flip on one agent session."""

    __tablename__ = "agent_session_controls"

    session_id = Column(String(64), primary_key=True)
    organization_id = Column(Integer, nullable=True, index=True)
    turbo = Column(Boolean, nullable=False, default=False)
    # Interception rules that apply to this session only (rule dicts).
    rules = Column(JSON, nullable=False, default=list)
    # Each flip: {"field", "from", "to", "by", "at", "client"}.
    history = Column(JSON, nullable=False, default=list)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentUntrustedArtifact(Base):
    """A file or directory a session stored from a target or a third party (n3, T59).

    The confirmation gate reads these per session: running, sourcing,
    ``chmod +x``-ing or loading one of them is "target-supplied code" and
    always goes to a person. ``source`` says what recorded it (``gate`` for a
    download seen in an approved command line, or the tool that stored it).
    """

    __tablename__ = "agent_untrusted_artifacts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=True, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    path = Column(String(512), nullable=False)
    origin = Column(Text, nullable=False, default="")
    source = Column(String(64), nullable=False, default="")
    is_dir = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
