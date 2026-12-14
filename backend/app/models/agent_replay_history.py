"""Repeater history (G3, T5 depth): the analyst's replays per agent session.

One row per successful replay, newest kept (``AGENT_REPLAY_HISTORY_MAX`` per
session). The request is stored as it was sent, minus dropped credential
headers and with credential-looking values redacted, so a tab can be
re-opened and resent. Response bodies stay in the evidence store.
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Float, Index, Integer, JSON, String, Text

from app.db.database import Base


class AgentReplayHistory(Base):
    __tablename__ = "agent_replay_history"
    __table_args__ = (Index("ix_agent_replay_history_org_session", "organization_id", "session_id"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False)
    original_evidence_id = Column(String(32), nullable=False)
    evidence_id = Column(String(32), nullable=False)
    method = Column(String(10), nullable=False, default="GET")
    url = Column(Text, nullable=False)
    request_headers = Column(JSON, nullable=False, default=dict)
    request_body = Column(Text, nullable=True)
    identity = Column(String(40), nullable=False, default="anonymous")
    allow_state_change = Column(Boolean, nullable=False, default=False)
    response_status = Column(Integer, nullable=True)
    response_length = Column(Integer, nullable=True)
    elapsed_s = Column(Float, nullable=True)
    label = Column(String(120), nullable=True)
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
