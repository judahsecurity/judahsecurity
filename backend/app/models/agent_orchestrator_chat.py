"""Orchestrator chat conversations (parity E63, docs/parity/n6-run-control.md).

A conversation, not a run: the user talks to a planner that has operator
tools (start, list, status, stop, steer runs; search traces; draft tools,
skills and MCP servers for admin approval). Messages include each tool call
and its result. One row per chat, owned by one user in one organization.
"""

from datetime import datetime

from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String

from app.db.database import Base


class AgentOrchestratorChat(Base):
    __tablename__ = "agent_orchestrator_chats"

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(200), nullable=False, default="")
    # [{"role": "user"|"assistant"|"tool", "content": str, "tool"?: str, "args"?: {}, "ok"?: bool}]
    messages = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
