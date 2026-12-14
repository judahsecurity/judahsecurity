"""Target-gate exemptions per organization (n5, T61).

``agent_target_exemptions``: hosts an admin exempted from the target / scope
gate of the organization's agent runs (they join every run's scope without a
``request_network_access`` approval). Rows are never deleted: removing an
exemption sets ``active`` false with who, when and why.

``agent_target_exemption_events``: the full history (add, remove), one row
per change, with the actor and the reason. Each change is also audited.
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text

from app.db.database import Base


class AgentTargetExemption(Base):
    __tablename__ = "agent_target_exemptions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    # Normalised host name, IP literal, or "*.<registrable domain or below>".
    host = Column(String(255), nullable=False)
    # Set when a private (RFC 1918 / ULA / CGNAT) address or a name resolving
    # to one was accepted on purpose.
    allow_private = Column(Boolean, nullable=False, default=False)
    reason = Column(Text, nullable=False, default="")
    # Addresses the name resolved to when it was added (informational).
    resolved = Column(JSON, nullable=False, default=list)
    active = Column(Boolean, nullable=False, default=True, index=True)
    created_by = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    removed_by = Column(String(255), nullable=True)
    removed_at = Column(DateTime, nullable=True)
    removed_reason = Column(Text, nullable=True)


class AgentTargetExemptionEvent(Base):
    __tablename__ = "agent_target_exemption_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    exemption_id = Column(Integer, nullable=True, index=True)
    action = Column(String(16), nullable=False)  # add / remove
    host = Column(String(255), nullable=False)
    actor = Column(String(255), nullable=False, default="")
    reason = Column(Text, nullable=False, default="")
    detail = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
