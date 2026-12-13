"""Organization emergency stop and task-scoped MCP container profiles (P12).

``agent_emergency_stops`` holds one row per organization. While ``engaged`` is
true, every new agent run and sandbox job of that organization is refused and
running sessions are stopped (``services/agent/kill_switch.py``). Clearing it
keeps the row as the last engage/clear record; each change is also audited.

``mcp_container_profiles`` are admin-defined stdio MCP servers that the
sandbox container backend may start per session (docs/parity/p12-sandbox.md).
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text, UniqueConstraint

from app.db.database import Base


class AgentEmergencyStop(Base):
    __tablename__ = "agent_emergency_stops"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, unique=True, index=True)
    engaged = Column(Boolean, nullable=False, default=False)
    reason = Column(Text, nullable=True)
    engaged_by = Column(String(255), nullable=True)
    engaged_at = Column(DateTime, nullable=True)
    cleared_by = Column(String(255), nullable=True)
    cleared_at = Column(DateTime, nullable=True)
    # What the last engage stopped: {"sessions": n, "tool_executions": n, ...}.
    last_effect = Column(JSON, nullable=False, default=dict)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class McpContainerProfile(Base):
    __tablename__ = "mcp_container_profiles"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_mcp_container_profile_name"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    name = Column(String(64), nullable=False)
    image = Column(String(255), nullable=False)
    # argv list; empty = the image's entrypoint.
    command = Column(JSON, nullable=False, default=list)
    memory_mb = Column(Integer, nullable=False, default=256)
    enabled = Column(Boolean, nullable=False, default=True)
    # Specialists allowed to use it ("*" = all); mirrors the MCP registry.
    allowed_specialists = Column(JSON, nullable=False, default=list)
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)
