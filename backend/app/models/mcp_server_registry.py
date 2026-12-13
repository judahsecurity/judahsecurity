"""Organization registry of external MCP servers the agent may use.

An admin registers a server (URL, transport, optional headers such as an API
key, which are stored encrypted) and which specialists may call it. The
server's tool list is cached here and refreshed on demand. The agent calls a
registered server's tools with ``mcp_registry_call`` without ``mcp_connect``
(which stays an ad-hoc, always-human-approved action).
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint

from app.db.database import Base


class McpServerRegistration(Base):
    __tablename__ = "mcp_server_registrations"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_mcp_server_org_name"),)

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    name = Column(String(64), nullable=False)
    url = Column(String(1000), nullable=False)
    transport = Column(String(8), nullable=False, default="http")  # http|sse
    headers_encrypted = Column(Text, nullable=False, default="")
    enabled = Column(Boolean, nullable=False, default=True)
    # Empty list: the main agent only. "*" lets every specialist call it.
    allowed_specialists = Column(JSON, nullable=False, default=list)
    tools_cache = Column(JSON, nullable=False, default=list)
    tools_refreshed_at = Column(DateTime, nullable=True)
    last_error = Column(String(500), nullable=False, default="")
    created_by = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
