"""Admin-registered custom agent tools (parity P23).

A custom tool is a named action with a JSON parameter schema the agent sees in
its tool list. Two kinds:

* ``http``: a templated request sent through the assessment transport, only to
  hosts in the run's assessment scope.
* ``sandbox_script``: a Python script run in the isolated probe runner
  (custom_probe isolated mode only); refused when isolation is unavailable.

Secrets (header values, tokens) are stored encrypted and masked in responses.
Every call passes the confirmation gate under the policy key
``custom:<name>`` (default: confirm).
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint

from app.db.database import Base


class AgentCustomTool(Base):
    __tablename__ = "agent_custom_tools"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_agent_custom_tool_name"),)

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    name = Column(String(64), nullable=False)
    description = Column(Text, nullable=False, default="")
    kind = Column(String(16), nullable=False)  # http | sandbox_script
    parameters_schema = Column(JSON, nullable=False, default=dict)
    # Non-secret definition: method, url, headers, body, script, timeout_sec.
    config = Column(JSON, nullable=False, default=dict)
    secrets_encrypted = Column(Text, nullable=False, default="")
    enabled = Column(Boolean, nullable=False, default=True)
    # Empty: the main agent only. "*": every specialist.
    allowed_specialists = Column(JSON, nullable=False, default=list)
    last_test_at = Column(DateTime, nullable=True)
    last_test_status = Column(String(500), nullable=False, default="")
    created_by = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
