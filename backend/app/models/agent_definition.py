"""Agent definitions, tool overrides and custom assistants (phase f5).

* ``agent_definitions``: one row per org per agent key. A built-in role
  (``commander`` or a default specialist) only gets a row once an admin
  changes something; a custom specialist always has one. See
  ``services/agent/agent_definitions.py``.
* ``agent_definition_versions``: every save writes a full snapshot, so an
  admin can list, diff and restore earlier versions.
* ``agent_tool_overrides``: per-org tool catalog overrides (description,
  default input values, global disable, which agents see the tool).
* ``agent_assistants`` / ``agent_assistant_chats``: user-created chat
  assistants with a read-only tool set (``AGENT_CUSTOM_ASSISTANTS``).
"""

from datetime import datetime

from sqlalchemy import (
    JSON, Boolean, Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint,
)

from app.db.database import Base


class AgentDefinition(Base):
    __tablename__ = "agent_definitions"
    __table_args__ = (UniqueConstraint("organization_id", "key", name="uq_agent_definition_org_key"),)

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    key = Column(String(64), nullable=False)
    kind = Column(String(16), nullable=False, default="custom")  # builtin | custom
    display_name = Column(String(120), nullable=False, default="")
    description = Column(Text, nullable=False, default="")
    # builtin: default | append | replace ; custom: full
    prompt_mode = Column(String(16), nullable=False, default="default")
    prompt_text = Column(Text, nullable=False, default="")
    allowed_tools = Column(JSON, nullable=True)  # None: role default
    max_turns = Column(Integer, nullable=True)
    run_seconds = Column(Integer, nullable=True)
    web_search = Column(Boolean, nullable=True)
    interactive_shell = Column(Boolean, nullable=True)
    llm_profile_id = Column(Integer, nullable=True)
    wrapup_prompt = Column(Text, nullable=True)
    wrapup_turns = Column(Integer, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    version = Column(Integer, nullable=False, default=1)
    created_by = Column(String(255), nullable=False, default="")
    updated_by = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class AgentDefinitionVersion(Base):
    __tablename__ = "agent_definition_versions"

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    definition_id = Column(Integer, ForeignKey("agent_definitions.id", ondelete="CASCADE"),
                           nullable=False, index=True)
    key = Column(String(64), nullable=False)
    version = Column(Integer, nullable=False)
    snapshot = Column(JSON, nullable=False, default=dict)
    note = Column(String(200), nullable=False, default="")
    created_by = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentToolOverride(Base):
    __tablename__ = "agent_tool_overrides"
    __table_args__ = (UniqueConstraint("organization_id", "tool", name="uq_agent_tool_override"),)

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    tool = Column(String(140), nullable=False)
    description = Column(Text, nullable=True)
    defaults = Column(JSON, nullable=False, default=dict)
    disabled = Column(Boolean, nullable=False, default=False)
    agents = Column(JSON, nullable=True)  # None: every agent that has the tool
    updated_by = Column(String(255), nullable=False, default="")
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class AgentAssistant(Base):
    __tablename__ = "agent_assistants"

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(120), nullable=False)
    description = Column(String(500), nullable=False, default="")
    prompt = Column(Text, nullable=False, default="")
    tools = Column(JSON, nullable=False, default=list)
    skills = Column(JSON, nullable=False, default=list)
    # Only an admin may set this (E63 start_run for this assistant).
    start_run_granted = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class AgentAssistantChat(Base):
    __tablename__ = "agent_assistant_chats"

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    assistant_id = Column(Integer, ForeignKey("agent_assistants.id", ondelete="CASCADE"),
                          nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(200), nullable=False, default="")
    messages = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
