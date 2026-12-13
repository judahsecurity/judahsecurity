"""Organization skill library and skill usage events (parity P25, P26/E47).

``AgentOrgSkill`` is a SKILL.md pack an admin stored for one organization:
frontmatter fields (name, description), the instruction body, companion text
files, and which agents may load it. The skill loader merges these with the
bundled packs under ``services/agent/skill_packs``; an org skill with the same
name as a bundled pack replaces it only when ``override_bundled`` is set.

``AgentSkillEvent`` records every skill load and every miss (the agent asked
for a skill or methodology procedure that does not exist), so admins can see
which skills are used and which ones are missing.
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint

from app.db.database import Base


class AgentOrgSkill(Base):
    __tablename__ = "agent_org_skills"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_agent_org_skill_name"),)

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    name = Column(String(64), nullable=False)
    description = Column(Text, nullable=False, default="")
    body = Column(Text, nullable=False, default="")
    # Companion text files keyed by relative path (references/x.md, ...).
    files = Column(JSON, nullable=False, default=dict)
    enabled = Column(Boolean, nullable=False, default=True)
    # Replace a bundled pack of the same name (otherwise the bundled one wins).
    override_bundled = Column(Boolean, nullable=False, default=False)
    # Agents that may load it: "commander", specialist names, or "*".
    visibility = Column(JSON, nullable=False, default=list)
    created_by = Column(String(255), nullable=False, default="")
    updated_by = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class AgentSkillEvent(Base):
    __tablename__ = "agent_skill_events"
    __table_args__ = (
        Index("ix_agent_skill_events_org_kind_name", "organization_id", "kind", "skill_name"),
    )

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    session_id = Column(String(64), nullable=False, default="")
    # "commander" or a specialist name.
    agent = Column(String(64), nullable=False, default="commander")
    skill_name = Column(String(128), nullable=False)
    # skill | methodology | chat_skill
    category = Column(String(32), nullable=False, default="skill")
    # load | miss
    kind = Column(String(8), nullable=False)
    # org | bundled | procedure | registry ("" for a miss)
    source = Column(String(16), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
