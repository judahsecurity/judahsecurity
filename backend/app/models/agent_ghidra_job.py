"""Which organization (and session) a Ghidra sidecar job belongs to.

The sidecar is shared by every tenant and deduplicates uploads by content,
so its job ids say nothing about who may read the results. The agent tools
record a row here when a job is created or reused for an organization and
refuse job ids the caller's organization has no row for.
"""

from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String

from app.db.database import Base


class AgentGhidraJob(Base):
    __tablename__ = "agent_ghidra_jobs"

    job_id = Column(String(128), primary_key=True)
    organization_id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(64), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    # d4 (async analysis): what was analyzed and the last status seen.
    file_name = Column(String(255), nullable=True)
    status = Column(String(32), nullable=True)
    updated_at = Column(DateTime, nullable=True)
