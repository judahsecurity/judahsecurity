"""A source checkout and the assets that run its code (code reachability)."""

from datetime import datetime

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint

from app.db.database import Base


class CodeRepository(Base):
    __tablename__ = "code_repositories"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_code_repository_org_name"),)

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(255), nullable=False)
    # Path relative to AGENT_SOURCE_ROOT (same rule as Prowl's source_ref).
    source_ref = Column(String(500), nullable=False)
    asset_ids = Column(JSON, default=list)  # assets that run this code
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_analyzed_at = Column(DateTime)
    last_status = Column(String(20))  # running | ok | failed
    last_error = Column(Text)
    # CVE → per-package results from the latest analysis.
    results = Column(JSON, default=dict)
    counts = Column(JSON, default=dict)
