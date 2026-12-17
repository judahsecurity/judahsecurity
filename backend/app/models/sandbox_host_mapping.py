"""Operator host mappings for sandbox name resolution (n2, P77).

``sandbox_host_mappings``: per organization (``session_id`` null) or per agent
session (one engagement run), a host name and the addresses sandbox tools
should reach it at, for example a staging virtual host that public DNS does
not point at. Applied by probe-egress's scope-checking resolver and its
connection admission, never by editing container ``/etc/hosts``. The host
must be in the organization's scope and every address must pass the
never-list; a private address only where the organization's scope covers
it. Changes are admin-only and audited (``agent.sandbox_host_mapping.*``).
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text

from app.db.database import Base


class SandboxHostMapping(Base):
    __tablename__ = "sandbox_host_mappings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    # Null: every run of the organization. Set: that agent session only.
    session_id = Column(String(64), nullable=True, index=True)
    hostname = Column(String(253), nullable=False)
    addresses = Column(JSON, nullable=False, default=list)
    reason = Column(Text, nullable=False, default="")
    enabled = Column(Boolean, nullable=False, default=True)
    created_by = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)
