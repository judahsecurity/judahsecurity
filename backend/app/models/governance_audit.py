"""Append-only, hash-chained governance audit records (one chain per organization).

Each row stores ``prev_hash`` and ``hash = SHA-256(canonical JSON of the record
fields + prev_hash)``; see ``app/services/audit_chain.py``. The design follows
ARTEX-Ultra's ``security/audit`` hash chain (independent implementation).

There is deliberately no foreign key to organizations or users: deleting an
organization or user must not cascade-delete (and so silently break) the chain.
``chain_org`` is ``organization_id`` or 0 for platform-wide events.
"""

from datetime import datetime

from sqlalchemy import Column, DateTime, Index, Integer, JSON, String, UniqueConstraint

from app.db.database import Base


class GovernanceAuditRecord(Base):
    __tablename__ = "governance_audit_chain"

    id = Column(Integer, primary_key=True, autoincrement=True)
    chain_org = Column(Integer, nullable=False, default=0)
    seq = Column(Integer, nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    event_type = Column(String(64), nullable=False)
    actor = Column(String(255), nullable=False, default="")
    user_id = Column(Integer, nullable=True)
    run_id = Column(String(64), nullable=False, default="")
    session_id = Column(String(64), nullable=False, default="")
    target = Column(String(512), nullable=False, default="")
    outcome = Column(String(16), nullable=False, default="success")
    risk_class = Column(String(128), nullable=False, default="")
    detail = Column(JSON, nullable=False, default=dict)
    platform_audit_id = Column(Integer, nullable=True)
    prev_hash = Column(String(64), nullable=False, default="")
    hash = Column(String(64), nullable=False)

    __table_args__ = (
        UniqueConstraint("chain_org", "seq", name="uq_governance_audit_chain_seq"),
        Index("ix_governance_audit_chain_org_created", "chain_org", "created_at"),
        Index("ix_governance_audit_chain_run", "run_id"),
    )
