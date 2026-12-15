"""Run concurrency cap and FIFO launch queue (f4a, docs/parity/f4a-runs-archives-queue.md)."""

from datetime import datetime

from sqlalchemy import Column, DateTime, ForeignKey, Index, Integer, JSON, String, Text

from app.db.database import Base


class AgentRunConcurrency(Base):
    """Per-org cap on running runs (0 = no cap)."""

    __tablename__ = "agent_run_concurrency"

    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             primary_key=True)
    max_running_runs = Column(Integer, nullable=False, default=0)
    updated_by = Column(String(64), nullable=True)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentRunQueueEntry(Base):
    """One launch: queued until a slot frees, or admitted at once (slot record).

    ``payload`` holds the run's invoke arguments (JSON), so any backend
    process can start an admitted entry."""

    __tablename__ = "agent_run_queue"
    __table_args__ = (Index("ix_agent_run_queue_status_id", "status", "id"),)

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    user_id = Column(Integer, nullable=True)
    # http | ws | trigger | schedule | retarget | revive | ...
    kind = Column(String(16), nullable=False, default="http")
    payload = Column(JSON, nullable=False, default=dict)
    # queued | admitted | started | cancelled | expired | failed
    status = Column(String(16), nullable=False, default="queued")
    reason = Column(Text, nullable=True)
    origin_worker = Column(String(80), nullable=True)
    admitted_by = Column(String(80), nullable=True)
    cancelled_by = Column(String(64), nullable=True)
    enqueued_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    admitted_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
