"""Optional persisted backend log records (LOG_VIEW_PERSIST, off by default).

Records are masked before they are written (``services/log_view.py``) and
pruned after ``LOG_VIEW_RETENTION_DAYS``. No tenant column: platform logs are
readable by superusers only.
"""

from datetime import datetime

from sqlalchemy import Column, DateTime, Index, Integer, String, Text

from app.db.database import Base


class BackendLogRecord(Base):
    __tablename__ = "backend_log_records"
    __table_args__ = (Index("ix_backend_log_level_time", "levelno", "created_at"),)

    id = Column(Integer, primary_key=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    level = Column(String(16), nullable=False)
    levelno = Column(Integer, nullable=False)
    logger = Column(String(200), nullable=False, index=True)
    message = Column(Text, nullable=False, default="")
    exc = Column(Text, nullable=True)
    location = Column(String(200), nullable=True)
