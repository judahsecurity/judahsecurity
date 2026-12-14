"""Per-organization notification channels and their delivery log.

A channel is one destination (Slack/Teams/Discord incoming webhook, generic
webhook, e-mail, Telegram chat) with filters: a minimum severity and the
event kinds it wants. Its configuration (webhook URL, headers, SMTP password,
bot token) is stored encrypted; the API only ever returns it masked.

Every event that matches a channel becomes one ``notification_deliveries``
row. The delivery worker (services/notification_service.py) sends it,
retrying with backoff, and keeps status, attempts and the last error so the
log in the UI shows what happened.
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, JSON, String, Text

from app.db.database import Base


class NotificationChannel(Base):
    __tablename__ = "notification_channels"

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    type = Column(String(20), nullable=False)  # slack|teams|discord|webhook|email|telegram
    name = Column(String(120), nullable=False)
    config_encrypted = Column(Text, nullable=False, default="")
    enabled = Column(Boolean, nullable=False, default=True)
    min_severity = Column(String(10), nullable=False, default="high")
    event_kinds = Column(JSON, nullable=False, default=list)
    created_by = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
    last_status = Column(String(20), nullable=False, default="")
    last_error = Column(String(500), nullable=False, default="")
    # d3: scope filters ({session_ids, asset_ids, label_ids, vuln_include,
    # vuln_exclude}), per-channel rate limit (count per window; the excess is
    # held and folded into one digest) and digest mode (off | hourly | daily).
    filters = Column(JSON, nullable=True, default=dict)
    rate_limit_count = Column(Integer, nullable=True, default=0)
    rate_limit_window_seconds = Column(Integer, nullable=True, default=3600)
    digest_mode = Column(String(10), nullable=True, default="off")


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"
    __table_args__ = (
        Index("ix_notification_deliveries_due", "status", "next_attempt_at"),
    )

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    channel_id = Column(Integer, ForeignKey("notification_channels.id", ondelete="CASCADE"),
                        nullable=False, index=True)
    event_kind = Column(String(40), nullable=False)
    # Summary only (title, severity, asset, status, link): never evidence.
    payload = Column(JSON, nullable=False, default=dict)
    # pending|sending|sent|failed, or held (waiting for a digest) | digested
    status = Column(String(12), nullable=False, default="pending")
    attempts = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=5)
    next_attempt_at = Column(DateTime, nullable=True, default=datetime.utcnow)
    last_error = Column(String(500), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    sent_at = Column(DateTime, nullable=True)
    # A held row folded into a digest points at the digest delivery.
    digest_id = Column(Integer, nullable=True, index=True)
