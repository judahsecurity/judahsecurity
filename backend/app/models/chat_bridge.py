"""Inbound chat bridge (Telegram): per-org bot, chat selections, approval buttons.

* ``chat_bridge_configs``: one row per organization. The bot token is stored
  encrypted; an empty token falls back to the platform ``TELEGRAM_BOT_TOKEN``.
  Only allowlisted chats are served; in a group the sender must also be an
  allowed user.
* ``chat_bridge_chats``: the run (agent session) each chat selected with
  ``/run <id>``; free text in that chat becomes a steer for that run.
* ``chat_approval_messages``: one Allow/Deny message per pending approval and
  chat. The buttons carry a random nonce; only its SHA-256 is stored and it is
  spent in the same UPDATE that checks expiry, so a press acts at most once.
"""

from datetime import datetime

from sqlalchemy import (BigInteger, Boolean, Column, DateTime, ForeignKey, Integer, JSON, String,
                        UniqueConstraint)

from app.db.database import Base


class ChatBridgeConfig(Base):
    __tablename__ = "chat_bridge_configs"
    __table_args__ = (UniqueConstraint("organization_id", "kind", name="uq_chat_bridge_org_kind"),)

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    kind = Column(String(20), nullable=False, default="telegram")
    enabled = Column(Boolean, nullable=False, default=False)
    token_encrypted = Column(String(1000), nullable=False, default="")
    allowed_chat_ids = Column(JSON, nullable=False, default=list)
    allowed_user_ids = Column(JSON, nullable=False, default=list)
    share_text = Column(Boolean, nullable=False, default=False)
    update_offset = Column(BigInteger, nullable=False, default=0)
    status = Column(String(20), nullable=False, default="off")  # off|connecting|online|error
    last_error = Column(String(300), nullable=False, default="")
    bot_username = Column(String(64), nullable=False, default="")
    # Bumped on every settings change; approval buttons bind it (d3).
    config_version = Column(Integer, nullable=True, default=1)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class ChatBridgeChat(Base):
    __tablename__ = "chat_bridge_chats"
    __table_args__ = (UniqueConstraint("organization_id", "chat_id", name="uq_chat_bridge_chat"),)

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    chat_id = Column(String(32), nullable=False)
    selected_session_id = Column(String(64), nullable=False, default="")
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class ChatApprovalMessage(Base):
    __tablename__ = "chat_approval_messages"

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    confirmation_token = Column(String(64), nullable=False, index=True)
    session_id = Column(String(64), nullable=False, default="")
    chat_id = Column(String(32), nullable=False)
    message_id = Column(BigInteger, nullable=True)
    nonce_hash = Column(String(64), nullable=False, unique=True)
    expires_at = Column(DateTime, nullable=False)
    used_at = Column(DateTime, nullable=True)
    status = Column(String(12), nullable=False, default="pending")  # pending|decided|closed
    outcome = Column(String(200), nullable=False, default="")
    # The bridge config version the buttons were sent under (d3).
    config_version = Column(Integer, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
