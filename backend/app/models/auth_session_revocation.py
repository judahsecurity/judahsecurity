"""Revoked login sessions (s1-tenancy-auth).

Every login starts a session id (``sid`` claim) shared by the access and
refresh tokens of that login and kept across refreshes. Logging out writes
the sid here so both tokens of that one session stop working while other
devices stay signed in. Rows are only needed until the session's refresh
token would expire; expired rows are pruned on insert.
"""

from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String

from app.db.database import Base


class AuthSessionRevocation(Base):
    __tablename__ = "auth_session_revocations"

    sid = Column(String(64), primary_key=True)
    user_id = Column(Integer, nullable=False, index=True)
    revoked_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
