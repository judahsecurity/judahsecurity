"""Login session revocation (s1-tenancy-auth, parity P44 note).

Two mechanisms:

- ``token_version`` on the user (``tv`` claim): ``revoke_all_sessions``
  bumps it, which invalidates every access and refresh token issued before.
  Used on password change, admin password reset/force reset, deactivation
  and "log out everywhere".
- ``auth_session_revocations`` rows keyed by the login session id (``sid``
  claim): ``revoke_session`` ends one login (both its access and refresh
  token) and leaves the user's other devices signed in. Used by logout.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.auth_session_revocation import AuthSessionRevocation


def revoke_all_sessions(user) -> int:
    """Bump the user's token_version. The caller commits."""
    user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    return user.token_version


def is_session_revoked(db: Session, sid: Optional[str]) -> bool:
    if not sid:
        return False
    return db.get(AuthSessionRevocation, str(sid)[:64]) is not None


def revoke_session(db: Session, user, sid: str, expires_at: Optional[datetime] = None) -> None:
    """Record ``sid`` as logged out until its refresh token would expire. Commits."""
    now = datetime.utcnow()
    expires_at = expires_at or now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    db.query(AuthSessionRevocation).filter(AuthSessionRevocation.expires_at < now).delete(
        synchronize_session=False)
    sid = str(sid)[:64]
    if db.get(AuthSessionRevocation, sid) is None:
        db.add(AuthSessionRevocation(sid=sid, user_id=user.id, revoked_at=now, expires_at=expires_at))
    db.commit()
