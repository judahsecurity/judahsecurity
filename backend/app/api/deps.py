"""API dependencies for authentication and authorization."""

from typing import Optional
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.core.security import decode_token, token_matches_user
from app.db.database import get_db
from app.models.user import User, UserRole

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")
oauth2_scheme_optional = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)


def _credentials_exception(detail: str = "Could not validate credentials") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def user_for_token(
    db: Session,
    token: Optional[str],
    *,
    allow_pending_password_change: bool = False,
) -> User:
    """Resolve an access token to an active user, or raise.

    The single place every authenticated route (and the websocket and
    query-string token paths) goes through:

    - 401 for a missing, invalid, expired or non-access token, an unknown
      subject, a token whose ``tv`` no longer matches the user's
      token_version, or a logged-out session (``sid``);
    - 403 ``Inactive user`` for a deactivated account;
    - 403 ``password_change_required`` while ``must_change_password`` is set,
      unless ``allow_pending_password_change`` (only /auth/me,
      /auth/change-password and /auth/logout pass it).
    """
    if not token:
        raise _credentials_exception()
    payload = decode_token(token)
    if payload is None or payload.get("type") != "access":
        raise _credentials_exception()
    subject = payload.get("sub")
    if not subject:
        raise _credentials_exception()
    user = db.query(User).filter(
        (User.username == subject) | (User.email == subject)
    ).first()
    if user is None:
        raise _credentials_exception()
    if not token_matches_user(payload, user):
        raise _credentials_exception("Session revoked")
    from app.services.auth_sessions import is_session_revoked

    if is_session_revoked(db, payload.get("sid")):
        raise _credentials_exception("Session revoked")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Inactive user")
    if not allow_pending_password_change and getattr(user, "must_change_password", False):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="password_change_required")
    return user


def optional_user_for_token(db: Session, token: Optional[str]) -> Optional[User]:
    """``user_for_token`` that answers None instead of raising."""
    try:
        return user_for_token(db, token)
    except HTTPException:
        return None


def get_current_user_optional(
    db: Session = Depends(get_db),
    token: Optional[str] = Depends(oauth2_scheme_optional)
) -> Optional[User]:
    """The authenticated user, or None when the request is not (or no longer) authorized.

    Inactive users and users pending a forced password change count as
    unauthenticated here.
    """
    if not token:
        return None
    return optional_user_for_token(db, token)


def get_current_user(
    db: Session = Depends(get_db),
    token: str = Depends(oauth2_scheme)
) -> User:
    """The authenticated, active user who is not pending a forced password change.

    Enforces ``is_active`` and the ``must_change_password`` gate itself, so
    every route that depends on it directly (not only through
    ``get_current_active_user`` or the role checkers) is covered.
    """
    return user_for_token(db, token)


def get_current_user_active_only(
    db: Session = Depends(get_db),
    token: str = Depends(oauth2_scheme)
) -> User:
    """Active-user check WITHOUT the password-change gate.

    Used only by the endpoints a pending-reset user must still reach:
    GET /auth/me, POST /auth/change-password and the logout routes.
    """
    return user_for_token(db, token, allow_pending_password_change=True)


def get_current_active_user(
    current_user: User = Depends(get_current_user)
) -> User:
    """Kept for the many routes that depend on it; ``get_current_user`` now
    enforces both the active check and the forced-password-change gate."""
    return current_user


def get_current_superuser(
    current_user: User = Depends(get_current_active_user)
) -> User:
    """Get current superuser."""
    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not enough privileges"
        )
    return current_user


class RoleChecker:
    """Dependency class for role-based access control."""
    
    def __init__(self, allowed_roles: list[UserRole]):
        self.allowed_roles = allowed_roles
    
    def __call__(self, user: User = Depends(get_current_active_user)) -> User:
        if user.is_superuser:
            return user
        if user.role not in self.allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Operation not permitted for your role"
            )
        return user


# Pre-configured role checkers
require_admin = RoleChecker([UserRole.ADMIN])
require_analyst = RoleChecker([UserRole.ADMIN, UserRole.ANALYST])
require_viewer = RoleChecker([UserRole.ADMIN, UserRole.ANALYST, UserRole.VIEWER])






