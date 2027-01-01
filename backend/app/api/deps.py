"""API dependencies for authentication and authorization."""

from typing import Generator, Optional
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.security import decode_token
from app.db.database import get_db
from app.models.user import User, UserRole

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")
oauth2_scheme_optional = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)


def get_current_user_optional(
    db: Session = Depends(get_db),
    token: Optional[str] = Depends(oauth2_scheme_optional)
) -> Optional[User]:
    """Get the current authenticated user from JWT token, or None if not authenticated."""
    if not token:
        return None
    
    payload = decode_token(token)
    if payload is None:
        return None
    
    # Check token type
    if payload.get("type") != "access":
        return None
    
    subject: str = payload.get("sub")
    if subject is None:
        return None
    
    user = db.query(User).filter(
        (User.username == subject) | (User.email == subject)
    ).first()
    if user is None or not user.is_active or getattr(user, "must_change_password", False):
        return None

    return user


def _user_from_token(
    db: Session = Depends(get_db),
    token: str = Depends(oauth2_scheme)
) -> User:
    """Resolve the JWT to a user without any account-state checks.

    Never use this on a route directly; use ``get_current_user``.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    payload = decode_token(token)
    if payload is None:
        raise credentials_exception
    
    # Check token type
    if payload.get("type") != "access":
        raise credentials_exception
    
    subject: str = payload.get("sub")
    if subject is None:
        raise credentials_exception
    
    user = db.query(User).filter(
        (User.username == subject) | (User.email == subject)
    ).first()
    if user is None:
        raise credentials_exception
    
    return user


def get_current_user_active_only(
    current_user: User = Depends(_user_from_token)
) -> User:
    """Active-user check WITHOUT the password-change gate.

    Used only by the endpoints a pending-reset user must still reach:
    GET /auth/me and POST /auth/change-password.
    """
    if not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user"
        )
    return current_user


def get_current_user(
    db: Session = Depends(get_db),
    token: str = Depends(oauth2_scheme)
) -> User:
    """Get the authenticated user, refusing disabled and password-reset accounts.

    A user flagged must_change_password can authenticate but cannot use the
    platform until they set a new password. The checks live here, not only in
    ``get_current_active_user``, because many routes and the pentest WebSocket
    build on this function.
    """
    user = get_current_user_active_only(_user_from_token(db, token))
    if getattr(user, "must_change_password", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="password_change_required",
        )
    return user


def get_current_active_user(
    current_user: User = Depends(get_current_user)
) -> User:
    """Alias of ``get_current_user``, which already refuses inactive accounts."""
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


def require_org_access(user: User, organization_id: Optional[int]) -> None:
    """403 unless the record belongs to the caller's organization.

    ``is_superuser`` is the only platform-wide privilege. ``role == admin``
    means "admin of my own organization" and never grants cross-tenant access.
    """
    if user.is_superuser:
        return
    if organization_id is None or user.organization_id != organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied to this organization",
        )


def identity_in_use(db: Session, value: str, exclude_user_id: Optional[int] = None) -> bool:
    """True if any account already uses this value as its username or email.

    Login and token lookup accept either one, so a username equal to someone
    else's email would make the two accounts ambiguous.
    """
    lowered = (value or "").lower()
    query = db.query(User.id).filter(
        (func.lower(User.username) == lowered) | (func.lower(User.email) == lowered)
    )
    if exclude_user_id is not None:
        query = query.filter(User.id != exclude_user_id)
    return query.first() is not None


def require_finding_access(db: Session, user: User, vulnerability_id: int) -> None:
    """404 if the finding does not exist, 403 if it is another organization's."""
    from app.models.asset import Asset
    from app.models.vulnerability import Vulnerability

    row = (
        db.query(Asset.organization_id)
        .join(Vulnerability, Vulnerability.asset_id == Asset.id)
        .filter(Vulnerability.id == vulnerability_id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    require_org_access(user, row[0])


def required_organization_id(user: User, requested: Optional[int]) -> int:
    """The organization to act on: the requested one if allowed, else the caller's."""
    organization_id = requested if requested is not None else user.organization_id
    if organization_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="organization_id is required",
        )
    require_org_access(user, organization_id)
    return organization_id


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






