"""Security utilities for password hashing and JWT tokens."""

import uuid
from datetime import datetime, timedelta
from typing import Optional, Tuple
import jwt
from jwt import PyJWTError as JWTError
import bcrypt

from app.core.config import settings


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain password against its hash."""
    return bcrypt.checkpw(
        plain_password.encode('utf-8'),
        hashed_password.encode('utf-8')
    )


def get_password_hash(password: str) -> str:
    """Generate password hash."""
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create JWT access token."""
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.setdefault("jti", uuid.uuid4().hex)
    to_encode.update({"exp": expire, "type": "access"})
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt


def create_refresh_token(data: dict) -> str:
    """Create JWT refresh token."""
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    to_encode.setdefault("jti", uuid.uuid4().hex)
    to_encode.update({"exp": expire, "type": "refresh"})
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt


def new_session_id() -> str:
    return uuid.uuid4().hex


def issue_session_tokens(user, sid: Optional[str] = None) -> Tuple[str, str, str]:
    """Access + refresh token pair for ``user``.

    Claims: ``sub`` (username, else email), ``tv`` (the user's token_version:
    bumping it revokes every earlier token), ``sid`` (login session id, kept
    across refreshes so logout can revoke one session) and a per-token
    ``jti``. Returns ``(access, refresh, sid)``.
    """
    sid = sid or new_session_id()
    claims = {
        "sub": user.username or user.email,
        "tv": int(getattr(user, "token_version", 0) or 0),
        "sid": sid,
    }
    return create_access_token(dict(claims)), create_refresh_token(dict(claims)), sid


def token_matches_user(payload: dict, user) -> bool:
    """True when the token's ``tv`` claim equals the user's token_version.

    Tokens minted before s1 carry no ``tv``; they count as version 0, so
    they keep working until the first revocation bumps the version.
    """
    try:
        claimed = int(payload.get("tv", 0) or 0)
    except (TypeError, ValueError):
        return False
    return claimed == int(getattr(user, "token_version", 0) or 0)


def decode_token(token: str) -> Optional[dict]:
    """Decode and validate JWT token."""
    keys = [settings.SECRET_KEY]
    if getattr(settings, "SECRET_KEY_PREVIOUS_ACCEPT_TOKENS", False):
        # During a planned rotation, sessions signed with a previous key stay
        # valid until they expire. Off by default: rotating after a leak must
        # end every session at once.
        from app.core.key_ring import previous_secrets

        keys += previous_secrets()
    for key in keys:
        try:
            return jwt.decode(token, key, algorithms=[settings.ALGORITHM])
        except JWTError:
            continue
    return None
