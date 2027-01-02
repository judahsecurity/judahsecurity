"""Create the first organization and platform administrator.

Usage: python -m app.scripts.init_db

Credentials come from DEFAULT_ADMIN_EMAIL, DEFAULT_ADMIN_USERNAME and
DEFAULT_ADMIN_PASSWORD. Without a strong password there, a random one is
generated and printed once; it must be changed at first login. There are no
built-in default passwords.
"""

import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from app.core.security import get_password_hash, is_weak_default_password
from app.db.database import Base, SessionLocal, engine
from app.models.organization import Organization
from app.models.user import User, UserRole


def init_db() -> None:
    """Create tables, a default organization and one superuser."""
    Base.metadata.create_all(bind=engine)

    email = os.getenv("DEFAULT_ADMIN_EMAIL") or "admin@judahsecurity.com"
    username = os.getenv("DEFAULT_ADMIN_USERNAME") or "admin"
    password = os.getenv("DEFAULT_ADMIN_PASSWORD") or ""
    generated = is_weak_default_password(password)
    if generated:
        password = secrets.token_urlsafe(18)

    db = SessionLocal()
    try:
        if db.query(User).filter(
            User.is_superuser.is_(True) | (User.username == username) | (User.email == email)
        ).first():
            print("An administrator already exists; nothing to do.")
            return

        org = db.query(Organization).order_by(Organization.id).first()
        if org is None:
            org = Organization(
                name="Default Organization",
                description="Default organization for initial setup",
                domain="example.com",
                industry="Technology",
            )
            db.add(org)
            db.flush()

        db.add(User(
            email=email,
            username=username,
            hashed_password=get_password_hash(password),
            full_name="System Administrator",
            role=UserRole.ADMIN,
            is_superuser=True,
            must_change_password=generated,
            organization_id=org.id,
        ))
        db.commit()

        print("Database initialized.")
        print(f"  Admin username: {username}")
        if generated:
            print(f"  Admin password: {password}")
            print("This password is shown only once. You will be asked to change it at first login.")
        else:
            print("  Admin password: the DEFAULT_ADMIN_PASSWORD you configured")
    except Exception as e:
        print(f"Error initializing database: {e}")
        db.rollback()
        raise
    finally:
        db.close()


if __name__ == "__main__":
    print("Initializing database...")
    init_db()
