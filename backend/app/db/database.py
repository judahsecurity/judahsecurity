"""Database connection and session management."""

import logging
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

from app.core.config import settings

logger = logging.getLogger(__name__)

# Create database engine with robust connection handling.
# Never send ROLLBACK/COMMIT as SQL text on a pooled connection: psycopg2 keeps
# its own transaction state, so it would skip the next BEGIN and everything
# after it would silently run in autocommit. The pool already resets
# connections through the driver (pool_reset_on_return).
engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,  # Verify connection is alive before using
    pool_size=10,
    max_overflow=20,
    pool_reset_on_return='rollback',  # Ensure clean state when connection returns to pool
    pool_recycle=1800,  # Recycle connections every 30 minutes to prevent stale connections
)


# Create session factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Base class for models
Base = declarative_base()


def get_db():
    """Dependency to get database session."""
    db = SessionLocal()
    try:
        # Ensure we start with a clean transaction state
        # This handles cases where connection pool returns a connection with a failed transaction
        try:
            db.rollback()
        except Exception:
            pass
        yield db
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        raise
    finally:
        try:
            db.close()
        except Exception:
            pass

















