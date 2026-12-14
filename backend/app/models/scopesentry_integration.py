"""ScopeSentry connection (read-only asset pull).

One row per ScopeSentry server an organization connects. The API key is
Fernet-encrypted with the shared platform cipher and never returned.
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint

from app.db.database import Base
from app.models.api_config import get_cipher

DIMENSIONS = ("project", "task")
ASSET_TYPES = ("subdomain", "asset", "url")


class ScopeSentryIntegration(Base):
    __tablename__ = "scopesentry_integrations"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_scopesentry_org_name"),)

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    name = Column(String(128), nullable=False)
    base_url = Column(String(512), nullable=False)
    api_key_encrypted = Column(Text, nullable=True)
    # Header the key is sent in. ScopeSentry's API reads the token from
    # Authorization; deployments behind a gateway may use another header.
    auth_header = Column(String(64), nullable=False, default="Authorization")
    # What to pull: every asset of the listed projects (ids) or tasks (names).
    dimension = Column(String(16), nullable=False, default="project")
    targets = Column(JSON, nullable=False, default=list)
    asset_types = Column(JSON, nullable=False, default=lambda: ["subdomain", "asset"])
    page_size = Column(Integer, nullable=False, default=100)
    max_items_per_type = Column(Integer, nullable=False, default=10000)
    is_active = Column(Boolean, nullable=False, default=True)

    last_tested_at = Column(DateTime, nullable=True)
    last_test_ok = Column(Boolean, nullable=True)
    last_sync_at = Column(DateTime, nullable=True)
    last_sync_ok = Column(Boolean, nullable=True)
    last_sync_stats = Column(JSON, nullable=True)
    last_error = Column(Text, nullable=True)
    # Scheduled sync (G3): NULL interval = on demand only (the default). The
    # worker runs only with SCOPESENTRY_SCHEDULED_SYNC; a lease keeps two
    # backend workers from syncing the same connection at once.
    sync_interval_minutes = Column(Integer, nullable=True)
    next_sync_at = Column(DateTime, nullable=True)
    sync_lease_owner = Column(String(64), nullable=True)
    sync_lease_until = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def set_api_key(self, key: str | None) -> None:
        self.api_key_encrypted = get_cipher().encrypt(key.encode()).decode() if key else None

    def get_api_key(self) -> str | None:
        if not self.api_key_encrypted:
            return None
        try:
            return get_cipher().decrypt(self.api_key_encrypted.encode()).decode()
        except Exception:
            return None
