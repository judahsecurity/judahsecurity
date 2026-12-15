"""Per-run asset set (E17).

One row per host a run targets or has touched, separate from the
organization's asset inventory. ``source`` says how the host entered the set:

* ``scope``: the run's declared scope (seed target, session scope).
* ``agent_added``: the agent added it with ``add_asset`` during the run.
* ``touched``: the run recorded traffic to it.
* ``operator``: an analyst attached it through the API.

An operator detach sets ``detached_at``; a detached host stays out of the set
until an operator attaches it again (a later scope or traffic sync does not
bring it back).
"""

from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String, UniqueConstraint

from app.db.database import Base


class AgentRunAsset(Base):
    __tablename__ = "agent_run_assets"
    __table_args__ = (
        UniqueConstraint("organization_id", "session_id", "host", name="uq_agent_run_asset_host"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    host = Column(String(255), nullable=False)
    value = Column(String(500), nullable=False)
    # Inventory asset of the same organization, when one matches the host.
    asset_id = Column(Integer, nullable=True, index=True)
    source = Column(String(16), nullable=False, default="scope")
    summary = Column(String(500), nullable=True)
    touch_count = Column(Integer, nullable=False, default=0)
    first_seen = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_seen = Column(DateTime, nullable=False, default=datetime.utcnow)
    attached_by = Column(String(200), nullable=True)
    detached_at = Column(DateTime, nullable=True)
    detached_by = Column(String(200), nullable=True)
