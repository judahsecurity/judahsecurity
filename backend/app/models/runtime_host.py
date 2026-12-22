"""Hosts that report runtime evidence through the Judah runtime agent (eBPF).

One row per host per organization, keyed by the agent's hashed machine ID.
The latest report's derived state lives here; only the signals that open
findings ask about are copied onto the matched asset (see
``app.services.runtime_evidence``).
"""

from datetime import datetime

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import relationship

from app.db.database import Base


class RuntimeHost(Base):
    __tablename__ = "runtime_hosts"
    __table_args__ = (UniqueConstraint("organization_id", "host_id", name="uq_runtime_host_org_host"),)

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    host_id = Column(String(64), nullable=False)  # sha256 of /etc/machine-id
    hostname = Column(String(255))
    ips = Column(JSON, default=list)
    cloud_instance_id = Column(String(255))
    falcon_aid = Column(String(255))
    os = Column(String(255))
    kernel = Column(String(255))
    agent_version = Column(String(50))
    mode = Column(String(10))  # ebpf | proc

    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    asset = relationship("Asset")
    # matched | unmatched | ambiguous | manual
    match_status = Column(String(20), nullable=False, default="unmatched")
    match_basis = Column(String(50))

    api_key_id = Column(Integer, ForeignKey("agent_api_keys.id", ondelete="SET NULL"), nullable=True)
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_report_at = Column(DateTime)
    window_ended_at = Column(DateTime)
    continuous_since = Column(DateTime)
    lost_events = Column(Integer, default=0)

    # Derived state from the latest report: packages keyed by normalized name,
    # with installed/native/last_used_at/executing; listeners; connections.
    components = Column(JSON, default=dict)
    listeners = Column(JSON, default=list)
    connections = Column(JSON, default=list)
    counts = Column(JSON, default=dict)
