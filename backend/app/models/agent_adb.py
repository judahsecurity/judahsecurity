"""Registered Android device endpoints for controlled ADB access (n7, T57).

``agent_adb_endpoints``: per organization, an adb server (``mode=server``,
host:port plus the device serials it may expose) or a device's adb over TCP
(``mode=device``). Agent ADB jobs may only reach a registered, enabled
endpoint, through probe-egress's ADB broker. Loopback is accepted only with
``lab_loopback`` and a reason; metadata, link-local, multicast and reserved
addresses never. Every change is audited (``agent.adb_endpoint.*``).
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text

from app.db.database import Base


class AgentAdbEndpoint(Base):
    __tablename__ = "agent_adb_endpoints"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    name = Column(String(80), nullable=False)
    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=False)
    mode = Column(String(16), nullable=False, default="server")  # server | device
    serials = Column(JSON, nullable=False, default=list)
    allow_install = Column(Boolean, nullable=False, default=False)
    forward_ports = Column(JSON, nullable=False, default=list)
    push_prefixes = Column(JSON, nullable=True)
    lab_loopback = Column(Boolean, nullable=False, default=False)
    reason = Column(Text, nullable=False, default="")
    resolved = Column(JSON, nullable=False, default=list)
    enabled = Column(Boolean, nullable=False, default=True)
    created_by = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)
