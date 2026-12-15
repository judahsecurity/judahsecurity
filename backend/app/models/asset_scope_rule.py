"""Asset block / allow rules and the organization's OOB and enrichment settings (f6).

``asset_scope_rules``: rules an admin sets on which hosts may become assets.
A rule belongs to an organization and, when ``session_id`` is set, to one
agent run only. ``action`` is ``block`` (the host never becomes an asset) or
``allow`` (once any allow rule applies, only matching hosts may become
assets). ``kind`` is ``domain_suffix``, ``exact_host``, ``cidr`` or
``regex``. Rules restrict; they never widen the organization's scope.

``agent_integration_settings``: one row per organization with the pinned
OOB (Interactsh) server and its encrypted token, an optional fixed SSRF
verification URL, and the asset enrichment switch.
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text

from app.db.database import Base


class AssetScopeRule(Base):
    __tablename__ = "asset_scope_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    # None: applies to every ingest path of the organization; set: one agent run.
    session_id = Column(String(64), nullable=True, index=True)
    action = Column(String(8), nullable=False, default="block")  # block | allow
    kind = Column(String(16), nullable=False)  # domain_suffix | exact_host | cidr | regex
    pattern = Column(String(500), nullable=False)
    note = Column(Text, nullable=False, default="")
    enabled = Column(Boolean, nullable=False, default=True)
    created_by = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_public(self) -> dict:
        return {
            "id": self.id,
            "organization_id": self.organization_id,
            "session_id": self.session_id,
            "action": self.action,
            "kind": self.kind,
            "pattern": self.pattern,
            "note": self.note or "",
            "enabled": bool(self.enabled),
            "created_by": self.created_by or "",
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class AgentIntegrationSettings(Base):
    __tablename__ = "agent_integration_settings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, unique=True, index=True)
    # Interactsh-compatible server the agent must use ("" = the client default).
    oob_server = Column(String(300), nullable=True)
    oob_token_encrypted = Column(Text, nullable=True)
    # Operator-owned URL used as the SSRF verification destination.
    ssrf_verification_url = Column(String(2048), nullable=True)
    # Enrichment of agent-inserted assets: "on" | "off".
    asset_enrichment = Column(String(8), nullable=False, default="on")
    updated_by = Column(String(255), nullable=True)
    updated_at = Column(DateTime, nullable=True)
