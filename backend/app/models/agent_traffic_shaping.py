"""Traffic shaping and network controls for agent assessment traffic (parity P11).

* ``agent_rewrite_rules``: declarative request/response rewrite rules.
* ``agent_signing_hooks`` + ``agent_signing_hook_versions``: declarative
  signing hooks for signed APIs, versioned, secrets encrypted.
* ``agent_scope_requests``: the agent's requests for network access to a host
  outside the session scope, decided by an operator.
* ``agent_upstream_proxies``: the organization's pool of upstream proxies.
* ``agent_traffic_settings``: one row per organization (retention,
  identification User-Agent/header, selected proxies, web search backend).
"""

from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text

from app.db.database import Base


class AgentRewriteRule(Base):
    __tablename__ = "agent_rewrite_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    # NULL: every session of the organization; otherwise that session only.
    session_id = Column(String(64), nullable=True, index=True)
    name = Column(String(120), nullable=False)
    enabled = Column(Boolean, nullable=False, default=False)
    phase = Column(String(16), nullable=False, default="request")
    priority = Column(Integer, nullable=False, default=0)
    match = Column(JSON, nullable=False, default=dict)
    actions = Column(JSON, nullable=False, default=list)
    note = Column(Text, nullable=True)
    created_by = Column(String(200), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    # d4: sensitive action values ({"<index>:<type>:<name>": value}), encrypted
    # with secret_box; the actions column keeps only a fingerprint.
    secrets_encrypted = Column(Text, nullable=True)
    hit_count = Column(Integer, nullable=False, default=0)
    last_hit_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    last_error_at = Column(DateTime, nullable=True)


class AgentSigningHook(Base):
    __tablename__ = "agent_signing_hooks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=True, index=True)
    name = Column(String(120), nullable=False)
    enabled = Column(Boolean, nullable=False, default=False)
    # open: on error send the request unsigned; closed: refuse to send it.
    fail_mode = Column(String(8), nullable=False, default="closed")
    priority = Column(Integer, nullable=False, default=0)
    match = Column(JSON, nullable=False, default=dict)
    current_version = Column(Integer, nullable=False, default=1)
    created_by = Column(String(200), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentSigningHookVersion(Base):
    __tablename__ = "agent_signing_hook_versions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    hook_id = Column(Integer, nullable=False, index=True)
    version = Column(Integer, nullable=False)
    # The step list without secret values.
    spec = Column(JSON, nullable=False, default=dict)
    # {secret_name: value} encrypted with secret_box.
    secrets_encrypted = Column(Text, nullable=True)
    note = Column(Text, nullable=True)
    created_by = Column(String(200), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentScopeRequest(Base):
    __tablename__ = "agent_scope_requests"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=True, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    host = Column(String(255), nullable=False)
    reason = Column(Text, nullable=True)
    # pending | approved | denied | expired | revoked
    status = Column(String(16), nullable=False, default="pending", index=True)
    # Addresses the host resolved to when it was approved (DNS pin).
    pinned_addresses = Column(JSON, nullable=False, default=list)
    decided_by = Column(String(200), nullable=True)
    decision_note = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    decided_at = Column(DateTime, nullable=True)
    # T60: an approval withdrawn mid-run (status becomes "revoked").
    revoked_by = Column(String(200), nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    revoke_note = Column(Text, nullable=True)


class AgentUpstreamProxy(Base):
    __tablename__ = "agent_upstream_proxies"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    name = Column(String(120), nullable=False)
    # http | https (socks needs socksio, not installed)
    scheme = Column(String(8), nullable=False, default="http")
    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=False)
    username = Column(String(200), nullable=True)
    password_encrypted = Column(Text, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    # {"ok", "status", "latency_ms", "error", "checked_at"}
    last_health = Column(JSON, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentTrafficSettings(Base):
    __tablename__ = "agent_traffic_settings"

    organization_id = Column(Integer, primary_key=True)
    retention_seconds = Column(Integer, nullable=True)
    identification_user_agent = Column(String(300), nullable=True)
    identification_header_name = Column(String(64), nullable=True)
    identification_header_value = Column(String(300), nullable=True)
    # Applied to CLI tools (nuclei, ffuf, sqlmap ...) through their UA flags.
    identify_cli_tools = Column(Boolean, nullable=False, default=True)
    assessment_proxy_id = Column(Integer, nullable=True)
    # Web-search egress (the column name predates the LLM setting below).
    llm_proxy_id = Column(Integer, nullable=True)
    # Egress proxy for LLM provider clients (P49); NULL = direct.
    llm_egress_proxy_id = Column(Integer, nullable=True)
    search_backend = Column(String(32), nullable=True)
    # d4: the org's egress (noise) profile; NULL = AGENT_EGRESS_PROFILE.
    egress_profile = Column(String(32), nullable=True)
    # d4: largest response body stored in full for the blob endpoint (bytes);
    # NULL = AGENT_TRAFFIC_FULL_BODY_MAX_BYTES.
    full_body_max_bytes = Column(Integer, nullable=True)
    # f7 (T11): raw TCP (SOCKS) payload kept per direction as an evidence
    # blob (bytes); NULL or 0 = off (byte counts and redacted first bytes only).
    tcp_capture_bytes = Column(Integer, nullable=True)
    # s2 (T12): preview kept per SOCKS UDP datagram (bytes); NULL or 0 = off
    # (datagram counts and the destination log only).
    udp_capture_bytes = Column(Integer, nullable=True)
    # {"tavily": key, "brave": key} encrypted with secret_box.
    search_keys_encrypted = Column(Text, nullable=True)
    updated_by = Column(String(200), nullable=True)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)
