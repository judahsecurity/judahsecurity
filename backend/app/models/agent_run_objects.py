"""Runs as objects: goals, categories, templates, relations, triggers, archives.

See docs/parity/p9-runs.md. Every table is scoped by ``organization_id``; a
session is identified by ``AgentConversation.session_id``.
"""

from datetime import datetime

from sqlalchemy import (
    Boolean, Column, DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint,
)

from app.db.database import Base


class AgentRunGoal(Base):
    """One independently verifiable goal of a session (E2/E3)."""

    __tablename__ = "agent_run_goals"
    __table_args__ = (UniqueConstraint("session_id", "goal_key", name="uq_agent_run_goal_key"),)

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    goal_key = Column(String(8), nullable=False)  # G1..G6
    title = Column(String(500), nullable=False)
    verify = Column(Text, nullable=False, default="")  # what counts as proof
    status = Column(String(16), nullable=False, default="open")  # open | proven | waived
    source = Column(String(16), nullable=False, default="model")  # model | fallback | retarget
    evidence_ids = Column(JSON, nullable=False, default=list)
    finding_ids = Column(JSON, nullable=False, default=list)
    note = Column(Text, nullable=False, default="")
    # Assets the objective names that this goal covers (d2):
    # {"hosts": [...], "urls": [...], "asset_ids": [...]}
    scope = Column(JSON, nullable=True)
    # Why decomposition fell back to a single goal (d2), else NULL.
    warning = Column(Text, nullable=True)
    proven_at = Column(DateTime, nullable=True)
    waived_by = Column(Integer, nullable=True)
    waiver_reason = Column(Text, nullable=True)
    waived_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentRunCategory(Base):
    """Operator-defined run category (P36)."""

    __tablename__ = "agent_run_categories"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_agent_run_category_name"),)

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    name = Column(String(80), nullable=False)
    color = Column(String(16), nullable=False, default="")
    created_by = Column(Integer, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentRunTemplate(Base):
    """Saved launch preset (P35)."""

    __tablename__ = "agent_run_templates"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_agent_run_template_name"),)

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    name = Column(String(120), nullable=False)
    description = Column(Text, nullable=False, default="")
    objective_template = Column(Text, nullable=False, default="")  # may use {target}
    targets = Column(JSON, nullable=False, default=list)
    mode = Column(String(16), nullable=False, default="agent")
    assessment_mode = Column(String(16), nullable=True)
    playbook_id = Column(String(120), nullable=True)
    llm_profile_ids = Column(JSON, nullable=False, default=list)
    llm_rotate = Column(Boolean, nullable=False, default=False)
    # The run's rules-of-engagement profile: an AgentAssessmentPolicy payload.
    assessment_policy = Column(JSON, nullable=True)
    interception_rules = Column(JSON, nullable=False, default=list)
    flags = Column(JSON, nullable=False, default=dict)  # targetless, price_limit_usd
    category_id = Column(Integer, nullable=True)
    created_by = Column(Integer, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class AgentRunRelation(Base):
    """Parent/child link between two sessions (P37)."""

    __tablename__ = "agent_run_relations"

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    parent_session_id = Column(String(64), nullable=True, index=True)
    child_session_id = Column(String(64), nullable=False, index=True)
    # retest_of | follow_up_of | spawned_from_finding | retargeted_from | triggered_by
    kind = Column(String(32), nullable=False)
    finding_id = Column(Integer, nullable=True)
    detail = Column(JSON, nullable=False, default=dict)
    created_by = Column(String(64), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class AgentRunTrigger(Base):
    """Start a run from a template when an event happens (P34)."""

    __tablename__ = "agent_run_triggers"

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    name = Column(String(120), nullable=False)
    # finding.created | run.finished | asset.added | retest.verdict
    event_kind = Column(String(32), nullable=False, index=True)
    min_severity = Column(String(16), nullable=False, default="")
    template_id = Column(Integer, nullable=False)
    enabled = Column(Boolean, nullable=False, default=False)
    cooldown_seconds = Column(Integer, nullable=False, default=3600)
    max_concurrent = Column(Integer, nullable=False, default=1)
    max_per_day = Column(Integer, nullable=False, default=10)
    run_as_user_id = Column(Integer, nullable=False)
    last_fired_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
    # d3 conditions: interval (every N minutes + random jitter, fixed target),
    # goal.met, run.timeout, tool.call (tool_names), run.created.
    interval_minutes = Column(Integer, nullable=True)
    jitter_seconds = Column(Integer, nullable=True, default=0)
    next_due_at = Column(DateTime, nullable=True)
    target = Column(String(512), nullable=True)
    tool_names = Column(JSON, nullable=True)
    # serial (skip while one of its runs is running) | parallel (up to
    # max_concurrent) | merge (steer the running run instead of a new run)
    concurrency_policy = Column(String(16), nullable=True, default="parallel")


class AgentRunTriggerFire(Base):
    """Audit trail of every event a trigger matched, fired or skipped."""

    __tablename__ = "agent_run_trigger_fires"

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, nullable=False, index=True)
    trigger_id = Column(Integer, nullable=False, index=True)
    event_kind = Column(String(32), nullable=False)
    event_data = Column(JSON, nullable=False, default=dict)
    # pending | started | merged | skipped | refused | failed
    status = Column(String(16), nullable=False, default="pending", index=True)
    reason = Column(Text, nullable=False, default="")
    target = Column(String(512), nullable=False, default="")
    session_id = Column(String(64), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    started_at = Column(DateTime, nullable=True)


class AgentRunArchive(Base):
    """A verified archive package of a finished run (P38/T45)."""

    __tablename__ = "agent_run_archives"

    id = Column(Integer, primary_key=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    storage = Column(String(8), nullable=False, default="local")  # local | s3
    location = Column(String(1024), nullable=False)
    sha256 = Column(String(64), nullable=False)
    size_bytes = Column(Integer, nullable=False, default=0)
    manifest = Column(JSON, nullable=False, default=dict)
    # archived | verified | failed
    status = Column(String(16), nullable=False, default="archived")
    trimmed = Column(Boolean, nullable=False, default=False)
    error = Column(Text, nullable=True)
    created_by = Column(String(64), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    verified_at = Column(DateTime, nullable=True)
    restored_at = Column(DateTime, nullable=True)
    # f4a: legal hold; a held archive is never deleted (by hand or by retention).
    hold = Column(Boolean, nullable=False, default=False)


class AgentRunArchiveSchedule(Base):
    """Per-org scheduled archiving settings and its worker lease (P38)."""

    __tablename__ = "agent_run_archive_schedules"

    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"),
                             primary_key=True)
    enabled = Column(Boolean, nullable=False, default=False)
    older_than_days = Column(Integer, nullable=False, default=30)
    trim = Column(Boolean, nullable=False, default=False)
    interval_hours = Column(Integer, nullable=False, default=24)
    max_per_pass = Column(Integer, nullable=False, default=25)
    # f4a: delete archives older than N days (0 = keep forever); held ones stay.
    retention_days = Column(Integer, nullable=False, default=0)
    next_run_at = Column(DateTime, nullable=True)
    last_run_at = Column(DateTime, nullable=True)
    # {"archived", "skipped", "failed", "errors": [...], "cutoff"}
    last_result = Column(JSON, nullable=True)
    lease_owner = Column(String(64), nullable=True)
    lease_until = Column(DateTime, nullable=True)
    updated_by = Column(String(64), nullable=True)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow)
