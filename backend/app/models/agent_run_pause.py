"""Pause/resume records and side-conversation memory (f4b, docs/parity/f4b-pause-resume.md).

* ``AgentRunPause``: one row per operator pause of a run. ``status`` is
  ``pausing`` (requested; actors still reaching a turn boundary), ``paused``
  (held, checkpoint saved), then one of ``resumed``, ``stopped`` (stop,
  kill or emergency stop while paused) or ``timed_out`` (held longer than
  ``AGENT_RUN_PAUSE_MAX_SECONDS``; the run was stopped with reason
  ``paused_timeout``). At most one row per session is active.
* ``AgentSideConversation``: the side-question memory of one session: a
  rolling summary of older exchanges, the cursor (the last side question
  folded into the summary) and a generation bumped by every clear, so a late
  answer of a cleared conversation is never saved.
"""

from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, JSON, String, Text

from app.db.database import Base

ACTIVE_PAUSE_STATUSES = ("pausing", "paused")


class AgentRunPause(Base):
    __tablename__ = "agent_run_pauses"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    status = Column(String(16), nullable=False, default="pausing", index=True)
    reason = Column(String(500), nullable=True)
    paused_by = Column(String(200), nullable=True)
    paused_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    # Wall-clock time after which the pause times out (paused_timeout).
    max_until = Column(DateTime, nullable=True)
    checkpoint_at = Column(DateTime, nullable=True)
    # {iteration, token_usage, deadline_remaining_seconds, work_counts, trace, held}
    checkpoint = Column(JSON, nullable=True)
    process_id = Column(String(200), nullable=True)
    resumed_at = Column(DateTime, nullable=True)
    resumed_by = Column(String(200), nullable=True)
    # live | rebuilt (resumed from the checkpoint by a continuation run)
    resume_mode = Column(String(16), nullable=True)
    ended_reason = Column(String(500), nullable=True)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class AgentSideConversation(Base):
    __tablename__ = "agent_side_conversations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    summary = Column(Text, nullable=True)
    # Side questions with id <= cursor are folded into ``summary``.
    cursor = Column(Integer, nullable=False, default=0)
    generation = Column(Integer, nullable=False, default=0)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
