"""Saved traffic-analyzer results of a run (s5).

The run page's traffic analyzers (g1, n3) used to show results in the
browser only. An analyst can save one: the server re-runs the analyzer over
the run's recorded traffic with the given parameters and stores its output
here, per organization and run. A saved result can be attached to one of the
run's findings as an evidence note (``Vulnerability.metadata_["evidence_notes"]``).
"""

from datetime import datetime

from sqlalchemy import JSON, Column, DateTime, Integer, String

from app.db.database import Base


class AgentAnalyzerResult(Base):
    __tablename__ = "agent_analyzer_results"

    id = Column(Integer, primary_key=True, autoincrement=True)
    organization_id = Column(Integer, nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    analyzer = Column(String(32), nullable=False)
    title = Column(String(200), nullable=False, default="")
    params = Column(JSON, nullable=False, default=dict)
    result = Column(JSON, nullable=False, default=dict)
    summary = Column(String(500), nullable=False, default="")
    created_by = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
