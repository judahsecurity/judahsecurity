"""Acquisition candidates found in SEC 10-K / 10-Q filings, awaiting analyst review."""

from datetime import datetime

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)

from app.db.database import Base


class CandidateReviewStatus:
    PENDING = "pending"          # new, not yet in the M&A inventory
    TRACKED = "tracked"          # matches an acquisition already in the inventory
    ACCEPTED = "accepted"        # analyst added it to the inventory
    DISMISSED = "dismissed"      # analyst rejected it (noise, not relevant)

    ALL = (PENDING, TRACKED, ACCEPTED, DISMISSED)


class AcquisitionFilingCandidate(Base):
    __tablename__ = "acquisition_filing_candidates"
    __table_args__ = (
        UniqueConstraint("organization_id", "normalized_name", name="uq_acq_filing_candidate_org_name"),
    )

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)

    target_name = Column(String(255), nullable=False)
    normalized_name = Column(String(255), nullable=False, index=True)
    target_domain = Column(String(255), nullable=True)
    acquisition_type = Column(String(50), default="acquisition")
    deal_status = Column(String(50), default="unknown")
    announced_date = Column(DateTime, nullable=True)
    closed_date = Column(DateTime, nullable=True)
    deal_value = Column(Float, nullable=True)  # millions
    deal_currency = Column(String(10), default="USD")

    evidence = Column(Text, nullable=True)
    confidence = Column(Float, default=0.5)
    extraction_method = Column(String(20), default="heuristic")  # llm | heuristic

    # Filer + every filing that mentioned this target
    filer_cik = Column(Integer, nullable=True, index=True)
    filer_name = Column(String(255), nullable=True)
    filings = Column(JSON, default=list)

    review_status = Column(String(20), default=CandidateReviewStatus.PENDING, index=True)
    acquisition_id = Column(Integer, ForeignKey("acquisitions.id", ondelete="SET NULL"), nullable=True)
    reviewed_by = Column(String(255), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)

    first_seen_at = Column(DateTime, default=datetime.utcnow)
    last_seen_at = Column(DateTime, default=datetime.utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "organization_id": self.organization_id,
            "target_name": self.target_name,
            "target_domain": self.target_domain,
            "acquisition_type": self.acquisition_type,
            "deal_status": self.deal_status,
            "announced_date": self.announced_date.date().isoformat() if self.announced_date else None,
            "closed_date": self.closed_date.date().isoformat() if self.closed_date else None,
            "deal_value": self.deal_value,
            "deal_currency": self.deal_currency,
            "evidence": self.evidence,
            "confidence": self.confidence,
            "extraction_method": self.extraction_method,
            "filer_cik": self.filer_cik,
            "filer_name": self.filer_name,
            "filings": self.filings or [],
            "review_status": self.review_status,
            "acquisition_id": self.acquisition_id,
            "reviewed_by": self.reviewed_by,
            "reviewed_at": self.reviewed_at.isoformat() if self.reviewed_at else None,
            "first_seen_at": self.first_seen_at.isoformat() if self.first_seen_at else None,
            "last_seen_at": self.last_seen_at.isoformat() if self.last_seen_at else None,
        }
