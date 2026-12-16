-- Review queue for acquisitions found in SEC 10-K / 10-Q filings.
-- The backend also creates this table on startup (Base.metadata.create_all).
CREATE TABLE IF NOT EXISTS acquisition_filing_candidates (
    id SERIAL PRIMARY KEY,
    organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    target_name VARCHAR(255) NOT NULL,
    normalized_name VARCHAR(255) NOT NULL,
    target_domain VARCHAR(255),
    acquisition_type VARCHAR(50) DEFAULT 'acquisition',
    deal_status VARCHAR(50) DEFAULT 'unknown',
    announced_date TIMESTAMP,
    closed_date TIMESTAMP,
    deal_value DOUBLE PRECISION,
    deal_currency VARCHAR(10) DEFAULT 'USD',
    evidence TEXT,
    confidence DOUBLE PRECISION DEFAULT 0.5,
    extraction_method VARCHAR(20) DEFAULT 'heuristic',
    filer_cik INTEGER,
    filer_name VARCHAR(255),
    filings JSON DEFAULT '[]',
    review_status VARCHAR(20) DEFAULT 'pending',
    acquisition_id INTEGER REFERENCES acquisitions(id) ON DELETE SET NULL,
    reviewed_by VARCHAR(255),
    reviewed_at TIMESTAMP,
    first_seen_at TIMESTAMP DEFAULT NOW(),
    last_seen_at TIMESTAMP DEFAULT NOW(),
    CONSTRAINT uq_acq_filing_candidate_org_name UNIQUE (organization_id, normalized_name)
);

CREATE INDEX IF NOT EXISTS ix_acquisition_filing_candidates_organization_id ON acquisition_filing_candidates (organization_id);
CREATE INDEX IF NOT EXISTS ix_acquisition_filing_candidates_normalized_name ON acquisition_filing_candidates (normalized_name);
CREATE INDEX IF NOT EXISTS ix_acquisition_filing_candidates_review_status ON acquisition_filing_candidates (review_status);
CREATE INDEX IF NOT EXISTS ix_acquisition_filing_candidates_filer_cik ON acquisition_filing_candidates (filer_cik);
