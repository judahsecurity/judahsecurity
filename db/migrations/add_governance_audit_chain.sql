-- Migration: Prowl governance hash-chained audit log
-- Adds:
--   * governance_audit_chain — append-only records chained per organization:
--     hash = SHA-256(canonical JSON of the record fields + prev_hash).
--
-- Safe to run by hand on existing databases; fresh databases get this table
-- from SQLAlchemy Base.metadata.create_all in backend/app/main.py
-- (model: backend/app/models/governance_audit.py).
-- No foreign keys on purpose: deleting an org or user must not cascade into
-- (and silently break) the chain. chain_org = organization_id, or 0 for
-- platform-wide events.

CREATE TABLE IF NOT EXISTS governance_audit_chain (
    id                 SERIAL PRIMARY KEY,
    chain_org          INTEGER      NOT NULL DEFAULT 0,
    seq                INTEGER      NOT NULL,
    created_at         TIMESTAMP    NOT NULL DEFAULT NOW(),
    event_type         VARCHAR(64)  NOT NULL,
    actor              VARCHAR(255) NOT NULL DEFAULT '',
    user_id            INTEGER,
    run_id             VARCHAR(64)  NOT NULL DEFAULT '',
    session_id         VARCHAR(64)  NOT NULL DEFAULT '',
    target             VARCHAR(512) NOT NULL DEFAULT '',
    outcome            VARCHAR(16)  NOT NULL DEFAULT 'success',
    risk_class         VARCHAR(128) NOT NULL DEFAULT '',
    detail             JSON         NOT NULL DEFAULT '{}',
    platform_audit_id  INTEGER,
    prev_hash          VARCHAR(64)  NOT NULL DEFAULT '',
    hash               VARCHAR(64)  NOT NULL,
    CONSTRAINT uq_governance_audit_chain_seq UNIQUE (chain_org, seq)
);

CREATE INDEX IF NOT EXISTS ix_governance_audit_chain_org_created
    ON governance_audit_chain (chain_org, created_at);
CREATE INDEX IF NOT EXISTS ix_governance_audit_chain_run
    ON governance_audit_chain (run_id);

-- Append-only at the database layer: refuse UPDATE and DELETE.
CREATE OR REPLACE FUNCTION governance_audit_chain_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'governance_audit_chain is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_governance_audit_chain_append_only ON governance_audit_chain;
CREATE TRIGGER trg_governance_audit_chain_append_only
    BEFORE UPDATE OR DELETE ON governance_audit_chain
    FOR EACH ROW EXECUTE FUNCTION governance_audit_chain_append_only();
