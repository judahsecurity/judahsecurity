-- David coverage ledger: one cell per (run, surface, risk class) with its
-- outcome. See app/services/agent/david/coverage.py. Safe to re-run.

CREATE TABLE IF NOT EXISTS david_coverage (
    run_id     VARCHAR(64) NOT NULL REFERENCES david_runs(id) ON DELETE CASCADE,
    surface    VARCHAR(300) NOT NULL,
    risk_class VARCHAR(40) NOT NULL,
    status     VARCHAR(24) NOT NULL DEFAULT '',
    evidence   JSONB NOT NULL DEFAULT '[]'::jsonb,
    reason     TEXT NOT NULL DEFAULT '',
    intent_id  VARCHAR(64) NOT NULL DEFAULT '',
    origin     VARCHAR(16) NOT NULL DEFAULT 'seed',
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (run_id, surface, risk_class)
);
