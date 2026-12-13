-- David ARTEX-parity tables: recorded worker activity (the evidence behind
-- facts and findings, and the stall detectors' input) and per-host state
-- (read-only baseline and the mutation lease). See
-- app/models/david_exploration.py. Safe to re-run.

CREATE TABLE IF NOT EXISTS david_activities (
    id          VARCHAR(64) PRIMARY KEY,
    run_id      VARCHAR(64) NOT NULL REFERENCES david_runs(id) ON DELETE CASCADE,
    intent_id   VARCHAR(64) NOT NULL DEFAULT '',
    tool        VARCHAR(80) NOT NULL,
    args        JSONB NOT NULL DEFAULT '{}'::jsonb,
    ok          INTEGER NOT NULL DEFAULT 0,
    output      TEXT NOT NULL DEFAULT '',
    output_sha  VARCHAR(64) NOT NULL DEFAULT '',
    evidence_id VARCHAR(64) NOT NULL DEFAULT '',
    method      VARCHAR(12) NOT NULL DEFAULT '',
    host        VARCHAR(255) NOT NULL DEFAULT '',
    path        VARCHAR(500) NOT NULL DEFAULT '',
    status      INTEGER,
    body_len    INTEGER,
    body_sha    VARCHAR(64) NOT NULL DEFAULT '',
    mutating    INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ix_david_activities_run_intent ON david_activities (run_id, intent_id);
CREATE INDEX IF NOT EXISTS ix_david_activities_run_host ON david_activities (run_id, host);

CREATE TABLE IF NOT EXISTS david_host_state (
    run_id           VARCHAR(64) NOT NULL REFERENCES david_runs(id) ON DELETE CASCADE,
    host             VARCHAR(255) NOT NULL,
    baseline_at      TIMESTAMP,
    lease_intent_id  VARCHAR(64) NOT NULL DEFAULT '',
    lease_token      VARCHAR(64) NOT NULL DEFAULT '',
    lease_expires_at TIMESTAMP,
    PRIMARY KEY (run_id, host)
);
