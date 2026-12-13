-- David per-run test identities. Session material is encrypted with the
-- platform cipher (see app/services/agent/david/credentials.py). Safe to re-run.

CREATE TABLE IF NOT EXISTS david_credentials (
    run_id     VARCHAR(64) NOT NULL REFERENCES david_runs(id) ON DELETE CASCADE,
    name       VARCHAR(80) NOT NULL,
    target     VARCHAR(500) NOT NULL,
    role       VARCHAR(80) NOT NULL DEFAULT '',
    tenant     VARCHAR(80) NOT NULL DEFAULT '',
    origin     VARCHAR(16) NOT NULL DEFAULT 'operator',
    secret     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (run_id, name)
);
