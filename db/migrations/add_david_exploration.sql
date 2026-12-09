-- David agent: per-run exploration graph (runs, nodes, edges, anchors).
-- The exploration graph is what one run tried and why; it is kept apart
-- from the shared asset graph. See app/models/david_exploration.py.

CREATE TABLE IF NOT EXISTS david_runs (
    id              VARCHAR(64) PRIMARY KEY,
    session_id      VARCHAR(64) NOT NULL,
    organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    objective       TEXT NOT NULL DEFAULT '',
    status          VARCHAR(24) NOT NULL DEFAULT 'running',
    reason          TEXT NOT NULL DEFAULT '',
    round_no        INTEGER NOT NULL DEFAULT 0,
    goal_signature  VARCHAR(64) NOT NULL DEFAULT '',
    no_progress_rounds INTEGER NOT NULL DEFAULT 0,
    started_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ended_at        TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ix_david_runs_session_id ON david_runs (session_id);
CREATE INDEX IF NOT EXISTS ix_david_runs_org_session ON david_runs (organization_id, session_id);

CREATE TABLE IF NOT EXISTS david_nodes (
    id             VARCHAR(64) PRIMARY KEY,
    run_id         VARCHAR(64) NOT NULL REFERENCES david_runs(id) ON DELETE CASCADE,
    kind           VARCHAR(16) NOT NULL,
    state          VARCHAR(16) NOT NULL DEFAULT 'open',
    payload        JSONB NOT NULL DEFAULT '{}'::jsonb,
    priority       INTEGER NOT NULL DEFAULT 5,
    origin         VARCHAR(16) NOT NULL DEFAULT 'system',
    owner          VARCHAR(64) NOT NULL DEFAULT '',
    blocked_reason VARCHAR(300) NOT NULL DEFAULT '',
    vuln_class     VARCHAR(40) NOT NULL DEFAULT '',
    heartbeat      TIMESTAMP,
    unclaim_token  VARCHAR(64) NOT NULL DEFAULT '',
    created_round  INTEGER NOT NULL DEFAULT 0,
    created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ix_david_nodes_run_id ON david_nodes (run_id);
CREATE INDEX IF NOT EXISTS ix_david_nodes_run_kind_state ON david_nodes (run_id, kind, state);

CREATE TABLE IF NOT EXISTS david_edges (
    id         SERIAL PRIMARY KEY,
    run_id     VARCHAR(64) NOT NULL REFERENCES david_runs(id) ON DELETE CASCADE,
    src_id     VARCHAR(64) NOT NULL,
    dst_id     VARCHAR(64) NOT NULL,
    type       VARCHAR(16) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_david_edge UNIQUE (run_id, src_id, dst_id, type)
);
CREATE INDEX IF NOT EXISTS ix_david_edges_run_src ON david_edges (run_id, src_id);
CREATE INDEX IF NOT EXISTS ix_david_edges_run_dst ON david_edges (run_id, dst_id);

CREATE TABLE IF NOT EXISTS david_anchors (
    run_id     VARCHAR(64) NOT NULL REFERENCES david_runs(id) ON DELETE CASCADE,
    node_id    VARCHAR(64) NOT NULL,
    asset_id   INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (run_id, node_id, asset_id)
);
