-- David cross-run lessons (memory step): evidence-gated lessons scoped to an
-- organization and a host, and the evidence rows they rest on. See
-- app/models/david_exploration.py and app/services/agent/david/lessons.py.
-- Safe to re-run.

CREATE TABLE IF NOT EXISTS david_lessons (
    id              VARCHAR(64) PRIMARY KEY,
    organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    host            VARCHAR(255) NOT NULL,
    vuln_class      VARCHAR(40) NOT NULL DEFAULT '',
    kind            VARCHAR(16) NOT NULL,
    cue             VARCHAR(300) NOT NULL,
    action          VARCHAR(400) NOT NULL,
    dedupe_key      VARCHAR(64) NOT NULL,
    support         INTEGER NOT NULL DEFAULT 0,
    status          VARCHAR(16) NOT NULL DEFAULT 'candidate',
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_david_lesson UNIQUE (organization_id, host, kind, dedupe_key)
);
CREATE INDEX IF NOT EXISTS ix_david_lessons_org_host ON david_lessons (organization_id, host);

CREATE TABLE IF NOT EXISTS david_lesson_evidence (
    id           SERIAL PRIMARY KEY,
    lesson_id    VARCHAR(64) NOT NULL REFERENCES david_lessons(id) ON DELETE CASCADE,
    source_kind  VARCHAR(16) NOT NULL,
    source_id    VARCHAR(160) NOT NULL,
    run_id       VARCHAR(64) NOT NULL DEFAULT '',
    withdrawn_at TIMESTAMP,
    created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_david_lesson_evidence UNIQUE (lesson_id, source_kind, source_id)
);
