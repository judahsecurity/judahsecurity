-- Source checkouts linked to the assets that run them (code reachability, phase 1).
CREATE TABLE IF NOT EXISTS code_repositories (
    id SERIAL PRIMARY KEY,
    organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    source_ref VARCHAR(500) NOT NULL,
    asset_ids JSON DEFAULT '[]'::json,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_analyzed_at TIMESTAMP,
    last_status VARCHAR(20),
    last_error TEXT,
    results JSON DEFAULT '{}'::json,
    counts JSON DEFAULT '{}'::json,
    CONSTRAINT uq_code_repository_org_name UNIQUE (organization_id, name)
);
CREATE INDEX IF NOT EXISTS ix_code_repositories_organization_id ON code_repositories (organization_id);
