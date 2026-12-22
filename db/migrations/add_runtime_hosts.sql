-- Hosts reporting runtime evidence through the Judah runtime agent (docs/RUNTIME_AGENT.md).
CREATE TABLE IF NOT EXISTS runtime_hosts (
    id SERIAL PRIMARY KEY,
    organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    host_id VARCHAR(64) NOT NULL,
    hostname VARCHAR(255),
    ips JSON DEFAULT '[]'::json,
    cloud_instance_id VARCHAR(255),
    falcon_aid VARCHAR(255),
    os VARCHAR(255),
    kernel VARCHAR(255),
    agent_version VARCHAR(50),
    mode VARCHAR(10),
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    match_status VARCHAR(20) NOT NULL DEFAULT 'unmatched',
    match_basis VARCHAR(50),
    api_key_id INTEGER REFERENCES agent_api_keys(id) ON DELETE SET NULL,
    first_seen TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_report_at TIMESTAMP,
    window_ended_at TIMESTAMP,
    continuous_since TIMESTAMP,
    lost_events INTEGER DEFAULT 0,
    components JSON DEFAULT '{}'::json,
    listeners JSON DEFAULT '[]'::json,
    connections JSON DEFAULT '[]'::json,
    counts JSON DEFAULT '{}'::json,
    CONSTRAINT uq_runtime_host_org_host UNIQUE (organization_id, host_id)
);

CREATE INDEX IF NOT EXISTS ix_runtime_hosts_organization_id ON runtime_hosts (organization_id);
CREATE INDEX IF NOT EXISTS ix_runtime_hosts_asset_id ON runtime_hosts (asset_id);
