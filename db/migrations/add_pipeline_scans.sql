-- CI pipeline scans share the durable autonomy work queue with scheduled hunts.
-- Pipeline work has no schedule; it is tied to the agent API key that asked for it.
ALTER TABLE agent_autonomy_work ALTER COLUMN schedule_id DROP NOT NULL;
ALTER TABLE agent_autonomy_work ADD COLUMN IF NOT EXISTS origin VARCHAR(16) NOT NULL DEFAULT 'schedule';
ALTER TABLE agent_autonomy_work ADD COLUMN IF NOT EXISTS api_key_id INTEGER;
ALTER TABLE agent_autonomy_work ADD COLUMN IF NOT EXISTS job_config JSONB NOT NULL DEFAULT '{}'::jsonb;
CREATE INDEX IF NOT EXISTS ix_agent_autonomy_work_api_key_id ON agent_autonomy_work(api_key_id);

-- Assets a pipeline:scan key may assess. NULL or empty means none.
ALTER TABLE agent_api_keys ADD COLUMN IF NOT EXISTS allowed_asset_ids JSONB;

-- Scope checks are strict: a key with no scopes now has no access. Keys that
-- were saved with no scopes used to pass every check, and only the two ingest
-- scopes were ever checked, so backfill exactly those.
UPDATE agent_api_keys SET scopes = '["ingest:findings", "ingest:heartbeat"]'
WHERE scopes IS NULL OR scopes::text IN ('[]', 'null');
