BEGIN;

-- OSV affected packages and fixed versions per CVE (null = OSV never asked).
ALTER TABLE cves
    ADD COLUMN IF NOT EXISTS affected_packages jsonb,
    ADD COLUMN IF NOT EXISTS affected_checked_at timestamptz;

COMMIT;
