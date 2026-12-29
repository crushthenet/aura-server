CREATE TABLE IF NOT EXISTS domains (
    id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'custom',
    tenant_ref TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    challenge_token TEXT NOT NULL DEFAULT '',
    challenge_host TEXT NOT NULL DEFAULT '',
    challenge_expires_at TEXT NOT NULL DEFAULT '',
    expected_target TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    verified_at TEXT NOT NULL DEFAULT '',
    activated_at TEXT NOT NULL DEFAULT '',
    revoked_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_domains_hostname ON domains(hostname);
CREATE INDEX IF NOT EXISTS idx_domains_app ON domains(app_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_domains_active_hostname
    ON domains(hostname)
    WHERE status IN ('pending', 'dns_verified', 'provisioning', 'active');
