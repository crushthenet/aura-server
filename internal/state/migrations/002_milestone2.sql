CREATE TABLE IF NOT EXISTS deploy_keys (
    id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    branch TEXT NOT NULL DEFAULT 'main',
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT NOT NULL DEFAULT '',
    UNIQUE(app_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS worker_instances (
    id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    release_id TEXT NOT NULL REFERENCES releases(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    container_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'stopped',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS access_challenges (
    id TEXT PRIMARY KEY,
    code_hash TEXT NOT NULL,
    ssh_port INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    verified_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

ALTER TABLE config_revisions ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_deploy_keys_app ON deploy_keys(app_id);
CREATE INDEX IF NOT EXISTS idx_worker_instances_app_rel ON worker_instances(app_id, release_id);
