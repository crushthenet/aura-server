CREATE TABLE IF NOT EXISTS control_servers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    agent_token_hash TEXT NOT NULL UNIQUE,
    schema_version INTEGER NOT NULL DEFAULT 1,
    desired_revision INTEGER NOT NULL DEFAULT 1,
    applied_revision INTEGER NOT NULL DEFAULT 0,
    desired_snapshot_json TEXT NOT NULL DEFAULT '{}',
    health TEXT NOT NULL DEFAULT 'enrolled',
    disk_free_mb INTEGER NOT NULL DEFAULT 0,
    memory_free_mb INTEGER NOT NULL DEFAULT 0,
    backup_warning TEXT NOT NULL DEFAULT '',
    drift_detected INTEGER NOT NULL DEFAULT 0,
    drift_summary TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT NOT NULL DEFAULT '',
    detached_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS control_events (
    server_id TEXT NOT NULL REFERENCES control_servers(id) ON DELETE CASCADE,
    event_id INTEGER NOT NULL,
    app_id TEXT NOT NULL DEFAULT '',
    operation_id TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT '',
    code TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (server_id, event_id)
);
