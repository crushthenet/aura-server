CREATE TABLE IF NOT EXISTS services (
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    image TEXT NOT NULL,
    container_name TEXT NOT NULL,
    container_id TEXT NOT NULL DEFAULT '',
    volume_name TEXT NOT NULL,
    network_name TEXT NOT NULL,
    db_name TEXT NOT NULL DEFAULT '',
    db_user TEXT NOT NULL DEFAULT '',
    password_enc TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 5432,
    memory_mb INTEGER NOT NULL DEFAULT 256,
    cpu_cores REAL NOT NULL DEFAULT 1.0,
    status TEXT NOT NULL DEFAULT 'creating',
    desired_revision INTEGER NOT NULL DEFAULT 1,
    applied_revision INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_links (
    id TEXT PRIMARY KEY,
    service_id TEXT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    env_key TEXT NOT NULL DEFAULT 'DATABASE_URL',
    created_at TEXT NOT NULL,
    UNIQUE(service_id, app_id),
    UNIQUE(app_id, env_key)
);

CREATE INDEX IF NOT EXISTS idx_service_links_app ON service_links(app_id);
CREATE INDEX IF NOT EXISTS idx_service_links_service ON service_links(service_id);
