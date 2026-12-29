CREATE TABLE IF NOT EXISTS backup_storage (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    provider TEXT NOT NULL DEFAULT 'local',
    config_enc TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
