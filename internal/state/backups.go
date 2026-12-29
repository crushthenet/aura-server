package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

type BackupRecord struct {
	ID           string `json:"id"`
	ServerID     string `json:"server_id"`
	Path         string `json:"path"`
	RemoteURI    string `json:"remote_uri,omitempty"`
	SizeBytes    int64  `json:"size_bytes"`
	SHA256       string `json:"sha256"`
	Status       string `json:"status"` // "succeeded", "failed", "verified"
	ErrorMessage string `json:"error_message,omitempty"`
	VerifiedAt   string `json:"verified_at,omitempty"`
	CreatedAt    string `json:"created_at"`
}

// VacuumInto writes a transactionally consistent SQLite snapshot to dstPath without locking out readers.
func (s *Store) VacuumInto(ctx context.Context, dstPath string) error {
	escaped := strings.ReplaceAll(dstPath, "'", "''")
	_, err := s.db.ExecContext(ctx, "VACUUM INTO '"+escaped+"'")
	return err
}

func (s *Store) CreateBackupRecord(ctx context.Context, b BackupRecord) (BackupRecord, error) {
	if b.ID == "" {
		b.ID = NewID("bkp")
	}
	if b.CreatedAt == "" {
		b.CreatedAt = NowUTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO backups (id, server_id, path, remote_uri, size_bytes, sha256, status, error_message, verified_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		b.ID, b.ServerID, b.Path, b.RemoteURI, b.SizeBytes, b.SHA256, b.Status, b.ErrorMessage, b.VerifiedAt, b.CreatedAt,
	)
	return b, err
}

func (s *Store) UpdateBackupRecord(ctx context.Context, b BackupRecord) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE backups SET status = ?, error_message = ?, verified_at = ?, remote_uri = ? WHERE id = ?`,
		b.Status, b.ErrorMessage, b.VerifiedAt, b.RemoteURI, b.ID,
	)
	return err
}

func (s *Store) GetBackupRecord(ctx context.Context, id string) (BackupRecord, error) {
	var b BackupRecord
	err := s.db.QueryRowContext(ctx,
		`SELECT id, server_id, path, remote_uri, size_bytes, sha256, status, error_message, verified_at, created_at
		 FROM backups WHERE id = ?`,
		id,
	).Scan(&b.ID, &b.ServerID, &b.Path, &b.RemoteURI, &b.SizeBytes, &b.SHA256, &b.Status, &b.ErrorMessage, &b.VerifiedAt, &b.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return BackupRecord{}, ErrNotFound
	}
	return b, err
}

func (s *Store) ListBackupRecords(ctx context.Context, limit int) ([]BackupRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, server_id, path, remote_uri, size_bytes, sha256, status, error_message, verified_at, created_at
		 FROM backups ORDER BY created_at DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupRecord
	for rows.Next() {
		var b BackupRecord
		if err := rows.Scan(&b.ID, &b.ServerID, &b.Path, &b.RemoteURI, &b.SizeBytes, &b.SHA256, &b.Status, &b.ErrorMessage, &b.VerifiedAt, &b.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

type BackupStorageConfig struct {
	Provider       string `json:"provider"` // "local" | "s3" | "bunny"
	Endpoint       string `json:"endpoint,omitempty"`
	Region         string `json:"region,omitempty"`
	Bucket         string `json:"bucket,omitempty"` // S3 bucket or Bunny storage zone
	Prefix         string `json:"prefix,omitempty"`
	AccessKeyID    string `json:"access_key_id,omitempty"`
	SecretKey      string `json:"secret_key,omitempty"` // S3 secret key or Bunny AccessKey
	ForcePathStyle bool   `json:"force_path_style,omitempty"`
	UpdatedAt      string `json:"updated_at,omitempty"`
}

func (s *Store) SaveBackupStorage(ctx context.Context, cfg BackupStorageConfig, box *SecretBox) error {
	if cfg.Provider == "" {
		cfg.Provider = "local"
	}
	cfg.UpdatedAt = NowUTC()
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	stored := string(raw)
	if box != nil {
		stored, err = box.Encrypt(raw)
		if err != nil {
			return err
		}
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO backup_storage (id, provider, config_enc, updated_at) VALUES (1, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET provider=excluded.provider, config_enc=excluded.config_enc, updated_at=excluded.updated_at`,
		cfg.Provider, stored, cfg.UpdatedAt,
	)
	return err
}

func (s *Store) GetBackupStorage(ctx context.Context, box *SecretBox) (BackupStorageConfig, error) {
	var enc, updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT config_enc, updated_at FROM backup_storage WHERE id = 1`).Scan(&enc, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return BackupStorageConfig{Provider: "local"}, nil
	}
	if err != nil {
		return BackupStorageConfig{}, err
	}
	plain := []byte(enc)
	if strings.HasPrefix(enc, "enc:v1:") && box != nil {
		plain, err = box.Decrypt(enc)
		if err != nil {
			return BackupStorageConfig{}, err
		}
	}
	var cfg BackupStorageConfig
	if err := json.Unmarshal(plain, &cfg); err != nil {
		return BackupStorageConfig{}, err
	}
	cfg.UpdatedAt = updatedAt
	return cfg, nil
}
