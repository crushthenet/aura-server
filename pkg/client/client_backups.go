package client

import (
	"context"
	"net/http"
	"net/url"
)

type BackupRecord struct {
	ID           string `json:"id"`
	ServerID     string `json:"server_id"`
	Path         string `json:"path"`
	RemoteURI    string `json:"remote_uri,omitempty"`
	SizeBytes    int64  `json:"size_bytes"`
	SHA256       string `json:"sha256"`
	Status       string `json:"status"`
	ErrorMessage string `json:"error_message,omitempty"`
	VerifiedAt   string `json:"verified_at,omitempty"`
	CreatedAt    string `json:"created_at"`
}

func (c *Client) ListBackups(ctx context.Context) ([]BackupRecord, error) {
	var out struct {
		Backups []BackupRecord `json:"backups"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/backups", nil, "", &out)
	return out.Backups, err
}

func (c *Client) CreateBackup(ctx context.Context, idempotencyKey string) (BackupRecord, error) {
	var out BackupRecord
	err := c.doJSON(ctx, http.MethodPost, "/v1/backups", map[string]any{}, idempotencyKey, &out)
	return out, err
}

func (c *Client) VerifyBackup(ctx context.Context, backupID string) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodPost, "/v1/backups/"+url.PathEscape(backupID)+"/verify", map[string]any{}, "", &out)
	return out, err
}

type BackupStorageSummary struct {
	Provider       string `json:"provider"`
	Endpoint       string `json:"endpoint,omitempty"`
	Region         string `json:"region,omitempty"`
	Bucket         string `json:"bucket,omitempty"`
	Prefix         string `json:"prefix,omitempty"`
	ForcePathStyle bool   `json:"force_path_style,omitempty"`
	HasCredentials bool   `json:"has_credentials"`
	UpdatedAt      string `json:"updated_at,omitempty"`
}

type BackupStorageRequest struct {
	Provider       string `json:"provider"`
	Endpoint       string `json:"endpoint,omitempty"`
	Region         string `json:"region,omitempty"`
	Bucket         string `json:"bucket,omitempty"`
	Prefix         string `json:"prefix,omitempty"`
	AccessKeyID    string `json:"access_key_id,omitempty"`
	SecretKey      string `json:"secret_key,omitempty"`
	ForcePathStyle bool   `json:"force_path_style,omitempty"`
}

func (c *Client) GetBackupStorage(ctx context.Context) (BackupStorageSummary, error) {
	var out BackupStorageSummary
	err := c.doJSON(ctx, http.MethodGet, "/v1/backups/storage", nil, "", &out)
	return out, err
}

func (c *Client) SetBackupStorage(ctx context.Context, req BackupStorageRequest, idempotencyKey string) (BackupStorageSummary, error) {
	var out BackupStorageSummary
	err := c.doJSON(ctx, http.MethodPost, "/v1/backups/storage", req, idempotencyKey, &out)
	return out, err
}

func (c *Client) ExportBlueprint(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodGet, "/v1/blueprint", nil, "", &out)
	return out, err
}
