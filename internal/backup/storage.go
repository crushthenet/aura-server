package backup

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// RemoteStorage uploads and retrieves encrypted backup bundles off-host.
type RemoteStorage interface {
	Upload(ctx context.Context, remotePath string, data []byte) (string, error)
	Download(ctx context.Context, remotePath string) ([]byte, error)
}

// BunnyStorage implements Bunny.net Edge Storage using pure stdlib net/http.
type BunnyStorage struct {
	Endpoint  string // e.g. "https://ny.storage.bunnycdn.com" or "https://storage.bunnycdn.com"
	Zone      string
	AccessKey string
	Client    *http.Client
}

func NewBunnyStorage(endpoint, zone, accessKey string) *BunnyStorage {
	if endpoint == "" {
		endpoint = "https://storage.bunnycdn.com"
	}
	return &BunnyStorage{
		Endpoint:  strings.TrimRight(endpoint, "/"),
		Zone:      strings.Trim(zone, "/"),
		AccessKey: accessKey,
		Client:    &http.Client{Timeout: 60 * time.Second},
	}
}

func (b *BunnyStorage) objectURL(remotePath string) string {
	return fmt.Sprintf("%s/%s/%s", b.Endpoint, b.Zone, strings.TrimLeft(remotePath, "/"))
}

func (b *BunnyStorage) Upload(ctx context.Context, remotePath string, data []byte) (string, error) {
	u := b.objectURL(remotePath)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("AccessKey", b.AccessKey)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := b.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return "", fmt.Errorf("bunny upload failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return u, nil
}

func (b *BunnyStorage) Download(ctx context.Context, remotePath string) ([]byte, error) {
	u := b.objectURL(remotePath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("AccessKey", b.AccessKey)
	resp, err := b.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("bunny download failed (%d)", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}
