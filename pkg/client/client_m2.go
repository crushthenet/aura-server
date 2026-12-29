package client

import (
	"context"
	"net/http"
	"net/url"
)

type ConfigSummary struct {
	AppID     string   `json:"app_id"`
	Revision  int64    `json:"revision"`
	SHA256    string   `json:"sha256"`
	Keys      []string `json:"keys"`
	CreatedAt string   `json:"created_at"`
}

type DeployKey struct {
	ID          string `json:"id"`
	AppID       string `json:"app_id"`
	Name        string `json:"name"`
	Branch      string `json:"branch"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	CreatedAt   string `json:"created_at"`
}

func (c *Client) GetDoctor(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodGet, "/v1/doctor", nil, "", &out)
	return out, err
}

func (c *Client) GetConfig(ctx context.Context, appIDOrName string) (ConfigSummary, error) {
	var out ConfigSummary
	err := c.doJSON(ctx, http.MethodGet, "/v1/apps/"+url.PathEscape(appIDOrName)+"/config", nil, "", &out)
	return out, err
}

type ConfigRevisionSummary struct {
	ID          string   `json:"id"`
	Revision    int64    `json:"revision"`
	SHA256      string   `json:"sha256"`
	Keys        []string `json:"keys"`
	AddedKeys   []string `json:"added_keys,omitempty"`
	RemovedKeys []string `json:"removed_keys,omitempty"`
	CreatedAt   string   `json:"created_at"`
}

func (c *Client) ListConfigRevisions(ctx context.Context, appIDOrName string) ([]ConfigRevisionSummary, error) {
	var out struct {
		Revisions []ConfigRevisionSummary `json:"revisions"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/apps/"+url.PathEscape(appIDOrName)+"/config/revisions", nil, "", &out)
	return out.Revisions, err
}

func (c *Client) RollbackConfig(ctx context.Context, appIDOrName string, revision int64, idempotencyKey string) (ConfigSummary, error) {
	var out ConfigSummary
	err := c.doJSON(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(appIDOrName)+"/config/rollback", map[string]int64{
		"revision": revision,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) SetConfig(ctx context.Context, appIDOrName string, set map[string]string, unset []string, idempotencyKey string) (ConfigSummary, error) {
	var out ConfigSummary
	err := c.doJSON(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(appIDOrName)+"/config", map[string]any{
		"set":   set,
		"unset": unset,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) StartDeploymentWithOpts(ctx context.Context, appIDOrName, sourceID string, maintenanceMode bool, idempotencyKey string) (Operation, error) {
	var out Operation
	err := c.doJSON(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(appIDOrName)+"/deployments", map[string]any{
		"source_id":        sourceID,
		"maintenance_mode": maintenanceMode,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) StopApp(ctx context.Context, appIDOrName, idempotencyKey string) error {
	return c.doJSON(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(appIDOrName)+"/stop", map[string]any{}, idempotencyKey, nil)
}

func (c *Client) StartApp(ctx context.Context, appIDOrName, idempotencyKey string) (Operation, error) {
	var out Operation
	err := c.doJSON(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(appIDOrName)+"/start", map[string]any{}, idempotencyKey, &out)
	return out, err
}

func (c *Client) RestartApp(ctx context.Context, appIDOrName, idempotencyKey string) (Operation, error) {
	var out Operation
	err := c.doJSON(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(appIDOrName)+"/restart", map[string]any{}, idempotencyKey, &out)
	return out, err
}

func (c *Client) ListDeployKeys(ctx context.Context, appIDOrName string) ([]DeployKey, error) {
	var out struct {
		DeployKeys []DeployKey `json:"deploy_keys"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/apps/"+url.PathEscape(appIDOrName)+"/deploy-keys", nil, "", &out)
	return out.DeployKeys, err
}

func (c *Client) AddDeployKey(ctx context.Context, appIDOrName, name, branch, publicKey, idempotencyKey string) (DeployKey, error) {
	var out DeployKey
	err := c.doJSON(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(appIDOrName)+"/deploy-keys", map[string]string{
		"name":       name,
		"branch":     branch,
		"public_key": publicKey,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) RevokeDeployKey(ctx context.Context, appIDOrName, keyID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/apps/"+url.PathEscape(appIDOrName)+"/deploy-keys/"+url.PathEscape(keyID), nil, "", nil)
}
