package client

import (
	"context"
	"net/http"
	"net/url"
)

type Service struct {
	ID              string  `json:"id"`
	ServerID        string  `json:"server_id"`
	Name            string  `json:"name"`
	Kind            string  `json:"kind"`
	Image           string  `json:"image"`
	ContainerName   string  `json:"container_name"`
	ContainerID     string  `json:"container_id,omitempty"`
	VolumeName      string  `json:"volume_name"`
	NetworkName     string  `json:"network_name"`
	DBName          string  `json:"db_name,omitempty"`
	DBUser          string  `json:"db_user,omitempty"`
	Port            int     `json:"port"`
	MemoryMB        int     `json:"memory_mb"`
	CPUCores        float64 `json:"cpu_cores"`
	Status          string  `json:"status"`
	DesiredRevision int64   `json:"desired_revision"`
	AppliedRevision int64   `json:"applied_revision"`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
}

type ServiceLink struct {
	ID          string `json:"id"`
	ServiceID   string `json:"service_id"`
	ServiceName string `json:"service_name,omitempty"`
	AppID       string `json:"app_id"`
	AppName     string `json:"app_name,omitempty"`
	EnvKey      string `json:"env_key"`
	CreatedAt   string `json:"created_at"`
}

type ServiceInfo struct {
	Service Service       `json:"service"`
	Links   []ServiceLink `json:"links"`
}

type CreateServiceRequest struct {
	Name     string  `json:"name"`
	Kind     string  `json:"kind"`
	Image    string  `json:"image,omitempty"`
	MemoryMB int     `json:"memory_mb,omitempty"`
	CPUCores float64 `json:"cpu_cores,omitempty"`
}

type LinkServiceResponse struct {
	Link               ServiceLink `json:"link"`
	ConfigRevision     int64       `json:"config_revision"`
	RestartOperationID string      `json:"restart_operation_id,omitempty"`
}

type UnlinkServiceResponse struct {
	Unlinked           bool   `json:"unlinked"`
	ConfigRevision     int64  `json:"config_revision"`
	RestartOperationID string `json:"restart_operation_id,omitempty"`
}

func (c *Client) ListServices(ctx context.Context, kind string) ([]Service, error) {
	path := "/v1/services"
	if kind != "" {
		path += "?kind=" + url.QueryEscape(kind)
	}
	var out struct {
		Services []Service `json:"services"`
	}
	err := c.doJSON(ctx, http.MethodGet, path, nil, "", &out)
	return out.Services, err
}

func (c *Client) CreateService(ctx context.Context, req CreateServiceRequest, idempotencyKey string) (Service, error) {
	var out Service
	err := c.doJSON(ctx, http.MethodPost, "/v1/services", req, idempotencyKey, &out)
	return out, err
}

func (c *Client) GetService(ctx context.Context, idOrName string) (ServiceInfo, error) {
	var out ServiceInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/services/"+url.PathEscape(idOrName), nil, "", &out)
	return out, err
}

func (c *Client) LinkService(ctx context.Context, serviceIDOrName, appIDOrName, envKey string, restart bool, idempotencyKey string) (LinkServiceResponse, error) {
	var out LinkServiceResponse
	body := map[string]any{
		"app":     appIDOrName,
		"env_key": envKey,
		"restart": restart,
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/services/"+url.PathEscape(serviceIDOrName)+"/link", body, idempotencyKey, &out)
	return out, err
}

func (c *Client) UnlinkService(ctx context.Context, serviceIDOrName, appIDOrName string, restart bool, idempotencyKey string) (UnlinkServiceResponse, error) {
	var out UnlinkServiceResponse
	body := map[string]any{
		"app":     appIDOrName,
		"restart": restart,
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/services/"+url.PathEscape(serviceIDOrName)+"/unlink", body, idempotencyKey, &out)
	return out, err
}

func (c *Client) StartService(ctx context.Context, serviceIDOrName, idempotencyKey string) (Service, error) {
	var out Service
	err := c.doJSON(ctx, http.MethodPost, "/v1/services/"+url.PathEscape(serviceIDOrName)+"/start", map[string]any{}, idempotencyKey, &out)
	return out, err
}

func (c *Client) StopService(ctx context.Context, serviceIDOrName, idempotencyKey string) (Service, error) {
	var out Service
	err := c.doJSON(ctx, http.MethodPost, "/v1/services/"+url.PathEscape(serviceIDOrName)+"/stop", map[string]any{}, idempotencyKey, &out)
	return out, err
}

type RestoreServiceResponse struct {
	ServiceName string `json:"service_name"`
	MemberName  string `json:"member_name"`
	DumpBytes   int64  `json:"dump_bytes"`
	Drill       bool   `json:"drill"`
	Verified    bool   `json:"verified"`
	TableCount  int    `json:"table_count,omitempty"`
}

func (c *Client) DestroyService(ctx context.Context, serviceIDOrName string, removeVolume bool, idempotencyKey string) error {
	body := map[string]any{"remove_volume": removeVolume}
	return c.doJSON(ctx, http.MethodPost, "/v1/services/"+url.PathEscape(serviceIDOrName)+"/destroy", body, idempotencyKey, nil)
}

func (c *Client) RestoreService(ctx context.Context, serviceIDOrName, backupID string, drill, confirm bool, idempotencyKey string) (RestoreServiceResponse, error) {
	var out RestoreServiceResponse
	body := map[string]any{
		"backup_id": backupID,
		"drill":     drill,
		"confirm":   confirm,
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/services/"+url.PathEscape(serviceIDOrName)+"/restore", body, idempotencyKey, &out)
	return out, err
}
