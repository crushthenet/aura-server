package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client is the typed Go SDK for aurad, shared by the aura CLI and Ops Capn.
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

type Config struct {
	// Endpoint accepts either "unix:///path/to/aurad.sock" or "http://127.0.0.1:9090".
	Endpoint string
	Token    string
	Timeout  time.Duration
}

type APIError struct {
	StatusCode int
	Code       string `json:"code"`
	Message    string `json:"message"`
	RequestID  string `json:"request_id"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("aura api error (%d %s): %s", e.StatusCode, e.Code, e.Message)
}

type ServerInfo struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Version         string         `json:"version"`
	SchemaVersion   int            `json:"schema_version"`
	DesiredRevision int64          `json:"desired_revision"`
	AppliedRevision int64          `json:"applied_revision"`
	DevInstance     string         `json:"dev_instance,omitempty"`
	Health          string         `json:"health"`
	Capabilities    []string       `json:"capabilities"`
	Resources       map[string]any `json:"resources"`
}

type App struct {
	ID              string `json:"id"`
	ServerID        string `json:"server_id"`
	Name            string `json:"name"`
	DefaultHost     string `json:"default_host"`
	ActiveReleaseID string `json:"active_release_id"`
	DesiredRevision int64  `json:"desired_revision"`
	AppliedRevision int64  `json:"applied_revision"`
	Status          string `json:"status"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

type Source struct {
	ID        string `json:"id"`
	AppID     string `json:"app_id"`
	CommitSHA string `json:"commit_sha"`
	Dirty     bool   `json:"dirty"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	CreatedAt string `json:"created_at"`
}

type Release struct {
	ID               string `json:"id"`
	AppID            string `json:"app_id"`
	Sequence         int64  `json:"sequence"`
	CommitSHA        string `json:"commit_sha"`
	ImageID          string `json:"image_id"`
	ConfigRevisionID string `json:"config_revision_id"`
	ContainerID      string `json:"container_id,omitempty"`
	HostPort         int    `json:"host_port,omitempty"`
	Status           string `json:"status"`
	RollbackEligible bool   `json:"rollback_eligible"`
	CreatedAt        string `json:"created_at"`
	ActivatedAt      string `json:"activated_at,omitempty"`
	RetiredAt        string `json:"retired_at,omitempty"`
}

type OperationStep struct {
	ID         int64  `json:"id"`
	Stage      string `json:"stage"`
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
}

type Operation struct {
	ID                string          `json:"id"`
	ServerID          string          `json:"server_id"`
	AppID             string          `json:"app_id"`
	Type              string          `json:"type"`
	Status            string          `json:"status"`
	Stage             string          `json:"stage"`
	SourceID          string          `json:"source_id,omitempty"`
	TargetReleaseID   string          `json:"target_release_id,omitempty"`
	PreviousReleaseID string          `json:"previous_release_id,omitempty"`
	ErrorCode         string          `json:"error_code,omitempty"`
	ErrorMessage      string          `json:"error_message,omitempty"`
	RecoveryAction    string          `json:"recovery_action,omitempty"`
	Actor             string          `json:"actor,omitempty"`
	CreatedAt         string          `json:"created_at"`
	StartedAt         string          `json:"started_at,omitempty"`
	FinishedAt        string          `json:"finished_at,omitempty"`
	Steps             []OperationStep `json:"steps,omitempty"`
}

type LogsResponse struct {
	AppID     string `json:"app_id"`
	ReleaseID string `json:"release_id"`
	Logs      string `json:"logs"`
}

type Event struct {
	ID            int64  `json:"id"`
	ServerID      string `json:"server_id"`
	AppID         string `json:"app_id,omitempty"`
	OperationID   string `json:"operation_id,omitempty"`
	Type          string `json:"type"`
	Stage         string `json:"stage,omitempty"`
	Code          string `json:"code,omitempty"`
	ActiveRelease string `json:"active_release,omitempty"`
	Message       string `json:"message,omitempty"`
	CreatedAt     string `json:"created_at"`
}

func New(cfg Config) *Client {
	tr := &http.Transport{}
	baseURL := strings.TrimRight(cfg.Endpoint, "/")
	if strings.HasPrefix(cfg.Endpoint, "unix://") {
		sockPath := strings.TrimPrefix(cfg.Endpoint, "unix://")
		baseURL = "http://unix"
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}
	}
	return &Client{
		baseURL: baseURL,
		token:   cfg.Token,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   cfg.Timeout,
		},
	}
}

func NewIdempotencyKey() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "idem_" + hex.EncodeToString(b[:])
}

func (c *Client) GetServer(ctx context.Context) (ServerInfo, error) {
	var out ServerInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/server", nil, "", &out)
	return out, err
}

func (c *Client) ListApps(ctx context.Context) ([]App, error) {
	var out struct {
		Apps []App `json:"apps"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/apps", nil, "", &out)
	return out.Apps, err
}

func (c *Client) CreateApp(ctx context.Context, name, host, idempotencyKey string) (App, error) {
	var out App
	err := c.doJSON(ctx, http.MethodPost, "/v1/apps", map[string]string{
		"name": name,
		"host": host,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) UploadSource(ctx context.Context, appIDOrName string, tarGz io.Reader, commitSHA string, dirty bool, idempotencyKey string) (Source, error) {
	if idempotencyKey == "" {
		idempotencyKey = NewIdempotencyKey()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/apps/"+url.PathEscape(appIDOrName)+"/sources", tarGz)
	if err != nil {
		return Source{}, err
	}
	req.Header.Set("Content-Type", "application/gzip")
	req.Header.Set("Idempotency-Key", idempotencyKey)
	if commitSHA != "" {
		req.Header.Set("X-Aura-Commit", commitSHA)
	}
	if dirty {
		req.Header.Set("X-Aura-Dirty", "true")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	var out Source
	err = c.exec(req, &out)
	return out, err
}

func (c *Client) StartDeployment(ctx context.Context, appIDOrName, sourceID, idempotencyKey string) (Operation, error) {
	var out Operation
	err := c.doJSON(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(appIDOrName)+"/deployments", map[string]string{
		"source_id": sourceID,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) ListReleases(ctx context.Context, appIDOrName string) ([]Release, error) {
	var out struct {
		Releases []Release `json:"releases"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/apps/"+url.PathEscape(appIDOrName)+"/releases", nil, "", &out)
	return out.Releases, err
}

func (c *Client) StartRollback(ctx context.Context, appIDOrName, releaseID, idempotencyKey string) (Operation, error) {
	var out Operation
	err := c.doJSON(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(appIDOrName)+"/rollbacks", map[string]string{
		"release_id": releaseID,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) GetLogs(ctx context.Context, appIDOrName, releaseID string, tail int, since string) (LogsResponse, error) {
	q := url.Values{}
	if releaseID != "" {
		q.Set("release", releaseID)
	}
	if tail > 0 {
		q.Set("tail", strconv.Itoa(tail))
	}
	if since != "" {
		q.Set("since", since)
	}
	path := "/v1/apps/" + url.PathEscape(appIDOrName) + "/logs"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var out LogsResponse
	err := c.doJSON(ctx, http.MethodGet, path, nil, "", &out)
	return out, err
}

func (c *Client) GetOperation(ctx context.Context, opID string) (Operation, error) {
	var out Operation
	err := c.doJSON(ctx, http.MethodGet, "/v1/operations/"+url.PathEscape(opID), nil, "", &out)
	return out, err
}

func (c *Client) WaitOperation(ctx context.Context, opID string, pollInterval time.Duration) (Operation, error) {
	if pollInterval <= 0 {
		pollInterval = 300 * time.Millisecond
	}
	for {
		op, err := c.GetOperation(ctx, opID)
		if err != nil {
			return Operation{}, err
		}
		switch op.Status {
		case "succeeded", "failed", "needs_attention":
			return op, nil
		}
		select {
		case <-ctx.Done():
			return op, ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// StreamEvents streams events from GET /v1/events starting after afterID.
func (c *Client) StreamEvents(ctx context.Context, afterID int64, once bool, onEvent func(Event) error) error {
	path := fmt.Sprintf("/v1/events?after=%d", afterID)
	if once {
		path += "&once=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	if afterID > 0 {
		req.Header.Set("Last-Event-ID", strconv.FormatInt(afterID, 10))
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeError(resp)
	}

	reader := bufio.NewReader(resp.Body)
	for {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "data: ") {
			raw := strings.TrimPrefix(line, "data: ")
			var ev Event
			if jErr := json.Unmarshal([]byte(raw), &ev); jErr == nil {
				if cbErr := onEvent(ev); cbErr != nil {
					return cbErr
				}
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, idempotencyKey string, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodPost {
		if idempotencyKey == "" {
			idempotencyKey = NewIdempotencyKey()
		}
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	return c.exec(req, out)
}

func (c *Client) exec(req *http.Request, out any) error {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeError(resp)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func decodeError(resp *http.Response) error {
	var env struct {
		Error APIError `json:"error"`
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	_ = json.Unmarshal(body, &env)
	apiErr := env.Error
	apiErr.StatusCode = resp.StatusCode
	if apiErr.Code == "" {
		apiErr.Code = http.StatusText(resp.StatusCode)
	}
	if apiErr.Message == "" {
		apiErr.Message = strings.TrimSpace(string(body))
	}
	return &apiErr
}
