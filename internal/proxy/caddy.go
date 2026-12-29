package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const ReleaseMarkerHeader = "X-Aura-Release"

// RouteSpec describes one managed HTTP/HTTPS route rendered into Caddy.
type RouteSpec struct {
	AppID        string
	Hostname     string
	Kind         string // "primary", "admin", "custom"
	ReleaseID    string
	UpstreamPort int
}

// TLSConfig enables automatic & on-demand HTTPS in Caddy backed by aurad's private ask endpoint.
type TLSConfig struct {
	Enabled    bool
	HTTPSAddr  string // e.g. ":443"
	AskURL     string // e.g. "http://127.0.0.1:2020/internal/tls-ask"
	InternalCA bool   // true for local/staging self-signed Caddy CA
}

// Proxy abstracts the reverse proxy control plane for unit tests and Caddy integration.
type Proxy interface {
	Apply(ctx context.Context, routes []RouteSpec) error
	PublicHTTPAddr() string
}

// CaddyClient renders and applies complete managed JSON configurations via Caddy's local admin API.
type CaddyClient struct {
	adminURL   string
	listenAddr string
	tlsCfg     TLSConfig
	httpClient *http.Client
	mu         sync.Mutex
}

func NewCaddyClient(adminURL, listenAddr string) *CaddyClient {
	if adminURL == "" {
		adminURL = "http://127.0.0.1:2019"
	}
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8080"
	}
	return &CaddyClient{
		adminURL:   strings.TrimRight(adminURL, "/"),
		listenAddr: listenAddr,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

func (c *CaddyClient) WithTLS(cfg TLSConfig) *CaddyClient {
	c.tlsCfg = cfg
	return c
}

func (c *CaddyClient) PublicHTTPAddr() string {
	return c.listenAddr
}

// RenderConfig builds a deterministic full Caddy JSON config for all managed routes.
// Unknown hostnames fall through to a 404 JSON response so unrouted or revoked hosts never leak tenant content.
func (c *CaddyClient) RenderConfig(routes []RouteSpec) ([]byte, error) {
	sorted := make([]RouteSpec, len(routes))
	copy(sorted, routes)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Hostname < sorted[j].Hostname
	})

	caddyRoutes := make([]map[string]any, 0, len(sorted)*2+1)
	for _, rt := range sorted {
		if rt.Hostname == "" || rt.UpstreamPort <= 0 {
			continue
		}
		host := strings.ToLower(rt.Hostname)
		// Block admin/control paths on custom/tenant domains at the proxy boundary.
		if rt.Kind == "custom" {
			caddyRoutes = append(caddyRoutes, map[string]any{
				"match": []map[string]any{
					{
						"host": []string{host},
						"path": []string{"/ctrl", "/ctrl/*", "/admin", "/admin/*"},
					},
				},
				"handle": []map[string]any{
					{
						"handler":     "static_response",
						"status_code": 404,
						"headers": map[string][]string{
							"Content-Type": {"application/json"},
						},
						"body": `{"error":{"code":"NOT_FOUND","message":"admin routes are not accessible on custom domains"}}`,
					},
				},
				"terminal": true,
			})
		}
		caddyRoutes = append(caddyRoutes, map[string]any{
			"match": []map[string]any{
				{"host": []string{host}},
			},
			"handle": []map[string]any{
				{
					"handler": "headers",
					"response": map[string]any{
						"set": map[string][]string{
							ReleaseMarkerHeader: {rt.ReleaseID},
						},
					},
				},
				{
					"handler": "reverse_proxy",
					"upstreams": []map[string]any{
						{"dial": fmt.Sprintf("127.0.0.1:%d", rt.UpstreamPort)},
					},
				},
			},
			"terminal": true,
		})
	}

	// Explicit catch-all rejecting unknown/revoked hostnames.
	caddyRoutes = append(caddyRoutes, map[string]any{
		"handle": []map[string]any{
			{
				"handler":     "static_response",
				"status_code": 404,
				"headers": map[string][]string{
					"Content-Type": {"application/json"},
				},
				"body": `{"error":{"code":"UNKNOWN_HOST","message":"no active route for host"}}`,
			},
		},
	})

	listenAddrs := []string{c.listenAddr}
	autoHTTPS := map[string]any{"disable": true}
	apps := map[string]any{}

	if c.tlsCfg.Enabled {
		httpsAddr := c.tlsCfg.HTTPSAddr
		if httpsAddr == "" {
			httpsAddr = ":443"
		}
		listenAddrs = append(listenAddrs, httpsAddr)
		autoHTTPS = map[string]any{"disable": false}

		policy := map[string]any{
			"on_demand": true,
		}
		if c.tlsCfg.InternalCA {
			policy["issuers"] = []map[string]any{{"module": "internal"}}
		}
		automation := map[string]any{
			"policies": []map[string]any{policy},
		}
		if c.tlsCfg.AskURL != "" {
			automation["on_demand"] = map[string]any{
				"permission": map[string]any{
					"module":   "http",
					"endpoint": c.tlsCfg.AskURL,
				},
			}
		}
		apps["tls"] = map[string]any{"automation": automation}
	}

	apps["http"] = map[string]any{
		"servers": map[string]any{
			"aura_http": map[string]any{
				"listen":          listenAddrs,
				"automatic_https": autoHTTPS,
				"routes":          caddyRoutes,
			},
		},
	}

	cfg := map[string]any{
		"admin": map[string]any{
			"listen": strings.TrimPrefix(strings.TrimPrefix(c.adminURL, "http://"), "https://"),
		},
		"apps": apps,
	}

	return json.Marshal(cfg)
}

// Apply serializes and applies the full managed configuration to Caddy.
// If Caddy rejects the config, Caddy retains its previous working config automatically.
func (c *CaddyClient) Apply(ctx context.Context, routes []RouteSpec) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	payload, err := c.RenderConfig(routes)
	if err != nil {
		return fmt.Errorf("render caddy config: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.adminURL+"/load", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("caddy admin request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("caddy rejected config (status %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
