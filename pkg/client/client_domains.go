package client

import (
	"context"
	"net/http"
	"net/url"
)

type Domain struct {
	ID                 string `json:"id"`
	AppID              string `json:"app_id"`
	Hostname           string `json:"hostname"`
	Kind               string `json:"kind"`
	TenantRef          string `json:"tenant_ref,omitempty"`
	Status             string `json:"status"`
	ChallengeToken     string `json:"challenge_token,omitempty"`
	ChallengeHost      string `json:"challenge_host,omitempty"`
	ChallengeExpiresAt string `json:"challenge_expires_at,omitempty"`
	ExpectedTarget     string `json:"expected_target,omitempty"`
	LastError          string `json:"last_error,omitempty"`
	VerifiedAt         string `json:"verified_at,omitempty"`
	ActivatedAt        string `json:"activated_at,omitempty"`
	RevokedAt          string `json:"revoked_at,omitempty"`
}

func (c *Client) ListDomains(ctx context.Context, appIDOrName string) ([]Domain, error) {
	var out struct {
		Domains []Domain `json:"domains"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/apps/"+url.PathEscape(appIDOrName)+"/domains", nil, "", &out)
	return out.Domains, err
}

func (c *Client) AddDomain(ctx context.Context, appIDOrName, hostname, kind, tenantRef, expectedTarget, idempotencyKey string) (Domain, error) {
	var out Domain
	err := c.doJSON(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(appIDOrName)+"/domains", map[string]string{
		"hostname":        hostname,
		"kind":            kind,
		"tenant_ref":      tenantRef,
		"expected_target": expectedTarget,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) VerifyDomain(ctx context.Context, appIDOrName, domainID, idempotencyKey string) (Domain, error) {
	var out Domain
	err := c.doJSON(ctx, http.MethodPost, "/v1/apps/"+url.PathEscape(appIDOrName)+"/domains/"+url.PathEscape(domainID)+"/verify", map[string]any{}, idempotencyKey, &out)
	return out, err
}

func (c *Client) RevokeDomain(ctx context.Context, appIDOrName, domainID string) (Domain, error) {
	var out Domain
	err := c.doJSON(ctx, http.MethodDelete, "/v1/apps/"+url.PathEscape(appIDOrName)+"/domains/"+url.PathEscape(domainID), nil, "", &out)
	return out, err
}
