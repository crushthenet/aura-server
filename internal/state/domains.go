package state

import (
	"context"
	"database/sql"
	"errors"
)

const (
	DomainStatusPending      = "pending"
	DomainStatusDNSVerified  = "dns_verified"
	DomainStatusProvisioning = "provisioning"
	DomainStatusActive       = "active"
	DomainStatusFailed       = "failed"
	DomainStatusRevoked      = "revoked"
)

type Domain struct {
	ID                 string `json:"id"`
	AppID              string `json:"app_id"`
	Hostname           string `json:"hostname"`
	Kind               string `json:"kind"` // "primary", "admin", "custom"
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
	CreatedAt          string `json:"created_at"`
	UpdatedAt          string `json:"updated_at"`
}

func (s *Store) CreateDomain(ctx context.Context, d Domain) (Domain, error) {
	if d.ID == "" {
		d.ID = NewID("dom")
	}
	if d.Kind == "" {
		d.Kind = "custom"
	}
	if d.Status == "" {
		d.Status = DomainStatusPending
	}
	now := NowUTC()
	if d.CreatedAt == "" {
		d.CreatedAt = now
	}
	d.UpdatedAt = now

	_, err := s.db.ExecContext(ctx,
		`INSERT INTO domains (id, app_id, hostname, kind, tenant_ref, status, challenge_token, challenge_host, challenge_expires_at, expected_target, last_error, verified_at, activated_at, revoked_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.AppID, d.Hostname, d.Kind, d.TenantRef, d.Status, d.ChallengeToken, d.ChallengeHost, d.ChallengeExpiresAt, d.ExpectedTarget, d.LastError, d.VerifiedAt, d.ActivatedAt, d.RevokedAt, d.CreatedAt, d.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return Domain{}, ErrConflict
		}
		return Domain{}, err
	}
	return d, nil
}

func (s *Store) UpdateDomain(ctx context.Context, d Domain) error {
	d.UpdatedAt = NowUTC()
	_, err := s.db.ExecContext(ctx,
		`UPDATE domains
		 SET status = ?, last_error = ?, verified_at = ?, activated_at = ?, revoked_at = ?, updated_at = ?
		 WHERE id = ?`,
		d.Status, d.LastError, d.VerifiedAt, d.ActivatedAt, d.RevokedAt, d.UpdatedAt, d.ID,
	)
	return err
}

func (s *Store) GetDomain(ctx context.Context, id string) (Domain, error) {
	var d Domain
	err := s.db.QueryRowContext(ctx,
		`SELECT id, app_id, hostname, kind, tenant_ref, status, challenge_token, challenge_host, challenge_expires_at, expected_target, last_error, verified_at, activated_at, revoked_at, created_at, updated_at
		 FROM domains WHERE id = ?`,
		id,
	).Scan(&d.ID, &d.AppID, &d.Hostname, &d.Kind, &d.TenantRef, &d.Status, &d.ChallengeToken, &d.ChallengeHost, &d.ChallengeExpiresAt, &d.ExpectedTarget, &d.LastError, &d.VerifiedAt, &d.ActivatedAt, &d.RevokedAt, &d.CreatedAt, &d.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Domain{}, ErrNotFound
	}
	return d, err
}

func (s *Store) ListDomainsByApp(ctx context.Context, appID string) ([]Domain, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, app_id, hostname, kind, tenant_ref, status, challenge_token, challenge_host, challenge_expires_at, expected_target, last_error, verified_at, activated_at, revoked_at, created_at, updated_at
		 FROM domains WHERE app_id = ? ORDER BY created_at DESC`,
		appID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Domain
	for rows.Next() {
		var d Domain
		if err := rows.Scan(&d.ID, &d.AppID, &d.Hostname, &d.Kind, &d.TenantRef, &d.Status, &d.ChallengeToken, &d.ChallengeHost, &d.ChallengeExpiresAt, &d.ExpectedTarget, &d.LastError, &d.VerifiedAt, &d.ActivatedAt, &d.RevokedAt, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) ListAllActiveDomains(ctx context.Context) ([]Domain, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, app_id, hostname, kind, tenant_ref, status, challenge_token, challenge_host, challenge_expires_at, expected_target, last_error, verified_at, activated_at, revoked_at, created_at, updated_at
		 FROM domains WHERE status = 'active' ORDER BY hostname ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Domain
	for rows.Next() {
		var d Domain
		if err := rows.Scan(&d.ID, &d.AppID, &d.Hostname, &d.Kind, &d.TenantRef, &d.Status, &d.ChallengeToken, &d.ChallengeHost, &d.ChallengeExpiresAt, &d.ExpectedTarget, &d.LastError, &d.VerifiedAt, &d.ActivatedAt, &d.RevokedAt, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// CountRecentDomainClaims returns the number of domain claims for an app since sinceUTC (for rate limiting).
func (s *Store) CountRecentDomainClaims(ctx context.Context, appID, sinceUTC string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM domains WHERE app_id = ? AND created_at >= ?`,
		appID, sinceUTC,
	).Scan(&n)
	return n, err
}

// IsHostnameAuthorizedForTLS performs a fast, exact indexed lookup for Caddy's on-demand TLS ask endpoint.
// Never performs DNS queries; returns true only for approved active/provisioning/dns_verified domains or active app default hosts.
func (s *Store) IsHostnameAuthorizedForTLS(ctx context.Context, hostname string) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM domains WHERE hostname = ? AND status IN ('dns_verified', 'provisioning', 'active')`,
		hostname,
	).Scan(&count)
	if err != nil {
		return false, err
	}
	if count > 0 {
		return true, nil
	}
	err = s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM routes WHERE hostname = ? AND active = 1`,
		hostname,
	).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}
