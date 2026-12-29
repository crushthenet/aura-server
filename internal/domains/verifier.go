package domains

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/crushthenet/aura-server/internal/state"
)

const (
	ChallengePrefix      = "_aura-verify."
	DefaultChallengeTTL  = 24 * time.Hour
	MaxClaimsPerAppHour  = 20
)

// Resolver abstracts DNS lookups so verification can be tested offline deterministically.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

type NetResolver struct{}

func (NetResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

func (NetResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

func (NetResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	return net.DefaultResolver.LookupCNAME(ctx, host)
}

// NormalizeHostname validates and normalizes a domain name (lowercase, no trailing dot, no IP literals).
func NormalizeHostname(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return "", fmt.Errorf("invalid hostname %q: length must be 1..253", raw)
	}
	if net.ParseIP(h) != nil {
		return "", fmt.Errorf("invalid hostname %q: IP literals are not allowed", raw)
	}
	if h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return "", fmt.Errorf("hostname %q is reserved", h)
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("hostname %q must include a domain suffix", raw)
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", fmt.Errorf("invalid hostname label %q in %q", lbl, raw)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", fmt.Errorf("hostname label %q cannot start or end with '-'", lbl)
		}
		for _, r := range lbl {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return "", fmt.Errorf("invalid character %q in hostname %q (use punycode xn-- for IDN)", r, raw)
			}
		}
	}
	return h, nil
}

// NewChallengeToken generates a unique TXT verification token.
func NewChallengeToken() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "aura-verify=" + hex.EncodeToString(b[:])
}

// VerifyDNS checks the time-limited TXT challenge at _aura-verify.<hostname>
// and, if expectedTarget is set, verifies A/CNAME routing points to expectedTarget.
func VerifyDNS(ctx context.Context, res Resolver, d state.Domain) error {
	if res == nil {
		res = NetResolver{}
	}
	if d.ChallengeExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, d.ChallengeExpiresAt)
		if err != nil || time.Now().UTC().After(exp) {
			return fmt.Errorf("verification challenge expired at %s; re-claim domain for a fresh token", d.ChallengeExpiresAt)
		}
	}

	txts, err := res.LookupTXT(ctx, d.ChallengeHost)
	if err != nil {
		return fmt.Errorf("TXT lookup failed for %s: %w", d.ChallengeHost, err)
	}
	matched := false
	for _, rec := range txts {
		if strings.TrimSpace(rec) == d.ChallengeToken {
			matched = true
			break
		}
	}
	if !matched {
		return fmt.Errorf("TXT record at %s did not contain expected token %q", d.ChallengeHost, d.ChallengeToken)
	}

	if d.ExpectedTarget != "" {
		want := strings.ToLower(strings.TrimSuffix(d.ExpectedTarget, "."))
		// Accept either matching A/AAAA IP or matching CNAME target.
		targetMatched := false
		if cname, err := res.LookupCNAME(ctx, d.Hostname); err == nil {
			if strings.ToLower(strings.TrimSuffix(cname, ".")) == want {
				targetMatched = true
			}
		}
		if !targetMatched {
			if addrs, err := res.LookupHost(ctx, d.Hostname); err == nil {
				for _, a := range addrs {
					if a == want {
						targetMatched = true
						break
					}
				}
			}
		}
		if !targetMatched {
			return fmt.Errorf("DNS routing for %s does not point to expected target %q (A or CNAME)", d.Hostname, d.ExpectedTarget)
		}
	}
	return nil
}
