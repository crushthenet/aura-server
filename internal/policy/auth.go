package policy

import (
	"context"
	"regexp"
	"slices"

	"github.com/crushthenet/aura-server/internal/state"
)

const (
	ScopeRead     = "read"
	ScopeDeploy   = "deploy"
	ScopeRollback = "rollback"
	ScopeAdmin    = "admin"
)

type Identity struct {
	TokenID   string
	Principal string
	Scopes    []string
}

func (id Identity) HasScope(scope string) bool {
	return slices.Contains(id.Scopes, ScopeAdmin) || slices.Contains(id.Scopes, scope)
}

type identityKey struct{}

func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

func IdentityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

// VerifyToken authenticates a raw bearer token against SQLite.
func VerifyToken(ctx context.Context, store *state.Store, rawToken string) (Identity, error) {
	tok, err := store.LookupAPIToken(ctx, rawToken)
	if err != nil {
		return Identity{}, err
	}
	return Identity{
		TokenID:   tok.ID,
		Principal: tok.Principal,
		Scopes:    tok.Scopes,
	}, nil
}

var secretLineRe = regexp.MustCompile(`(?i)(aura_tok_[a-z0-9]+|bearer\s+[a-z0-9._\-]+|(?:api[_-]?key|secret|password|token)\s*[:=]\s*[^\s"']+)`)

// RedactSecrets masks common secret patterns before storing or returning build/runtime logs.
func RedactSecrets(s string) string {
	return secretLineRe.ReplaceAllString(s, "[REDACTED]")
}
