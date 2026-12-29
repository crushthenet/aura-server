package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/crushthenet/aura-core/webkit"
	"github.com/crushthenet/aura-server/internal/domains"
	"github.com/crushthenet/aura-server/internal/policy"
	"github.com/crushthenet/aura-server/internal/state"
)

func (h *Handler) registerDomainRoutes(mux *http.ServeMux) {
	mux.Handle("GET /v1/apps/{id}/domains", h.auth(policy.ScopeRead, h.handleListDomains))
	mux.Handle("POST /v1/apps/{id}/domains", h.auth(policy.ScopeDeploy, h.handleAddDomain))
	mux.Handle("POST /v1/apps/{id}/domains/{domainId}/verify", h.auth(policy.ScopeDeploy, h.handleVerifyDomain))
	mux.Handle("DELETE /v1/apps/{id}/domains/{domainId}", h.auth(policy.ScopeDeploy, h.handleRevokeDomain))
}

// SetDNSResolver overrides the DNS resolver (used in tests).
func (h *Handler) SetDNSResolver(r domains.Resolver) {
	h.dnsResolver = r
}

func (h *Handler) handleListDomains(w http.ResponseWriter, r *http.Request) {
	app, err := h.store.GetApp(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "APP_NOT_FOUND", "App not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	list, err := h.store.ListDomainsByApp(r.Context(), app.ID)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if list == nil {
		list = []state.Domain{}
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"domains": list})
}

func (h *Handler) handleAddDomain(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	body, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}
	app, err := h.store.GetApp(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "APP_NOT_FOUND", "App not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	var req struct {
		Hostname       string `json:"hostname"`
		Kind           string `json:"kind"` // "custom" (default) or "admin"
		TenantRef      string `json:"tenant_ref"`
		ExpectedTarget string `json:"expected_target"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Hostname == "" {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "hostname is required.")
		return
	}
	if req.Kind == "" {
		req.Kind = "custom"
	}
	if req.Kind != "custom" && req.Kind != "admin" {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_DOMAIN_KIND", "kind must be 'custom' or 'admin'.")
		return
	}

	normHost, err := domains.NormalizeHostname(req.Hostname)
	if err != nil {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_HOSTNAME", err.Error())
		return
	}

	// Rate-limit claims per app per hour.
	since := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339Nano)
	recent, err := h.store.CountRecentDomainClaims(r.Context(), app.ID, since)
	if err == nil && recent >= domains.MaxClaimsPerAppHour {
		h.writeErr(w, r, http.StatusTooManyRequests, "DOMAIN_CLAIM_RATE_LIMITED", "Too many domain claims in the last hour.")
		return
	}

	dom, err := h.store.CreateDomain(r.Context(), state.Domain{
		AppID:              app.ID,
		Hostname:           normHost,
		Kind:               req.Kind,
		TenantRef:          req.TenantRef,
		Status:             state.DomainStatusPending,
		ChallengeToken:     domains.NewChallengeToken(),
		ChallengeHost:      domains.ChallengePrefix + normHost,
		ChallengeExpiresAt: time.Now().UTC().Add(domains.DefaultChallengeTTL).Format(time.RFC3339),
		ExpectedTarget:     strings.TrimSpace(req.ExpectedTarget),
	})
	if err != nil {
		if errors.Is(err, state.ErrConflict) {
			h.writeErr(w, r, http.StatusConflict, "HOSTNAME_CONFLICT", fmt.Sprintf("Hostname %q is already claimed or active.", normHost))
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	h.audit(r, id.Principal, "domain.claim", "domain", dom.ID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusCreated, dom)
}

func (h *Handler) handleVerifyDomain(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	_, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}
	app, err := h.store.GetApp(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "APP_NOT_FOUND", "App not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	dom, err := h.store.GetDomain(r.Context(), r.PathValue("domainId"))
	if err != nil || dom.AppID != app.ID {
		h.writeErr(w, r, http.StatusNotFound, "DOMAIN_NOT_FOUND", "Domain not found for this app.")
		return
	}
	if dom.Status == state.DomainStatusRevoked {
		h.writeErr(w, r, http.StatusConflict, "DOMAIN_REVOKED", "Domain was revoked; create a fresh claim with a new TXT challenge.")
		return
	}

	if err := domains.VerifyDNS(r.Context(), h.dnsResolver, dom); err != nil {
		dom.Status = state.DomainStatusFailed
		dom.LastError = err.Error()
		_ = h.store.UpdateDomain(r.Context(), dom)
		_, _ = h.bus.Emit(r.Context(), state.Event{
			ServerID: h.serverID,
			AppID:    app.ID,
			Type:     "domain.failed",
			Code:     "DNS_VERIFICATION_FAILED",
			Message:  fmt.Sprintf("Domain %s failed verification: %v", dom.Hostname, err),
		})
		h.writeErr(w, r, http.StatusUnprocessableEntity, "DNS_VERIFICATION_FAILED", err.Error())
		return
	}

	now := state.NowUTC()
	dom.Status = state.DomainStatusActive
	dom.LastError = ""
	dom.VerifiedAt = now
	dom.ActivatedAt = now
	if err := h.store.UpdateDomain(r.Context(), dom); err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	// Update Caddy routes immediately without rebuilding containers.
	if err := h.engine.SyncRoutes(r.Context()); err != nil {
		h.log.Warn("domain activated in db, caddy sync failed", "hostname", dom.Hostname, "error", err)
	}

	_, _ = h.bus.Emit(r.Context(), state.Event{
		ServerID: h.serverID,
		AppID:    app.ID,
		Type:     "domain.active",
		Message:  fmt.Sprintf("Domain %s verified and activated for %s", dom.Hostname, app.Name),
	})
	h.audit(r, id.Principal, "domain.verify", "domain", dom.ID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusOK, dom)
}

func (h *Handler) handleRevokeDomain(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	app, err := h.store.GetApp(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "APP_NOT_FOUND", "App not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	dom, err := h.store.GetDomain(r.Context(), r.PathValue("domainId"))
	if err != nil || dom.AppID != app.ID {
		h.writeErr(w, r, http.StatusNotFound, "DOMAIN_NOT_FOUND", "Domain not found for this app.")
		return
	}

	dom.Status = state.DomainStatusRevoked
	dom.RevokedAt = state.NowUTC()
	if err := h.store.UpdateDomain(r.Context(), dom); err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	// Immediately remove routing from Caddy even if a TLS cert is still cached.
	_ = h.engine.SyncRoutes(r.Context())
	_, _ = h.bus.Emit(r.Context(), state.Event{
		ServerID: h.serverID,
		AppID:    app.ID,
		Type:     "domain.revoked",
		Message:  fmt.Sprintf("Domain %s revoked and removed from routing", dom.Hostname),
	})
	h.audit(r, id.Principal, "domain.revoke", "domain", dom.ID, "ok")
	_ = webkit.WriteJSON(w, http.StatusOK, dom)
}

// NewTLSAskHandler serves Caddy's private on-demand TLS permission endpoint (/internal/tls-ask?domain=...).
// It performs an exact indexed SQLite lookup only (never DNS) and denies on any error.
func NewTLSAskHandler(store *state.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/tls-ask", func(w http.ResponseWriter, r *http.Request) {
		raw := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.URL.Query().Get("domain")), "."))
		if raw == "" {
			http.Error(w, "missing domain", http.StatusForbidden)
			return
		}
		ok, err := store.IsHostnameAuthorizedForTLS(r.Context(), raw)
		if err != nil || !ok {
			http.Error(w, "domain not authorized", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}
