package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"

	"github.com/crushthenet/aura-core/webkit"
	"github.com/crushthenet/aura-server/internal/deploy"
	"github.com/crushthenet/aura-server/internal/gitreceive"
	"github.com/crushthenet/aura-server/internal/policy"
	"github.com/crushthenet/aura-server/internal/state"
	"github.com/crushthenet/aura-server/internal/vps"
)

var envKeyRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

func (h *Handler) registerM2Routes(mux *http.ServeMux) {
	mux.Handle("GET /v1/doctor", h.auth(policy.ScopeRead, h.handleDoctor))
	mux.Handle("GET /v1/apps/{id}/config", h.auth(policy.ScopeRead, h.handleGetConfig))
	mux.Handle("POST /v1/apps/{id}/config", h.auth(policy.ScopeDeploy, h.handleSetConfig))
	mux.Handle("GET /v1/apps/{id}/config/revisions", h.auth(policy.ScopeRead, h.handleListConfigRevisions))
	mux.Handle("POST /v1/apps/{id}/config/rollback", h.auth(policy.ScopeDeploy, h.handleRollbackConfig))
	mux.Handle("POST /v1/apps/{id}/stop", h.auth(policy.ScopeDeploy, h.handleStopApp))
	mux.Handle("POST /v1/apps/{id}/start", h.auth(policy.ScopeDeploy, h.handleStartApp))
	mux.Handle("POST /v1/apps/{id}/restart", h.auth(policy.ScopeDeploy, h.handleRestartApp))
	mux.Handle("GET /v1/apps/{id}/deploy-keys", h.auth(policy.ScopeRead, h.handleListDeployKeys))
	mux.Handle("POST /v1/apps/{id}/deploy-keys", h.auth(policy.ScopeAdmin, h.handleAddDeployKey))
	mux.Handle("DELETE /v1/apps/{id}/deploy-keys/{keyId}", h.auth(policy.ScopeAdmin, h.handleRevokeDeployKey))
}

func (h *Handler) handleDoctor(w http.ResponseWriter, r *http.Request) {
	rep := vps.Doctor(vps.InspectHost(), true)
	_ = webkit.WriteJSON(w, http.StatusOK, rep)
}

func (h *Handler) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	app, err := h.store.GetApp(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "APP_NOT_FOUND", "App not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	rev, err := h.store.LatestConfigRevision(r.Context(), app.ID)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	envMap, err := state.DecryptConfigEnv(rev, h.secretBox)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "CONFIG_DECRYPT_FAILED", err.Error())
		return
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{
		"app_id":     app.ID,
		"revision":   rev.Revision,
		"sha256":     rev.SHA256,
		"keys":       state.SortedKeys(envMap),
		"created_at": rev.CreatedAt,
	})
}

func (h *Handler) handleSetConfig(w http.ResponseWriter, r *http.Request) {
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
		Set   map[string]string `json:"set"`
		Unset []string          `json:"unset"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Invalid JSON payload.")
		return
	}
	for k := range req.Set {
		if !envKeyRe.MatchString(k) {
			h.writeErr(w, r, http.StatusBadRequest, "INVALID_ENV_KEY", fmt.Sprintf("Invalid environment variable name %q.", k))
			return
		}
	}

	curRev, err := h.store.LatestConfigRevision(r.Context(), app.ID)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	envMap, err := state.DecryptConfigEnv(curRev, h.secretBox)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "CONFIG_DECRYPT_FAILED", err.Error())
		return
	}
	for _, k := range req.Unset {
		delete(envMap, k)
	}
	for k, v := range req.Set {
		envMap[k] = v
	}

	newRev, err := h.store.CreateConfigRevision(r.Context(), app.ID, envMap, h.secretBox)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	h.audit(r, id.Principal, "config.update", "app", app.ID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusOK, map[string]any{
		"app_id":     app.ID,
		"revision":   newRev.Revision,
		"sha256":     newRev.SHA256,
		"keys":       state.SortedKeys(envMap),
		"created_at": newRev.CreatedAt,
	})
}

func (h *Handler) handleListConfigRevisions(w http.ResponseWriter, r *http.Request) {
	app, err := h.store.GetApp(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "APP_NOT_FOUND", "App not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	revs, err := h.store.ListConfigRevisions(r.Context(), app.ID, 25)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	// Compute redacted key-name diffs against each preceding revision (never exposing values).
	keySets := make([]map[string]bool, len(revs))
	sortedLists := make([][]string, len(revs))
	for i, rv := range revs {
		envMap, _ := state.DecryptConfigEnv(rv, h.secretBox)
		ks := map[string]bool{}
		for k := range envMap {
			ks[k] = true
		}
		keySets[i] = ks
		sortedLists[i] = state.SortedKeys(envMap)
	}
	type revSummary struct {
		ID          string   `json:"id"`
		Revision    int64    `json:"revision"`
		SHA256      string   `json:"sha256"`
		Keys        []string `json:"keys"`
		AddedKeys   []string `json:"added_keys,omitempty"`
		RemovedKeys []string `json:"removed_keys,omitempty"`
		CreatedAt   string   `json:"created_at"`
	}
	out := make([]revSummary, 0, len(revs))
	for i, rv := range revs {
		item := revSummary{
			ID:        rv.ID,
			Revision:  rv.Revision,
			SHA256:    rv.SHA256,
			Keys:      sortedLists[i],
			CreatedAt: rv.CreatedAt,
		}
		if i+1 < len(revs) {
			prev := keySets[i+1]
			for _, k := range sortedLists[i] {
				if !prev[k] {
					item.AddedKeys = append(item.AddedKeys, k)
				}
			}
			for _, k := range sortedLists[i+1] {
				if !keySets[i][k] {
					item.RemovedKeys = append(item.RemovedKeys, k)
				}
			}
		}
		out = append(out, item)
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"app_id": app.ID, "revisions": out})
}

func (h *Handler) handleRollbackConfig(w http.ResponseWriter, r *http.Request) {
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
		Revision int64 `json:"revision"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Revision <= 0 {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "revision (> 0) is required.")
		return
	}
	target, err := h.store.GetConfigRevisionByNumber(r.Context(), app.ID, req.Revision)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "CONFIG_REVISION_NOT_FOUND", fmt.Sprintf("Config revision %d not found.", req.Revision))
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	envMap, err := state.DecryptConfigEnv(target, h.secretBox)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "CONFIG_DECRYPT_FAILED", err.Error())
		return
	}
	newRev, err := h.store.CreateConfigRevision(r.Context(), app.ID, envMap, h.secretBox)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	h.audit(r, id.Principal, "config.rollback", "app", app.ID, fmt.Sprintf("restored_rev_%d_as_%d", req.Revision, newRev.Revision))
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusOK, map[string]any{
		"app_id":            app.ID,
		"revision":          newRev.Revision,
		"restored_from_rev": req.Revision,
		"sha256":            newRev.SHA256,
		"keys":              state.SortedKeys(envMap),
		"created_at":        newRev.CreatedAt,
	})
}

func (h *Handler) handleStopApp(w http.ResponseWriter, r *http.Request) {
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
	if err := h.engine.StopApp(r.Context(), app, id.Principal); err != nil {
		if deploy.IsLockError(err) {
			h.writeErr(w, r, http.StatusConflict, deploy.CodeOperationConflict, "Another operation is in progress for this app.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	h.audit(r, id.Principal, "app.stop", "app", app.ID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusOK, map[string]string{"status": "stopped"})
}

func (h *Handler) handleStartApp(w http.ResponseWriter, r *http.Request) {
	h.handleStartOrRestart(w, r, "start")
}

func (h *Handler) handleRestartApp(w http.ResponseWriter, r *http.Request) {
	h.handleStartOrRestart(w, r, "restart")
}

func (h *Handler) handleStartOrRestart(w http.ResponseWriter, r *http.Request, opType string) {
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
	op, err := h.engine.StartOrRestartApp(r.Context(), app, id.Principal, opType)
	if err != nil {
		if deploy.IsLockError(err) {
			h.writeErr(w, r, http.StatusConflict, deploy.CodeOperationConflict, "Another operation is in progress for this app.")
			return
		}
		h.writeErr(w, r, http.StatusBadRequest, "LIFECYCLE_REJECTED", err.Error())
		return
	}
	h.audit(r, id.Principal, "app."+opType, "operation", op.ID, "accepted")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusAccepted, op)
}

func (h *Handler) handleListDeployKeys(w http.ResponseWriter, r *http.Request) {
	app, err := h.store.GetApp(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "APP_NOT_FOUND", "App not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	keys, err := h.store.ListDeployKeys(r.Context(), app.ID)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if keys == nil {
		keys = []state.DeployKey{}
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"deploy_keys": keys})
}

func (h *Handler) handleAddDeployKey(w http.ResponseWriter, r *http.Request) {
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
		Name      string `json:"name"`
		Branch    string `json:"branch"`
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Name == "" || req.PublicKey == "" {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "name and public_key are required.")
		return
	}
	normKey, fp, err := gitreceive.ValidateSSHPublicKey(req.PublicKey)
	if err != nil {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_SSH_KEY", err.Error())
		return
	}

	k, err := h.store.AddDeployKey(r.Context(), state.DeployKey{
		AppID:       app.ID,
		Name:        req.Name,
		Branch:      req.Branch,
		PublicKey:   normKey,
		Fingerprint: fp,
	})
	if err != nil {
		if errors.Is(err, state.ErrConflict) {
			h.writeErr(w, r, http.StatusConflict, "KEY_EXISTS", "This SSH key is already registered for this app.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	_, _ = gitreceive.EnsureBareRepo(h.dataDir, app.Name, h.auraBin, h.socketPath, h.tokenFile)
	_ = h.syncAuthorizedKeys(r)

	h.audit(r, id.Principal, "deploy_key.add", "deploy_key", k.ID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusCreated, k)
}

func (h *Handler) handleRevokeDeployKey(w http.ResponseWriter, r *http.Request) {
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
	keyID := r.PathValue("keyId")
	if err := h.store.RevokeDeployKey(r.Context(), app.ID, keyID); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "KEY_NOT_FOUND", "Deploy key not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	_ = h.syncAuthorizedKeys(r)
	h.audit(r, id.Principal, "deploy_key.revoke", "deploy_key", keyID, "ok")
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (h *Handler) syncAuthorizedKeys(r *http.Request) error {
	keys, err := h.store.ListAllActiveDeployKeys(r.Context())
	if err != nil {
		return err
	}
	apps, err := h.store.ListApps(r.Context())
	if err != nil {
		return err
	}
	names := make(map[string]string, len(apps))
	for _, a := range apps {
		names[a.ID] = a.Name
	}
	content := gitreceive.RenderAuthorizedKeys(keys, names, h.auraBin, h.dataDir)
	return os.WriteFile(filepath.Join(h.dataDir, "authorized_keys"), []byte(content), 0o600)
}
