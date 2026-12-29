package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"

	"github.com/crushthenet/aura-core/webkit"
	"github.com/crushthenet/aura-server/internal/backup"
	"github.com/crushthenet/aura-server/internal/policy"
	"github.com/crushthenet/aura-server/internal/services"
	"github.com/crushthenet/aura-server/internal/state"
)

func (h *Handler) ConfigureServices(mgr *services.Manager) {
	h.services = mgr
}

func (h *Handler) registerServiceRoutes(mux *http.ServeMux) {
	mux.Handle("GET /v1/services", h.auth(policy.ScopeRead, h.handleListServices))
	mux.Handle("POST /v1/services", h.auth(policy.ScopeAdmin, h.handleCreateService))
	mux.Handle("GET /v1/services/{id}", h.auth(policy.ScopeRead, h.handleGetService))
	mux.Handle("POST /v1/services/{id}/link", h.auth(policy.ScopeDeploy, h.handleLinkService))
	mux.Handle("POST /v1/services/{id}/unlink", h.auth(policy.ScopeDeploy, h.handleUnlinkService))
	mux.Handle("POST /v1/services/{id}/start", h.auth(policy.ScopeAdmin, h.handleStartService))
	mux.Handle("POST /v1/services/{id}/stop", h.auth(policy.ScopeAdmin, h.handleStopService))
	mux.Handle("POST /v1/services/{id}/destroy", h.auth(policy.ScopeAdmin, h.handleDestroyService))
	mux.Handle("POST /v1/services/{id}/restore", h.auth(policy.ScopeAdmin, h.handleRestoreService))
}

func (h *Handler) ensureServicesMgr(w http.ResponseWriter, r *http.Request) *services.Manager {
	if h.services != nil {
		return h.services
	}
	return services.NewManager(services.Config{
		ServerID:  h.serverID,
		SecretBox: h.secretBox,
		Logger:    h.log,
	}, h.store, h.runtime, h.bus)
}

func (h *Handler) handleListServices(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	list, err := h.store.ListServices(r.Context(), kind)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if list == nil {
		list = []state.Service{}
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"services": list})
}

func (h *Handler) handleCreateService(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	body, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}
	var req struct {
		Name     string  `json:"name"`
		Kind     string  `json:"kind"`
		Image    string  `json:"image"`
		MemoryMB int     `json:"memory_mb"`
		CPUCores float64 `json:"cpu_cores"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Invalid JSON payload.")
		return
	}
	if req.Kind == "" {
		req.Kind = services.KindPostgres
	}
	if req.Kind != services.KindPostgres {
		h.writeErr(w, r, http.StatusBadRequest, "UNSUPPORTED_SERVICE_KIND", "Only 'postgres' services are currently supported.")
		return
	}

	mgr := h.ensureServicesMgr(w, r)
	svc, err := mgr.CreatePostgres(r.Context(), services.CreatePostgresRequest{
		Name:     req.Name,
		Image:    req.Image,
		MemoryMB: req.MemoryMB,
		CPUCores: req.CPUCores,
		Actor:    id.Principal,
	})
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidName):
			h.writeErr(w, r, http.StatusBadRequest, "INVALID_SERVICE_NAME", err.Error())
		case errors.Is(err, state.ErrConflict):
			h.writeErr(w, r, http.StatusConflict, "SERVICE_EXISTS", "A service with that name already exists.")
		case errors.Is(err, services.ErrReadyTimeout):
			h.writeErr(w, r, http.StatusGatewayTimeout, "SERVICE_READY_TIMEOUT", err.Error())
		default:
			h.writeErr(w, r, http.StatusInternalServerError, "SERVICE_CREATE_FAILED", err.Error())
		}
		return
	}
	h.audit(r, id.Principal, "service.create", "service", svc.ID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusCreated, svc)
}

func (h *Handler) handleGetService(w http.ResponseWriter, r *http.Request) {
	svc, err := h.store.GetService(r.Context(), r.PathValue("id"))
	if errors.Is(err, state.ErrNotFound) {
		h.writeErr(w, r, http.StatusNotFound, "SERVICE_NOT_FOUND", "Service not found.")
		return
	}
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	links, err := h.store.ListServiceLinksByService(r.Context(), svc.ID)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if links == nil {
		links = []state.ServiceLink{}
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{
		"service": svc,
		"links":   links,
	})
}

func (h *Handler) handleLinkService(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	body, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}
	var req struct {
		App     string `json:"app"`
		EnvKey  string `json:"env_key"`
		Restart *bool  `json:"restart"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.App == "" {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Request must specify 'app'.")
		return
	}

	mgr := h.ensureServicesMgr(w, r)
	res, err := mgr.LinkApp(r.Context(), r.PathValue("id"), req.App, req.EnvKey, id.Principal)
	if err != nil {
		switch {
		case errors.Is(err, state.ErrNotFound):
			h.writeErr(w, r, http.StatusNotFound, "NOT_FOUND", "Service or app not found.")
		case errors.Is(err, state.ErrConflict):
			h.writeErr(w, r, http.StatusConflict, "LINK_CONFLICT", "Service is already linked to this app or env_key is already bound.")
		case errors.Is(err, services.ErrInvalidEnvKey):
			h.writeErr(w, r, http.StatusBadRequest, "INVALID_ENV_KEY", err.Error())
		default:
			h.writeErr(w, r, http.StatusInternalServerError, "SERVICE_LINK_FAILED", err.Error())
		}
		return
	}

	out := map[string]any{
		"link":            res.Link,
		"config_revision": res.ConfigRevision.Revision,
	}
	shouldRestart := req.Restart == nil || *req.Restart
	if shouldRestart && h.engine != nil {
		if app, err := h.store.GetApp(r.Context(), res.Link.AppID); err == nil && app.ActiveReleaseID != "" && app.Status == "running" {
			if op, rErr := h.engine.StartOrRestartApp(r.Context(), app, id.Principal, "restart"); rErr == nil {
				out["restart_operation_id"] = op.ID
			}
		}
	}

	h.audit(r, id.Principal, "service.link", "service", res.Link.ServiceID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusOK, out)
}

func (h *Handler) handleUnlinkService(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	body, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}
	var req struct {
		App     string `json:"app"`
		Restart *bool  `json:"restart"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.App == "" {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Request must specify 'app'.")
		return
	}

	mgr := h.ensureServicesMgr(w, r)
	rev, err := mgr.UnlinkApp(r.Context(), r.PathValue("id"), req.App, id.Principal)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "LINK_NOT_FOUND", "Service, app, or link not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "SERVICE_UNLINK_FAILED", err.Error())
		return
	}

	out := map[string]any{
		"unlinked":        true,
		"config_revision": rev.Revision,
	}
	shouldRestart := req.Restart == nil || *req.Restart
	if shouldRestart && h.engine != nil {
		if app, err := h.store.GetApp(r.Context(), req.App); err == nil && app.ActiveReleaseID != "" && app.Status == "running" {
			if op, rErr := h.engine.StartOrRestartApp(r.Context(), app, id.Principal, "restart"); rErr == nil {
				out["restart_operation_id"] = op.ID
			}
		}
	}

	h.audit(r, id.Principal, "service.unlink", "service", r.PathValue("id"), "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusOK, out)
}

func (h *Handler) handleStartService(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	_, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}
	mgr := h.ensureServicesMgr(w, r)
	svc, err := mgr.StartService(r.Context(), r.PathValue("id"), id.Principal)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "SERVICE_NOT_FOUND", "Service not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "SERVICE_START_FAILED", err.Error())
		return
	}
	h.audit(r, id.Principal, "service.start", "service", svc.ID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusOK, svc)
}

func (h *Handler) handleStopService(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	_, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}
	mgr := h.ensureServicesMgr(w, r)
	svc, err := mgr.StopService(r.Context(), r.PathValue("id"), id.Principal)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "SERVICE_NOT_FOUND", "Service not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "SERVICE_STOP_FAILED", err.Error())
		return
	}
	h.audit(r, id.Principal, "service.stop", "service", svc.ID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusOK, svc)
}

func (h *Handler) handleDestroyService(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	body, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}
	var req struct {
		RemoveVolume bool `json:"remove_volume"`
	}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &req)
	}
	mgr := h.ensureServicesMgr(w, r)
	if err := mgr.DestroyService(r.Context(), r.PathValue("id"), req.RemoveVolume, id.Principal); err != nil {
		switch {
		case errors.Is(err, state.ErrNotFound):
			h.writeErr(w, r, http.StatusNotFound, "SERVICE_NOT_FOUND", "Service not found.")
		case errors.Is(err, services.ErrServiceLinked):
			h.writeErr(w, r, http.StatusConflict, "SERVICE_LINKED", err.Error())
		default:
			h.writeErr(w, r, http.StatusInternalServerError, "SERVICE_DESTROY_FAILED", err.Error())
		}
		return
	}
	h.audit(r, id.Principal, "service.destroy", "service", r.PathValue("id"), "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusOK, map[string]any{
		"destroyed":     true,
		"remove_volume": req.RemoveVolume,
	})
}

func (h *Handler) handleRestoreService(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	body, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}
	var req struct {
		BackupID string `json:"backup_id"`
		Drill    bool   `json:"drill"`
		Confirm  bool   `json:"confirm"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.BackupID == "" {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Request must specify 'backup_id'.")
		return
	}
	if !req.Drill && !req.Confirm {
		h.writeErr(w, r, http.StatusBadRequest, "CONFIRMATION_REQUIRED", "Live database restore requires confirm=true (or set drill=true for a non-destructive restore drill).")
		return
	}

	bkpRec, err := h.store.GetBackupRecord(r.Context(), req.BackupID)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup record not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	keyPath := filepath.Join(h.dataDir, "recovery.key")
	res, err := backup.RestorePostgresFromBundle(r.Context(), h.runtime, h.store, r.PathValue("id"), bkpRec.Path, keyPath, req.Drill)
	if err != nil {
		switch {
		case errors.Is(err, state.ErrNotFound):
			h.writeErr(w, r, http.StatusNotFound, "SERVICE_NOT_FOUND", "Service not found.")
		case errors.Is(err, backup.ErrDumpNotFound):
			h.writeErr(w, r, http.StatusNotFound, "SERVICE_DUMP_NOT_FOUND", err.Error())
		default:
			h.writeErr(w, r, http.StatusUnprocessableEntity, "SERVICE_RESTORE_FAILED", err.Error())
		}
		return
	}

	action := "service.restore"
	if req.Drill {
		action = "service.restore_drill"
	}
	h.audit(r, id.Principal, action, "service", r.PathValue("id"), "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusOK, res)
}
