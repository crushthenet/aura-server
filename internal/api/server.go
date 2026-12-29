package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/crushthenet/aura-core/webkit"
	"github.com/crushthenet/aura-core/webkit/middleware"
	"github.com/crushthenet/aura-server/internal/deploy"
	"github.com/crushthenet/aura-server/internal/docker"
	"github.com/crushthenet/aura-server/internal/domains"
	"github.com/crushthenet/aura-server/internal/events"
	"github.com/crushthenet/aura-server/internal/gitreceive"
	"github.com/crushthenet/aura-server/internal/policy"
	"github.com/crushthenet/aura-server/internal/services"
	"github.com/crushthenet/aura-server/internal/state"
)

const (
	Version           = "0.1.0"
	maxSourceBytes    = 64 * 1024 * 1024 // 64 MiB
	maxJSONBodyBytes  = 1 * 1024 * 1024  // 1 MiB
	IdempotencyHeader = "Idempotency-Key"
)

type Handler struct {
	serverID   string
	dataDir    string
	socketPath string
	tokenFile  string
	auraBin    string
	secretBox   *state.SecretBox
	dnsResolver domains.Resolver
	services    *services.Manager
	store       *state.Store
	engine     *deploy.Engine
	runtime    docker.Runtime
	bus        *events.Bus
	log        *slog.Logger
}

func NewHandler(serverID, dataDir string, store *state.Store, engine *deploy.Engine, rt docker.Runtime, bus *events.Bus, log *slog.Logger) *Handler {
	if log == nil {
		log = slog.Default()
	}
	return &Handler{
		serverID: serverID,
		dataDir:  dataDir,
		store:    store,
		engine:   engine,
		runtime:  rt,
		bus:      bus,
		log:      log,
	}
}

func (h *Handler) ConfigureM2(box *state.SecretBox, auraBin, socketPath, tokenFile string) {
	h.secretBox = box
	h.auraBin = auraBin
	h.socketPath = socketPath
	h.tokenFile = tokenFile
}

func (h *Handler) RegisterRoutes(srv *webkit.Server) {
	mux := srv.Mux()
	mux.Handle("GET /v1/server", h.auth(policy.ScopeRead, h.handleGetServer))
	mux.Handle("GET /v1/apps", h.auth(policy.ScopeRead, h.handleListApps))
	mux.Handle("POST /v1/apps", h.auth(policy.ScopeDeploy, h.handleCreateApp))
	mux.Handle("POST /v1/apps/{id}/sources", h.auth(policy.ScopeDeploy, h.handleUploadSource))
	mux.Handle("POST /v1/apps/{id}/deployments", h.auth(policy.ScopeDeploy, h.handleStartDeployment))
	mux.Handle("GET /v1/apps/{id}/releases", h.auth(policy.ScopeRead, h.handleListReleases))
	mux.Handle("POST /v1/apps/{id}/rollbacks", h.auth(policy.ScopeRollback, h.handleStartRollback))
	mux.Handle("GET /v1/apps/{id}/logs", h.auth(policy.ScopeRead, h.handleGetLogs))
	mux.Handle("GET /v1/operations/{id}", h.auth(policy.ScopeRead, h.handleGetOperation))
	mux.Handle("GET /v1/events", h.auth(policy.ScopeRead, h.handleEventsSSE))
	h.registerM2Routes(mux)
	h.registerDomainRoutes(mux)
	h.registerBackupRoutes(mux)
	h.registerServiceRoutes(mux)
}

func (h *Handler) auth(requiredScope string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawAuth := r.Header.Get("Authorization")
		if !strings.HasPrefix(rawAuth, "Bearer ") {
			h.audit(r, "anonymous", r.Method+" "+r.URL.Path, "auth", "", "denied")
			h.writeErr(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Missing or invalid Bearer token.")
			return
		}
		rawTok := strings.TrimSpace(strings.TrimPrefix(rawAuth, "Bearer "))
		id, err := policy.VerifyToken(r.Context(), h.store, rawTok)
		if err != nil {
			h.audit(r, "anonymous", r.Method+" "+r.URL.Path, "auth", "", "denied")
			h.writeErr(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid or revoked API token.")
			return
		}
		if requiredScope != "" && !id.HasScope(requiredScope) {
			h.audit(r, id.Principal, r.Method+" "+r.URL.Path, "auth", "", "forbidden")
			h.writeErr(w, r, http.StatusForbidden, "FORBIDDEN", fmt.Sprintf("Token lacks required scope %q.", requiredScope))
			return
		}
		next.ServeHTTP(w, r.WithContext(policy.WithIdentity(r.Context(), id)))
	})
}

func (h *Handler) handleGetServer(w http.ResponseWriter, r *http.Request) {
	srv, err := h.store.GetServer(r.Context())
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	var diskFreeMB uint64
	var st syscall.Statfs_t
	if err := syscall.Statfs(h.dataDir, &st); err == nil {
		diskFreeMB = (st.Bavail * uint64(st.Bsize)) / (1024 * 1024)
	}
	resp := map[string]any{
		"id":               srv.ID,
		"name":             srv.Name,
		"version":          Version,
		"schema_version":   srv.SchemaVersion,
		"desired_revision": srv.DesiredRevision,
		"applied_revision": srv.AppliedRevision,
		"dev_instance":     srv.DevInstance,
		"health":           "ok",
		"capabilities":     []string{"deploy.v1", "rollback.v1", "events.sse", "idempotency.v1", "services.postgres.v1"},
		"resources": map[string]any{
			"disk_free_mb": diskFreeMB,
			"num_cpu":      runtime.NumCPU(),
		},
	}
	_ = webkit.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleListApps(w http.ResponseWriter, r *http.Request) {
	apps, err := h.store.ListApps(r.Context())
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if apps == nil {
		apps = []state.App{}
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"apps": apps})
}

func (h *Handler) handleCreateApp(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	body, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}

	var req struct {
		Name string `json:"name"`
		Host string `json:"host"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Invalid JSON payload.")
		return
	}
	if err := policy.ValidateAppName(req.Name); err != nil {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_APP_NAME", err.Error())
		return
	}
	if req.Host == "" {
		req.Host = req.Name + ".localhost"
	}

	app, err := h.store.CreateApp(r.Context(), h.serverID, req.Name, req.Host)
	if err != nil {
		if errors.Is(err, state.ErrConflict) {
			h.writeErr(w, r, http.StatusConflict, "APP_ALREADY_EXISTS", fmt.Sprintf("App %q or host %q already exists.", req.Name, req.Host))
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	_, _ = gitreceive.EnsureBareRepo(h.dataDir, app.Name, h.auraBin, h.socketPath, h.tokenFile)
	h.audit(r, id.Principal, "app.create", "app", app.ID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusCreated, app)
}

func (h *Handler) handleUploadSource(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	idemKey := strings.TrimSpace(r.Header.Get(IdempotencyHeader))
	if idemKey == "" {
		h.writeErr(w, r, http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key header is required.")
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

	sourcesDir := filepath.Join(h.dataDir, "sources")
	if err := os.MkdirAll(sourcesDir, 0o700); err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	srcID := state.NewID("src")
	dstPath := filepath.Join(sourcesDir, srcID+".tar.gz")
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	hasher := sha256.New()
	limited := io.LimitReader(r.Body, maxSourceBytes+1)
	n, copyErr := io.Copy(io.MultiWriter(f, hasher), limited)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(dstPath)
		h.writeErr(w, r, http.StatusBadRequest, "SOURCE_UPLOAD_FAILED", "Failed reading source archive.")
		return
	}
	if n > maxSourceBytes {
		_ = os.Remove(dstPath)
		h.writeErr(w, r, http.StatusRequestEntityTooLarge, "SOURCE_TOO_LARGE", "Source archive exceeds 64MiB limit.")
		return
	}
	if n == 0 {
		_ = os.Remove(dstPath)
		h.writeErr(w, r, http.StatusBadRequest, "EMPTY_SOURCE", "Source archive body is empty.")
		return
	}

	sum := hex.EncodeToString(hasher.Sum(nil))
	if rec, found, err := h.store.CheckIdempotency(r.Context(), id.Principal, idemKey, r.Method, r.URL.Path, sum); err != nil {
		_ = os.Remove(dstPath)
		if errors.Is(err, state.ErrIdempotencyConflict) {
			h.writeErr(w, r, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "Idempotency-Key was reused with a different source payload.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	} else if found {
		_ = os.Remove(dstPath)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(rec.StatusCode)
		_, _ = w.Write([]byte(rec.ResponseJSON))
		return
	}

	src, err := h.store.CreateSource(r.Context(), state.Source{
		ID:          srcID,
		AppID:       app.ID,
		CommitSHA:   strings.TrimSpace(r.Header.Get("X-Aura-Commit")),
		Dirty:       strings.EqualFold(r.Header.Get("X-Aura-Dirty"), "true"),
		ArchivePath: dstPath,
		SHA256:      sum,
		SizeBytes:   n,
	})
	if err != nil {
		_ = os.Remove(dstPath)
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	h.audit(r, id.Principal, "source.upload", "source", src.ID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, sum, http.StatusCreated, src)
}

func (h *Handler) handleStartDeployment(w http.ResponseWriter, r *http.Request) {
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
		SourceID        string `json:"source_id"`
		MaintenanceMode bool   `json:"maintenance_mode"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.SourceID == "" {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "source_id is required.")
		return
	}

	op, err := h.engine.StartDeployment(r.Context(), app, req.SourceID, id.Principal, deploy.DeployOptions{
		MaintenanceMode: req.MaintenanceMode,
	})
	if err != nil {
		switch {
		case deploy.IsLockError(err):
			h.writeErr(w, r, http.StatusConflict, deploy.CodeOperationConflict, "Another operation is already in progress for this app.")
		case errors.Is(err, state.ErrNotFound):
			h.writeErr(w, r, http.StatusNotFound, "SOURCE_NOT_FOUND", "Source archive not found.")
		case strings.Contains(err.Error(), deploy.CodeInsufficientDisk):
			h.writeErr(w, r, http.StatusInsufficientStorage, deploy.CodeInsufficientDisk, err.Error())
		default:
			h.writeErr(w, r, http.StatusBadRequest, "DEPLOY_REJECTED", err.Error())
		}
		return
	}

	h.audit(r, id.Principal, "deployment.start", "operation", op.ID, "accepted")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusAccepted, op)
}

func (h *Handler) handleListReleases(w http.ResponseWriter, r *http.Request) {
	app, err := h.store.GetApp(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "APP_NOT_FOUND", "App not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	rels, err := h.store.ListReleases(r.Context(), app.ID)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if rels == nil {
		rels = []state.Release{}
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"releases": rels})
}

func (h *Handler) handleStartRollback(w http.ResponseWriter, r *http.Request) {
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
		ReleaseID string `json:"release_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.ReleaseID == "" {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "release_id is required.")
		return
	}

	op, err := h.engine.StartRollback(r.Context(), app, req.ReleaseID, id.Principal)
	if err != nil {
		switch {
		case deploy.IsLockError(err):
			h.writeErr(w, r, http.StatusConflict, deploy.CodeOperationConflict, "Another operation is already in progress for this app.")
		case errors.Is(err, state.ErrNotFound):
			h.writeErr(w, r, http.StatusNotFound, "RELEASE_NOT_FOUND", "Target release not found.")
		case strings.Contains(err.Error(), deploy.CodeImageUnavailable):
			h.writeErr(w, r, http.StatusConflict, deploy.CodeImageUnavailable, err.Error())
		default:
			h.writeErr(w, r, http.StatusBadRequest, "ROLLBACK_REJECTED", err.Error())
		}
		return
	}

	h.audit(r, id.Principal, "rollback.start", "operation", op.ID, "accepted")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusAccepted, op)
}

func (h *Handler) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	app, err := h.store.GetApp(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "APP_NOT_FOUND", "App not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	relID := r.URL.Query().Get("release")
	if relID == "" {
		relID = app.ActiveReleaseID
	}
	if relID == "" {
		_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"app_id": app.ID, "release_id": "", "logs": ""})
		return
	}

	rel, err := h.store.GetRelease(r.Context(), relID)
	if err != nil || rel.AppID != app.ID {
		h.writeErr(w, r, http.StatusNotFound, "RELEASE_NOT_FOUND", "Release not found.")
		return
	}

	tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
	since := r.URL.Query().Get("since")
	logs, err := h.runtime.Logs(r.Context(), rel.ContainerID, tail, since)
	if err != nil {
		h.writeErr(w, r, http.StatusBadGateway, "LOGS_UNAVAILABLE", err.Error())
		return
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{
		"app_id":     app.ID,
		"release_id": rel.ID,
		"logs":       logs,
	})
}

func (h *Handler) handleGetOperation(w http.ResponseWriter, r *http.Request) {
	op, err := h.store.GetOperation(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "OPERATION_NOT_FOUND", "Operation not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	_ = webkit.WriteJSON(w, http.StatusOK, op)
}

func (h *Handler) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	var afterID int64
	if raw := r.Header.Get("Last-Event-ID"); raw != "" {
		afterID, _ = strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	} else if raw := r.URL.Query().Get("after"); raw != "" {
		afterID, _ = strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	rc := http.NewResponseController(w)

	ch, unsub := h.bus.Subscribe()
	defer unsub()

	// Replay persisted events after cursor first.
	missed, err := h.bus.ListAfter(r.Context(), afterID, 500)
	if err == nil {
		for _, ev := range missed {
			if ev.ID > afterID {
				writeSSE(w, ev)
				afterID = ev.ID
			}
		}
		_ = rc.Flush()
	}

	if r.URL.Query().Get("once") == "true" {
		return
	}

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			_ = rc.Flush()
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if ev.ID <= afterID {
				continue
			}
			writeSSE(w, ev)
			afterID = ev.ID
			_ = rc.Flush()
		}
	}
}

func writeSSE(w io.Writer, ev state.Event) {
	b, _ := json.Marshal(ev)
	_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, string(b))
}

func (h *Handler) readIdempotentJSON(w http.ResponseWriter, r *http.Request, principal string) ([]byte, string, string, bool) {
	idemKey := strings.TrimSpace(r.Header.Get(IdempotencyHeader))
	if idemKey == "" {
		h.writeErr(w, r, http.StatusBadRequest, "IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key header is required.")
		return nil, "", "", false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBodyBytes+1))
	if err != nil || len(body) > maxJSONBodyBytes {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Request body invalid or too large.")
		return nil, "", "", false
	}
	sum := sha256.Sum256(bytes.TrimSpace(body))
	payloadHash := hex.EncodeToString(sum[:])

	rec, found, err := h.store.CheckIdempotency(r.Context(), principal, idemKey, r.Method, r.URL.Path, payloadHash)
	if err != nil {
		if errors.Is(err, state.ErrIdempotencyConflict) {
			h.writeErr(w, r, http.StatusConflict, "IDEMPOTENCY_CONFLICT", "Idempotency-Key reused with a different payload.")
			return nil, "", "", false
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return nil, "", "", false
	}
	if found {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(rec.StatusCode)
		_, _ = w.Write([]byte(rec.ResponseJSON))
		return nil, "", "", false
	}
	return body, idemKey, payloadHash, true
}

func (h *Handler) writeIdempotentJSON(w http.ResponseWriter, r *http.Request, principal, idemKey, payloadHash string, status int, data any) {
	b, err := json.Marshal(data)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	_ = h.store.SaveIdempotency(r.Context(), state.IdempotencyRecord{
		Principal:     principal,
		Key:           idemKey,
		Method:        r.Method,
		Path:          r.URL.Path,
		PayloadSHA256: payloadHash,
		StatusCode:    status,
		ResponseJSON:  string(b),
	})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (h *Handler) writeErr(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	_ = webkit.WriteJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":       code,
			"message":    msg,
			"request_id": middleware.GetRequestID(r.Context()),
		},
	})
}

func (h *Handler) audit(r *http.Request, actor, action, resType, resID, result string) {
	_ = h.store.InsertAudit(context.Background(), state.AuditEntry{
		ServerID:     h.serverID,
		Actor:        actor,
		Action:       action,
		ResourceType: resType,
		ResourceID:   resID,
		Result:       result,
		RequestID:    middleware.GetRequestID(r.Context()),
	})
}
