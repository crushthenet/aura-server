package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/crushthenet/aura-core/webkit"
)

// Server exposes Aura Control's HTTP API for both operators (Ops Capn) and enrolled aurad daemons.
type Server struct {
	store      *Store
	adminToken string
}

func NewServer(store *Store, adminToken string) *Server {
	return &Server{store: store, adminToken: adminToken}
}

func (s *Server) RegisterRoutes(srv *webkit.Server) {
	mux := srv.Mux()
	// Operator / Ops Capn endpoints (admin token)
	mux.HandleFunc("GET /v1/control/servers", s.requireAdmin(s.handleListServers))
	mux.HandleFunc("POST /v1/control/servers", s.requireAdmin(s.handleEnrollServer))
	mux.HandleFunc("PUT /v1/control/servers/{id}/desired", s.requireAdmin(s.handleUpdateDesired))
	mux.HandleFunc("POST /v1/control/servers/{id}/detach", s.requireAdmin(s.handleDetachServer))
	mux.HandleFunc("POST /v1/control/migrations/plan", s.requireAdmin(s.handlePlanMigration))

	// Per-server daemon endpoints (strictly isolated to the authenticated server's own ID)
	mux.HandleFunc("GET /v1/control/servers/{id}/snapshot", s.requireServerAgent(s.handleGetSnapshot))
	mux.HandleFunc("POST /v1/control/servers/{id}/heartbeat", s.requireServerAgent(s.handleHeartbeat))
	mux.HandleFunc("POST /v1/control/servers/{id}/events", s.requireServerAgent(s.handleIngestEvents))
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if s.adminToken == "" || tok != s.adminToken {
			_ = webkit.WriteJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"code": "UNAUTHORIZED", "message": "Invalid control admin token"}})
			return
		}
		next(w, r)
	}
}

func (s *Server) requireServerAgent(next func(http.ResponseWriter, *http.Request, ManagedServer)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rawAuth := r.Header.Get("Authorization")
		if !strings.HasPrefix(rawAuth, "Bearer ") {
			_ = webkit.WriteJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"code": "UNAUTHORIZED", "message": "Missing agent token"}})
			return
		}
		srv, err := s.store.LookupServerByAgentToken(r.Context(), strings.TrimSpace(strings.TrimPrefix(rawAuth, "Bearer ")))
		if err != nil {
			_ = webkit.WriteJSON(w, http.StatusUnauthorized, map[string]any{"error": map[string]string{"code": "UNAUTHORIZED", "message": "Invalid or revoked agent token"}})
			return
		}
		// Strict host isolation: host A can NEVER access host B.
		if targetID := r.PathValue("id"); targetID != srv.ID {
			_ = webkit.WriteJSON(w, http.StatusForbidden, map[string]any{"error": map[string]string{"code": "FORBIDDEN", "message": "Server identity cannot access another server's assignments"}})
			return
		}
		next(w, r, srv)
	}
}

func (s *Server) handleListServers(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListServers(r.Context())
	if err != nil {
		webkit.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []ManagedServer{}
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"servers": list})
}

func (s *Server) handleEnrollServer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name                string `json:"name"`
		InitialSnapshotJSON string `json:"initial_snapshot_json"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		webkit.WriteError(w, http.StatusBadRequest, "name is required")
		return
	}
	srv, tok, err := s.store.EnrollServer(r.Context(), req.Name, req.InitialSnapshotJSON)
	if err != nil {
		webkit.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = webkit.WriteJSON(w, http.StatusCreated, map[string]any{
		"server":      srv,
		"agent_token": tok,
	})
}

func (s *Server) handleUpdateDesired(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ExpectedRevision int64  `json:"expected_revision"`
		SnapshotJSON     string `json:"snapshot_json"`
		ClearDrift       bool   `json:"clear_drift"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		webkit.WriteError(w, http.StatusBadRequest, "invalid json")
		return
	}
	srv, err := s.store.UpdateDesiredSnapshot(r.Context(), r.PathValue("id"), req.ExpectedRevision, req.SnapshotJSON, req.ClearDrift)
	if err != nil {
		switch {
		case errors.Is(err, ErrStaleRevision):
			_ = webkit.WriteJSON(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "STALE_REVISION", "message": err.Error()}})
		case errors.Is(err, ErrDriftBlocked):
			_ = webkit.WriteJSON(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "DRIFT_REVIEW_REQUIRED", "message": err.Error()}})
		case errors.Is(err, ErrNotFound):
			webkit.WriteError(w, http.StatusNotFound, "server not found")
		default:
			webkit.WriteError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	_ = webkit.WriteJSON(w, http.StatusOK, srv)
}

func (s *Server) handleDetachServer(w http.ResponseWriter, r *http.Request) {
	srv, err := s.store.DetachServer(r.Context(), r.PathValue("id"))
	if err != nil {
		webkit.WriteError(w, http.StatusNotFound, "server not found")
		return
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{
		"status":               "detached",
		"last_approved_config": srv.DesiredSnapshotJSON,
		"server":               srv,
	})
}

func (s *Server) handleGetSnapshot(w http.ResponseWriter, r *http.Request, srv ManagedServer) {
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{
		"server_id":        srv.ID,
		"schema_version":   srv.SchemaVersion,
		"desired_revision": srv.DesiredRevision,
		"snapshot_json":    srv.DesiredSnapshotJSON,
	})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request, srv ManagedServer) {
	var req struct {
		AppliedRevision int64  `json:"applied_revision"`
		Health          string `json:"health"`
		DiskFreeMB      int64  `json:"disk_free_mb"`
		MemoryFreeMB    int64  `json:"memory_free_mb"`
		BackupWarning   string `json:"backup_warning"`
		DriftDetected   bool   `json:"drift_detected"`
		DriftSummary    string `json:"drift_summary"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		webkit.WriteError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.store.RecordHeartbeat(r.Context(), srv.ID, req.AppliedRevision, req.Health, req.DiskFreeMB, req.MemoryFreeMB, req.BackupWarning, req.DriftDetected, req.DriftSummary); err != nil {
		webkit.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleIngestEvents(w http.ResponseWriter, r *http.Request, srv ManagedServer) {
	var req struct {
		Events []SyncedEvent `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		webkit.WriteError(w, http.StatusBadRequest, "invalid json")
		return
	}
	inserted, err := s.store.IngestEvents(r.Context(), srv.ID, req.Events)
	if err != nil {
		webkit.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"inserted": inserted})
}

// handlePlanMigration validates target capacity and generates an explicit step-by-step migration plan.
func (s *Server) handlePlanMigration(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppName          string `json:"app_name"`
		SourceServerID   string `json:"source_server_id"`
		TargetServerID   string `json:"target_server_id"`
		RequiredDiskMB   int64  `json:"required_disk_mb"`
		RequiredMemoryMB int64  `json:"required_memory_mb"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SourceServerID == "" || req.TargetServerID == "" || req.AppName == "" {
		webkit.WriteError(w, http.StatusBadRequest, "app_name, source_server_id, and target_server_id are required")
		return
	}
	src, err := s.store.GetServer(r.Context(), req.SourceServerID)
	if err != nil {
		webkit.WriteError(w, http.StatusNotFound, "source server not found")
		return
	}
	dst, err := s.store.GetServer(r.Context(), req.TargetServerID)
	if err != nil {
		webkit.WriteError(w, http.StatusNotFound, "target server not found")
		return
	}
	var blockers []string
	if dst.DiskFreeMB < req.RequiredDiskMB {
		blockers = append(blockers, fmt.Sprintf("target server %s has %d MB free disk (needs %d MB)", dst.Name, dst.DiskFreeMB, req.RequiredDiskMB))
	}
	if dst.MemoryFreeMB < req.RequiredMemoryMB {
		blockers = append(blockers, fmt.Sprintf("target server %s has %d MB free memory (needs %d MB)", dst.Name, dst.MemoryFreeMB, req.RequiredMemoryMB))
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{
		"app_name":      req.AppName,
		"source_server": src.Name,
		"target_server": dst.Name,
		"blockers":      blockers,
		"steps": []string{
			"1. Verify target server capacity and deploy pinned release image to target (workers paused)",
			"2. Perform initial encrypted data & volume copy from source to target",
			"3. Enable maintenance write-freeze on source app",
			"4. Run final incremental sync and verify checksums + /readyz on target",
			"5. Perform explicit traffic / DNS cutover to target server",
			"6. Keep source resources intact during rollback window until operator confirms retirement",
		},
	})
}
