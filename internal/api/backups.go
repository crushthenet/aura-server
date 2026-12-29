package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crushthenet/aura-core/webkit"
	"github.com/crushthenet/aura-server/internal/backup"
	"github.com/crushthenet/aura-server/internal/policy"
	"github.com/crushthenet/aura-server/internal/state"
)

func (h *Handler) registerBackupRoutes(mux *http.ServeMux) {
	mux.Handle("GET /v1/backups", h.auth(policy.ScopeRead, h.handleListBackups))
	mux.Handle("POST /v1/backups", h.auth(policy.ScopeAdmin, h.handleCreateBackup))
	mux.Handle("POST /v1/backups/{id}/verify", h.auth(policy.ScopeRead, h.handleVerifyBackup))
	mux.Handle("GET /v1/backups/storage", h.auth(policy.ScopeRead, h.handleGetBackupStorage))
	mux.Handle("POST /v1/backups/storage", h.auth(policy.ScopeAdmin, h.handleSetBackupStorage))
	mux.Handle("GET /v1/blueprint", h.auth(policy.ScopeRead, h.handleExportBlueprint))
}

func (h *Handler) handleGetBackupStorage(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.store.GetBackupStorage(r.Context(), h.secretBox)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{
		"provider":         cfg.Provider,
		"endpoint":         cfg.Endpoint,
		"region":           cfg.Region,
		"bucket":           cfg.Bucket,
		"prefix":           cfg.Prefix,
		"force_path_style": cfg.ForcePathStyle,
		"has_credentials":  cfg.SecretKey != "",
		"updated_at":       cfg.UpdatedAt,
	})
}

func (h *Handler) handleSetBackupStorage(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	body, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}
	var req state.BackupStorageConfig
	if err := json.Unmarshal(body, &req); err != nil {
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Invalid JSON payload.")
		return
	}
	switch req.Provider {
	case "", "local":
		req.Provider = "local"
	case "s3":
		if req.Bucket == "" || req.AccessKeyID == "" || req.SecretKey == "" {
			h.writeErr(w, r, http.StatusBadRequest, "INVALID_STORAGE_CONFIG", "S3 requires bucket, access_key_id, and secret_key.")
			return
		}
	case "bunny":
		if req.Bucket == "" || req.SecretKey == "" {
			h.writeErr(w, r, http.StatusBadRequest, "INVALID_STORAGE_CONFIG", "Bunny Storage requires bucket (storage zone) and secret_key (AccessKey).")
			return
		}
	default:
		h.writeErr(w, r, http.StatusBadRequest, "INVALID_STORAGE_CONFIG", "provider must be local, s3, or bunny.")
		return
	}

	if err := h.store.SaveBackupStorage(r.Context(), req, h.secretBox); err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	h.audit(r, id.Principal, "backup.storage.update", "backup_storage", req.Provider, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusOK, map[string]any{
		"provider":         req.Provider,
		"endpoint":         req.Endpoint,
		"region":           req.Region,
		"bucket":           req.Bucket,
		"prefix":           req.Prefix,
		"force_path_style": req.ForcePathStyle,
		"has_credentials":  req.SecretKey != "",
	})
}

func (h *Handler) handleListBackups(w http.ResponseWriter, r *http.Request) {
	list, err := h.store.ListBackupRecords(r.Context(), 50)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if list == nil {
		list = []state.BackupRecord{}
	}
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{"backups": list})
}

func (h *Handler) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	id, _ := policy.IdentityFromContext(r.Context())
	_, idemKey, payloadHash, ok := h.readIdempotentJSON(w, r, id.Principal)
	if !ok {
		return
	}

	bkpDir := filepath.Join(h.dataDir, "backups")
	keyPath := filepath.Join(h.dataDir, "recovery.key")
	filename := fmt.Sprintf("aura-backup-%s.tar.gz.enc", time.Now().UTC().Format("20060102T150405Z"))
	outPath := filepath.Join(bkpDir, filename)

	_, size, sum, err := backup.CreateBundle(r.Context(), h.store, outPath, keyPath, backup.WithPostgresRuntime(h.runtime))
	if err != nil {
		rec, _ := h.store.CreateBackupRecord(r.Context(), state.BackupRecord{
			ServerID:     h.serverID,
			Path:         outPath,
			Status:       "failed",
			ErrorMessage: err.Error(),
		})
		_, _ = h.bus.Emit(r.Context(), state.Event{
			ServerID: h.serverID,
			Type:     "backup.failed",
			Code:     "BACKUP_FAILED",
			Message:  err.Error(),
		})
		_ = rec
		h.writeErr(w, r, http.StatusInternalServerError, "BACKUP_FAILED", err.Error())
		return
	}

	remoteURI := ""
	if storageCfg, sErr := h.store.GetBackupStorage(r.Context(), h.secretBox); sErr == nil && storageCfg.Provider != "local" {
		if rawBundle, rErr := os.ReadFile(outPath); rErr == nil {
			remotePath := filename
			if p := strings.Trim(storageCfg.Prefix, "/"); p != "" {
				remotePath = p + "/" + filename
			}
			var adapter backup.RemoteStorage
			switch storageCfg.Provider {
			case "s3":
				adapter = backup.NewS3Storage(storageCfg.Endpoint, storageCfg.Region, storageCfg.Bucket, storageCfg.AccessKeyID, storageCfg.SecretKey, storageCfg.ForcePathStyle)
			case "bunny":
				adapter = backup.NewBunnyStorage(storageCfg.Endpoint, storageCfg.Bucket, storageCfg.SecretKey)
			}
			if adapter != nil {
				if uri, uErr := adapter.Upload(r.Context(), remotePath, rawBundle); uErr == nil {
					remoteURI = uri
				} else {
					h.log.Warn("off-host backup upload failed (local bundle preserved)", "provider", storageCfg.Provider, "error", uErr)
				}
			}
		}
	}

	rec, err := h.store.CreateBackupRecord(r.Context(), state.BackupRecord{
		ServerID:  h.serverID,
		Path:      outPath,
		RemoteURI: remoteURI,
		SizeBytes: size,
		SHA256:    sum,
		Status:    "succeeded",
	})
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	// Only prune after a successful backup, never removing the last good copy.
	_, _ = backup.PruneLocalBackups(bkpDir, backup.DefaultRetentionDays)

	_, _ = h.bus.Emit(r.Context(), state.Event{
		ServerID: h.serverID,
		Type:     "backup.succeeded",
		Message:  fmt.Sprintf("Encrypted backup %s created (%d bytes)", rec.ID, rec.SizeBytes),
	})
	h.audit(r, id.Principal, "backup.create", "backup", rec.ID, "ok")
	h.writeIdempotentJSON(w, r, id.Principal, idemKey, payloadHash, http.StatusCreated, rec)
}

func (h *Handler) handleVerifyBackup(w http.ResponseWriter, r *http.Request) {
	rec, err := h.store.GetBackupRecord(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeErr(w, r, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup record not found.")
			return
		}
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	keyPath := filepath.Join(h.dataDir, "recovery.key")
	manifest, _, err := backup.VerifyBundle(rec.Path, keyPath)
	if err != nil {
		rec.Status = "failed"
		rec.ErrorMessage = err.Error()
		_ = h.store.UpdateBackupRecord(r.Context(), rec)
		h.writeErr(w, r, http.StatusUnprocessableEntity, "BACKUP_VERIFY_FAILED", err.Error())
		return
	}

	rec.Status = "verified"
	rec.ErrorMessage = ""
	rec.VerifiedAt = state.NowUTC()
	_ = h.store.UpdateBackupRecord(r.Context(), rec)
	_ = webkit.WriteJSON(w, http.StatusOK, map[string]any{
		"backup":   rec,
		"manifest": manifest,
	})
}

func (h *Handler) handleExportBlueprint(w http.ResponseWriter, r *http.Request) {
	bp, err := backup.ExportBlueprint(r.Context(), h.store)
	if err != nil {
		h.writeErr(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	_ = webkit.WriteJSON(w, http.StatusOK, bp)
}
