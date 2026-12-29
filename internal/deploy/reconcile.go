package deploy

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/crushthenet/aura-server/internal/state"
)

// ReconcileOnStartup compares SQLite recorded intent against labeled Docker containers
// and ensures Caddy serves all active releases after a daemon restart or crash.
// It never deletes unknown containers or blindly replays interrupted operations.
func (e *Engine) ReconcileOnStartup(ctx context.Context) error {
	// 1. Inspect any operations interrupted mid-flight before crash/restart.
	incomplete, err := e.store.ListIncompleteOperations(ctx)
	if err != nil {
		return fmt.Errorf("reconcile: list incomplete ops: %w", err)
	}
	for _, op := range incomplete {
		op.Status = "needs_attention"
		op.ErrorCode = "DAEMON_RESTARTED"
		op.ErrorMessage = fmt.Sprintf("daemon restarted while operation was in stage %q", op.Stage)
		op.RecoveryAction = "Inspect active release and retry deployment if needed."
		op.FinishedAt = state.NowUTC()
		_ = e.store.UpdateOperation(ctx, op)
		_, _ = e.bus.Emit(ctx, state.Event{
			ServerID:    e.cfg.ServerID,
			AppID:       op.AppID,
			OperationID: op.ID,
			Type:        "reconcile.interrupted_operation",
			Stage:       op.Stage,
			Code:        "DAEMON_RESTARTED",
			Message:     op.ErrorMessage,
		})
	}
	_ = e.store.ClearAllLocks(ctx)

	// 2. Compare active routes against running managed containers (best-effort if Docker is reachable).
	containers, err := e.runtime.ListManagedContainers(ctx, e.cfg.ServerID, e.cfg.DevInstance)
	if err != nil {
		e.log.Warn("reconcile: unable to list docker containers", slog.Any("error", err))
	} else {
		runningByRelease := map[string]bool{}
		runningByID := map[string]bool{}
		for _, c := range containers {
			if c.State == "running" {
				runningByRelease[c.ReleaseID] = true
				runningByID[c.ID] = true
			}
		}
		if svcs, sErr := e.store.ListServices(ctx, ""); sErr == nil {
			for _, svc := range svcs {
				if svc.Status == "running" && svc.ContainerID != "" && !runningByID[svc.ContainerID] {
					if startErr := e.runtime.StartContainer(ctx, svc.ContainerID); startErr != nil {
						e.log.Warn("reconcile: failed to restart service container", "service", svc.Name, slog.Any("error", startErr))
					}
				}
			}
		}
		activeRoutes, _ := e.store.ListActiveRoutes(ctx)
		for _, rt := range activeRoutes {
			if !runningByRelease[rt.ReleaseID] {
				e.log.Warn("reconcile: active release container not running", "app_id", rt.AppID, "release_id", rt.ReleaseID)
				_, _ = e.bus.Emit(ctx, state.Event{
					ServerID:      e.cfg.ServerID,
					AppID:         rt.AppID,
					Type:          "reconcile.container_missing",
					Code:          "CONTAINER_NOT_RUNNING",
					ActiveRelease: rt.ReleaseID,
					Message:       fmt.Sprintf("Active release %s container is not running on startup.", rt.ReleaseID),
				})
			}
		}
	}

	// 3. Re-apply active Caddy routes so proxy state matches SQLite intent.
	unlock := e.coord.LockRoutes()
	defer unlock()
	specs, err := e.buildRouteSpecs(ctx, "", "", 0)
	if err != nil {
		return err
	}
	if err := e.proxy.Apply(ctx, specs); err != nil {
		e.log.Warn("reconcile: caddy apply failed on startup (will retry on next deploy)", slog.Any("error", err))
	}
	return nil
}
