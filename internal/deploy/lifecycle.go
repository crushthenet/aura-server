package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/crushthenet/aura-server/internal/policy"
	"github.com/crushthenet/aura-server/internal/state"
)

func (e *Engine) drainWorkers(ctx context.Context, appID, releaseID string, specs []policy.WorkerSpec, onlyDrainBeforeReplace bool) {
	workers, err := e.store.ListWorkerInstances(ctx, appID, releaseID)
	if err != nil {
		return
	}
	drainSet := map[string]bool{}
	for _, s := range specs {
		if s.DrainBeforeReplace {
			drainSet[s.Name] = true
		}
	}
	for _, w := range workers {
		if w.Status != "running" {
			continue
		}
		if onlyDrainBeforeReplace && !drainSet[w.Name] {
			continue
		}
		if w.ContainerID != "" {
			_ = e.runtime.StopAndRemove(ctx, w.ContainerID, 10*time.Second)
		}
		_ = e.store.UpdateWorkerStatus(ctx, w.ID, "stopped")
	}
}

// StopApp removes the app's route from Caddy and gracefully stops its active web and worker containers.
func (e *Engine) StopApp(ctx context.Context, app state.App, actor string) error {
	opID := state.NewID("op")
	if err := e.store.AcquireAppLock(ctx, app.ID, opID); err != nil {
		return err
	}
	defer e.store.ReleaseAppLock(context.Background(), app.ID, opID)

	unlock := e.coord.LockRoutes()
	_ = e.store.SetRouteActive(ctx, app.ID, false)
	specs, err := e.buildRouteSpecs(ctx, "", "", 0)
	if err == nil {
		_ = e.proxy.Apply(ctx, specs)
	}
	unlock()

	if app.ActiveReleaseID != "" {
		if rel, err := e.store.GetRelease(ctx, app.ActiveReleaseID); err == nil {
			if rel.ContainerID != "" {
				_ = e.runtime.StopAndRemove(ctx, rel.ContainerID, 5*time.Second)
			}
			e.drainWorkers(ctx, app.ID, rel.ID, nil, false)
		}
	}
	if err := e.store.SetAppStatus(ctx, app.ID, "stopped"); err != nil {
		return err
	}
	_, _ = e.bus.Emit(ctx, state.Event{
		ServerID:      e.cfg.ServerID,
		AppID:         app.ID,
		Type:          "app.stopped",
		ActiveRelease: app.ActiveReleaseID,
		Message:       fmt.Sprintf("App %s stopped by %s", app.Name, actor),
	})
	return nil
}

// StartOrRestartApp starts a fresh container for the app's active release (using latest config revision),
// verifies readiness, and restores/updates its Caddy route.
func (e *Engine) StartOrRestartApp(ctx context.Context, app state.App, actor, opType string) (state.Operation, error) {
	if app.ActiveReleaseID == "" {
		return state.Operation{}, fmt.Errorf("app %s has no active release to %s", app.Name, opType)
	}
	rel, err := e.store.GetRelease(ctx, app.ActiveReleaseID)
	if err != nil {
		return state.Operation{}, err
	}
	cfgRev, err := e.store.LatestConfigRevision(ctx, app.ID)
	if err != nil {
		return state.Operation{}, err
	}
	var manifest policy.Manifest
	if err := json.Unmarshal([]byte(rel.ManifestJSON), &manifest); err != nil {
		return state.Operation{}, err
	}

	op := state.Operation{
		ID:                state.NewID("op"),
		ServerID:          e.cfg.ServerID,
		AppID:             app.ID,
		Type:              opType,
		Status:            "queued",
		Stage:             "queued",
		TargetReleaseID:   rel.ID,
		PreviousReleaseID: app.ActiveReleaseID,
		Actor:             actor,
		CreatedAt:         state.NowUTC(),
	}
	if err := e.store.AcquireAppLock(ctx, app.ID, op.ID); err != nil {
		return state.Operation{}, err
	}
	op, err = e.store.CreateOperation(ctx, op)
	if err != nil {
		_ = e.store.ReleaseAppLock(ctx, app.ID, op.ID)
		return state.Operation{}, err
	}

	e.coord.Go(func() {
		defer e.store.ReleaseAppLock(context.Background(), app.ID, op.ID)
		op.Status = "running"
		op.StartedAt = state.NowUTC()
		_ = e.store.UpdateOperation(context.Background(), op)
		e.activateRelease(context.Background(), &op, app, rel, manifest, cfgRev, DeployOptions{MaintenanceMode: true})
	})

	return op, nil
}
