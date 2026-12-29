package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/crushthenet/aura-server/internal/docker"
	"github.com/crushthenet/aura-server/internal/events"
	"github.com/crushthenet/aura-server/internal/jobs"
	"github.com/crushthenet/aura-server/internal/policy"
	"github.com/crushthenet/aura-server/internal/proxy"
	"github.com/crushthenet/aura-server/internal/state"
)

const (
	CodeOperationConflict = "OPERATION_CONFLICT"
	CodeInvalidManifest   = "INVALID_MANIFEST"
	CodeInsufficientDisk  = "INSUFFICIENT_DISK"
	CodeBuildFailed       = "BUILD_FAILED"
	CodeStartFailed       = "CONTAINER_START_FAILED"
	CodeReadinessTimeout  = "READINESS_TIMEOUT"
	CodeRouteApplyFailed  = "ROUTE_APPLY_FAILED"
	CodeRouteVerifyFailed      = "ROUTE_VERIFY_FAILED"
	CodeImageUnavailable       = "IMAGE_UNAVAILABLE"
	CodeMaintenanceRequired    = "MAINTENANCE_MODE_REQUIRED"
)

type DeployOptions struct {
	MaintenanceMode bool
}

type Config struct {
	ServerID       string
	DevInstance    string
	DataDir        string
	SecretBox      *state.SecretBox
	Limits         policy.Limits
	MinFreeDiskMB  uint64
	DrainGrace     time.Duration
	ProbeInterval  time.Duration
	RetainReleases int
	Logger         *slog.Logger
}

// Engine executes safe, transactional deployments and rollbacks.
type Engine struct {
	cfg     Config
	store   *state.Store
	runtime docker.Runtime
	proxy   proxy.Proxy
	bus     *events.Bus
	coord   *jobs.Coordinator
	httpCli *http.Client
	log     *slog.Logger
}

func NewEngine(cfg Config, store *state.Store, rt docker.Runtime, px proxy.Proxy, bus *events.Bus, coord *jobs.Coordinator) *Engine {
	if cfg.Limits.MaxMemoryMB <= 0 {
		cfg.Limits = policy.DefaultLimits()
	}
	if cfg.MinFreeDiskMB == 0 {
		cfg.MinFreeDiskMB = 128
	}
	if cfg.DrainGrace <= 0 {
		cfg.DrainGrace = 1 * time.Second
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = 300 * time.Millisecond
	}
	if cfg.RetainReleases <= 0 {
		cfg.RetainReleases = 3
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Engine{
		cfg:     cfg,
		store:   store,
		runtime: rt,
		proxy:   px,
		bus:     bus,
		coord:   coord,
		httpCli: &http.Client{Timeout: 5 * time.Second},
		log:     cfg.Logger,
	}
}

// StartDeployment validates prerequisites, acquires the per-app lock, persists the operation,
// and executes the deployment transaction asynchronously.
func (e *Engine) StartDeployment(ctx context.Context, app state.App, sourceID, actor string, opts ...DeployOptions) (state.Operation, error) {
	var opt DeployOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	src, err := e.store.GetSource(ctx, sourceID)
	if err != nil {
		return state.Operation{}, err
	}
	if src.AppID != app.ID {
		return state.Operation{}, fmt.Errorf("source %s does not belong to app %s", sourceID, app.Name)
	}

	if err := e.checkDiskHeadroom(); err != nil {
		return state.Operation{}, err
	}

	op := state.Operation{
		ID:                state.NewID("op"),
		ServerID:          e.cfg.ServerID,
		AppID:             app.ID,
		Type:              "deploy",
		Status:            "queued",
		Stage:             "queued",
		SourceID:          src.ID,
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

	_, _ = e.bus.Emit(ctx, state.Event{
		ServerID:      e.cfg.ServerID,
		AppID:         app.ID,
		OperationID:   op.ID,
		Type:          "deployment.queued",
		Stage:         "queued",
		ActiveRelease: app.ActiveReleaseID,
		Message:       fmt.Sprintf("Deployment %s queued for app %s", op.ID, app.Name),
	})

	e.coord.Go(func() {
		e.runDeploy(context.Background(), op, app, src, opt)
	})

	return op, nil
}

// StartRollback creates a rollback operation to an existing retained release without rebuilding.
func (e *Engine) StartRollback(ctx context.Context, app state.App, targetReleaseID, actor string) (state.Operation, error) {
	target, err := e.store.GetRelease(ctx, targetReleaseID)
	if err != nil {
		return state.Operation{}, err
	}
	if target.AppID != app.ID {
		return state.Operation{}, state.ErrNotFound
	}
	if !target.RollbackEligible || target.ImageID == "" {
		return state.Operation{}, fmt.Errorf("%s: release %s is not eligible for rollback", CodeImageUnavailable, target.ID)
	}

	exists, err := e.runtime.ImageExists(ctx, target.ImageID)
	if err != nil || !exists {
		return state.Operation{}, fmt.Errorf("%s: retained image %s is unavailable", CodeImageUnavailable, target.ImageID)
	}

	op := state.Operation{
		ID:                state.NewID("op"),
		ServerID:          e.cfg.ServerID,
		AppID:             app.ID,
		Type:              "rollback",
		Status:            "queued",
		Stage:             "queued",
		TargetReleaseID:   target.ID,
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

	_, _ = e.bus.Emit(ctx, state.Event{
		ServerID:      e.cfg.ServerID,
		AppID:         app.ID,
		OperationID:   op.ID,
		Type:          "rollback.queued",
		Stage:         "queued",
		ActiveRelease: app.ActiveReleaseID,
		Message:       fmt.Sprintf("Rollback %s to release %s queued for app %s", op.ID, target.ID, app.Name),
	})

	e.coord.Go(func() {
		e.runRollback(context.Background(), op, app, target)
	})

	return op, nil
}

func (e *Engine) runDeploy(ctx context.Context, op state.Operation, app state.App, src state.Source, opt DeployOptions) {
	defer func() {
		_ = e.store.ReleaseAppLock(context.Background(), app.ID, op.ID)
	}()

	op.Status = "running"
	op.StartedAt = state.NowUTC()
	_ = e.store.UpdateOperation(ctx, op)

	// Step 1: Extract & validate aura.yaml
	stepID := e.beginStep(ctx, &op, "validate", "Validating source archive and aura.yaml")
	workDir, err := os.MkdirTemp("", "aura-build-*")
	if err != nil {
		e.failOp(ctx, &op, stepID, app, CodeInvalidManifest, "failed to create build temp dir: "+err.Error(), "")
		return
	}
	defer os.RemoveAll(workDir)

	if err := ExtractTarGz(src.ArchivePath, workDir); err != nil {
		e.failOp(ctx, &op, stepID, app, CodeInvalidManifest, err.Error(), "Fix archive paths and redeploy.")
		return
	}
	rawManifest, err := os.ReadFile(filepath.Join(workDir, "aura.yaml"))
	if err != nil {
		e.failOp(ctx, &op, stepID, app, CodeInvalidManifest, "aura.yaml not found in source root", "Add a valid version 1 aura.yaml.")
		return
	}
	manifest, err := policy.ParseManifest(rawManifest, app.Name, e.cfg.Limits)
	if err != nil {
		e.failOp(ctx, &op, stepID, app, CodeInvalidManifest, err.Error(), "Fix aura.yaml and redeploy.")
		return
	}
	manifestBytes, _ := json.Marshal(manifest)
	e.finishStep(ctx, stepID, "succeeded", "Manifest validated")

	// Step 2: Persist candidate release record
	cfgRev, err := e.store.LatestConfigRevision(ctx, app.ID)
	if err != nil {
		e.failOp(ctx, &op, 0, app, CodeBuildFailed, "missing config revision: "+err.Error(), "")
		return
	}

	rel, err := e.store.CreateRelease(ctx, state.Release{
		AppID:            app.ID,
		CommitSHA:        src.CommitSHA,
		ConfigRevisionID: cfgRev.ID,
		ManifestJSON:     string(manifestBytes),
		Status:           "building",
	})
	if err != nil {
		e.failOp(ctx, &op, 0, app, CodeBuildFailed, "failed to persist release: "+err.Error(), "")
		return
	}
	op.TargetReleaseID = rel.ID
	_ = e.store.UpdateOperation(ctx, op)

	// Step 3: Build immutable image (host-wide build concurrency = 1)
	stepID = e.beginStep(ctx, &op, "build", "Building Docker image with BuildKit")
	releaseSlot, err := e.coord.AcquireBuild(ctx)
	if err != nil {
		rel.Status = "failed"
		_ = e.store.UpdateRelease(ctx, rel)
		e.failOp(ctx, &op, stepID, app, CodeBuildFailed, err.Error(), "")
		return
	}
	buildCtxDir := filepath.Join(workDir, manifest.Build.Context)
	imageID, _, buildErr := e.runtime.Build(ctx, docker.BuildRequest{
		ContextDir: buildCtxDir,
		Dockerfile: manifest.Build.Dockerfile,
		Tag:        fmt.Sprintf("aura-%s:%s", app.Name, rel.ID),
		ServerID:   e.cfg.ServerID,
		AppID:      app.ID,
		ReleaseID:  rel.ID,
		DevInst:    e.cfg.DevInstance,
	})
	releaseSlot()
	if buildErr != nil {
		rel.Status = "failed"
		_ = e.store.UpdateRelease(ctx, rel)
		e.failOp(ctx, &op, stepID, app, CodeBuildFailed, buildErr.Error(), "Inspect Dockerfile and redeploy.")
		return
	}
	rel.ImageID = imageID
	rel.Status = "starting"
	_ = e.store.UpdateRelease(ctx, rel)
	e.finishStep(ctx, stepID, "succeeded", "Built image "+imageID)

	e.activateRelease(ctx, &op, app, rel, manifest, cfgRev, opt)
}

func (e *Engine) runRollback(ctx context.Context, op state.Operation, app state.App, target state.Release) {
	defer func() {
		_ = e.store.ReleaseAppLock(context.Background(), app.ID, op.ID)
	}()

	op.Status = "running"
	op.StartedAt = state.NowUTC()
	_ = e.store.UpdateOperation(ctx, op)

	var manifest policy.Manifest
	if err := json.Unmarshal([]byte(target.ManifestJSON), &manifest); err != nil {
		e.failOp(ctx, &op, 0, app, CodeInvalidManifest, "stored manifest unreadable: "+err.Error(), "")
		return
	}
	cfgRev, err := e.store.GetConfigRevision(ctx, target.ConfigRevisionID)
	if err != nil {
		e.failOp(ctx, &op, 0, app, CodeImageUnavailable, "config revision unavailable: "+err.Error(), "")
		return
	}

	e.activateRelease(ctx, &op, app, target, manifest, cfgRev, DeployOptions{MaintenanceMode: true})
}

func (e *Engine) activateRelease(ctx context.Context, op *state.Operation, app state.App, rel state.Release, manifest policy.Manifest, cfgRev state.ConfigRevision, opt DeployOptions) {
	envMap := map[string]string{
		"PORT":            fmt.Sprintf("%d", manifest.Web.Port),
		"AURA_RELEASE_ID": rel.ID,
		"AURA_APP_NAME":   app.Name,
	}
	if extra, err := state.DecryptConfigEnv(cfgRev, e.cfg.SecretBox); err == nil {
		for k, v := range extra {
			envMap[k] = v
		}
	}

	// Provision private per-app Docker network and named persistent volumes.
	netName := fmt.Sprintf("aura-net-%s-%s", e.cfg.ServerID, app.Name)
	if err := e.runtime.EnsureNetwork(ctx, netName, e.cfg.ServerID, app.ID, e.cfg.DevInstance); err != nil {
		e.failOp(ctx, op, 0, app, CodeStartFailed, "failed to ensure app network: "+err.Error(), "")
		return
	}
	var volMounts []docker.VolumeMount
	hasSingleWriter := false
	for _, v := range manifest.Volumes {
		volName := fmt.Sprintf("aura-vol-%s-%s-%s", e.cfg.ServerID, app.Name, v.Name)
		if err := e.runtime.EnsureVolume(ctx, volName, e.cfg.ServerID, app.ID, e.cfg.DevInstance); err != nil {
			e.failOp(ctx, op, 0, app, CodeStartFailed, "failed to ensure volume: "+err.Error(), "")
			return
		}
		volMounts = append(volMounts, docker.VolumeMount{VolumeName: volName, MountPath: v.MountPath})
		if v.SingleWriter {
			hasSingleWriter = true
		}
	}

	// Single-writer volumes require explicit maintenance_mode when replacing a live release.
	if hasSingleWriter && app.ActiveReleaseID != "" && !opt.MaintenanceMode {
		e.failOp(ctx, op, 0, app, CodeMaintenanceRequired,
			"App uses a single_writer volume; redeploy with maintenance_mode=true to stop the previous container before cutover.",
			"Pass --maintenance-mode to deploy safely.")
		return
	}
	if hasSingleWriter && app.ActiveReleaseID != "" && opt.MaintenanceMode {
		if prevRel, err := e.store.GetRelease(ctx, app.ActiveReleaseID); err == nil && prevRel.ContainerID != "" {
			_ = e.runtime.StopAndRemove(ctx, prevRel.ContainerID, 5*time.Second)
		}
	}

	// Drain existing workers that require drain_before_replace before starting new release.
	if app.ActiveReleaseID != "" {
		e.drainWorkers(ctx, app.ID, app.ActiveReleaseID, manifest.Workers, true)
	}

	// Step 4: Start candidate container on loopback ephemeral port
	stepID := e.beginStep(ctx, op, "start", "Starting candidate container")
	containerName := fmt.Sprintf("aura-%s-%s-%d", app.Name, rel.ID, time.Now().Unix()%100000)
	cid, hostPort, err := e.runtime.RunCandidate(ctx, docker.RunRequest{
		ImageID:       rel.ImageID,
		Name:          containerName,
		ContainerPort: manifest.Web.Port,
		MemoryMB:      manifest.Resources.MemoryMB,
		CPUCores:      manifest.Resources.CPUCores,
		Env:           envMap,
		NetworkName:   netName,
		Volumes:       volMounts,
		ServerID:      e.cfg.ServerID,
		AppID:         app.ID,
		AppName:       app.Name,
		ReleaseID:     rel.ID,
		DevInst:       e.cfg.DevInstance,
	})
	if err != nil {
		if op.Type == "deploy" {
			rel.Status = "failed"
			_ = e.store.UpdateRelease(ctx, rel)
		}
		e.failOp(ctx, op, stepID, app, CodeStartFailed, err.Error(), "Check container runtime and image entrypoint.")
		return
	}
	rel.ContainerID = cid
	rel.HostPort = hostPort
	_ = e.store.UpdateRelease(ctx, rel)
	linkedServices, _ := e.store.ListServicesForApp(ctx, app.ID)
	for _, svc := range linkedServices {
		if connErr := e.runtime.ConnectNetwork(ctx, svc.NetworkName, cid); connErr != nil {
			e.log.Warn("connect linked service network failed", "app", app.Name, "service", svc.Name, slog.Any("error", connErr))
		}
	}
	e.finishStep(ctx, stepID, "succeeded", fmt.Sprintf("Candidate listening on 127.0.0.1:%d", hostPort))

	// Step 5: Direct readiness probe (consecutive 2xx before deadline)
	stepID = e.beginStep(ctx, op, "readiness", fmt.Sprintf("Probing %s (%d consecutive 2xx required)", manifest.Web.Readiness.Path, manifest.Web.Readiness.ConsecutiveSuccesses))
	if err := e.waitForReadiness(ctx, hostPort, app.DefaultHost, manifest.Web.Readiness); err != nil {
		_ = e.runtime.StopAndRemove(context.Background(), cid, 2*time.Second)
		if op.Type == "deploy" {
			rel.Status = "failed"
			rel.ContainerID = ""
			rel.HostPort = 0
			_ = e.store.UpdateRelease(ctx, rel)
		}
		msg := fmt.Sprintf("Release %s did not become ready within %d seconds.", rel.ID, manifest.Web.Readiness.DeadlineSeconds)
		if app.ActiveReleaseID != "" {
			msg += fmt.Sprintf(" %s is still serving.", app.ActiveReleaseID)
		}
		e.failOp(ctx, op, stepID, app, CodeReadinessTimeout, msg, "Inspect candidate logs and fix /readyz.")
		return
	}
	rel.Status = "ready"
	_ = e.store.UpdateRelease(ctx, rel)
	e.finishStep(ctx, stepID, "succeeded", "Candidate passed readiness checks")

	// Step 6: Serialized Caddy route cutover + public route verification
	stepID = e.beginStep(ctx, op, "route_cutover", "Applying managed Caddy configuration and verifying route")
	unlockRoutes := e.coord.LockRoutes()
	prevRoutes, err := e.buildRouteSpecs(ctx, "", "", 0)
	if err != nil {
		unlockRoutes()
		_ = e.runtime.StopAndRemove(context.Background(), cid, 2*time.Second)
		e.failOp(ctx, op, stepID, app, CodeRouteApplyFailed, err.Error(), "")
		return
	}
	nextRoutes, err := e.buildRouteSpecs(ctx, app.ID, rel.ID, hostPort)
	if err != nil {
		unlockRoutes()
		_ = e.runtime.StopAndRemove(context.Background(), cid, 2*time.Second)
		e.failOp(ctx, op, stepID, app, CodeRouteApplyFailed, err.Error(), "")
		return
	}

	if err := e.proxy.Apply(ctx, nextRoutes); err != nil {
		unlockRoutes()
		_ = e.runtime.StopAndRemove(context.Background(), cid, 2*time.Second)
		if op.Type == "deploy" {
			rel.Status = "failed"
			_ = e.store.UpdateRelease(ctx, rel)
		}
		e.failOp(ctx, op, stepID, app, CodeRouteApplyFailed, err.Error(), "Previous route remains active. Check Caddy admin API.")
		return
	}

	if err := e.verifyPublicRoute(ctx, app.DefaultHost, manifest.Web.Readiness.Path, rel.ID); err != nil {
		// Restore previous route immediately
		restoreErr := e.proxy.Apply(ctx, prevRoutes)
		unlockRoutes()
		if restoreErr != nil {
			// Retain both containers and mark needs_attention
			op.Status = "needs_attention"
			op.Stage = "route_cutover"
			op.ErrorCode = CodeRouteVerifyFailed
			op.ErrorMessage = fmt.Sprintf("route verification failed (%v) and restoring previous route also failed (%v)", err, restoreErr)
			op.RecoveryAction = "Both containers retained. Inspect Caddy and run manual recovery."
			op.FinishedAt = state.NowUTC()
			_ = e.store.UpdateOperation(ctx, *op)
			e.finishStep(ctx, stepID, "failed", op.ErrorMessage)
			_, _ = e.bus.Emit(ctx, state.Event{
				ServerID:      e.cfg.ServerID,
				AppID:         app.ID,
				OperationID:   op.ID,
				Type:          "deployment.needs_attention",
				Stage:         "route_cutover",
				Code:          CodeRouteVerifyFailed,
				ActiveRelease: app.ActiveReleaseID,
				Message:       op.ErrorMessage,
			})
			return
		}
		_ = e.runtime.StopAndRemove(context.Background(), cid, 2*time.Second)
		if op.Type == "deploy" {
			rel.Status = "failed"
			_ = e.store.UpdateRelease(ctx, rel)
		}
		e.failOp(ctx, op, stepID, app, CodeRouteVerifyFailed, err.Error(), "Previous route restored automatically.")
		return
	}

	// Commit active release & route generation to SQLite while holding route lock
	var prevContainerID string
	if app.ActiveReleaseID != "" && app.ActiveReleaseID != rel.ID {
		if prevRel, err := e.store.GetRelease(ctx, app.ActiveReleaseID); err == nil {
			prevContainerID = prevRel.ContainerID
		}
	}
	gen, err := e.store.CommitActiveRelease(ctx, e.cfg.ServerID, app.ID, rel.ID, app.ActiveReleaseID, app.DefaultHost, hostPort)
	unlockRoutes()
	if err != nil {
		e.failOp(ctx, op, stepID, app, CodeRouteApplyFailed, "failed to commit active release: "+err.Error(), "")
		return
	}
	e.finishStep(ctx, stepID, "succeeded", fmt.Sprintf("Route verified and committed (generation %d)", gen))

	// Step 7: Drain & stop old container/workers, start new workers, prune old images
	stepID = e.beginStep(ctx, op, "drain", "Draining previous container and reconciling workers")
	if prevContainerID != "" && prevContainerID != cid {
		time.Sleep(e.cfg.DrainGrace)
		_ = e.runtime.StopAndRemove(ctx, prevContainerID, 5*time.Second)
	}
	if app.ActiveReleaseID != "" && app.ActiveReleaseID != rel.ID {
		e.drainWorkers(ctx, app.ID, app.ActiveReleaseID, manifest.Workers, false)
	}
	for _, w := range manifest.Workers {
		wName := fmt.Sprintf("aura-%s-wrk-%s-%s-%d", app.Name, w.Name, rel.ID, time.Now().Unix()%100000)
		wCID, wErr := e.runtime.RunWorker(ctx, docker.RunRequest{
			ImageID:     rel.ImageID,
			Name:        wName,
			MemoryMB:    manifest.Resources.MemoryMB,
			CPUCores:    manifest.Resources.CPUCores,
			Env:         envMap,
			NetworkName: netName,
			Volumes:     volMounts,
			Command:     w.Command,
			ServerID:    e.cfg.ServerID,
			AppID:       app.ID,
			AppName:     app.Name,
			ReleaseID:   rel.ID,
			WorkerName:  w.Name,
			DevInst:     e.cfg.DevInstance,
		})
		if wErr != nil {
			e.log.Warn("worker start failed", "app", app.Name, "worker", w.Name, slog.Any("error", wErr))
			continue
		}
		for _, svc := range linkedServices {
			if connErr := e.runtime.ConnectNetwork(ctx, svc.NetworkName, wCID); connErr != nil {
				e.log.Warn("connect worker to service network failed", "app", app.Name, "worker", w.Name, "service", svc.Name, slog.Any("error", connErr))
			}
		}
		_, _ = e.store.SaveWorkerInstance(ctx, state.WorkerInstance{
			AppID:       app.ID,
			ReleaseID:   rel.ID,
			Name:        w.Name,
			ContainerID: wCID,
			Status:      "running",
		})
	}
	e.pruneOldImages(ctx, app.ID, rel.ID)
	e.finishStep(ctx, stepID, "succeeded", "Cleanup complete")

	op.Status = "succeeded"
	op.Stage = "completed"
	op.FinishedAt = state.NowUTC()
	_ = e.store.UpdateOperation(ctx, *op)

	evType := "deployment.succeeded"
	if op.Type == "rollback" {
		evType = "rollback.succeeded"
	}
	_, _ = e.bus.Emit(ctx, state.Event{
		ServerID:      e.cfg.ServerID,
		AppID:         app.ID,
		OperationID:   op.ID,
		Type:          evType,
		Stage:         "completed",
		ActiveRelease: rel.ID,
		Message:       fmt.Sprintf("Release %s is now active for %s", rel.ID, app.Name),
	})
}

// SyncRoutes re-renders and applies all active app and custom domain routes to Caddy without rebuilding containers.
func (e *Engine) SyncRoutes(ctx context.Context) error {
	unlock := e.coord.LockRoutes()
	defer unlock()
	specs, err := e.buildRouteSpecs(ctx, "", "", 0)
	if err != nil {
		return err
	}
	return e.proxy.Apply(ctx, specs)
}

func (e *Engine) buildRouteSpecs(ctx context.Context, overrideAppID, overrideReleaseID string, overridePort int) ([]proxy.RouteSpec, error) {
	active, err := e.store.ListActiveRoutes(ctx)
	if err != nil {
		return nil, err
	}
	appTargets := map[string]proxy.RouteSpec{}
	specs := make([]proxy.RouteSpec, 0, len(active)+1)
	replaced := false
	for _, r := range active {
		spec := proxy.RouteSpec{
			AppID:        r.AppID,
			Hostname:     r.Hostname,
			Kind:         "primary",
			ReleaseID:    r.ReleaseID,
			UpstreamPort: r.UpstreamPort,
		}
		if overrideAppID != "" && r.AppID == overrideAppID {
			spec.ReleaseID = overrideReleaseID
			spec.UpstreamPort = overridePort
			replaced = true
		}
		specs = append(specs, spec)
		appTargets[r.AppID] = spec
	}
	if overrideAppID != "" && !replaced {
		app, err := e.store.GetApp(ctx, overrideAppID)
		if err != nil {
			return nil, err
		}
		spec := proxy.RouteSpec{
			AppID:        app.ID,
			Hostname:     app.DefaultHost,
			Kind:         "primary",
			ReleaseID:    overrideReleaseID,
			UpstreamPort: overridePort,
		}
		specs = append(specs, spec)
		appTargets[app.ID] = spec
	}

	// Include all active custom/admin domains bound to any running app.
	activeDomains, err := e.store.ListAllActiveDomains(ctx)
	if err == nil {
		for _, d := range activeDomains {
			target, ok := appTargets[d.AppID]
			if !ok {
				continue
			}
			specs = append(specs, proxy.RouteSpec{
				AppID:        d.AppID,
				Hostname:     d.Hostname,
				Kind:         d.Kind,
				ReleaseID:    target.ReleaseID,
				UpstreamPort: target.UpstreamPort,
			})
		}
	}
	return specs, nil
}

func (e *Engine) waitForReadiness(ctx context.Context, hostPort int, hostname string, spec policy.ReadinessSpec) error {
	deadline := time.Now().Add(time.Duration(spec.DeadlineSeconds) * time.Second)
	probeTimeout := time.Duration(spec.TimeoutSeconds) * time.Second
	consecutive := 0
	url := fmt.Sprintf("http://127.0.0.1:%d%s", hostPort, spec.Path)

	for time.Now().Before(deadline) {
		pCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		req, err := http.NewRequestWithContext(pCtx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			return err
		}
		req.Host = hostname
		resp, err := e.httpCli.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				consecutive++
				if consecutive >= spec.ConsecutiveSuccesses {
					cancel()
					return nil
				}
			} else {
				consecutive = 0
			}
		} else {
			consecutive = 0
		}
		cancel()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(e.cfg.ProbeInterval):
		}
	}
	return fmt.Errorf("readiness deadline exceeded (%ds)", spec.DeadlineSeconds)
}

func (e *Engine) verifyPublicRoute(ctx context.Context, hostname, path, expectedReleaseID string) error {
	addr := e.proxy.PublicHTTPAddr()
	if addr == "" {
		return nil
	}
	url := fmt.Sprintf("http://%s%s", addr, path)
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(pCtx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			return err
		}
		req.Host = hostname
		resp, err := e.httpCli.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			gotRel := resp.Header.Get(proxy.ReleaseMarkerHeader)
			if resp.StatusCode >= 200 && resp.StatusCode < 300 && gotRel == expectedReleaseID {
				cancel()
				return nil
			}
			lastErr = fmt.Errorf("public probe status=%d marker=%q want=%q", resp.StatusCode, gotRel, expectedReleaseID)
		} else {
			lastErr = err
		}
		cancel()
		time.Sleep(200 * time.Millisecond)
	}
	return lastErr
}

func (e *Engine) pruneOldImages(ctx context.Context, appID, activeReleaseID string) {
	rels, err := e.store.ListReleases(ctx, appID)
	if err != nil {
		return
	}
	kept := 0
	protectedImages := map[string]bool{}
	for _, r := range rels {
		if r.ID == activeReleaseID || (r.RollbackEligible && kept < e.cfg.RetainReleases) {
			if r.ImageID != "" {
				protectedImages[r.ImageID] = true
			}
			if r.RollbackEligible {
				kept++
			}
		}
	}
	for _, r := range rels {
		if r.ImageID != "" && !protectedImages[r.ImageID] && r.Status != "building" && r.Status != "starting" {
			_ = e.runtime.RemoveImage(ctx, r.ImageID)
			r.RollbackEligible = false
			_ = e.store.UpdateRelease(ctx, r)
		}
	}
}

func (e *Engine) checkDiskHeadroom() error {
	dir := e.cfg.DataDir
	if dir == "" {
		dir = "."
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return nil
	}
	availMB := (st.Bavail * uint64(st.Bsize)) / (1024 * 1024)
	if availMB < e.cfg.MinFreeDiskMB {
		return fmt.Errorf("%s: only %dMB free on %s (minimum %dMB required)", CodeInsufficientDisk, availMB, dir, e.cfg.MinFreeDiskMB)
	}
	return nil
}

func (e *Engine) beginStep(ctx context.Context, op *state.Operation, stage, msg string) int64 {
	op.Stage = stage
	_ = e.store.UpdateOperation(ctx, *op)
	stepID, _ := e.store.AddOperationStep(ctx, op.ID, stage, "running", msg)
	_, _ = e.bus.Emit(ctx, state.Event{
		ServerID:      e.cfg.ServerID,
		AppID:         op.AppID,
		OperationID:   op.ID,
		Type:          op.Type + ".progress",
		Stage:         stage,
		ActiveRelease: op.PreviousReleaseID,
		Message:       msg,
	})
	return stepID
}

func (e *Engine) finishStep(ctx context.Context, stepID int64, status, msg string) {
	if stepID > 0 {
		_ = e.store.FinishOperationStep(ctx, stepID, status, msg)
	}
}

func (e *Engine) failOp(ctx context.Context, op *state.Operation, stepID int64, app state.App, code, msg, recovery string) {
	e.finishStep(ctx, stepID, "failed", msg)
	op.Status = "failed"
	op.ErrorCode = code
	op.ErrorMessage = msg
	op.RecoveryAction = recovery
	op.FinishedAt = state.NowUTC()
	_ = e.store.UpdateOperation(ctx, *op)

	evType := "deployment.failed"
	if op.Type == "rollback" {
		evType = "rollback.failed"
	}
	_, _ = e.bus.Emit(ctx, state.Event{
		ServerID:      e.cfg.ServerID,
		AppID:         app.ID,
		OperationID:   op.ID,
		Type:          evType,
		Stage:         op.Stage,
		Code:          code,
		ActiveRelease: app.ActiveReleaseID,
		Message:       msg,
	})
}

// IsLockError checks whether err indicates a per-app lock conflict.
func IsLockError(err error) bool {
	return errors.Is(err, state.ErrLockHeld)
}
