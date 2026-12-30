package services

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/crushthenet/aura-server/internal/docker"
	"github.com/crushthenet/aura-server/internal/events"
	"github.com/crushthenet/aura-server/internal/state"
)

const (
	KindPostgres         = "postgres"
	DefaultPostgresImage = "postgres:16-alpine"
	DefaultEnvKey        = "DATABASE_URL"
)

var (
	ErrInvalidName   = errors.New("services: invalid service name (use lowercase letters, digits, hyphens; 2-40 chars)")
	ErrInvalidEnvKey = errors.New("services: invalid env key (use uppercase letters, digits, underscores)")
	ErrServiceLinked = errors.New("services: service is still linked to one or more apps; unlink first")
	ErrReadyTimeout  = errors.New("services: postgres did not become ready before deadline")

	nameRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,39}$`)
	envKeyRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

type Config struct {
	ServerID      string
	DevInstance   string
	SecretBox     *state.SecretBox
	ReadyTimeout  time.Duration
	ProbeInterval time.Duration
	Logger        *slog.Logger
}

// Manager coordinates lifecycle and app linking for managed backing services (Postgres).
type Manager struct {
	cfg     Config
	store   *state.Store
	runtime docker.Runtime
	bus     *events.Bus
	log     *slog.Logger
}

func NewManager(cfg Config, store *state.Store, rt docker.Runtime, bus *events.Bus) *Manager {
	if cfg.ReadyTimeout <= 0 {
		cfg.ReadyTimeout = 30 * time.Second
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = 500 * time.Millisecond
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Manager{
		cfg:     cfg,
		store:   store,
		runtime: rt,
		bus:     bus,
		log:     cfg.Logger,
	}
}

type CreatePostgresRequest struct {
	Name     string
	Image    string
	MemoryMB int
	CPUCores float64
	Actor    string
}

// CreatePostgres provisions a private Docker-networked Postgres container with a named volume,
// waits for pg_isready, and persists encrypted credentials in SQLite.
func (m *Manager) CreatePostgres(ctx context.Context, req CreatePostgresRequest) (state.Service, error) {
	name := strings.TrimSpace(strings.ToLower(req.Name))
	if !nameRe.MatchString(name) {
		return state.Service{}, ErrInvalidName
	}
	image := strings.TrimSpace(req.Image)
	if image == "" {
		image = DefaultPostgresImage
	}
	memMB := req.MemoryMB
	if memMB <= 0 {
		memMB = 256
	}
	cpus := req.CPUCores
	if cpus <= 0 {
		cpus = 1.0
	}

	rawPass, err := generatePassword(24)
	if err != nil {
		return state.Service{}, fmt.Errorf("services: generate password: %w", err)
	}
	encPass, err := state.EncryptServicePassword(rawPass, m.cfg.SecretBox)
	if err != nil {
		return state.Service{}, fmt.Errorf("services: encrypt password: %w", err)
	}

	ident := strings.ReplaceAll(name, "-", "_")
	svc := state.Service{
		ID:            state.NewID("svc"),
		ServerID:      m.cfg.ServerID,
		Name:          name,
		Kind:          KindPostgres,
		Image:         image,
		ContainerName: "aura-pg-" + name,
		VolumeName:    fmt.Sprintf("aura-pg-%s-%s-data", m.cfg.ServerID, name),
		NetworkName:   fmt.Sprintf("aura-svc-%s-%s", m.cfg.ServerID, name),
		DBName:        ident,
		DBUser:        "aura_" + ident,
		PasswordEnc:   encPass,
		Port:          5432,
		MemoryMB:      memMB,
		CPUCores:      cpus,
		Status:        "creating",
	}

	// Persist intent before side effects.
	svc, err = m.store.CreateService(ctx, svc)
	if err != nil {
		return state.Service{}, err
	}

	cleanupFailed := func() {
		_ = m.runtime.StopAndRemove(context.Background(), svc.ContainerName, 3*time.Second)
		_ = m.runtime.RemoveNetwork(context.Background(), svc.NetworkName)
		_ = m.runtime.RemoveVolume(context.Background(), svc.VolumeName)
		_ = m.store.DeleteService(context.Background(), svc.ID)
	}

	if err := m.runtime.EnsureNetwork(ctx, svc.NetworkName, m.cfg.ServerID, svc.ID, m.cfg.DevInstance); err != nil {
		cleanupFailed()
		return state.Service{}, fmt.Errorf("services: ensure network: %w", err)
	}
	if err := m.runtime.EnsureVolume(ctx, svc.VolumeName, m.cfg.ServerID, svc.ID, m.cfg.DevInstance); err != nil {
		cleanupFailed()
		return state.Service{}, fmt.Errorf("services: ensure volume: %w", err)
	}

	cid, err := m.runtime.RunService(ctx, docker.ServiceRunRequest{
		Image:       svc.Image,
		Name:        svc.ContainerName,
		MemoryMB:    svc.MemoryMB,
		CPUCores:    svc.CPUCores,
		NetworkName: svc.NetworkName,
		Volumes: []docker.VolumeMount{
			{VolumeName: svc.VolumeName, MountPath: "/var/lib/postgresql/data"},
		},
		Env: map[string]string{
			"POSTGRES_USER":     svc.DBUser,
			"POSTGRES_PASSWORD": rawPass,
			"POSTGRES_DB":       svc.DBName,
		},
		ServerID:    m.cfg.ServerID,
		ServiceID:   svc.ID,
		ServiceKind: svc.Kind,
		ServiceName: svc.Name,
		DevInst:     m.cfg.DevInstance,
	})
	if err != nil {
		cleanupFailed()
		return state.Service{}, err
	}

	if err := m.waitPostgresReady(ctx, cid, svc.DBUser, svc.DBName); err != nil {
		_ = m.runtime.StopAndRemove(context.Background(), cid, 3*time.Second)
		cleanupFailed()
		return state.Service{}, err
	}

	if err := m.store.UpdateServiceRuntime(ctx, svc.ID, cid, "running", svc.DesiredRevision); err != nil {
		return state.Service{}, err
	}
	svc.ContainerID = cid
	svc.Status = "running"
	svc.AppliedRevision = svc.DesiredRevision

	m.emit(ctx, "", "service.created", fmt.Sprintf("Postgres service %s created by %s", svc.Name, req.Actor))
	return svc, nil
}

// ConnectionURL builds the internal Docker-network connection URI for a Postgres service.
func (m *Manager) ConnectionURL(svc state.Service) (string, error) {
	pass, err := state.DecryptServicePassword(svc, m.cfg.SecretBox)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=disable",
		svc.DBUser, pass, svc.ContainerName, svc.Port, svc.DBName), nil
}

// LinkResult summarizes the outcome of linking a service to an app.
type LinkResult struct {
	Link           state.ServiceLink    `json:"link"`
	ConfigRevision state.ConfigRevision `json:"config_revision"`
}

// LinkApp attaches a service to an app by creating a service_links record, writing the
// encrypted connection URL into a new config revision, and connecting any live containers.
func (m *Manager) LinkApp(ctx context.Context, serviceIDOrName, appIDOrName, envKey, actor string) (LinkResult, error) {
	svc, err := m.store.GetService(ctx, serviceIDOrName)
	if err != nil {
		return LinkResult{}, err
	}
	app, err := m.store.GetApp(ctx, appIDOrName)
	if err != nil {
		return LinkResult{}, err
	}
	envKey = strings.TrimSpace(envKey)
	if envKey == "" {
		envKey = DefaultEnvKey
	}
	if !envKeyRe.MatchString(envKey) {
		return LinkResult{}, ErrInvalidEnvKey
	}

	connURL, err := m.ConnectionURL(svc)
	if err != nil {
		return LinkResult{}, err
	}

	link, err := m.store.CreateServiceLink(ctx, state.ServiceLink{
		ServiceID:   svc.ID,
		ServiceName: svc.Name,
		AppID:       app.ID,
		AppName:     app.Name,
		EnvKey:      envKey,
	})
	if err != nil {
		return LinkResult{}, err
	}

	env := map[string]string{}
	if latest, err := m.store.LatestConfigRevision(ctx, app.ID); err == nil {
		if existing, decErr := state.DecryptConfigEnv(latest, m.cfg.SecretBox); decErr == nil {
			env = existing
		}
	}
	env[envKey] = connURL

	rev, err := m.store.CreateConfigRevision(ctx, app.ID, env, m.cfg.SecretBox)
	if err != nil {
		_ = m.store.DeleteServiceLink(ctx, svc.ID, app.ID)
		return LinkResult{}, err
	}

	// Best-effort attach live containers to the service network immediately.
	if app.ActiveReleaseID != "" {
		if rel, err := m.store.GetRelease(ctx, app.ActiveReleaseID); err == nil && rel.ContainerID != "" {
			_ = m.runtime.ConnectNetwork(ctx, svc.NetworkName, rel.ContainerID)
		}
		if workers, err := m.store.ListWorkerInstances(ctx, app.ID, app.ActiveReleaseID); err == nil {
			for _, w := range workers {
				if w.Status == "running" && w.ContainerID != "" {
					_ = m.runtime.ConnectNetwork(ctx, svc.NetworkName, w.ContainerID)
				}
			}
		}
	}

	m.emit(ctx, app.ID, "service.linked", fmt.Sprintf("Linked %s service %s to app %s (%s) by %s", svc.Kind, svc.Name, app.Name, envKey, actor))
	return LinkResult{Link: link, ConfigRevision: rev}, nil
}

// UnlinkApp removes a service link, strips the managed env var in a new encrypted config revision,
// and disconnects any live app containers from the service network.
func (m *Manager) UnlinkApp(ctx context.Context, serviceIDOrName, appIDOrName, actor string) (state.ConfigRevision, error) {
	svc, err := m.store.GetService(ctx, serviceIDOrName)
	if err != nil {
		return state.ConfigRevision{}, err
	}
	app, err := m.store.GetApp(ctx, appIDOrName)
	if err != nil {
		return state.ConfigRevision{}, err
	}
	link, err := m.store.GetServiceLink(ctx, svc.ID, app.ID)
	if err != nil {
		return state.ConfigRevision{}, err
	}

	if err := m.store.DeleteServiceLink(ctx, svc.ID, app.ID); err != nil {
		return state.ConfigRevision{}, err
	}

	env := map[string]string{}
	if latest, err := m.store.LatestConfigRevision(ctx, app.ID); err == nil {
		if existing, decErr := state.DecryptConfigEnv(latest, m.cfg.SecretBox); decErr == nil {
			env = existing
		}
	}
	delete(env, link.EnvKey)
	rev, err := m.store.CreateConfigRevision(ctx, app.ID, env, m.cfg.SecretBox)
	if err != nil {
		return state.ConfigRevision{}, err
	}

	if app.ActiveReleaseID != "" {
		if rel, err := m.store.GetRelease(ctx, app.ActiveReleaseID); err == nil && rel.ContainerID != "" {
			_ = m.runtime.DisconnectNetwork(ctx, svc.NetworkName, rel.ContainerID)
		}
		if workers, err := m.store.ListWorkerInstances(ctx, app.ID, app.ActiveReleaseID); err == nil {
			for _, w := range workers {
				if w.ContainerID != "" {
					_ = m.runtime.DisconnectNetwork(ctx, svc.NetworkName, w.ContainerID)
				}
			}
		}
	}

	m.emit(ctx, app.ID, "service.unlinked", fmt.Sprintf("Unlinked %s service %s from app %s by %s", svc.Kind, svc.Name, app.Name, actor))
	return rev, nil
}

func (m *Manager) StopService(ctx context.Context, idOrName, actor string) (state.Service, error) {
	svc, err := m.store.GetService(ctx, idOrName)
	if err != nil {
		return state.Service{}, err
	}
	if err := m.runtime.StopContainer(ctx, svc.ContainerID, 10*time.Second); err != nil {
		return state.Service{}, err
	}
	if err := m.store.UpdateServiceRuntime(ctx, svc.ID, svc.ContainerID, "stopped", svc.AppliedRevision); err != nil {
		return state.Service{}, err
	}
	svc.Status = "stopped"
	m.emit(ctx, "", "service.stopped", fmt.Sprintf("Service %s stopped by %s", svc.Name, actor))
	return svc, nil
}

func (m *Manager) StartService(ctx context.Context, idOrName, actor string) (state.Service, error) {
	svc, err := m.store.GetService(ctx, idOrName)
	if err != nil {
		return state.Service{}, err
	}
	if err := m.runtime.StartContainer(ctx, svc.ContainerID); err != nil {
		return state.Service{}, err
	}
	if svc.Kind == KindPostgres {
		if err := m.waitPostgresReady(ctx, svc.ContainerID, svc.DBUser, svc.DBName); err != nil {
			return state.Service{}, err
		}
	}
	if err := m.store.UpdateServiceRuntime(ctx, svc.ID, svc.ContainerID, "running", svc.AppliedRevision); err != nil {
		return state.Service{}, err
	}
	svc.Status = "running"
	m.emit(ctx, "", "service.started", fmt.Sprintf("Service %s started by %s", svc.Name, actor))
	return svc, nil
}

// DestroyService removes an unlinked service container, its network, and optionally its data volume.
func (m *Manager) DestroyService(ctx context.Context, idOrName string, removeVolume bool, actor string) error {
	svc, err := m.store.GetService(ctx, idOrName)
	if err != nil {
		return err
	}
	links, err := m.store.ListServiceLinksByService(ctx, svc.ID)
	if err != nil {
		return err
	}
	if len(links) > 0 {
		return ErrServiceLinked
	}

	if err := m.runtime.StopAndRemove(ctx, svc.ContainerID, 10*time.Second); err != nil {
		return err
	}
	_ = m.runtime.RemoveNetwork(ctx, svc.NetworkName)
	if removeVolume {
		_ = m.runtime.RemoveVolume(ctx, svc.VolumeName)
	}
	if err := m.store.DeleteService(ctx, svc.ID); err != nil {
		return err
	}
	m.emit(ctx, "", "service.destroyed", fmt.Sprintf("Service %s destroyed (remove_volume=%t) by %s", svc.Name, removeVolume, actor))
	return nil
}

func (m *Manager) waitPostgresReady(ctx context.Context, containerID, user, dbName string) error {
	deadline := time.Now().Add(m.cfg.ReadyTimeout)
	for {
		_, err := m.runtime.Exec(ctx, containerID, []string{"pg_isready", "-U", user, "-d", dbName})
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: %v", ErrReadyTimeout, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(m.cfg.ProbeInterval):
		}
	}
}

func (m *Manager) emit(ctx context.Context, appID, evType, msg string) {
	if m.bus == nil {
		return
	}
	_, _ = m.bus.Emit(ctx, state.Event{
		ServerID: m.cfg.ServerID,
		AppID:    appID,
		Type:     evType,
		Message:  msg,
	})
}

func generatePassword(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
