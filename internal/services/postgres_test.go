package services

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crushthenet/aura-server/internal/docker"
	"github.com/crushthenet/aura-server/internal/events"
	"github.com/crushthenet/aura-server/internal/state"
)

type stubRuntime struct {
	mu           sync.Mutex
	networks     map[string]bool
	volumes      map[string]bool
	containers   map[string]string // cid -> state
	connected    map[string]map[string]bool
	lastRunReq   docker.ServiceRunRequest
	execFailLeft int
}

func newStubRuntime() *stubRuntime {
	return &stubRuntime{
		networks:   map[string]bool{},
		volumes:    map[string]bool{},
		containers: map[string]string{},
		connected:  map[string]map[string]bool{},
	}
}

func (s *stubRuntime) Build(ctx context.Context, req docker.BuildRequest) (string, string, error) {
	return "", "", nil
}
func (s *stubRuntime) EnsureNetwork(ctx context.Context, name, serverID, appID, devInst string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.networks[name] = true
	return nil
}
func (s *stubRuntime) ConnectNetwork(ctx context.Context, networkName, containerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connected[networkName] == nil {
		s.connected[networkName] = map[string]bool{}
	}
	s.connected[networkName][containerID] = true
	return nil
}
func (s *stubRuntime) DisconnectNetwork(ctx context.Context, networkName, containerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connected[networkName] != nil {
		delete(s.connected[networkName], containerID)
	}
	return nil
}
func (s *stubRuntime) RemoveNetwork(ctx context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.networks, name)
	return nil
}
func (s *stubRuntime) EnsureVolume(ctx context.Context, name, serverID, appID, devInst string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.volumes[name] = true
	return nil
}
func (s *stubRuntime) RemoveVolume(ctx context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.volumes, name)
	return nil
}
func (s *stubRuntime) RunCandidate(ctx context.Context, req docker.RunRequest) (string, int, error) {
	return "", 0, nil
}
func (s *stubRuntime) RunWorker(ctx context.Context, req docker.RunRequest) (string, error) {
	return "", nil
}
func (s *stubRuntime) RunService(ctx context.Context, req docker.ServiceRunRequest) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastRunReq = req
	cid := "cid-" + req.Name
	s.containers[cid] = "running"
	return cid, nil
}
func (s *stubRuntime) StartContainer(ctx context.Context, containerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.containers[containerID] = "running"
	return nil
}
func (s *stubRuntime) StopContainer(ctx context.Context, containerID string, grace time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.containers[containerID] = "stopped"
	return nil
}
func (s *stubRuntime) StopAndRemove(ctx context.Context, containerID string, grace time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.containers, containerID)
	return nil
}
func (s *stubRuntime) Exec(ctx context.Context, containerID string, cmd []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.execFailLeft > 0 {
		s.execFailLeft--
		return "not ready", errors.New("exit status 2")
	}
	return "accepting connections", nil
}
func (s *stubRuntime) ExecBytes(ctx context.Context, containerID string, cmd []string) ([]byte, error) {
	return []byte("PGDMP-stub"), nil
}
func (s *stubRuntime) ExecWithInput(ctx context.Context, containerID string, stdin []byte, cmd []string) (string, error) {
	return "ok", nil
}
func (s *stubRuntime) RemoveImage(ctx context.Context, imageID string) error            { return nil }
func (s *stubRuntime) ImageExists(ctx context.Context, imageID string) (bool, error)    { return true, nil }
func (s *stubRuntime) ListManagedContainers(ctx context.Context, serverID, devInstance string) ([]docker.ContainerInfo, error) {
	return nil, nil
}
func (s *stubRuntime) Logs(ctx context.Context, containerID string, tail int, since string) (string, error) {
	return "", nil
}

func TestPostgresLifecycleAndLink(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	store, err := state.Open(ctx, filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	srv, err := store.EnsureServer(ctx, "srv_test", "test", "unit")
	if err != nil {
		t.Fatalf("ensure server: %v", err)
	}
	box, err := state.OpenOrCreateSecretBox(filepath.Join(tmp, "master.key"))
	if err != nil {
		t.Fatalf("secret box: %v", err)
	}

	rt := newStubRuntime()
	rt.execFailLeft = 1 // simulate one pg_isready retry before ready
	mgr := NewManager(Config{
		ServerID:      srv.ID,
		DevInstance:   "unit",
		SecretBox:     box,
		ReadyTimeout:  2 * time.Second,
		ProbeInterval: 10 * time.Millisecond,
	}, store, rt, events.NewBus(store))

	// Create Postgres service
	svc, err := mgr.CreatePostgres(ctx, CreatePostgresRequest{Name: "billing-db", Actor: "tester"})
	if err != nil {
		t.Fatalf("CreatePostgres: %v", err)
	}
	if svc.Status != "running" || svc.DBName != "billing_db" || svc.DBUser != "aura_billing_db" {
		t.Fatalf("unexpected service: %+v", svc)
	}
	if !strings.HasPrefix(svc.PasswordEnc, "enc:v1:") {
		t.Fatalf("expected encrypted password, got %q", svc.PasswordEnc)
	}

	// Create an app and link it
	if _, err := store.CreateApp(ctx, srv.ID, "billing", "billing.localhost"); err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	res, err := mgr.LinkApp(ctx, "billing-db", "billing", "", "tester")
	if err != nil {
		t.Fatalf("LinkApp: %v", err)
	}
	if res.Link.EnvKey != "DATABASE_URL" {
		t.Fatalf("expected DATABASE_URL, got %q", res.Link.EnvKey)
	}

	// Verify encrypted config revision contains valid DATABASE_URL
	env, err := state.DecryptConfigEnv(res.ConfigRevision, box)
	if err != nil {
		t.Fatalf("DecryptConfigEnv: %v", err)
	}
	if !strings.HasPrefix(env["DATABASE_URL"], "postgres://aura_billing_db:") || !strings.Contains(env["DATABASE_URL"], "@aura-pg-billing-db:5432/billing_db?sslmode=disable") {
		t.Fatalf("unexpected DATABASE_URL: %q", env["DATABASE_URL"])
	}

	// Destroy must fail while still linked
	if err := mgr.DestroyService(ctx, "billing-db", false, "tester"); !errors.Is(err, ErrServiceLinked) {
		t.Fatalf("expected ErrServiceLinked, got %v", err)
	}

	// Stop & Start
	stopped, err := mgr.StopService(ctx, "billing-db", "tester")
	if err != nil || stopped.Status != "stopped" {
		t.Fatalf("StopService: %+v, err=%v", stopped, err)
	}
	started, err := mgr.StartService(ctx, "billing-db", "tester")
	if err != nil || started.Status != "running" {
		t.Fatalf("StartService: %+v, err=%v", started, err)
	}

	// Unlink removes DATABASE_URL from config
	revAfterUnlink, err := mgr.UnlinkApp(ctx, "billing-db", "billing", "tester")
	if err != nil {
		t.Fatalf("UnlinkApp: %v", err)
	}
	envAfter, err := state.DecryptConfigEnv(revAfterUnlink, box)
	if err != nil {
		t.Fatalf("DecryptConfigEnv after unlink: %v", err)
	}
	if _, exists := envAfter["DATABASE_URL"]; exists {
		t.Fatalf("expected DATABASE_URL removed after unlink, got %+v", envAfter)
	}

	// Destroy succeeds once unlinked
	if err := mgr.DestroyService(ctx, "billing-db", true, "tester"); err != nil {
		t.Fatalf("DestroyService: %v", err)
	}
	if rt.volumes[svc.VolumeName] {
		t.Fatalf("expected volume removed when removeVolume=true")
	}
}
