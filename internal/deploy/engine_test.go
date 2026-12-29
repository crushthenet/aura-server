package deploy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/crushthenet/aura-server/internal/docker"
	"github.com/crushthenet/aura-server/internal/events"
	"github.com/crushthenet/aura-server/internal/jobs"
	"github.com/crushthenet/aura-server/internal/proxy"
	"github.com/crushthenet/aura-server/internal/state"
)

type fakeRuntime struct {
	mu          sync.Mutex
	buildCount  int
	failBuild   bool
	unready     bool
	images      map[string]bool
	containers  map[string]*httptest.Server
	contInfo    map[string]docker.ContainerInfo
	buildDelay  time.Duration
}

func newFakeRuntime() *fakeRuntime {
	return &fakeRuntime{
		images:     map[string]bool{},
		containers: map[string]*httptest.Server{},
		contInfo:   map[string]docker.ContainerInfo{},
	}
}

func (f *fakeRuntime) Build(ctx context.Context, req docker.BuildRequest) (string, string, error) {
	if f.buildDelay > 0 {
		time.Sleep(f.buildDelay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failBuild {
		return "", "build error", errors.New("exit status 1")
	}
	f.buildCount++
	img := fmt.Sprintf("sha256:fakeimg-%d-%s", f.buildCount, req.ReleaseID)
	f.images[img] = true
	return img, "ok", nil
}

func (f *fakeRuntime) EnsureNetwork(ctx context.Context, name, serverID, appID, devInst string) error {
	return nil
}

func (f *fakeRuntime) ConnectNetwork(ctx context.Context, networkName, containerID string) error {
	return nil
}

func (f *fakeRuntime) DisconnectNetwork(ctx context.Context, networkName, containerID string) error {
	return nil
}

func (f *fakeRuntime) RemoveNetwork(ctx context.Context, name string) error {
	return nil
}

func (f *fakeRuntime) EnsureVolume(ctx context.Context, name, serverID, appID, devInst string) error {
	return nil
}

func (f *fakeRuntime) RemoveVolume(ctx context.Context, name string) error {
	return nil
}

func (f *fakeRuntime) RunService(ctx context.Context, req docker.ServiceRunRequest) (string, error) {
	return "svc-" + req.Name, nil
}

func (f *fakeRuntime) StartContainer(ctx context.Context, containerID string) error {
	return nil
}

func (f *fakeRuntime) StopContainer(ctx context.Context, containerID string, grace time.Duration) error {
	return nil
}

func (f *fakeRuntime) Exec(ctx context.Context, containerID string, cmd []string) (string, error) {
	return "accepting connections", nil
}

func (f *fakeRuntime) ExecBytes(ctx context.Context, containerID string, cmd []string) ([]byte, error) {
	return []byte("PGDMP-fake"), nil
}

func (f *fakeRuntime) ExecWithInput(ctx context.Context, containerID string, stdin []byte, cmd []string) (string, error) {
	return "ok", nil
}

func (f *fakeRuntime) RunWorker(ctx context.Context, req docker.RunRequest) (string, error) {
	return "wrk-" + req.Name, nil
}

func (f *fakeRuntime) RunCandidate(ctx context.Context, req docker.RunRequest) (string, int, error) {
	f.mu.Lock()
	unready := f.unready
	f.mu.Unlock()

	relID := req.ReleaseID
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" && unready {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(relID))
	}))
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	f.mu.Lock()
	cid := "cid-" + req.Name
	f.containers[cid] = ts
	f.contInfo[cid] = docker.ContainerInfo{
		ID:        cid,
		Name:      req.Name,
		State:     "running",
		AppID:     req.AppID,
		ReleaseID: req.ReleaseID,
		HostPort:  port,
	}
	f.mu.Unlock()
	return cid, port, nil
}

func (f *fakeRuntime) StopAndRemove(ctx context.Context, containerID string, grace time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ts, ok := f.containers[containerID]; ok {
		ts.Close()
		delete(f.containers, containerID)
		delete(f.contInfo, containerID)
	}
	return nil
}

func (f *fakeRuntime) RemoveImage(ctx context.Context, imageID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.images, imageID)
	return nil
}

func (f *fakeRuntime) ImageExists(ctx context.Context, imageID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.images[imageID], nil
}

func (f *fakeRuntime) ListManagedContainers(ctx context.Context, serverID, devInstance string) ([]docker.ContainerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []docker.ContainerInfo
	for _, info := range f.contInfo {
		out = append(out, info)
	}
	return out, nil
}

func (f *fakeRuntime) Logs(ctx context.Context, containerID string, tail int, since string) (string, error) {
	return "fake log line\n", nil
}

func (f *fakeRuntime) closeAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ts := range f.containers {
		ts.Close()
	}
}

type fakeProxy struct {
	mu      sync.Mutex
	routes  []proxy.RouteSpec
	fail    bool
	srv     *httptest.Server
}

func newFakeProxy() *fakeProxy {
	fp := &fakeProxy{}
	fp.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fp.mu.Lock()
		defer fp.mu.Unlock()
		for _, rt := range fp.routes {
			if rt.Hostname == r.Host {
				w.Header().Set(proxy.ReleaseMarkerHeader, rt.ReleaseID)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(rt.ReleaseID))
				return
			}
		}
		http.Error(w, "unknown host", http.StatusNotFound)
	}))
	return fp
}

func (p *fakeProxy) Apply(ctx context.Context, routes []proxy.RouteSpec) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail {
		return errors.New("simulated caddy rejection")
	}
	p.routes = append([]proxy.RouteSpec(nil), routes...)
	return nil
}

func (p *fakeProxy) PublicHTTPAddr() string {
	u, _ := url.Parse(p.srv.URL)
	return u.Host
}

func (p *fakeProxy) close() {
	p.srv.Close()
}

func makeTestTarGz(t *testing.T, dir, appName string, deadlineSec int) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	manifest := fmt.Sprintf("version: 1\nname: %s\nweb:\n  port: 8080\n  readiness:\n    path: /readyz\n    timeout_seconds: 1\n    deadline_seconds: %d\n    consecutive_successes: 2\n", appName, deadlineSec)
	hdr := &tar.Header{Name: "aura.yaml", Mode: 0o644, Size: int64(len(manifest))}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(manifest)); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()

	path := filepath.Join(dir, fmt.Sprintf("%s-%d.tar.gz", appName, time.Now().UnixNano()))
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func waitOp(t *testing.T, store *state.Store, opID string) state.Operation {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		op, err := store.GetOperation(context.Background(), opID)
		if err != nil {
			t.Fatal(err)
		}
		if op.Status == "succeeded" || op.Status == "failed" || op.Status == "needs_attention" {
			return op
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("operation %s timed out", opID)
	return state.Operation{}
}

func TestDeployLifecycleAndReleaseGates(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	store, err := state.Open(ctx, filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srvRec, err := store.EnsureServer(ctx, "srv_test", "test-01", "unit")
	if err != nil {
		t.Fatal(err)
	}
	app, err := store.CreateApp(ctx, srvRec.ID, "hello", "hello.localhost")
	if err != nil {
		t.Fatal(err)
	}

	rt := newFakeRuntime()
	defer rt.closeAll()
	px := newFakeProxy()
	defer px.close()
	bus := events.NewBus(store)
	coord := jobs.NewCoordinator(1)

	eng := NewEngine(Config{
		ServerID:      srvRec.ID,
		DataDir:       tmpDir,
		DrainGrace:    10 * time.Millisecond,
		ProbeInterval: 20 * time.Millisecond,
	}, store, rt, px, bus, coord)

	// 1. Deploy A
	srcA, _ := store.CreateSource(ctx, state.Source{AppID: app.ID, CommitSHA: "aaa", ArchivePath: makeTestTarGz(t, tmpDir, "hello", 5), SHA256: "a", SizeBytes: 10})
	opA, err := eng.StartDeployment(ctx, app, srcA.ID, "op")
	if err != nil {
		t.Fatal(err)
	}
	opA = waitOp(t, store, opA.ID)
	if opA.Status != "succeeded" {
		t.Fatalf("deploy A failed: %+v", opA)
	}
	relA := opA.TargetReleaseID

	// 2. Deploy B
	app, _ = store.GetApp(ctx, app.ID)
	srcB, _ := store.CreateSource(ctx, state.Source{AppID: app.ID, CommitSHA: "bbb", ArchivePath: makeTestTarGz(t, tmpDir, "hello", 5), SHA256: "b", SizeBytes: 10})
	opB, err := eng.StartDeployment(ctx, app, srcB.ID, "op")
	if err != nil {
		t.Fatal(err)
	}
	opB = waitOp(t, store, opB.ID)
	if opB.Status != "succeeded" {
		t.Fatalf("deploy B failed: %+v", opB)
	}
	relB := opB.TargetReleaseID

	// 3. Deploy broken C (fails readiness; B must stay active)
	app, _ = store.GetApp(ctx, app.ID)
	rt.mu.Lock()
	rt.unready = true
	rt.mu.Unlock()
	srcC, _ := store.CreateSource(ctx, state.Source{AppID: app.ID, CommitSHA: "ccc", ArchivePath: makeTestTarGz(t, tmpDir, "hello", 5), SHA256: "c", SizeBytes: 10})
	opC, err := eng.StartDeployment(ctx, app, srcC.ID, "op")
	if err != nil {
		t.Fatal(err)
	}
	opC = waitOp(t, store, opC.ID)
	if opC.Status != "failed" || opC.ErrorCode != CodeReadinessTimeout {
		t.Fatalf("expected READINESS_TIMEOUT for C, got: %+v", opC)
	}
	app, _ = store.GetApp(ctx, app.ID)
	if app.ActiveReleaseID != relB {
		t.Fatalf("expected active release to remain %s, got %s", relB, app.ActiveReleaseID)
	}

	// 4. Rollback to A without rebuilding
	rt.mu.Lock()
	rt.unready = false
	buildsBeforeRollback := rt.buildCount
	rt.mu.Unlock()

	opRB, err := eng.StartRollback(ctx, app, relA, "op")
	if err != nil {
		t.Fatal(err)
	}
	opRB = waitOp(t, store, opRB.ID)
	if opRB.Status != "succeeded" {
		t.Fatalf("rollback to A failed: %+v", opRB)
	}
	if rt.buildCount != buildsBeforeRollback {
		t.Fatalf("rollback should not rebuild: before=%d after=%d", buildsBeforeRollback, rt.buildCount)
	}
	app, _ = store.GetApp(ctx, app.ID)
	if app.ActiveReleaseID != relA {
		t.Fatalf("expected active release %s after rollback, got %s", relA, app.ActiveReleaseID)
	}

	// 5. Two different apps deploy together: both routes must survive
	app2, _ := store.CreateApp(ctx, srvRec.ID, "world", "world.localhost")
	src2, _ := store.CreateSource(ctx, state.Source{AppID: app2.ID, CommitSHA: "222", ArchivePath: makeTestTarGz(t, tmpDir, "world", 5), SHA256: "2", SizeBytes: 10})
	op2, err := eng.StartDeployment(ctx, app2, src2.ID, "op")
	if err != nil {
		t.Fatal(err)
	}
	op2 = waitOp(t, store, op2.ID)
	if op2.Status != "succeeded" {
		t.Fatalf("app2 deploy failed: %+v", op2)
	}
	px.mu.Lock()
	routeCount := len(px.routes)
	px.mu.Unlock()
	if routeCount != 2 {
		t.Fatalf("expected 2 active routes preserved in Caddy, got %d", routeCount)
	}

	// 6. Caddy rejects an update: existing configuration remains active
	px.mu.Lock()
	px.fail = true
	px.mu.Unlock()
	app, _ = store.GetApp(ctx, app.ID)
	srcD, _ := store.CreateSource(ctx, state.Source{AppID: app.ID, CommitSHA: "ddd", ArchivePath: makeTestTarGz(t, tmpDir, "hello", 5), SHA256: "d", SizeBytes: 10})
	opD, err := eng.StartDeployment(ctx, app, srcD.ID, "op")
	if err != nil {
		t.Fatal(err)
	}
	opD = waitOp(t, store, opD.ID)
	if opD.Status != "failed" || opD.ErrorCode != CodeRouteApplyFailed {
		t.Fatalf("expected ROUTE_APPLY_FAILED, got: %+v", opD)
	}
	app, _ = store.GetApp(ctx, app.ID)
	if app.ActiveReleaseID != relA {
		t.Fatalf("expected active release to stay %s after caddy rejection, got %s", relA, app.ActiveReleaseID)
	}
}

func TestSimultaneousDeployConflict(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	store, _ := state.Open(ctx, filepath.Join(tmpDir, "lock.db"))
	defer store.Close()

	srvRec, _ := store.EnsureServer(ctx, "srv_lock", "lock-01", "unit")
	app, _ := store.CreateApp(ctx, srvRec.ID, "hello", "hello.localhost")

	rt := newFakeRuntime()
	rt.buildDelay = 200 * time.Millisecond
	defer rt.closeAll()
	px := newFakeProxy()
	defer px.close()
	eng := NewEngine(Config{ServerID: srvRec.ID, DataDir: tmpDir, DrainGrace: 10 * time.Millisecond, ProbeInterval: 20 * time.Millisecond}, store, rt, px, events.NewBus(store), jobs.NewCoordinator(1))

	src, _ := store.CreateSource(ctx, state.Source{AppID: app.ID, CommitSHA: "aaa", ArchivePath: makeTestTarGz(t, tmpDir, "hello", 5), SHA256: "a", SizeBytes: 10})
	op1, err := eng.StartDeployment(ctx, app, src.ID, "op")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.StartDeployment(ctx, app, src.ID, "op"); !IsLockError(err) {
		t.Fatalf("expected ErrLockHeld for concurrent deploy on same app, got: %v", err)
	}
	waitOp(t, store, op1.ID)
}
