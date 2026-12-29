package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crushthenet/aura-server/internal/docker"
	"github.com/crushthenet/aura-server/internal/state"
)

type fakePGRuntime struct {
	dumpBytes   []byte
	execCalls   [][]string
	restoreData []byte
	tableCount  string
}

func (f *fakePGRuntime) Build(context.Context, docker.BuildRequest) (string, string, error) {
	return "", "", nil
}
func (f *fakePGRuntime) EnsureNetwork(context.Context, string, string, string, string) error {
	return nil
}
func (f *fakePGRuntime) ConnectNetwork(context.Context, string, string) error    { return nil }
func (f *fakePGRuntime) DisconnectNetwork(context.Context, string, string) error { return nil }
func (f *fakePGRuntime) RemoveNetwork(context.Context, string) error             { return nil }
func (f *fakePGRuntime) EnsureVolume(context.Context, string, string, string, string) error {
	return nil
}
func (f *fakePGRuntime) RemoveVolume(context.Context, string) error { return nil }
func (f *fakePGRuntime) RunCandidate(context.Context, docker.RunRequest) (string, int, error) {
	return "", 0, nil
}
func (f *fakePGRuntime) RunWorker(context.Context, docker.RunRequest) (string, error) { return "", nil }
func (f *fakePGRuntime) RunService(context.Context, docker.ServiceRunRequest) (string, error) {
	return "", nil
}
func (f *fakePGRuntime) StartContainer(context.Context, string) error               { return nil }
func (f *fakePGRuntime) StopContainer(context.Context, string, time.Duration) error { return nil }
func (f *fakePGRuntime) StopAndRemove(context.Context, string, time.Duration) error { return nil }
func (f *fakePGRuntime) Exec(_ context.Context, _ string, cmd []string) (string, error) {
	f.execCalls = append(f.execCalls, cmd)
	if len(cmd) >= 3 && strings.Contains(cmd[2], "information_schema.tables") {
		return f.tableCount + "\n", nil
	}
	return "OK", nil
}
func (f *fakePGRuntime) ExecBytes(_ context.Context, _ string, cmd []string) ([]byte, error) {
	f.execCalls = append(f.execCalls, cmd)
	return f.dumpBytes, nil
}
func (f *fakePGRuntime) ExecWithInput(_ context.Context, _ string, stdin []byte, cmd []string) (string, error) {
	f.execCalls = append(f.execCalls, cmd)
	f.restoreData = append([]byte(nil), stdin...)
	return "ok", nil
}
func (f *fakePGRuntime) RemoveImage(context.Context, string) error         { return nil }
func (f *fakePGRuntime) ImageExists(context.Context, string) (bool, error) { return true, nil }
func (f *fakePGRuntime) ListManagedContainers(context.Context, string, string) ([]docker.ContainerInfo, error) {
	return nil, nil
}
func (f *fakePGRuntime) Logs(context.Context, string, int, string) (string, error) { return "", nil }

func TestPostgresBackupBundleAndRestoreDrill(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	store, err := state.Open(ctx, filepath.Join(tmp, "aurad.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv, _ := store.EnsureServer(ctx, "srv_pg", "prod-pg", "")
	app, _ := store.CreateApp(ctx, srv.ID, "blog", "blog.example.com")
	svc, err := store.CreateService(ctx, state.Service{
		ServerID:      srv.ID,
		Name:          "blog-db",
		Kind:          "postgres",
		Image:         "postgres:16-alpine",
		ContainerName: "aura-pg-blog-db",
		ContainerID:   "cid-blog-db",
		VolumeName:    "aura-pg-vol",
		NetworkName:   "aura-svc-net",
		DBName:        "blog_db",
		DBUser:        "aura_blog_db",
		Status:        "running",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.CreateServiceLink(ctx, state.ServiceLink{
		ServiceID: svc.ID,
		AppID:     app.ID,
		EnvKey:    "DATABASE_URL",
	})

	rt := &fakePGRuntime{
		dumpBytes:  []byte("PGDMP\x01\x02\x03fake-postgres-dump-payload"),
		tableCount: "7",
	}
	keyPath := filepath.Join(tmp, "recovery.key")
	bundlePath := filepath.Join(tmp, "backups", "aura-backup-pg.tar.gz.enc")

	// 1. Create bundle with Postgres runtime
	manifest, _, _, err := CreateBundle(ctx, store, bundlePath, keyPath, WithPostgresRuntime(rt))
	if err != nil {
		t.Fatalf("CreateBundle with postgres: %v", err)
	}
	if len(manifest.Members) != 3 {
		t.Fatalf("expected 3 manifest members (blueprint, aurad.db, pg dump), got %d: %+v", len(manifest.Members), manifest.Members)
	}

	// 2. RestoreIntoNewTarget extracts the .dump file and includes services in blueprint
	restoreDir := filepath.Join(tmp, "restored")
	bp, _, err := RestoreIntoNewTarget(ctx, bundlePath, keyPath, restoreDir)
	if err != nil {
		t.Fatalf("RestoreIntoNewTarget: %v", err)
	}
	if len(bp.Services) != 1 || bp.Services[0].Name != "blog-db" || len(bp.Services[0].LinkedApps) != 1 {
		t.Fatalf("unexpected blueprint services: %+v", bp.Services)
	}
	extractedDump, err := os.ReadFile(filepath.Join(restoreDir, "services", "postgres", "blog-db.dump"))
	if err != nil || string(extractedDump) != string(rt.dumpBytes) {
		t.Fatalf("expected extracted pg dump to match, err=%v", err)
	}

	// 3. Non-destructive restore drill creates/drops temp DB and returns table count
	drillRes, err := RestorePostgresFromBundle(ctx, rt, store, "blog-db", bundlePath, keyPath, true)
	if err != nil {
		t.Fatalf("RestorePostgresFromBundle drill: %v", err)
	}
	if !drillRes.Drill || !drillRes.Verified || drillRes.TableCount != 7 {
		t.Fatalf("unexpected drill result: %+v", drillRes)
	}
	if string(rt.restoreData) != string(rt.dumpBytes) {
		t.Fatalf("pg_restore did not receive exact dump bytes")
	}

	// 4. Live restore runs pg_restore --clean against target DB
	liveRes, err := RestorePostgresFromBundle(ctx, rt, store, "blog-db", bundlePath, keyPath, false)
	if err != nil {
		t.Fatalf("RestorePostgresFromBundle live: %v", err)
	}
	if liveRes.Drill || !liveRes.Verified {
		t.Fatalf("unexpected live restore result: %+v", liveRes)
	}
}
