package api

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/crushthenet/aura-core/webkit"
	"github.com/crushthenet/aura-server/internal/deploy"
	"github.com/crushthenet/aura-server/internal/docker"
	"github.com/crushthenet/aura-server/internal/events"
	"github.com/crushthenet/aura-server/internal/jobs"
	"github.com/crushthenet/aura-server/internal/policy"
	"github.com/crushthenet/aura-server/internal/proxy"
	"github.com/crushthenet/aura-server/internal/services"
	"github.com/crushthenet/aura-server/internal/state"
	"github.com/crushthenet/aura-server/pkg/client"
)

type noopServiceRuntime struct{}

func (noopServiceRuntime) Build(context.Context, docker.BuildRequest) (string, string, error) {
	return "", "", nil
}
func (noopServiceRuntime) EnsureNetwork(context.Context, string, string, string, string) error {
	return nil
}
func (noopServiceRuntime) ConnectNetwork(context.Context, string, string) error    { return nil }
func (noopServiceRuntime) DisconnectNetwork(context.Context, string, string) error { return nil }
func (noopServiceRuntime) RemoveNetwork(context.Context, string) error             { return nil }
func (noopServiceRuntime) EnsureVolume(context.Context, string, string, string, string) error {
	return nil
}
func (noopServiceRuntime) RemoveVolume(context.Context, string) error { return nil }
func (noopServiceRuntime) RunCandidate(context.Context, docker.RunRequest) (string, int, error) {
	return "", 0, nil
}
func (noopServiceRuntime) RunWorker(context.Context, docker.RunRequest) (string, error) {
	return "", nil
}
func (noopServiceRuntime) RunService(_ context.Context, req docker.ServiceRunRequest) (string, error) {
	return "cid-" + req.Name, nil
}
func (noopServiceRuntime) StartContainer(context.Context, string) error                { return nil }
func (noopServiceRuntime) StopContainer(context.Context, string, time.Duration) error  { return nil }
func (noopServiceRuntime) StopAndRemove(context.Context, string, time.Duration) error  { return nil }
func (noopServiceRuntime) Exec(context.Context, string, []string) (string, error)      { return "ok", nil }
func (noopServiceRuntime) ExecBytes(context.Context, string, []string) ([]byte, error) { return []byte("PGDMP-noop"), nil }
func (noopServiceRuntime) ExecWithInput(context.Context, string, []byte, []string) (string, error) {
	return "ok", nil
}
func (noopServiceRuntime) RemoveImage(context.Context, string) error                   { return nil }
func (noopServiceRuntime) ImageExists(context.Context, string) (bool, error)           { return true, nil }
func (noopServiceRuntime) ListManagedContainers(context.Context, string, string) ([]docker.ContainerInfo, error) {
	return nil, nil
}
func (noopServiceRuntime) Logs(context.Context, string, int, string) (string, error) { return "", nil }

func TestServicesAPIEndToEnd(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	store, err := state.Open(ctx, filepath.Join(tmpDir, "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srvRec, _ := store.EnsureServer(ctx, "srv_svc", "svc-01", "unit")
	box, err := state.OpenOrCreateSecretBox(filepath.Join(tmpDir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	adminTok, _ := state.GenerateToken()
	_, _ = store.CreateAPIToken(ctx, "operator", adminTok, []string{policy.ScopeAdmin})

	bus := events.NewBus(store)
	rt := noopServiceRuntime{}
	eng := deploy.NewEngine(deploy.Config{ServerID: srvRec.ID, DataDir: tmpDir, SecretBox: box}, store, rt, proxy.NewCaddyClient("", ""), bus, jobs.NewCoordinator(1))
	svcMgr := services.NewManager(services.Config{
		ServerID:      srvRec.ID,
		DevInstance:   "unit",
		SecretBox:     box,
		ReadyTimeout:  time.Second,
		ProbeInterval: 10 * time.Millisecond,
	}, store, rt, bus)

	webSrv := webkit.New(webkit.Config{})
	h := NewHandler(srvRec.ID, tmpDir, store, eng, rt, bus, nil)
	h.ConfigureM2(box, "aura", "", "")
	h.ConfigureServices(svcMgr)
	h.RegisterRoutes(webSrv)
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	cli := client.New(client.Config{Endpoint: ts.URL, Token: adminTok})

	// Create app + postgres service
	if _, err := cli.CreateApp(ctx, "shop", "shop.localhost", "app-1"); err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	svc, err := cli.CreateService(ctx, client.CreateServiceRequest{Name: "shop-db", Kind: "postgres"}, "svc-create-1")
	if err != nil {
		t.Fatalf("CreateService: %v", err)
	}
	if svc.Name != "shop-db" || svc.Status != "running" {
		t.Fatalf("unexpected service: %+v", svc)
	}

	// List & Get
	list, err := cli.ListServices(ctx, "postgres")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListServices: len=%d err=%v", len(list), err)
	}

	// Link
	linkRes, err := cli.LinkService(ctx, "shop-db", "shop", "DATABASE_URL", false, "svc-link-1")
	if err != nil {
		t.Fatalf("LinkService: %v", err)
	}
	if linkRes.Link.EnvKey != "DATABASE_URL" || linkRes.ConfigRevision < 2 {
		t.Fatalf("unexpected link response: %+v", linkRes)
	}

	info, err := cli.GetService(ctx, "shop-db")
	if err != nil || len(info.Links) != 1 || info.Links[0].AppName != "shop" {
		t.Fatalf("GetService: %+v err=%v", info, err)
	}

	// Backup includes Postgres dump, and restore drill works end-to-end via API
	bkpRec, err := cli.CreateBackup(ctx, "bkp-with-pg-1")
	if err != nil {
		t.Fatalf("CreateBackup with postgres: %v", err)
	}
	if _, err := cli.RestoreService(ctx, "shop-db", bkpRec.ID, false, false, "svc-restore-noconfirm"); err == nil {
		t.Fatal("expected live restore without confirm=true to fail")
	}
	drillRes, err := cli.RestoreService(ctx, "shop-db", bkpRec.ID, true, false, "svc-restore-drill-1")
	if err != nil || !drillRes.Drill || !drillRes.Verified {
		t.Fatalf("RestoreService drill failed: %+v err=%v", drillRes, err)
	}

	// Destroy while linked must return conflict
	if err := cli.DestroyService(ctx, "shop-db", false, "svc-del-fail"); err == nil {
		t.Fatal("expected error destroying linked service")
	}

	// Unlink then destroy
	if _, err := cli.UnlinkService(ctx, "shop-db", "shop", false, "svc-unlink-1"); err != nil {
		t.Fatalf("UnlinkService: %v", err)
	}
	if err := cli.DestroyService(ctx, "shop-db", true, "svc-del-ok"); err != nil {
		t.Fatalf("DestroyService: %v", err)
	}
}
