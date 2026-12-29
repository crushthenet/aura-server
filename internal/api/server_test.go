package api

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/crushthenet/aura-core/webkit"
	"github.com/crushthenet/aura-server/internal/deploy"
	"github.com/crushthenet/aura-server/internal/docker"
	"github.com/crushthenet/aura-server/internal/events"
	"github.com/crushthenet/aura-server/internal/jobs"
	"github.com/crushthenet/aura-server/internal/policy"
	"github.com/crushthenet/aura-server/internal/proxy"
	"github.com/crushthenet/aura-server/internal/state"
	"github.com/crushthenet/aura-server/pkg/client"
)

func TestAPIAuthIdempotencyAndEvents(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	store, err := state.Open(ctx, filepath.Join(tmpDir, "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srvRec, _ := store.EnsureServer(ctx, "srv_api", "api-01", "unit")
	adminTok, _ := state.GenerateToken()
	readTok, _ := state.GenerateToken()
	_, _ = store.CreateAPIToken(ctx, "operator", adminTok, []string{policy.ScopeAdmin})
	_, _ = store.CreateAPIToken(ctx, "viewer", readTok, []string{policy.ScopeRead})

	bus := events.NewBus(store)
	eng := deploy.NewEngine(deploy.Config{ServerID: srvRec.ID, DataDir: tmpDir}, store, docker.NewCLIRuntime(), proxy.NewCaddyClient("", ""), bus, jobs.NewCoordinator(1))

	webSrv := webkit.New(webkit.Config{})
	NewHandler(srvRec.ID, tmpDir, store, eng, docker.NewCLIRuntime(), bus, nil).RegisterRoutes(webSrv)
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	// 1. Unauthorized fails with 401
	unauthCli := client.New(client.Config{Endpoint: ts.URL})
	if _, err := unauthCli.GetServer(ctx); err == nil {
		t.Fatal("expected 401 for missing token")
	}

	// 2. Read-only token can read server but cannot create apps (403)
	readCli := client.New(client.Config{Endpoint: ts.URL, Token: readTok})
	if _, err := readCli.GetServer(ctx); err != nil {
		t.Fatalf("read token should access /v1/server: %v", err)
	}
	if _, err := readCli.CreateApp(ctx, "hello", "", "k1"); err == nil {
		t.Fatal("expected 403 for read-only token creating app")
	}

	// 3. Idempotent create app: same key+payload replays 201; same key+different payload returns 409
	adminCli := client.New(client.Config{Endpoint: ts.URL, Token: adminTok})
	a1, err := adminCli.CreateApp(ctx, "hello", "hello.localhost", "idem-create-1")
	if err != nil {
		t.Fatalf("create app failed: %v", err)
	}
	a2, err := adminCli.CreateApp(ctx, "hello", "hello.localhost", "idem-create-1")
	if err != nil {
		t.Fatalf("idempotent replay failed: %v", err)
	}
	if a1.ID != a2.ID {
		t.Fatalf("expected identical replayed app ID: %s vs %s", a1.ID, a2.ID)
	}
	if _, err := adminCli.CreateApp(ctx, "other", "other.localhost", "idem-create-1"); err == nil {
		t.Fatal("expected 409 IDEMPOTENCY_CONFLICT for key reuse with different payload")
	}

	// 4. Event stream replay with cursor
	ev1, _ := bus.Emit(ctx, state.Event{ServerID: srvRec.ID, Type: "test.one", Message: "first"})
	ev2, _ := bus.Emit(ctx, state.Event{ServerID: srvRec.ID, Type: "test.two", Message: "second"})

	var seen []client.Event
	err = adminCli.StreamEvents(ctx, ev1.ID, true, func(ev client.Event) error {
		seen = append(seen, ev)
		return nil
	})
	if err != nil {
		t.Fatalf("stream events failed: %v", err)
	}
	if len(seen) != 1 || seen[0].ID != ev2.ID {
		t.Fatalf("expected only event %d after cursor %d, got: %+v", ev2.ID, ev1.ID, seen)
	}

	// 5. Config revision history (key diffs only) & rollback
	if _, err := adminCli.SetConfig(ctx, "hello", map[string]string{"A": "1", "B": "2"}, nil, "cfg-1"); err != nil {
		t.Fatalf("SetConfig 1: %v", err)
	}
	if _, err := adminCli.SetConfig(ctx, "hello", map[string]string{"C": "3"}, []string{"B"}, "cfg-2"); err != nil {
		t.Fatalf("SetConfig 2: %v", err)
	}
	revs, err := adminCli.ListConfigRevisions(ctx, "hello")
	if err != nil || len(revs) < 3 {
		t.Fatalf("expected >=3 config revisions, got %+v err=%v", revs, err)
	}
	if len(revs[0].AddedKeys) != 1 || revs[0].AddedKeys[0] != "C" || len(revs[0].RemovedKeys) != 1 || revs[0].RemovedKeys[0] != "B" {
		t.Fatalf("unexpected key diff on latest rev: %+v", revs[0])
	}
	rbCfg, err := adminCli.RollbackConfig(ctx, "hello", 2, "cfg-rb-1")
	if err != nil || len(rbCfg.Keys) != 2 || rbCfg.Keys[0] != "A" || rbCfg.Keys[1] != "B" {
		t.Fatalf("unexpected rollback config result: %+v err=%v", rbCfg, err)
	}
}
