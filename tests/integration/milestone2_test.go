//go:build integration

package integration

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crushthenet/aura-server/pkg/client"
)

func TestMilestone2GitPushConfigAndLifecycle(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}

	ctx := context.Background()
	repoRoot, _ := filepath.Abs("../..")
	auradBin := filepath.Join(repoRoot, "bin", "aurad")
	auraBin := filepath.Join(repoRoot, "bin", "aura")
	runCmd(t, repoRoot, "go", "build", "-o", auradBin, "./cmd/aurad")
	runCmd(t, repoRoot, "go", "build", "-o", auraBin, "./cmd/aura")

	devInst := fmt.Sprintf("itest-m2-%d", time.Now().UnixNano())
	dataDir := t.TempDir()
	caddyAdminPort := freePort(t)
	proxyHTTPPort := freePort(t)
	caddyAdmin := fmt.Sprintf("http://127.0.0.1:%d", caddyAdminPort)
	proxyHTTP := fmt.Sprintf("127.0.0.1:%d", proxyHTTPPort)
	caddyName := "aura-caddy-" + devInst

	t.Cleanup(func() {
		out, _ := exec.Command("docker", "ps", "-aq", "--filter", "label=aura.dev_instance="+devInst).Output()
		if ids := strings.Fields(string(out)); len(ids) > 0 {
			_ = exec.Command("docker", append([]string{"rm", "-f"}, ids...)...).Run()
		}
		netOut, _ := exec.Command("docker", "network", "ls", "-q", "--filter", "label=aura.dev_instance="+devInst).Output()
		if nids := strings.Fields(string(netOut)); len(nids) > 0 {
			_ = exec.Command("docker", append([]string{"network", "rm"}, nids...)...).Run()
		}
	})

	caddyCmd := fmt.Sprintf(`{"admin":{"listen":"127.0.0.1:%d"}}`, caddyAdminPort)
	cfgPath := filepath.Join(dataDir, "caddy-init.json")
	_ = os.WriteFile(cfgPath, []byte(caddyCmd), 0o644)
	runCmd(t, repoRoot, "docker", "run", "-d",
		"--name", caddyName,
		"--network", "host",
		"--label", "aura.managed=true",
		"--label", "aura.dev_instance="+devInst,
		"-v", cfgPath+":/etc/caddy/init.json:ro",
		"caddy:2-alpine", "caddy", "run", "--config", "/etc/caddy/init.json",
	)
	time.Sleep(1500 * time.Millisecond)

	// Start aurad with AURA_BIN pointing at our built aura binary so post-receive hooks invoke it directly.
	cmd := exec.Command(auradBin,
		"--data-dir", dataDir,
		"--dev-instance", devInst,
		"--caddy-admin", caddyAdmin,
		"--proxy-http", proxyHTTP,
	)
	cmd.Env = append(os.Environ(), "AURA_BIN="+auraBin)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	sock := filepath.Join(dataDir, "aurad.sock")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	rawTok, _ := os.ReadFile(filepath.Join(dataDir, "dev.token"))
	cli := client.New(client.Config{
		Endpoint: "unix://" + sock,
		Token:    strings.TrimSpace(string(rawTok)),
	})

	// 1. Create app (initializes bare repo + post-receive hook) & set encrypted config
	app, err := cli.CreateApp(ctx, "hello", "hello.localhost", "")
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	cfgSum, err := cli.SetConfig(ctx, app.Name, map[string]string{"GREETING_SECRET": "topsecret"}, nil, "")
	if err != nil || len(cfgSum.Keys) != 1 || cfgSum.Keys[0] != "GREETING_SECRET" {
		t.Fatalf("SetConfig failed: %+v err=%v", cfgSum, err)
	}

	// 2. Push directly to the bare repo via git push -> triggers post-receive -> aura git-dispatch -> live deploy!
	helloRepo := filepath.Join(dataDir, "hello-work")
	runCmd(t, repoRoot, "cp", "-r", filepath.Join(repoRoot, "examples", "hello"), helloRepo)
	runCmd(t, helloRepo, "git", "init", "-b", "main")
	runCmd(t, helloRepo, "git", "config", "user.email", "test@example.com")
	runCmd(t, helloRepo, "git", "config", "user.name", "Aura Test")
	runCmd(t, helloRepo, "git", "add", ".")
	runCmd(t, helloRepo, "git", "commit", "-m", "git push release")
	bareRepo := filepath.Join(dataDir, "repos", "hello.git")
	runCmd(t, helloRepo, "git", "remote", "add", "aura", bareRepo)
	pushOut := runCmd(t, helloRepo, "git", "push", "aura", "main")
	if !strings.Contains(pushOut, "queued deployment operation") {
		t.Fatalf("expected post-receive hook to queue deployment, got:\n%s", pushOut)
	}

	// Wait for the git-pushed release to become active
	waitDeadline := time.Now().Add(30 * time.Second)
	active := false
	for time.Now().Before(waitDeadline) {
		rels, err := cli.ListReleases(ctx, app.Name)
		if err == nil && len(rels) > 0 && rels[0].Status == "active" {
			active = true
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	if !active {
		rels, _ := cli.ListReleases(ctx, app.Name)
		var evs []client.Event
		_ = cli.StreamEvents(ctx, 0, true, func(ev client.Event) error {
			evs = append(evs, ev)
			return nil
		})
		t.Fatalf("release did not become active in time; releases=%+v events=%+v", rels, evs)
	}

	status, body, _ := fetchHello(t, proxyHTTP, "hello.localhost")
	if status != 200 || body["version"] != "A" {
		t.Fatalf("expected git-pushed app to serve version A, got status=%d body=%v", status, body)
	}

	// 3. Stop app -> returns 404; Start app -> returns 200 again!
	if err := cli.StopApp(ctx, app.Name, ""); err != nil {
		t.Fatalf("StopApp: %v", err)
	}
	status, _, _ = fetchHello(t, proxyHTTP, "hello.localhost")
	if status != 404 {
		t.Fatalf("expected 404 while stopped, got %d", status)
	}

	opStart, err := cli.StartApp(ctx, app.Name, "")
	if err != nil {
		t.Fatalf("StartApp: %v", err)
	}
	opStart, err = cli.WaitOperation(ctx, opStart.ID, 300*time.Millisecond)
	if err != nil || opStart.Status != "succeeded" {
		t.Fatalf("StartApp operation failed: %+v err=%v", opStart, err)
	}
	status, body, _ = fetchHello(t, proxyHTTP, "hello.localhost")
	if status != 200 || body["version"] != "A" {
		t.Fatalf("expected 200 after StartApp, got status=%d body=%v", status, body)
	}
}
