//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crushthenet/aura-server/pkg/client"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func runCmd(t *testing.T, dir string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s failed: %v\n%s", name, strings.Join(args, " "), err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func startDaemon(t *testing.T, binPath, dataDir, devInst, caddyAdmin, proxyHTTP string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(binPath,
		"--data-dir", dataDir,
		"--dev-instance", devInst,
		"--caddy-admin", caddyAdmin,
		"--proxy-http", proxyHTTP,
	)
	var logBuf bytes.Buffer
	cmd.Stdout = &logBuf
	cmd.Stderr = &logBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start aurad: %v", err)
	}

	sock := filepath.Join(dataDir, "aurad.sock")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			return cmd
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	t.Fatalf("aurad socket never appeared; logs:\n%s", logBuf.String())
	return nil
}

func fetchHello(t *testing.T, proxyHTTP, host string) (int, map[string]string, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://"+proxyHTTP+"/", nil)
	req.Host = host
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET http://%s/ (Host: %s): %v", proxyHTTP, host, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var data map[string]string
	_ = json.Unmarshal(body, &data)
	return resp.StatusCode, data, resp.Header.Get("X-Aura-Release")
}

func archiveRepo(t *testing.T, repoDir string) ([]byte, string) {
	t.Helper()
	sha := runCmd(t, repoDir, "git", "rev-parse", "HEAD")
	cmd := exec.Command("git", "-C", repoDir, "archive", "--format=tar.gz", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git archive: %v", err)
	}
	return out, sha
}

func TestMilestone1EndToEnd(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not installed")
	}

	ctx := context.Background()
	repoRoot, _ := filepath.Abs("../..")
	auradBin := filepath.Join(repoRoot, "bin", "aurad")
	if _, err := os.Stat(auradBin); err != nil {
		runCmd(t, repoRoot, "go", "build", "-o", auradBin, "./cmd/aurad")
	}

	devInst := fmt.Sprintf("itest-%d", time.Now().UnixNano())
	dataDir := t.TempDir()
	caddyAdminPort := freePort(t)
	proxyHTTPPort := freePort(t)
	caddyAdmin := fmt.Sprintf("http://127.0.0.1:%d", caddyAdminPort)
	proxyHTTP := fmt.Sprintf("127.0.0.1:%d", proxyHTTPPort)
	caddyName := "aura-caddy-" + devInst

	// Cleanup all containers labeled with this test's devInst on exit.
	t.Cleanup(func() {
		out, _ := exec.Command("docker", "ps", "-aq", "--filter", "label=aura.dev_instance="+devInst).Output()
		ids := strings.Fields(string(out))
		if len(ids) > 0 {
			args := append([]string{"rm", "-f"}, ids...)
			_ = exec.Command("docker", args...).Run()
		}
	})

	// Start isolated Caddy container on host loopback ephemeral ports.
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

	// Start aurad
	daemon := startDaemon(t, auradBin, dataDir, devInst, caddyAdmin, proxyHTTP)
	t.Cleanup(func() {
		if daemon != nil && daemon.Process != nil {
			_ = daemon.Process.Kill()
			_, _ = daemon.Process.Wait()
		}
	})

	rawTok, err := os.ReadFile(filepath.Join(dataDir, "dev.token"))
	if err != nil {
		t.Fatalf("read bootstrap token: %v", err)
	}
	cli := client.New(client.Config{
		Endpoint: "unix://" + filepath.Join(dataDir, "aurad.sock"),
		Token:    strings.TrimSpace(string(rawTok)),
	})

	// Create hello app
	app, err := cli.CreateApp(ctx, "hello", "hello.localhost", "")
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}

	// Prepare temporary Git repo from examples/hello with commits A, B, and broken C
	helloRepo := filepath.Join(dataDir, "hello-repo")
	runCmd(t, repoRoot, "cp", "-r", filepath.Join(repoRoot, "examples", "hello"), helloRepo)
	runCmd(t, helloRepo, "git", "init", "-b", "main")
	runCmd(t, helloRepo, "git", "config", "user.email", "test@example.com")
	runCmd(t, helloRepo, "git", "config", "user.name", "Aura Test")
	// Shorten readiness deadline for fast broken-C verification
	yamlPath := filepath.Join(helloRepo, "aura.yaml")
	yBytes, _ := os.ReadFile(yamlPath)
	_ = os.WriteFile(yamlPath, bytes.ReplaceAll(yBytes, []byte("deadline_seconds: 60"), []byte("deadline_seconds: 6")), 0o644)
	runCmd(t, helloRepo, "git", "add", ".")
	runCmd(t, helloRepo, "git", "commit", "-m", "release A")

	// Deploy A
	tarA, shaA := archiveRepo(t, helloRepo)
	srcA, err := cli.UploadSource(ctx, app.Name, bytes.NewReader(tarA), shaA, false, "")
	if err != nil {
		t.Fatalf("UploadSource A: %v", err)
	}
	opA, err := cli.StartDeployment(ctx, app.Name, srcA.ID, "")
	if err != nil {
		t.Fatalf("StartDeployment A: %v", err)
	}
	opA, err = cli.WaitOperation(ctx, opA.ID, 300*time.Millisecond)
	if err != nil || opA.Status != "succeeded" {
		t.Fatalf("Deploy A failed: %+v err=%v", opA, err)
	}
	relA := opA.TargetReleaseID

	status, body, marker := fetchHello(t, proxyHTTP, "hello.localhost")
	if status != 200 || body["version"] != "A" || marker != relA {
		t.Fatalf("expected version A (%s), got status=%d body=%v marker=%s", relA, status, body, marker)
	}

	// Commit B & deploy B
	mainPath := filepath.Join(helloRepo, "main.go")
	mBytes, _ := os.ReadFile(mainPath)
	_ = os.WriteFile(mainPath, bytes.ReplaceAll(mBytes, []byte(`const appVersion = "A"`), []byte(`const appVersion = "B"`)), 0o644)
	runCmd(t, helloRepo, "git", "commit", "-am", "release B")

	tarB, shaB := archiveRepo(t, helloRepo)
	srcB, _ := cli.UploadSource(ctx, app.Name, bytes.NewReader(tarB), shaB, false, "")
	opB, _ := cli.StartDeployment(ctx, app.Name, srcB.ID, "")
	opB, err = cli.WaitOperation(ctx, opB.ID, 300*time.Millisecond)
	if err != nil || opB.Status != "succeeded" {
		t.Fatalf("Deploy B failed: %+v err=%v", opB, err)
	}
	relB := opB.TargetReleaseID

	status, body, marker = fetchHello(t, proxyHTTP, "hello.localhost")
	if status != 200 || body["version"] != "B" || marker != relB {
		t.Fatalf("expected version B (%s), got status=%d body=%v marker=%s", relB, status, body, marker)
	}

	// Commit broken C (readyz always returns 503) & verify B keeps serving
	mBytes, _ = os.ReadFile(mainPath)
	brokenMain := bytes.ReplaceAll(mBytes, []byte(`const appVersion = "B"`), []byte(`const appVersion = "C"`))
	brokenMain = bytes.ReplaceAll(brokenMain, []byte(`readyMode := os.Getenv("READY_MODE")`), []byte(`readyMode := "fail"`))
	_ = os.WriteFile(mainPath, brokenMain, 0o644)
	runCmd(t, helloRepo, "git", "commit", "-am", "broken release C")

	tarC, shaC := archiveRepo(t, helloRepo)
	srcC, _ := cli.UploadSource(ctx, app.Name, bytes.NewReader(tarC), shaC, false, "")
	opC, _ := cli.StartDeployment(ctx, app.Name, srcC.ID, "")
	opC, err = cli.WaitOperation(ctx, opC.ID, 300*time.Millisecond)
	if err != nil || opC.Status != "failed" || opC.ErrorCode != "READINESS_TIMEOUT" {
		t.Fatalf("expected broken C to fail with READINESS_TIMEOUT, got: %+v err=%v", opC, err)
	}

	status, body, marker = fetchHello(t, proxyHTTP, "hello.localhost")
	if status != 200 || body["version"] != "B" || marker != relB {
		t.Fatalf("expected B (%s) to still serve after broken C, got status=%d body=%v marker=%s", relB, status, body, marker)
	}

	// Rollback to A without rebuilding
	opRB, err := cli.StartRollback(ctx, app.Name, relA, "")
	if err != nil {
		t.Fatalf("StartRollback: %v", err)
	}
	opRB, err = cli.WaitOperation(ctx, opRB.ID, 300*time.Millisecond)
	if err != nil || opRB.Status != "succeeded" {
		t.Fatalf("Rollback to A failed: %+v err=%v", opRB, err)
	}
	status, body, marker = fetchHello(t, proxyHTTP, "hello.localhost")
	if status != 200 || body["version"] != "A" || marker != relA {
		t.Fatalf("expected version A (%s) after rollback, got status=%d body=%v marker=%s", relA, status, body, marker)
	}

	// Unknown hostname must return 404
	uStatus, _, _ := fetchHello(t, proxyHTTP, "unknown.localhost")
	if uStatus != 404 {
		t.Fatalf("expected 404 for unknown host, got %d", uStatus)
	}

	// Restart aurad and confirm A remains active and serving
	_ = daemon.Process.Signal(os.Interrupt)
	_, _ = daemon.Process.Wait()
	daemon = startDaemon(t, auradBin, dataDir, devInst, caddyAdmin, proxyHTTP)

	status, body, marker = fetchHello(t, proxyHTTP, "hello.localhost")
	if status != 200 || body["version"] != "A" || marker != relA {
		t.Fatalf("expected version A (%s) after daemon restart, got status=%d body=%v marker=%s", relA, status, body, marker)
	}
}
