package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/crushthenet/aura-server/pkg/client"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	cli := newClient()
	ctx := context.Background()

	switch os.Args[1] {
	case "server":
		srv, err := cli.GetServer(ctx)
		dieIf(err)
		printJSON(srv)
	case "status":
		handleStatus(ctx, cli, os.Args[2:])
	case "apps":
		handleApps(ctx, cli, os.Args[2:])
	case "deploy":
		handleDeploy(ctx, cli, os.Args[2:])
	case "releases":
		handleReleases(ctx, cli, os.Args[2:])
	case "rollback":
		handleRollback(ctx, cli, os.Args[2:])
	case "config":
		handleConfig(ctx, cli, os.Args[2:])
	case "stop", "start", "restart":
		handleLifecycle(ctx, cli, os.Args[1], os.Args[2:])
	case "keys":
		handleKeys(ctx, cli, os.Args[2:])
	case "domains":
		handleDomains(ctx, cli, os.Args[2:])
	case "postgres", "pg":
		handlePostgres(ctx, cli, os.Args[2:])
	case "backup":
		handleBackup(ctx, cli, os.Args[2:])
	case "blueprint":
		handleBlueprint(ctx, cli, os.Args[2:])
	case "restore":
		handleRestore(ctx, os.Args[2:])
	case "logs":
		handleLogs(ctx, cli, os.Args[2:])
	case "events":
		handleEvents(ctx, cli, os.Args[2:])
	case "git-shell":
		handleGitShell(os.Args[2:])
	case "git-dispatch":
		handleGitDispatch(ctx, os.Args[2:])
	case "doctor":
		handleDoctor(os.Args[2:])
	case "install", "harden":
		handleInstallOrHarden(os.Args[1], os.Args[2:])
	case "access":
		handleAccess(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func newClient() *client.Client {
	endpoint := os.Getenv("AURA_ENDPOINT")
	if endpoint == "" {
		dataDir := os.Getenv("AURA_DATA_DIR")
		if dataDir == "" {
			dataDir = ".aura-dev"
		}
		endpoint = "unix://" + filepath.Join(dataDir, "aurad.sock")
	}
	token := os.Getenv("AURA_TOKEN")
	if token == "" {
		tokenPath := os.Getenv("AURA_TOKEN_FILE")
		if tokenPath == "" {
			dataDir := os.Getenv("AURA_DATA_DIR")
			if dataDir == "" {
				dataDir = ".aura-dev"
			}
			tokenPath = filepath.Join(dataDir, "dev.token")
		}
		if raw, err := os.ReadFile(tokenPath); err == nil {
			token = strings.TrimSpace(string(raw))
		}
	}
	return client.New(client.Config{Endpoint: endpoint, Token: token})
}

func handleApps(ctx context.Context, cli *client.Client, args []string) {
	if len(args) == 0 || args[0] == "list" {
		apps, err := cli.ListApps(ctx)
		dieIf(err)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tHOST\tACTIVE RELEASE\tSTATUS")
		for _, a := range apps {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Name, a.DefaultHost, a.ActiveReleaseID, a.Status)
		}
		_ = tw.Flush()
		return
	}
	if args[0] == "create" {
		fs := flag.NewFlagSet("apps create", flag.ExitOnError)
		host := fs.String("host", "", "Optional hostname (defaults to <name>.localhost)")
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: aura apps create <name> [--host <hostname>]")
			os.Exit(2)
		}
		name := args[1]
		_ = fs.Parse(args[2:])
		app, err := cli.CreateApp(ctx, name, *host, "")
		dieIf(err)
		fmt.Printf("Created app %s (%s) host=%s\n", app.Name, app.ID, app.DefaultHost)
		return
	}
	fmt.Fprintf(os.Stderr, "unknown apps subcommand %q\n", args[0])
	os.Exit(2)
}

func handleDeploy(ctx context.Context, cli *client.Client, args []string) {
	if len(args) < 1 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(os.Stderr, "usage: aura deploy <app> --source <dir> [--maintenance-mode] [--wait]")
		return
	}
	appName := args[0]
	fs := flag.NewFlagSet("deploy", flag.ExitOnError)
	srcDir := fs.String("source", ".", "Path to source git repo")
	maint := fs.Bool("maintenance-mode", false, "Allow stopping active container before cutover for single_writer volumes")
	wait := fs.Bool("wait", true, "Wait for deployment completion")
	_ = fs.Parse(args[1:])

	archiveBytes, commitSHA, dirty, err := packageGitSource(*srcDir)
	dieIf(err)
	if commitSHA != "" {
		fmt.Printf("Packaging commit %s from %s\n", commitSHA, *srcDir)
	}
	if dirty {
		fmt.Fprintln(os.Stderr, "Warning: working tree has uncommitted edits; deploying tracked HEAD commit only.")
	}

	src, err := cli.UploadSource(ctx, appName, bytes.NewReader(archiveBytes), commitSHA, dirty, "")
	dieIf(err)
	op, err := cli.StartDeploymentWithOpts(ctx, appName, src.ID, *maint, "")
	dieIf(err)
	fmt.Printf("Deployment %s queued (source %s)\n", op.ID, src.ID)

	if *wait {
		finalOp, err := cli.WaitOperation(ctx, op.ID, 300*time.Millisecond)
		dieIf(err)
		if finalOp.Status != "succeeded" {
			fmt.Fprintf(os.Stderr, "Deployment %s %s [%s]: %s\n", finalOp.ID, finalOp.Status, finalOp.ErrorCode, finalOp.ErrorMessage)
			os.Exit(1)
		}
		fmt.Printf("Deployment %s succeeded (release %s)\n", finalOp.ID, finalOp.TargetReleaseID)
	}
}

func handleReleases(ctx context.Context, cli *client.Client, args []string) {
	if len(args) < 2 || args[0] != "list" {
		fmt.Fprintln(os.Stderr, "usage: aura releases list <app>")
		os.Exit(2)
	}
	rels, err := cli.ListReleases(ctx, args[1])
	dieIf(err)
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RELEASE\tSEQ\tCOMMIT\tSTATUS\tROLLBACK")
	for _, r := range rels {
		sha := r.CommitSHA
		if len(sha) > 8 {
			sha = sha[:8]
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%v\n", r.ID, r.Sequence, sha, r.Status, r.RollbackEligible)
	}
	_ = tw.Flush()
}

func handleRollback(ctx context.Context, cli *client.Client, args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: aura rollback <app> --release <rel_id> [--wait]")
		os.Exit(2)
	}
	appName := args[0]
	fs := flag.NewFlagSet("rollback", flag.ExitOnError)
	relID := fs.String("release", "", "Target release ID")
	wait := fs.Bool("wait", true, "Wait for rollback completion")
	_ = fs.Parse(args[1:])
	if *relID == "" {
		fmt.Fprintln(os.Stderr, "--release is required")
		os.Exit(2)
	}
	op, err := cli.StartRollback(ctx, appName, *relID, "")
	dieIf(err)
	fmt.Printf("Rollback %s queued to release %s\n", op.ID, *relID)
	if *wait {
		finalOp, err := cli.WaitOperation(ctx, op.ID, 300*time.Millisecond)
		dieIf(err)
		if finalOp.Status != "succeeded" {
			fmt.Fprintf(os.Stderr, "Rollback %s %s [%s]: %s\n", finalOp.ID, finalOp.Status, finalOp.ErrorCode, finalOp.ErrorMessage)
			os.Exit(1)
		}
		fmt.Printf("Rollback %s succeeded (active release %s)\n", finalOp.ID, finalOp.TargetReleaseID)
	}
}

func handleLogs(ctx context.Context, cli *client.Client, args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: aura logs <app> [--tail N] [--since ...] [--release ...]")
		os.Exit(2)
	}
	appName := args[0]
	fs := flag.NewFlagSet("logs", flag.ExitOnError)
	tail := fs.Int("tail", 50, "Number of lines")
	since := fs.String("since", "", "Duration or timestamp")
	rel := fs.String("release", "", "Release ID")
	_ = fs.Parse(args[1:])

	resp, err := cli.GetLogs(ctx, appName, *rel, *tail, *since)
	dieIf(err)
	fmt.Print(resp.Logs)
}

func handleEvents(ctx context.Context, cli *client.Client, args []string) {
	fs := flag.NewFlagSet("events", flag.ExitOnError)
	after := fs.Int64("after", 0, "Resume after event ID")
	once := fs.Bool("once", false, "Print backlog and exit")
	_ = fs.Parse(args)

	err := cli.StreamEvents(ctx, *after, *once, func(ev client.Event) error {
		b, _ := json.Marshal(ev)
		fmt.Println(string(b))
		return nil
	})
	dieIf(err)
}

// packageGitSource packages a clean tracked snapshot from HEAD if dir is a Git repo,
// otherwise creates a filtered tar.gz of the directory.
func packageGitSource(dir string) ([]byte, string, bool, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, "", false, err
	}
	shaCmd := exec.Command("git", "-C", absDir, "rev-parse", "HEAD")
	if out, err := shaCmd.Output(); err == nil {
		sha := strings.TrimSpace(string(out))
		statusOut, _ := exec.Command("git", "-C", absDir, "status", "--porcelain").Output()
		dirty := len(bytes.TrimSpace(statusOut)) > 0

		archCmd := exec.Command("git", "-C", absDir, "archive", "--format=tar.gz", "HEAD")
		var buf bytes.Buffer
		archCmd.Stdout = &buf
		archCmd.Stderr = os.Stderr
		if err := archCmd.Run(); err != nil {
			return nil, "", false, fmt.Errorf("git archive failed: %w", err)
		}
		return buf.Bytes(), sha, dirty, nil
	}

	// Non-git directory fallback.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	err = filepath.Walk(absDir, func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(absDir, p)
		if err != nil || rel == "." {
			return err
		}
		if strings.HasPrefix(rel, ".git") || strings.HasPrefix(rel, ".env") || strings.HasPrefix(rel, ".aura-dev") {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if info.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, f)
		_ = f.Close()
		return copyErr
	})
	if err != nil {
		return nil, "", false, err
	}
	if err := tw.Close(); err != nil {
		return nil, "", false, err
	}
	if err := gz.Close(); err != nil {
		return nil, "", false, err
	}
	return buf.Bytes(), "", false, nil
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

func dieIf(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `aura — Aura Server CLI

Usage:
  aura server
  aura apps list
  aura apps create <name> [--host <hostname>]
  aura deploy <app> --source <dir> [--wait]
  aura releases list <app>
  aura rollback <app> --release <release_id> [--wait]
  aura logs <app> [--tail 50] [--since 1h] [--release <release_id>]
  aura events [--after 0] [--once]
  aura postgres list|create|info|link|unlink|start|stop|restore|destroy`)
}
