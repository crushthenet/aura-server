package main

import (
	"bufio"
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/crushthenet/aura-server/internal/backup"
	"github.com/crushthenet/aura-server/internal/gitreceive"
	"github.com/crushthenet/aura-server/internal/vps"
	"github.com/crushthenet/aura-server/pkg/client"
)

func handleStatus(ctx context.Context, cli *client.Client, args []string) {
	srv, err := cli.GetServer(ctx)
	dieIf(err)
	apps, err := cli.ListApps(ctx)
	dieIf(err)

	filter := ""
	if len(args) > 0 {
		filter = args[0]
	}

	fmt.Printf("Server: %s (%s) health=%s desired=%d applied=%d\n",
		srv.Name, srv.ID, srv.Health, srv.DesiredRevision, srv.AppliedRevision)

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "APP\tHOST\tSTATUS\tACTIVE RELEASE")
	for _, a := range apps {
		if filter != "" && a.Name != filter && a.ID != filter {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Name, a.DefaultHost, a.Status, a.ActiveReleaseID)
	}
	_ = tw.Flush()
}

func handleConfig(ctx context.Context, cli *client.Client, args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: aura config <list|set> <app> [--unset KEY]")
		os.Exit(2)
	}
	sub, appName := args[0], args[1]
	switch sub {
	case "list":
		cfg, err := cli.GetConfig(ctx, appName)
		dieIf(err)
		fmt.Printf("Config revision %d (sha256=%s):\n", cfg.Revision, cfg.SHA256[:12])
		for _, k := range cfg.Keys {
			fmt.Printf("  %s=[REDACTED]\n", k)
		}
	case "set":
		// Reads KEY=VALUE lines from stdin (never CLI arguments so secrets stay out of ps/history).
		fs := flag.NewFlagSet("config set", flag.ExitOnError)
		unsetCSV := fs.String("unset", "", "Comma-separated keys to remove")
		_ = fs.Parse(args[2:])

		setMap := map[string]string{}
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				fmt.Fprintf(os.Stderr, "invalid line (expected KEY=VALUE): %q\n", line)
				os.Exit(2)
			}
			setMap[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
		var unset []string
		if *unsetCSV != "" {
			for _, k := range strings.Split(*unsetCSV, ",") {
				if trimmed := strings.TrimSpace(k); trimmed != "" {
					unset = append(unset, trimmed)
				}
			}
		}
		cfg, err := cli.SetConfig(ctx, appName, setMap, unset, "")
		dieIf(err)
		fmt.Printf("Updated config for %s -> revision %d (%d keys stored encrypted)\n", appName, cfg.Revision, len(cfg.Keys))
	default:
		fmt.Fprintf(os.Stderr, "unknown config subcommand %q\n", sub)
		os.Exit(2)
	}
}

func handleLifecycle(ctx context.Context, cli *client.Client, action string, args []string) {
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "usage: aura %s <app>\n", action)
		os.Exit(2)
	}
	appName := args[0]
	switch action {
	case "stop":
		dieIf(cli.StopApp(ctx, appName, ""))
		fmt.Printf("Stopped app %s\n", appName)
	case "start":
		op, err := cli.StartApp(ctx, appName, "")
		dieIf(err)
		finalOp, err := cli.WaitOperation(ctx, op.ID, 300*time.Millisecond)
		dieIf(err)
		if finalOp.Status != "succeeded" {
			fmt.Fprintf(os.Stderr, "Start failed [%s]: %s\n", finalOp.ErrorCode, finalOp.ErrorMessage)
			os.Exit(1)
		}
		fmt.Printf("Started app %s (release %s)\n", appName, finalOp.TargetReleaseID)
	case "restart":
		op, err := cli.RestartApp(ctx, appName, "")
		dieIf(err)
		finalOp, err := cli.WaitOperation(ctx, op.ID, 300*time.Millisecond)
		dieIf(err)
		if finalOp.Status != "succeeded" {
			fmt.Fprintf(os.Stderr, "Restart failed [%s]: %s\n", finalOp.ErrorCode, finalOp.ErrorMessage)
			os.Exit(1)
		}
		fmt.Printf("Restarted app %s (release %s)\n", appName, finalOp.TargetReleaseID)
	}
}

func handleKeys(ctx context.Context, cli *client.Client, args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: aura keys <list|add|revoke> <app> ...")
		os.Exit(2)
	}
	sub, appName := args[0], args[1]
	switch sub {
	case "list":
		keys, err := cli.ListDeployKeys(ctx, appName)
		dieIf(err)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tBRANCH\tFINGERPRINT")
		for _, k := range keys {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", k.ID, k.Name, k.Branch, k.Fingerprint)
		}
		_ = tw.Flush()
	case "add":
		fs := flag.NewFlagSet("keys add", flag.ExitOnError)
		name := fs.String("name", "default", "Key display name")
		branch := fs.String("branch", "main", "Allowed Git branch")
		pubFile := fs.String("file", "", "Path to SSH public key file (or reads stdin)")
		_ = fs.Parse(args[2:])
		var raw []byte
		var err error
		if *pubFile != "" {
			raw, err = os.ReadFile(*pubFile)
		} else {
			raw, err = os.ReadFile("/dev/stdin")
		}
		dieIf(err)
		k, err := cli.AddDeployKey(ctx, appName, *name, *branch, string(raw), "")
		dieIf(err)
		fmt.Printf("Added deploy key %s (%s) for %s branch=%s\n", k.ID, k.Fingerprint, appName, k.Branch)
	case "revoke":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: aura keys revoke <app> <key_id>")
			os.Exit(2)
		}
		dieIf(cli.RevokeDeployKey(ctx, appName, args[2]))
		fmt.Printf("Revoked deploy key %s\n", args[2])
	}
}

// handleGitShell is invoked via SSH authorized_keys command="..." to restrict access to git-receive-pack.
func handleGitShell(args []string) {
	fs := flag.NewFlagSet("git-shell", flag.ExitOnError)
	dataDir := fs.String("data-dir", ".aura-dev", "Aura data dir")
	appName := fs.String("app", "", "Allowed app name")
	branch := fs.String("branch", "main", "Allowed branch")
	_ = fs.String("key-id", "", "Deploy key ID")
	_ = fs.Parse(args)

	origCmd := os.Getenv("SSH_ORIGINAL_COMMAND")
	if err := gitreceive.ValidateReceiveCommand(origCmd, *appName); err != nil {
		fmt.Fprintf(os.Stderr, "aura: access denied: %v\n", err)
		os.Exit(1)
	}
	repoPath := filepath.Join(*dataDir, "repos", *appName+".git")
	cmd := exec.Command("git-receive-pack", repoPath)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), "AURA_ALLOWED_BRANCH="+*branch)
	if err := cmd.Run(); err != nil {
		os.Exit(1)
	}
}

// handleGitDispatch is invoked by the bare repo post-receive hook to archive the accepted commit and enqueue a deploy.
func handleGitDispatch(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("git-dispatch", flag.ExitOnError)
	appName := fs.String("app", "", "App name")
	repoPath := fs.String("repo", "", "Bare repo path")
	commit := fs.String("commit", "", "Accepted commit SHA")
	_ = fs.Parse(args)

	var buf bytes.Buffer
	cmd := exec.Command("git", "--git-dir", *repoPath, "archive", "--format=tar.gz", *commit)
	cmd.Stdout = &buf
	cmd.Stderr = os.Stderr
	dieIf(cmd.Run())

	cli := newClient()
	src, err := cli.UploadSource(ctx, *appName, &buf, *commit, false, "")
	dieIf(err)
	op, err := cli.StartDeployment(ctx, *appName, src.ID, "")
	dieIf(err)
	fmt.Printf("aura: queued deployment operation %s (commit %s)\n", op.ID, (*commit)[:min(8, len(*commit))])
}

func handleDoctor(args []string) {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	security := fs.Bool("security", false, "Include SSH and firewall security checks")
	jsonOut := fs.Bool("json", false, "Output JSON report")
	_ = fs.Parse(args)

	snap := vps.InspectHost()
	rep := vps.Doctor(snap, *security)
	if *jsonOut {
		printJSON(rep)
		return
	}
	fmt.Printf("Deployment Ready: %v | Backup Ready: %v\n", rep.DeploymentReady, rep.BackupReady)
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CHECK\tCATEGORY\tSTATUS\tDETAIL\tREMEDIATION")
	for _, c := range rep.Checks {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.Name, c.Category, c.Status, c.Detail, c.Remediation)
	}
	_ = tw.Flush()
}

func handleInstallOrHarden(cmdName string, args []string) {
	fs := flag.NewFlagSet(cmdName, flag.ExitOnError)
	mode := fs.String("mode", "fresh", "Install mode: fresh or restore")
	dryRun := fs.Bool("dry-run", true, "Preview host plan without mutating")
	apply := fs.Bool("apply", false, "Apply the install/harden changes (requires root/sudo)")
	serverName := fs.String("server-name", "", "Server display name")
	enableTLS := fs.Bool("tls-enabled", false, "Enable Caddy automatic/on-demand HTTPS on :443")
	jsonOut := fs.Bool("json", false, "Output JSON plan")
	_ = fs.Parse(args)

	if *apply {
		*dryRun = false
		ctx := context.Background()
		var out string
		var err error
		if cmdName == "install" {
			out, err = vps.ApplyInstall(ctx, vps.ApplyOptions{
				Mode:       *mode,
				ServerName: *serverName,
				EnableTLS:  *enableTLS,
			})
		} else {
			out, err = vps.ApplyHarden(ctx)
		}
		if out != "" {
			fmt.Print(out)
		}
		dieIf(err)
		return
	}

	snap := vps.InspectHost()
	plan := vps.PlanInstall(snap, *mode)
	if *jsonOut {
		printJSON(plan)
		return
	}
	fmt.Printf("Aura Server %s plan (mode=%s, resumable=%v, dry_run=%v)\n", cmdName, plan.Mode, plan.Resumable, *dryRun)
	fmt.Printf("Host: %s (%s) | SSH port: %d | Disk free: %d MB\n", snap.OSPrettyName, snap.Arch, snap.SSHPort, snap.DiskFreeMB)
	if len(plan.Blockers) > 0 {
		fmt.Println("\nBlockers (must resolve before applying):")
		for _, b := range plan.Blockers {
			fmt.Printf("  - %s\n", b)
		}
		os.Exit(2)
	}
	fmt.Println("\nPlanned actions:")
	for i, a := range plan.Actions {
		fmt.Printf("  %d. %s\n", i+1, a)
	}
	fmt.Printf("\nRun with `sudo aura %s --apply` to execute.\n", cmdName)
}

func handleAccess(args []string) {
	if len(args) < 1 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: aura access verify --file <challenge.json> --code <CODE>")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("access verify", flag.ExitOnError)
	file := fs.String("file", "/run/aura-access-challenge.json", "Challenge file path")
	code := fs.String("code", "", "Short-lived challenge code")
	_ = fs.Parse(args[1:])
	ch, err := vps.VerifyAccessChallenge(*file, *code)
	dieIf(err)
	fmt.Printf("Verified SSH access challenge %s (port %d)\n", ch.ID, ch.SSHPort)
}

func handleDomains(ctx context.Context, cli *client.Client, args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: aura domains <list|add|verify|remove> <app> ...")
		os.Exit(2)
	}
	sub, appName := args[0], args[1]
	switch sub {
	case "list":
		doms, err := cli.ListDomains(ctx, appName)
		dieIf(err)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tHOSTNAME\tKIND\tSTATUS\tTENANT")
		for _, d := range doms {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", d.ID, d.Hostname, d.Kind, d.Status, d.TenantRef)
		}
		_ = tw.Flush()
	case "add":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: aura domains add <app> <hostname> [--kind custom|admin] [--tenant ref] [--target ip_or_cname]")
			os.Exit(2)
		}
		hostname := args[2]
		fs := flag.NewFlagSet("domains add", flag.ExitOnError)
		kind := fs.String("kind", "custom", "Domain kind: custom or admin")
		tenant := fs.String("tenant", "", "Optional tenant reference")
		target := fs.String("target", "", "Optional expected A or CNAME target")
		_ = fs.Parse(args[3:])
		d, err := cli.AddDomain(ctx, appName, hostname, *kind, *tenant, *target, "")
		dieIf(err)
		fmt.Printf("Claimed %s (%s) status=%s\n", d.Hostname, d.ID, d.Status)
		fmt.Printf("Add TXT record:  %s  ->  %s\n", d.ChallengeHost, d.ChallengeToken)
		if d.ExpectedTarget != "" {
			fmt.Printf("Point A/CNAME:   %s  ->  %s\n", d.Hostname, d.ExpectedTarget)
		}
		fmt.Printf("Expires: %s\n", d.ChallengeExpiresAt)
	case "verify":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: aura domains verify <app> <domain_id>")
			os.Exit(2)
		}
		d, err := cli.VerifyDomain(ctx, appName, args[2], "")
		dieIf(err)
		fmt.Printf("Verified and activated %s (%s) status=%s\n", d.Hostname, d.ID, d.Status)
	case "remove":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: aura domains remove <app> <domain_id>")
			os.Exit(2)
		}
		d, err := cli.RevokeDomain(ctx, appName, args[2])
		dieIf(err)
		fmt.Printf("Revoked %s (%s) status=%s\n", d.Hostname, d.ID, d.Status)
	default:
		fmt.Fprintf(os.Stderr, "unknown domains subcommand %q\n", sub)
		os.Exit(2)
	}
}

func handleBackup(ctx context.Context, cli *client.Client, args []string) {
	if len(args) == 0 || args[0] == "list" {
		list, err := cli.ListBackups(ctx)
		dieIf(err)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSTATUS\tSIZE\tCREATED\tVERIFIED")
		for _, b := range list {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", b.ID, b.Status, b.SizeBytes, b.CreatedAt, b.VerifiedAt)
		}
		_ = tw.Flush()
		return
	}
	switch args[0] {
	case "create":
		b, err := cli.CreateBackup(ctx, "")
		dieIf(err)
		fmt.Printf("Created encrypted backup %s (%d bytes) at %s\n", b.ID, b.SizeBytes, b.Path)
	case "verify":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: aura backup verify <backup_id>")
			os.Exit(2)
		}
		res, err := cli.VerifyBackup(ctx, args[1])
		dieIf(err)
		printJSON(res)
	default:
		fmt.Fprintf(os.Stderr, "unknown backup subcommand %q\n", args[0])
		os.Exit(2)
	}
}

func handleBlueprint(ctx context.Context, cli *client.Client, args []string) {
	bp, err := cli.ExportBlueprint(ctx)
	dieIf(err)
	printJSON(bp)
}

func handleRestore(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	archive := fs.String("archive", "", "Path to .tar.gz.enc backup bundle")
	keyFile := fs.String("key-file", "", "Path to 0600 recovery key file")
	targetDir := fs.String("target-dir", "", "Fresh target directory (must not contain existing aurad.db)")
	_ = fs.Parse(args)
	if *archive == "" || *keyFile == "" || *targetDir == "" {
		fmt.Fprintln(os.Stderr, "usage: aura restore --archive <file> --key-file <key> --target-dir <new_dir>")
		os.Exit(2)
	}
	bp, srv, err := backup.RestoreIntoNewTarget(ctx, *archive, *keyFile, *targetDir)
	dieIf(err)
	fmt.Printf("Restored %d apps into %s (new replacement server ID: %s; apps paused until handoff)\n", len(bp.Apps), *targetDir, srv.ID)
}
