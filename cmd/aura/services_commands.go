package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/crushthenet/aura-server/pkg/client"
)

func handlePostgres(ctx context.Context, cli *client.Client, args []string) {
	if len(args) == 0 || args[0] == "list" {
		svcs, err := cli.ListServices(ctx, "postgres")
		dieIf(err)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tIMAGE\tDB\tSTATUS\tNETWORK")
		for _, s := range svcs {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", s.Name, s.Image, s.DBName, s.Status, s.NetworkName)
		}
		_ = tw.Flush()
		return
	}

	switch args[0] {
	case "create":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: aura postgres create <name> [--image postgres:16-alpine] [--memory-mb 256] [--cpus 1.0]")
			os.Exit(2)
		}
		name := args[1]
		fs := flag.NewFlagSet("postgres create", flag.ExitOnError)
		image := fs.String("image", "", "Postgres Docker image (default postgres:16-alpine)")
		memMB := fs.Int("memory-mb", 256, "Memory limit in MB")
		cpus := fs.Float64("cpus", 1.0, "CPU core limit")
		_ = fs.Parse(args[2:])

		svc, err := cli.CreateService(ctx, client.CreateServiceRequest{
			Name:     name,
			Kind:     "postgres",
			Image:    *image,
			MemoryMB: *memMB,
			CPUCores: *cpus,
		}, "")
		dieIf(err)
		fmt.Printf("Created Postgres service %s (%s) image=%s db=%s status=%s\n", svc.Name, svc.ID, svc.Image, svc.DBName, svc.Status)

	case "info":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: aura postgres info <name>")
			os.Exit(2)
		}
		info, err := cli.GetService(ctx, args[1])
		dieIf(err)
		s := info.Service
		fmt.Printf("Service:   %s (%s)\n", s.Name, s.ID)
		fmt.Printf("Kind:      %s\n", s.Kind)
		fmt.Printf("Image:     %s\n", s.Image)
		fmt.Printf("Status:    %s\n", s.Status)
		fmt.Printf("Container: %s\n", s.ContainerName)
		fmt.Printf("Network:   %s\n", s.NetworkName)
		fmt.Printf("Volume:    %s\n", s.VolumeName)
		fmt.Printf("Database:  %s (user: %s)\n", s.DBName, s.DBUser)
		if len(info.Links) == 0 {
			fmt.Println("Links:     (none)")
		} else {
			linked := make([]string, 0, len(info.Links))
			for _, l := range info.Links {
				linked = append(linked, fmt.Sprintf("%s (%s)", l.AppName, l.EnvKey))
			}
			fmt.Printf("Links:     %s\n", strings.Join(linked, ", "))
		}

	case "link":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: aura postgres link <service> <app> [--env-key DATABASE_URL] [--no-restart]")
			os.Exit(2)
		}
		svcName, appName := args[1], args[2]
		fs := flag.NewFlagSet("postgres link", flag.ExitOnError)
		envKey := fs.String("env-key", "DATABASE_URL", "Environment variable name to inject")
		noRestart := fs.Bool("no-restart", false, "Do not automatically restart running app")
		_ = fs.Parse(args[3:])

		res, err := cli.LinkService(ctx, svcName, appName, *envKey, !*noRestart, "")
		dieIf(err)
		fmt.Printf("Linked %s -> %s (%s, config rev %d)\n", svcName, appName, res.Link.EnvKey, res.ConfigRevision)
		if res.RestartOperationID != "" {
			fmt.Printf("Restart queued: %s\n", res.RestartOperationID)
		}

	case "unlink":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: aura postgres unlink <service> <app> [--no-restart]")
			os.Exit(2)
		}
		svcName, appName := args[1], args[2]
		fs := flag.NewFlagSet("postgres unlink", flag.ExitOnError)
		noRestart := fs.Bool("no-restart", false, "Do not automatically restart running app")
		_ = fs.Parse(args[3:])

		res, err := cli.UnlinkService(ctx, svcName, appName, !*noRestart, "")
		dieIf(err)
		fmt.Printf("Unlinked %s from %s (config rev %d)\n", svcName, appName, res.ConfigRevision)
		if res.RestartOperationID != "" {
			fmt.Printf("Restart queued: %s\n", res.RestartOperationID)
		}

	case "start":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: aura postgres start <name>")
			os.Exit(2)
		}
		svc, err := cli.StartService(ctx, args[1], "")
		dieIf(err)
		fmt.Printf("Started %s (status=%s)\n", svc.Name, svc.Status)

	case "stop":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: aura postgres stop <name>")
			os.Exit(2)
		}
		svc, err := cli.StopService(ctx, args[1], "")
		dieIf(err)
		fmt.Printf("Stopped %s (status=%s)\n", svc.Name, svc.Status)

	case "restore":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: aura postgres restore <name> --backup <backup_id> [--drill] [--confirm]")
			os.Exit(2)
		}
		name := args[1]
		fs := flag.NewFlagSet("postgres restore", flag.ExitOnError)
		backupID := fs.String("backup", "", "Backup record ID containing the Postgres dump")
		drill := fs.Bool("drill", false, "Run a non-destructive restore drill into a temporary database")
		confirm := fs.Bool("confirm", false, "Confirm overwriting the live target database (required when --drill is false)")
		_ = fs.Parse(args[2:])
		if *backupID == "" {
			fmt.Fprintln(os.Stderr, "error: --backup <backup_id> is required")
			os.Exit(2)
		}

		res, err := cli.RestoreService(ctx, name, *backupID, *drill, *confirm, "")
		dieIf(err)
		if res.Drill {
			fmt.Printf("Restore drill PASSED for %s (%d bytes, %d public tables)\n", res.ServiceName, res.DumpBytes, res.TableCount)
		} else {
			fmt.Printf("Restored Postgres service %s from %s (%d bytes)\n", res.ServiceName, res.MemberName, res.DumpBytes)
		}

	case "destroy":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: aura postgres destroy <name> [--remove-volume]")
			os.Exit(2)
		}
		name := args[1]
		fs := flag.NewFlagSet("postgres destroy", flag.ExitOnError)
		rmVol := fs.Bool("remove-volume", false, "Also delete the persistent Postgres Docker volume")
		_ = fs.Parse(args[2:])

		dieIf(cli.DestroyService(ctx, name, *rmVol, ""))
		fmt.Printf("Destroyed Postgres service %s (remove_volume=%t)\n", name, *rmVol)

	default:
		fmt.Fprintf(os.Stderr, "unknown postgres subcommand %q\n", args[0])
		os.Exit(2)
	}
}
