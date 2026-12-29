package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/crushthenet/aura-server/internal/docker"
	"github.com/crushthenet/aura-server/internal/state"
)

var (
	ErrDumpNotFound = errors.New("backup: postgres dump not found in bundle")
	ErrInvalidDump  = errors.New("backup: invalid postgres custom-format dump header")
)

type bundleConfig struct {
	pgRuntime docker.Runtime
}

// BundleOption configures optional extensions for CreateBundle.
type BundleOption func(*bundleConfig)

// WithPostgresRuntime enables consistent pg_dump -Fc snapshots for all running managed Postgres services.
func WithPostgresRuntime(rt docker.Runtime) BundleOption {
	return func(c *bundleConfig) {
		c.pgRuntime = rt
	}
}

type postgresDump struct {
	ServiceName string
	MemberName  string
	Data        []byte
}

func PostgresMemberName(serviceName string) string {
	return "services/postgres/" + serviceName + ".dump"
}

func dumpAllPostgres(ctx context.Context, store *state.Store, rt docker.Runtime) ([]postgresDump, error) {
	svcs, err := store.ListServices(ctx, "postgres")
	if err != nil {
		return nil, fmt.Errorf("backup: list postgres services: %w", err)
	}
	var out []postgresDump
	for _, svc := range svcs {
		if svc.Status != "running" || svc.ContainerID == "" {
			continue
		}
		data, err := rt.ExecBytes(ctx, svc.ContainerID, []string{
			"pg_dump", "-Fc", "--no-owner", "--no-acl",
			"-U", svc.DBUser, svc.DBName,
		})
		if err != nil {
			return nil, fmt.Errorf("backup: pg_dump %s failed: %w", svc.Name, err)
		}
		if len(data) < 5 || !bytes.HasPrefix(data, []byte("PGDMP")) {
			return nil, fmt.Errorf("backup: pg_dump %s: %w", svc.Name, ErrInvalidDump)
		}
		out = append(out, postgresDump{
			ServiceName: svc.Name,
			MemberName:  PostgresMemberName(svc.Name),
			Data:        data,
		})
	}
	return out, nil
}

// PostgresRestoreResult reports the outcome of a live restore or non-destructive restore drill.
type PostgresRestoreResult struct {
	ServiceName string `json:"service_name"`
	MemberName  string `json:"member_name"`
	DumpBytes   int64  `json:"dump_bytes"`
	Drill       bool   `json:"drill"`
	Verified    bool   `json:"verified"`
	TableCount  int    `json:"table_count,omitempty"`
}

// RestorePostgresFromBundle verifies an encrypted bundle and restores the matching Postgres dump
// into the running target service. When drill is true, it restores into an ephemeral temporary database,
// counts restored public tables, and drops the temporary database without touching live data.
func RestorePostgresFromBundle(ctx context.Context, rt docker.Runtime, store *state.Store, serviceIDOrName, bundlePath, keyPath string, drill bool) (PostgresRestoreResult, error) {
	if rt == nil {
		return PostgresRestoreResult{}, errors.New("backup: docker runtime is required for postgres restore")
	}
	svc, err := store.GetService(ctx, serviceIDOrName)
	if err != nil {
		return PostgresRestoreResult{}, err
	}
	if svc.Kind != "postgres" {
		return PostgresRestoreResult{}, fmt.Errorf("backup: service %s is %q, not postgres", svc.Name, svc.Kind)
	}
	if svc.Status != "running" || svc.ContainerID == "" {
		return PostgresRestoreResult{}, fmt.Errorf("backup: postgres service %s must be running to restore", svc.Name)
	}

	_, files, err := VerifyBundle(bundlePath, keyPath)
	if err != nil {
		return PostgresRestoreResult{}, err
	}
	member := PostgresMemberName(svc.Name)
	dumpBytes, ok := files[member]
	if !ok {
		return PostgresRestoreResult{}, fmt.Errorf("%w: %s", ErrDumpNotFound, member)
	}
	if len(dumpBytes) < 5 || !bytes.HasPrefix(dumpBytes, []byte("PGDMP")) {
		return PostgresRestoreResult{}, ErrInvalidDump
	}

	res := PostgresRestoreResult{
		ServiceName: svc.Name,
		MemberName:  member,
		DumpBytes:   int64(len(dumpBytes)),
		Drill:       drill,
	}

	if drill {
		drillDB := "aura_drill_" + randomHex(6)
		if _, err := rt.Exec(ctx, svc.ContainerID, []string{
			"psql", "-v", "ON_ERROR_STOP=1", "-U", svc.DBUser, "-d", "postgres",
			"-c", "CREATE DATABASE " + drillDB + ";",
		}); err != nil {
			return PostgresRestoreResult{}, fmt.Errorf("backup: create drill db: %w", err)
		}
		defer func() {
			_, _ = rt.Exec(context.Background(), svc.ContainerID, []string{
				"psql", "-U", svc.DBUser, "-d", "postgres",
				"-c", "DROP DATABASE IF EXISTS " + drillDB + " WITH (FORCE);",
			})
		}()

		if _, err := rt.ExecWithInput(ctx, svc.ContainerID, dumpBytes, []string{
			"pg_restore", "--no-owner", "--no-acl", "--exit-on-error",
			"-U", svc.DBUser, "-d", drillDB,
		}); err != nil {
			return PostgresRestoreResult{}, fmt.Errorf("backup: drill pg_restore failed: %w", err)
		}

		cntOut, err := rt.Exec(ctx, svc.ContainerID, []string{
			"psql", "-tAc", "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public';",
			"-U", svc.DBUser, "-d", drillDB,
		})
		if err == nil {
			if n, convErr := strconv.Atoi(strings.TrimSpace(cntOut)); convErr == nil {
				res.TableCount = n
			}
		}
		res.Verified = true
		return res, nil
	}

	if _, err := rt.ExecWithInput(ctx, svc.ContainerID, dumpBytes, []string{
		"pg_restore", "--clean", "--if-exists", "--no-owner", "--no-acl",
		"-U", svc.DBUser, "-d", svc.DBName,
	}); err != nil {
		return PostgresRestoreResult{}, fmt.Errorf("backup: pg_restore %s failed: %w", svc.Name, err)
	}
	res.Verified = true
	return res, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
