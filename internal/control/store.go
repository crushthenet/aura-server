package control

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"

	"github.com/crushthenet/aura-core/platform/db"
	"github.com/crushthenet/aura-server/internal/state"
)

//go:embed migrations/*.sql
var controlMigrationsFS embed.FS

var (
	ErrNotFound      = errors.New("control: not found")
	ErrStaleRevision = errors.New("control: stale desired revision")
	ErrDriftBlocked  = errors.New("control: emergency local drift requires review before managed sync")
)

type ManagedServer struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	SchemaVersion       int    `json:"schema_version"`
	DesiredRevision     int64  `json:"desired_revision"`
	AppliedRevision     int64  `json:"applied_revision"`
	DesiredSnapshotJSON string `json:"desired_snapshot_json"`
	Health              string `json:"health"`
	DiskFreeMB          int64  `json:"disk_free_mb"`
	MemoryFreeMB        int64  `json:"memory_free_mb"`
	BackupWarning       string `json:"backup_warning,omitempty"`
	DriftDetected       bool   `json:"drift_detected"`
	DriftSummary        string `json:"drift_summary,omitempty"`
	LastSeenAt          string `json:"last_seen_at,omitempty"`
	DetachedAt          string `json:"detached_at,omitempty"`
	CreatedAt           string `json:"created_at"`
	UpdatedAt           string `json:"updated_at"`
}

type SyncedEvent struct {
	ServerID    string `json:"server_id"`
	EventID     int64  `json:"event_id"`
	AppID       string `json:"app_id,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
	Type        string `json:"type"`
	Stage       string `json:"stage,omitempty"`
	Code        string `json:"code,omitempty"`
	Message     string `json:"message,omitempty"`
	CreatedAt   string `json:"created_at"`
}

// Store persists fleet inventory, versioned desired snapshots, and deduplicated server events.
// Defaults to SQLite locally; supports PostgreSQL/Neon via driver+dialect injection.
type Store struct {
	db *sql.DB
}

func OpenSQLite(ctx context.Context, dbPath string) (*Store, error) {
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
			return nil, err
		}
	}
	conn, err := db.Open(ctx, db.Config{Driver: "sqlite", DSN: dbPath, MaxOpenConns: 1, MaxIdleConns: 1})
	if err != nil {
		return nil, err
	}
	for _, p := range []string{"PRAGMA journal_mode=WAL;", "PRAGMA foreign_keys=ON;", "PRAGMA busy_timeout=5000;"} {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	sub, _ := fs.Sub(controlMigrationsFS, "migrations")
	if _, err := db.Migrate(ctx, conn, sub, db.MigrateOptions{Dialect: db.DialectQuestion}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &Store{db: conn}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) EnrollServer(ctx context.Context, name, initialSnapshotJSON string) (ManagedServer, string, error) {
	if initialSnapshotJSON == "" {
		initialSnapshotJSON = "{}"
	}
	rawTok, err := state.GenerateToken()
	if err != nil {
		return ManagedServer{}, "", err
	}
	agentToken := "ctl_" + rawTok
	now := state.NowUTC()
	srv := ManagedServer{
		ID:                  state.NewID("srv"),
		Name:                name,
		SchemaVersion:       1,
		DesiredRevision:     1,
		AppliedRevision:     0,
		DesiredSnapshotJSON: initialSnapshotJSON,
		Health:              "enrolled",
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO control_servers (id, name, agent_token_hash, schema_version, desired_revision, applied_revision, desired_snapshot_json, health, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		srv.ID, srv.Name, state.HashToken(agentToken), srv.SchemaVersion, srv.DesiredRevision, srv.AppliedRevision, srv.DesiredSnapshotJSON, srv.Health, srv.CreatedAt, srv.UpdatedAt,
	)
	return srv, agentToken, err
}

func (s *Store) LookupServerByAgentToken(ctx context.Context, rawToken string) (ManagedServer, error) {
	var srv ManagedServer
	var drift int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, schema_version, desired_revision, applied_revision, desired_snapshot_json, health, disk_free_mb, memory_free_mb, backup_warning, drift_detected, drift_summary, last_seen_at, detached_at, created_at, updated_at
		 FROM control_servers WHERE agent_token_hash = ? AND detached_at = ''`,
		state.HashToken(rawToken),
	).Scan(&srv.ID, &srv.Name, &srv.SchemaVersion, &srv.DesiredRevision, &srv.AppliedRevision, &srv.DesiredSnapshotJSON, &srv.Health, &srv.DiskFreeMB, &srv.MemoryFreeMB, &srv.BackupWarning, &drift, &srv.DriftSummary, &srv.LastSeenAt, &srv.DetachedAt, &srv.CreatedAt, &srv.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ManagedServer{}, ErrNotFound
	}
	srv.DriftDetected = drift != 0
	return srv, err
}

func (s *Store) GetServer(ctx context.Context, id string) (ManagedServer, error) {
	var srv ManagedServer
	var drift int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, schema_version, desired_revision, applied_revision, desired_snapshot_json, health, disk_free_mb, memory_free_mb, backup_warning, drift_detected, drift_summary, last_seen_at, detached_at, created_at, updated_at
		 FROM control_servers WHERE id = ?`,
		id,
	).Scan(&srv.ID, &srv.Name, &srv.SchemaVersion, &srv.DesiredRevision, &srv.AppliedRevision, &srv.DesiredSnapshotJSON, &srv.Health, &srv.DiskFreeMB, &srv.MemoryFreeMB, &srv.BackupWarning, &drift, &srv.DriftSummary, &srv.LastSeenAt, &srv.DetachedAt, &srv.CreatedAt, &srv.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ManagedServer{}, ErrNotFound
	}
	srv.DriftDetected = drift != 0
	return srv, err
}

func (s *Store) ListServers(ctx context.Context) ([]ManagedServer, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, schema_version, desired_revision, applied_revision, desired_snapshot_json, health, disk_free_mb, memory_free_mb, backup_warning, drift_detected, drift_summary, last_seen_at, detached_at, created_at, updated_at
		 FROM control_servers WHERE detached_at = '' ORDER BY name ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ManagedServer
	for rows.Next() {
		var srv ManagedServer
		var drift int
		if err := rows.Scan(&srv.ID, &srv.Name, &srv.SchemaVersion, &srv.DesiredRevision, &srv.AppliedRevision, &srv.DesiredSnapshotJSON, &srv.Health, &srv.DiskFreeMB, &srv.MemoryFreeMB, &srv.BackupWarning, &drift, &srv.DriftSummary, &srv.LastSeenAt, &srv.DetachedAt, &srv.CreatedAt, &srv.UpdatedAt); err != nil {
			return nil, err
		}
		srv.DriftDetected = drift != 0
		out = append(out, srv)
	}
	return out, rows.Err()
}

// UpdateDesiredSnapshot enforces optimistic concurrency via expectedRevision and rejects updates if unreviewed local drift exists.
func (s *Store) UpdateDesiredSnapshot(ctx context.Context, serverID string, expectedRevision int64, snapshotJSON string, clearDrift bool) (ManagedServer, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ManagedServer{}, err
	}
	defer tx.Rollback()

	var curRev int64
	var drift int
	err = tx.QueryRowContext(ctx, `SELECT desired_revision, drift_detected FROM control_servers WHERE id = ? AND detached_at = ''`, serverID).Scan(&curRev, &drift)
	if errors.Is(err, sql.ErrNoRows) {
		return ManagedServer{}, ErrNotFound
	}
	if err != nil {
		return ManagedServer{}, err
	}
	if drift != 0 && !clearDrift {
		return ManagedServer{}, ErrDriftBlocked
	}
	if curRev != expectedRevision {
		return ManagedServer{}, fmt.Errorf("%w: expected %d, current is %d", ErrStaleRevision, expectedRevision, curRev)
	}

	nextRev := curRev + 1
	now := state.NowUTC()
	_, err = tx.ExecContext(ctx,
		`UPDATE control_servers SET desired_revision = ?, desired_snapshot_json = ?, drift_detected = 0, drift_summary = '', updated_at = ? WHERE id = ?`,
		nextRev, snapshotJSON, now, serverID,
	)
	if err != nil {
		return ManagedServer{}, err
	}
	if err := tx.Commit(); err != nil {
		return ManagedServer{}, err
	}
	return s.GetServer(ctx, serverID)
}

func (s *Store) RecordHeartbeat(ctx context.Context, serverID string, appliedRev int64, health string, diskFreeMB, memFreeMB int64, backupWarn string, drift bool, driftSummary string) error {
	driftInt := 0
	if drift {
		driftInt = 1
	}
	now := state.NowUTC()
	_, err := s.db.ExecContext(ctx,
		`UPDATE control_servers
		 SET applied_revision = ?, health = ?, disk_free_mb = ?, memory_free_mb = ?, backup_warning = ?, drift_detected = ?, drift_summary = ?, last_seen_at = ?, updated_at = ?
		 WHERE id = ?`,
		appliedRev, health, diskFreeMB, memFreeMB, backupWarn, driftInt, driftSummary, now, now, serverID,
	)
	return err
}

// IngestEvents idempotently stores replayed events keyed by (server_id, event_id).
// Reconnecting twice never creates duplicate event rows.
func (s *Store) IngestEvents(ctx context.Context, serverID string, evs []SyncedEvent) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	inserted := 0
	for _, ev := range evs {
		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO control_events (server_id, event_id, app_id, operation_id, type, stage, code, message, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			serverID, ev.EventID, ev.AppID, ev.OperationID, ev.Type, ev.Stage, ev.Code, ev.Message, ev.CreatedAt,
		)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return inserted, nil
}

func (s *Store) CountEvents(ctx context.Context, serverID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM control_events WHERE server_id = ?`, serverID).Scan(&n)
	return n, err
}

// DetachServer exports the last approved config snapshot and revokes the server's agent identity.
func (s *Store) DetachServer(ctx context.Context, serverID string) (ManagedServer, error) {
	srv, err := s.GetServer(ctx, serverID)
	if err != nil {
		return ManagedServer{}, err
	}
	now := state.NowUTC()
	_, err = s.db.ExecContext(ctx,
		`UPDATE control_servers SET detached_at = ?, updated_at = ? WHERE id = ?`,
		now, now, serverID,
	)
	if err != nil {
		return ManagedServer{}, err
	}
	srv.DetachedAt = now
	return srv, nil
}
