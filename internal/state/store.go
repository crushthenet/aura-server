package state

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
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Store manages all persistent SQLite state for aurad.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) the SQLite database at dbPath, configures WAL + foreign_keys,
// and applies embedded forward-only migrations via aura-core/platform/db.
func Open(ctx context.Context, dbPath string) (*Store, error) {
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
			return nil, fmt.Errorf("state: mkdir %s: %w", filepath.Dir(dbPath), err)
		}
	}

	conn, err := db.Open(ctx, db.Config{
		Driver:       "sqlite",
		DSN:          dbPath,
		MaxOpenConns: 1,
		MaxIdleConns: 1,
	})
	if err != nil {
		return nil, err
	}

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, p := range pragmas {
		if _, err := conn.ExecContext(ctx, p); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("state: %s: %w", p, err)
		}
	}

	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := db.Migrate(ctx, conn, sub, db.MigrateOptions{Dialect: db.DialectQuestion}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("state: migrate: %w", err)
	}

	return &Store{db: conn}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// EnsureServer returns the single server record or initializes it on first boot.
func (s *Store) EnsureServer(ctx context.Context, id, name, devInstance string) (Server, error) {
	var srv Server
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, schema_version, desired_revision, applied_revision, dev_instance, created_at, updated_at
		 FROM servers LIMIT 1`,
	).Scan(&srv.ID, &srv.Name, &srv.SchemaVersion, &srv.DesiredRevision, &srv.AppliedRevision, &srv.DevInstance, &srv.CreatedAt, &srv.UpdatedAt)
	if err == nil {
		return srv, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Server{}, err
	}

	if id == "" {
		id = NewID("srv")
	}
	if name == "" {
		name = id
	}
	now := NowUTC()
	srv = Server{
		ID:            id,
		Name:          name,
		SchemaVersion: 1,
		DevInstance:   devInstance,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO servers (id, name, schema_version, desired_revision, applied_revision, dev_instance, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		srv.ID, srv.Name, srv.SchemaVersion, srv.DesiredRevision, srv.AppliedRevision, srv.DevInstance, srv.CreatedAt, srv.UpdatedAt,
	)
	return srv, err
}

func (s *Store) GetServer(ctx context.Context) (Server, error) {
	var srv Server
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, schema_version, desired_revision, applied_revision, dev_instance, created_at, updated_at
		 FROM servers LIMIT 1`,
	).Scan(&srv.ID, &srv.Name, &srv.SchemaVersion, &srv.DesiredRevision, &srv.AppliedRevision, &srv.DevInstance, &srv.CreatedAt, &srv.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, ErrNotFound
	}
	return srv, err
}

// CreateApp creates a validated app record and its initial empty config revision.
func (s *Store) CreateApp(ctx context.Context, serverID, name, defaultHost string) (App, error) {
	now := NowUTC()
	app := App{
		ID:              NewID("app"),
		ServerID:        serverID,
		Name:            name,
		DefaultHost:     strings.ToLower(strings.TrimSuffix(defaultHost, ".")),
		DesiredRevision: 1,
		AppliedRevision: 0,
		Status:          "created",
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return App{}, err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx,
		`INSERT INTO apps (id, server_id, name, default_host, active_release_id, desired_revision, applied_revision, status, created_at, updated_at)
		 VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, ?)`,
		app.ID, app.ServerID, app.Name, app.DefaultHost, app.DesiredRevision, app.AppliedRevision, app.Status, app.CreatedAt, app.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return App{}, ErrConflict
		}
		return App{}, err
	}

	cfgID := NewID("cfg")
	_, err = tx.ExecContext(ctx,
		`INSERT INTO config_revisions (id, app_id, revision, env_json, sha256, created_at)
		 VALUES (?, ?, 1, '{}', ?, ?)`,
		cfgID, app.ID, HashToken("{}"), now,
	)
	if err != nil {
		return App{}, err
	}

	_, err = tx.ExecContext(ctx,
		`UPDATE servers SET desired_revision = desired_revision + 1, updated_at = ? WHERE id = ?`,
		now, serverID,
	)
	if err != nil {
		return App{}, err
	}

	if err := tx.Commit(); err != nil {
		return App{}, err
	}
	return app, nil
}

func (s *Store) ListApps(ctx context.Context) ([]App, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, server_id, name, default_host, active_release_id, desired_revision, applied_revision, status, created_at, updated_at
		 FROM apps ORDER BY name ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var apps []App
	for rows.Next() {
		var a App
		if err := rows.Scan(&a.ID, &a.ServerID, &a.Name, &a.DefaultHost, &a.ActiveReleaseID, &a.DesiredRevision, &a.AppliedRevision, &a.Status, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		apps = append(apps, a)
	}
	return apps, rows.Err()
}

// GetApp looks up an app by either its ID or its unique name.
func (s *Store) GetApp(ctx context.Context, idOrName string) (App, error) {
	var a App
	err := s.db.QueryRowContext(ctx,
		`SELECT id, server_id, name, default_host, active_release_id, desired_revision, applied_revision, status, created_at, updated_at
		 FROM apps WHERE id = ? OR name = ? LIMIT 1`,
		idOrName, idOrName,
	).Scan(&a.ID, &a.ServerID, &a.Name, &a.DefaultHost, &a.ActiveReleaseID, &a.DesiredRevision, &a.AppliedRevision, &a.Status, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return App{}, ErrNotFound
	}
	return a, err
}

func (s *Store) LatestConfigRevision(ctx context.Context, appID string) (ConfigRevision, error) {
	var c ConfigRevision
	err := s.db.QueryRowContext(ctx,
		`SELECT id, app_id, revision, env_json, sha256, created_at
		 FROM config_revisions WHERE app_id = ? ORDER BY revision DESC LIMIT 1`,
		appID,
	).Scan(&c.ID, &c.AppID, &c.Revision, &c.EnvJSON, &c.SHA256, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ConfigRevision{}, ErrNotFound
	}
	return c, err
}

func (s *Store) GetConfigRevision(ctx context.Context, id string) (ConfigRevision, error) {
	var c ConfigRevision
	err := s.db.QueryRowContext(ctx,
		`SELECT id, app_id, revision, env_json, sha256, created_at
		 FROM config_revisions WHERE id = ?`,
		id,
	).Scan(&c.ID, &c.AppID, &c.Revision, &c.EnvJSON, &c.SHA256, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ConfigRevision{}, ErrNotFound
	}
	return c, err
}

func (s *Store) CreateSource(ctx context.Context, src Source) (Source, error) {
	if src.ID == "" {
		src.ID = NewID("src")
	}
	if src.CreatedAt == "" {
		src.CreatedAt = NowUTC()
	}
	dirtyInt := 0
	if src.Dirty {
		dirtyInt = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sources (id, app_id, commit_sha, dirty, archive_path, sha256, size_bytes, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		src.ID, src.AppID, src.CommitSHA, dirtyInt, src.ArchivePath, src.SHA256, src.SizeBytes, src.CreatedAt,
	)
	return src, err
}

func (s *Store) GetSource(ctx context.Context, id string) (Source, error) {
	var src Source
	var dirtyInt int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, app_id, commit_sha, dirty, archive_path, sha256, size_bytes, created_at
		 FROM sources WHERE id = ?`,
		id,
	).Scan(&src.ID, &src.AppID, &src.CommitSHA, &dirtyInt, &src.ArchivePath, &src.SHA256, &src.SizeBytes, &src.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Source{}, ErrNotFound
	}
	src.Dirty = dirtyInt != 0
	return src, err
}

// AcquireAppLock acquires the durable per-app operation lock.
func (s *Store) AcquireAppLock(ctx context.Context, appID, operationID string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO app_locks (app_id, operation_id, acquired_at) VALUES (?, ?, ?)`,
		appID, operationID, NowUTC(),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrLockHeld
		}
		return err
	}
	return nil
}

func (s *Store) ReleaseAppLock(ctx context.Context, appID, operationID string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM app_locks WHERE app_id = ? AND operation_id = ?`,
		appID, operationID,
	)
	return err
}

func (s *Store) ClearAllLocks(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM app_locks`)
	return err
}

func (s *Store) CreateRelease(ctx context.Context, rel Release) (Release, error) {
	if rel.ID == "" {
		rel.ID = NewID("rel")
	}
	if rel.CreatedAt == "" {
		rel.CreatedAt = NowUTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Release{}, err
	}
	defer tx.Rollback()

	var maxSeq sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(sequence) FROM releases WHERE app_id = ?`, rel.AppID).Scan(&maxSeq); err != nil {
		return Release{}, err
	}
	rel.Sequence = maxSeq.Int64 + 1

	elig := 0
	if rel.RollbackEligible {
		elig = 1
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO releases (id, app_id, sequence, commit_sha, image_id, config_revision_id, manifest_json, container_id, host_port, status, rollback_eligible, created_at, activated_at, retired_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rel.ID, rel.AppID, rel.Sequence, rel.CommitSHA, rel.ImageID, rel.ConfigRevisionID, rel.ManifestJSON, rel.ContainerID, rel.HostPort, rel.Status, elig, rel.CreatedAt, rel.ActivatedAt, rel.RetiredAt,
	)
	if err != nil {
		return Release{}, err
	}
	if err := tx.Commit(); err != nil {
		return Release{}, err
	}
	return rel, nil
}

func (s *Store) UpdateRelease(ctx context.Context, rel Release) error {
	elig := 0
	if rel.RollbackEligible {
		elig = 1
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE releases
		 SET image_id = ?, manifest_json = ?, container_id = ?, host_port = ?, status = ?, rollback_eligible = ?, activated_at = ?, retired_at = ?
		 WHERE id = ?`,
		rel.ImageID, rel.ManifestJSON, rel.ContainerID, rel.HostPort, rel.Status, elig, rel.ActivatedAt, rel.RetiredAt, rel.ID,
	)
	return err
}

func (s *Store) GetRelease(ctx context.Context, id string) (Release, error) {
	var r Release
	var elig int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, app_id, sequence, commit_sha, image_id, config_revision_id, manifest_json, container_id, host_port, status, rollback_eligible, created_at, activated_at, retired_at
		 FROM releases WHERE id = ?`,
		id,
	).Scan(&r.ID, &r.AppID, &r.Sequence, &r.CommitSHA, &r.ImageID, &r.ConfigRevisionID, &r.ManifestJSON, &r.ContainerID, &r.HostPort, &r.Status, &elig, &r.CreatedAt, &r.ActivatedAt, &r.RetiredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Release{}, ErrNotFound
	}
	r.RollbackEligible = elig != 0
	return r, err
}

func (s *Store) ListReleases(ctx context.Context, appID string) ([]Release, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, app_id, sequence, commit_sha, image_id, config_revision_id, manifest_json, container_id, host_port, status, rollback_eligible, created_at, activated_at, retired_at
		 FROM releases WHERE app_id = ? ORDER BY sequence DESC`,
		appID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Release
	for rows.Next() {
		var r Release
		var elig int
		if err := rows.Scan(&r.ID, &r.AppID, &r.Sequence, &r.CommitSHA, &r.ImageID, &r.ConfigRevisionID, &r.ManifestJSON, &r.ContainerID, &r.HostPort, &r.Status, &elig, &r.CreatedAt, &r.ActivatedAt, &r.RetiredAt); err != nil {
			return nil, err
		}
		r.RollbackEligible = elig != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// CommitActiveRelease atomically activates releaseID, updates the route generation,
// retires the previous active release, and increments applied revisions.
func (s *Store) CommitActiveRelease(ctx context.Context, serverID, appID, releaseID, prevReleaseID, hostname string, upstreamPort int) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	now := NowUTC()
	if prevReleaseID != "" && prevReleaseID != releaseID {
		if _, err := tx.ExecContext(ctx,
			`UPDATE releases SET status = 'drained', retired_at = ?, rollback_eligible = 1 WHERE id = ?`,
			now, prevReleaseID,
		); err != nil {
			return 0, err
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE releases SET status = 'active', rollback_eligible = 1, activated_at = ? WHERE id = ?`,
		now, releaseID,
	); err != nil {
		return 0, err
	}

	var gen int64
	err = tx.QueryRowContext(ctx, `SELECT generation FROM routes WHERE hostname = ?`, hostname).Scan(&gen)
	if errors.Is(err, sql.ErrNoRows) {
		gen = 1
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO routes (id, app_id, hostname, release_id, upstream_port, generation, active, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, 1, ?)`,
			NewID("rt"), appID, hostname, releaseID, upstreamPort, gen, now,
		); err != nil {
			return 0, err
		}
	} else if err != nil {
		return 0, err
	} else {
		gen++
		if _, err := tx.ExecContext(ctx,
			`UPDATE routes SET release_id = ?, upstream_port = ?, generation = ?, active = 1, updated_at = ? WHERE hostname = ?`,
			releaseID, upstreamPort, gen, now, hostname,
		); err != nil {
			return 0, err
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE apps SET active_release_id = ?, status = 'running', desired_revision = desired_revision + 1, applied_revision = applied_revision + 1, updated_at = ? WHERE id = ?`,
		releaseID, now, appID,
	); err != nil {
		return 0, err
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE servers SET desired_revision = desired_revision + 1, applied_revision = applied_revision + 1, updated_at = ? WHERE id = ?`,
		now, serverID,
	); err != nil {
		return 0, err
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return gen, nil
}

func (s *Store) ListActiveRoutes(ctx context.Context) ([]Route, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, app_id, hostname, release_id, upstream_port, generation, active, updated_at
		 FROM routes WHERE active = 1 ORDER BY hostname ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Route
	for rows.Next() {
		var r Route
		var act int
		if err := rows.Scan(&r.ID, &r.AppID, &r.Hostname, &r.ReleaseID, &r.UpstreamPort, &r.Generation, &act, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Active = act != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) CreateOperation(ctx context.Context, op Operation) (Operation, error) {
	if op.ID == "" {
		op.ID = NewID("op")
	}
	if op.CreatedAt == "" {
		op.CreatedAt = NowUTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO operations (id, server_id, app_id, type, status, stage, source_id, target_release_id, previous_release_id, error_code, error_message, recovery_action, actor, created_at, started_at, finished_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		op.ID, op.ServerID, op.AppID, op.Type, op.Status, op.Stage, op.SourceID, op.TargetReleaseID, op.PreviousReleaseID, op.ErrorCode, op.ErrorMessage, op.RecoveryAction, op.Actor, op.CreatedAt, op.StartedAt, op.FinishedAt,
	)
	return op, err
}

func (s *Store) UpdateOperation(ctx context.Context, op Operation) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE operations
		 SET status = ?, stage = ?, target_release_id = ?, error_code = ?, error_message = ?, recovery_action = ?, started_at = ?, finished_at = ?
		 WHERE id = ?`,
		op.Status, op.Stage, op.TargetReleaseID, op.ErrorCode, op.ErrorMessage, op.RecoveryAction, op.StartedAt, op.FinishedAt, op.ID,
	)
	return err
}

func (s *Store) AddOperationStep(ctx context.Context, opID, stage, status, message string) (int64, error) {
	now := NowUTC()
	finished := ""
	if status != "running" {
		finished = now
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO operation_steps (operation_id, stage, status, message, started_at, finished_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		opID, stage, status, message, now, finished,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) FinishOperationStep(ctx context.Context, stepID int64, status, message string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE operation_steps SET status = ?, message = ?, finished_at = ? WHERE id = ?`,
		status, message, NowUTC(), stepID,
	)
	return err
}

func (s *Store) GetOperation(ctx context.Context, id string) (Operation, error) {
	var op Operation
	err := s.db.QueryRowContext(ctx,
		`SELECT id, server_id, app_id, type, status, stage, source_id, target_release_id, previous_release_id, error_code, error_message, recovery_action, actor, created_at, started_at, finished_at
		 FROM operations WHERE id = ?`,
		id,
	).Scan(&op.ID, &op.ServerID, &op.AppID, &op.Type, &op.Status, &op.Stage, &op.SourceID, &op.TargetReleaseID, &op.PreviousReleaseID, &op.ErrorCode, &op.ErrorMessage, &op.RecoveryAction, &op.Actor, &op.CreatedAt, &op.StartedAt, &op.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Operation{}, ErrNotFound
	}
	if err != nil {
		return Operation{}, err
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, operation_id, stage, status, message, started_at, finished_at
		 FROM operation_steps WHERE operation_id = ? ORDER BY id ASC`,
		id,
	)
	if err != nil {
		return Operation{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var st OperationStep
		if err := rows.Scan(&st.ID, &st.OperationID, &st.Stage, &st.Status, &st.Message, &st.StartedAt, &st.FinishedAt); err != nil {
			return Operation{}, err
		}
		op.Steps = append(op.Steps, st)
	}
	return op, rows.Err()
}

func (s *Store) ListIncompleteOperations(ctx context.Context) ([]Operation, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, server_id, app_id, type, status, stage, source_id, target_release_id, previous_release_id, error_code, error_message, recovery_action, actor, created_at, started_at, finished_at
		 FROM operations WHERE status IN ('queued', 'running') ORDER BY created_at ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Operation
	for rows.Next() {
		var op Operation
		if err := rows.Scan(&op.ID, &op.ServerID, &op.AppID, &op.Type, &op.Status, &op.Stage, &op.SourceID, &op.TargetReleaseID, &op.PreviousReleaseID, &op.ErrorCode, &op.ErrorMessage, &op.RecoveryAction, &op.Actor, &op.CreatedAt, &op.StartedAt, &op.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

func (s *Store) InsertEvent(ctx context.Context, ev Event) (Event, error) {
	if ev.CreatedAt == "" {
		ev.CreatedAt = NowUTC()
	}
	if ev.PayloadJSON == "" {
		ev.PayloadJSON = "{}"
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO events (server_id, app_id, operation_id, type, stage, code, active_release, message, payload_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ServerID, ev.AppID, ev.OperationID, ev.Type, ev.Stage, ev.Code, ev.ActiveRelease, ev.Message, ev.PayloadJSON, ev.CreatedAt,
	)
	if err != nil {
		return Event{}, err
	}
	ev.ID, err = res.LastInsertId()
	return ev, err
}

func (s *Store) ListEventsAfter(ctx context.Context, afterID int64, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, server_id, app_id, operation_id, type, stage, code, active_release, message, payload_json, created_at
		 FROM events WHERE id > ? ORDER BY id ASC LIMIT ?`,
		afterID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Event
	for rows.Next() {
		var ev Event
		if err := rows.Scan(&ev.ID, &ev.ServerID, &ev.AppID, &ev.OperationID, &ev.Type, &ev.Stage, &ev.Code, &ev.ActiveRelease, &ev.Message, &ev.PayloadJSON, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) InsertAudit(ctx context.Context, a AuditEntry) error {
	if a.ID == "" {
		a.ID = NewID("aud")
	}
	if a.CreatedAt == "" {
		a.CreatedAt = NowUTC()
	}
	if a.DetailJSON == "" {
		a.DetailJSON = "{}"
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_entries (id, server_id, actor, action, resource_type, resource_id, result, request_id, detail_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.ServerID, a.Actor, a.Action, a.ResourceType, a.ResourceID, a.Result, a.RequestID, a.DetailJSON, a.CreatedAt,
	)
	return err
}

func (s *Store) CreateAPIToken(ctx context.Context, principal, rawToken string, scopes []string) (APIToken, error) {
	tok := APIToken{
		ID:        NewID("tok"),
		Principal: principal,
		TokenHash: HashToken(rawToken),
		Scopes:    scopes,
		CreatedAt: NowUTC(),
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO api_tokens (id, principal, token_hash, scopes, created_at, revoked_at)
		 VALUES (?, ?, ?, ?, ?, '')`,
		tok.ID, tok.Principal, tok.TokenHash, strings.Join(scopes, ","), tok.CreatedAt,
	)
	return tok, err
}

func (s *Store) LookupAPIToken(ctx context.Context, rawToken string) (APIToken, error) {
	var tok APIToken
	var scopesRaw string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, principal, token_hash, scopes, created_at, revoked_at
		 FROM api_tokens WHERE token_hash = ? AND revoked_at = ''`,
		HashToken(rawToken),
	).Scan(&tok.ID, &tok.Principal, &tok.TokenHash, &scopesRaw, &tok.CreatedAt, &tok.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, ErrNotFound
	}
	if err != nil {
		return APIToken{}, err
	}
	if scopesRaw != "" {
		tok.Scopes = strings.Split(scopesRaw, ",")
	}
	return tok, nil
}

func (s *Store) CountActiveTokens(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE revoked_at = ''`).Scan(&n)
	return n, err
}

// CheckIdempotency looks up a prior response for (principal, key, method, path).
// Returns (rec, true, nil) on exact match, ErrIdempotencyConflict on payload mismatch, or (zero, false, nil) if new.
func (s *Store) CheckIdempotency(ctx context.Context, principal, key, method, path, payloadSHA string) (IdempotencyRecord, bool, error) {
	var rec IdempotencyRecord
	err := s.db.QueryRowContext(ctx,
		`SELECT principal, key, method, path, payload_sha256, status_code, response_json, created_at
		 FROM idempotency_keys WHERE principal = ? AND key = ? AND method = ? AND path = ?`,
		principal, key, method, path,
	).Scan(&rec.Principal, &rec.Key, &rec.Method, &rec.Path, &rec.PayloadSHA256, &rec.StatusCode, &rec.ResponseJSON, &rec.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return IdempotencyRecord{}, false, nil
	}
	if err != nil {
		return IdempotencyRecord{}, false, err
	}
	if rec.PayloadSHA256 != payloadSHA {
		return IdempotencyRecord{}, false, ErrIdempotencyConflict
	}
	return rec, true, nil
}

func (s *Store) SaveIdempotency(ctx context.Context, rec IdempotencyRecord) error {
	if rec.CreatedAt == "" {
		rec.CreatedAt = NowUTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO idempotency_keys (principal, key, method, path, payload_sha256, status_code, response_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.Principal, rec.Key, rec.Method, rec.Path, rec.PayloadSHA256, rec.StatusCode, rec.ResponseJSON, rec.CreatedAt,
	)
	return err
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "constraint failed")
}
