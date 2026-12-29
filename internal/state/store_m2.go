package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

type DeployKey struct {
	ID          string `json:"id"`
	AppID       string `json:"app_id"`
	Name        string `json:"name"`
	Branch      string `json:"branch"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	CreatedAt   string `json:"created_at"`
	RevokedAt   string `json:"revoked_at,omitempty"`
}

type WorkerInstance struct {
	ID          string `json:"id"`
	AppID       string `json:"app_id"`
	ReleaseID   string `json:"release_id"`
	Name        string `json:"name"`
	ContainerID string `json:"container_id,omitempty"`
	Status      string `json:"status"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

// CreateConfigRevision stores a new encrypted (or plaintext if box==nil) config revision for appID.
func (s *Store) CreateConfigRevision(ctx context.Context, appID string, env map[string]string, box *SecretBox) (ConfigRevision, error) {
	if env == nil {
		env = map[string]string{}
	}
	plain, err := json.Marshal(env)
	if err != nil {
		return ConfigRevision{}, err
	}
	sha := HashToken(string(plain))
	stored := string(plain)
	encFlag := 0
	if box != nil {
		stored, err = box.Encrypt(plain)
		if err != nil {
			return ConfigRevision{}, err
		}
		encFlag = 1
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ConfigRevision{}, err
	}
	defer tx.Rollback()

	var maxRev sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(revision) FROM config_revisions WHERE app_id = ?`, appID).Scan(&maxRev); err != nil {
		return ConfigRevision{}, err
	}
	rev := ConfigRevision{
		ID:        NewID("cfg"),
		AppID:     appID,
		Revision:  maxRev.Int64 + 1,
		EnvJSON:   stored,
		SHA256:    sha,
		CreatedAt: NowUTC(),
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO config_revisions (id, app_id, revision, env_json, sha256, created_at, encrypted)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		rev.ID, rev.AppID, rev.Revision, rev.EnvJSON, rev.SHA256, rev.CreatedAt, encFlag,
	)
	if err != nil {
		return ConfigRevision{}, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE apps SET desired_revision = desired_revision + 1, updated_at = ? WHERE id = ?`, NowUTC(), appID)
	if err != nil {
		return ConfigRevision{}, err
	}
	if err := tx.Commit(); err != nil {
		return ConfigRevision{}, err
	}
	return rev, nil
}

// DecryptConfigEnv decrypts a ConfigRevision's EnvJSON into a map.
func DecryptConfigEnv(rev ConfigRevision, box *SecretBox) (map[string]string, error) {
	raw := []byte(rev.EnvJSON)
	if strings.HasPrefix(rev.EnvJSON, "enc:v1:") {
		if box == nil {
			return nil, errors.New("state: secret box required to decrypt config revision")
		}
		var err error
		raw, err = box.Decrypt(rev.EnvJSON)
		if err != nil {
			return nil, err
		}
	}
	out := map[string]string{}
	if len(raw) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SortedKeys returns deterministic sorted keys from a config map (for redacted display).
func SortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (s *Store) ListConfigRevisions(ctx context.Context, appID string, limit int) ([]ConfigRevision, error) {
	if limit <= 0 {
		limit = 25
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, app_id, revision, env_json, sha256, created_at
		 FROM config_revisions WHERE app_id = ? ORDER BY revision DESC LIMIT ?`,
		appID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ConfigRevision
	for rows.Next() {
		var c ConfigRevision
		if err := rows.Scan(&c.ID, &c.AppID, &c.Revision, &c.EnvJSON, &c.SHA256, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetConfigRevisionByNumber(ctx context.Context, appID string, revision int64) (ConfigRevision, error) {
	var c ConfigRevision
	err := s.db.QueryRowContext(ctx,
		`SELECT id, app_id, revision, env_json, sha256, created_at
		 FROM config_revisions WHERE app_id = ? AND revision = ?`,
		appID, revision,
	).Scan(&c.ID, &c.AppID, &c.Revision, &c.EnvJSON, &c.SHA256, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ConfigRevision{}, ErrNotFound
	}
	return c, err
}

func (s *Store) SetAppStatus(ctx context.Context, appID, status string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE apps SET status = ?, updated_at = ? WHERE id = ?`, status, NowUTC(), appID)
	return err
}

func (s *Store) SetRouteActive(ctx context.Context, appID string, active bool) error {
	act := 0
	if active {
		act = 1
	}
	_, err := s.db.ExecContext(ctx, `UPDATE routes SET active = ?, updated_at = ? WHERE app_id = ?`, act, NowUTC(), appID)
	return err
}

func (s *Store) AddDeployKey(ctx context.Context, k DeployKey) (DeployKey, error) {
	if k.ID == "" {
		k.ID = NewID("key")
	}
	if k.Branch == "" {
		k.Branch = "main"
	}
	if k.CreatedAt == "" {
		k.CreatedAt = NowUTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO deploy_keys (id, app_id, name, branch, public_key, fingerprint, created_at, revoked_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, '')`,
		k.ID, k.AppID, k.Name, k.Branch, k.PublicKey, k.Fingerprint, k.CreatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return DeployKey{}, ErrConflict
		}
		return DeployKey{}, err
	}
	return k, nil
}

func (s *Store) ListDeployKeys(ctx context.Context, appID string) ([]DeployKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, app_id, name, branch, public_key, fingerprint, created_at, revoked_at
		 FROM deploy_keys WHERE app_id = ? AND revoked_at = '' ORDER BY created_at ASC`,
		appID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeployKey
	for rows.Next() {
		var k DeployKey
		if err := rows.Scan(&k.ID, &k.AppID, &k.Name, &k.Branch, &k.PublicKey, &k.Fingerprint, &k.CreatedAt, &k.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) ListAllActiveDeployKeys(ctx context.Context) ([]DeployKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, app_id, name, branch, public_key, fingerprint, created_at, revoked_at
		 FROM deploy_keys WHERE revoked_at = '' ORDER BY created_at ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeployKey
	for rows.Next() {
		var k DeployKey
		if err := rows.Scan(&k.ID, &k.AppID, &k.Name, &k.Branch, &k.PublicKey, &k.Fingerprint, &k.CreatedAt, &k.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) RevokeDeployKey(ctx context.Context, appID, keyID string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE deploy_keys SET revoked_at = ? WHERE id = ? AND app_id = ? AND revoked_at = ''`,
		NowUTC(), keyID, appID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SaveWorkerInstance(ctx context.Context, w WorkerInstance) (WorkerInstance, error) {
	if w.ID == "" {
		w.ID = NewID("wrk")
	}
	now := NowUTC()
	if w.CreatedAt == "" {
		w.CreatedAt = now
	}
	w.UpdatedAt = now
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO worker_instances (id, app_id, release_id, name, container_id, status, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		w.ID, w.AppID, w.ReleaseID, w.Name, w.ContainerID, w.Status, w.CreatedAt, w.UpdatedAt,
	)
	return w, err
}

func (s *Store) ListWorkerInstances(ctx context.Context, appID, releaseID string) ([]WorkerInstance, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, app_id, release_id, name, container_id, status, created_at, updated_at
		 FROM worker_instances WHERE app_id = ? AND release_id = ? ORDER BY name ASC`,
		appID, releaseID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkerInstance
	for rows.Next() {
		var w WorkerInstance
		if err := rows.Scan(&w.ID, &w.AppID, &w.ReleaseID, &w.Name, &w.ContainerID, &w.Status, &w.CreatedAt, &w.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) UpdateWorkerStatus(ctx context.Context, id, status string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE worker_instances SET status = ?, updated_at = ? WHERE id = ?`, status, NowUTC(), id)
	return err
}
