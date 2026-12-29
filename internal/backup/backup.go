package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/crushthenet/aura-server/internal/state"
)

const (
	bundleMagic          = "AURASRV1"
	ManifestSchemaV1     = "aura-server-backup/v1"
	BlueprintSchemaV1    = "aura-server-blueprint/v1"
	DefaultRetentionDays = 14
)

type MemberChecksum struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type Manifest struct {
	SchemaVersion string           `json:"schema_version"`
	ServerID      string           `json:"server_id"`
	ServerName    string           `json:"server_name"`
	CreatedAt     string           `json:"created_at"`
	Members       []MemberChecksum `json:"members"`
}

type AppBlueprint struct {
	Name            string   `json:"name"`
	DefaultHost     string   `json:"default_host"`
	ActiveReleaseID string   `json:"active_release_id"`
	ActiveImageID   string   `json:"active_image_id"`
	CommitSHA       string   `json:"commit_sha"`
	ConfigRevision  int64    `json:"config_revision"`
	ConfigSHA256    string   `json:"config_sha256"`
	CustomDomains   []string `json:"custom_domains,omitempty"`
}

type ServiceBlueprint struct {
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Image      string   `json:"image"`
	DBName     string   `json:"db_name,omitempty"`
	DBUser     string   `json:"db_user,omitempty"`
	LinkedApps []string `json:"linked_apps,omitempty"`
}

// Blueprint is a versioned, secret-free server definition for rebuilding on a clean VM.
type Blueprint struct {
	SchemaVersion   string             `json:"schema_version"`
	SourceServerID  string             `json:"source_server_id"`
	SourceName      string             `json:"source_name"`
	DesiredRevision int64              `json:"desired_revision"`
	AppliedRevision int64              `json:"applied_revision"`
	ExportedAt      string             `json:"exported_at"`
	Apps            []AppBlueprint     `json:"apps"`
	Services        []ServiceBlueprint `json:"services,omitempty"`
}

// ExportBlueprint builds a secret-free versioned server blueprint from SQLite.
func ExportBlueprint(ctx context.Context, store *state.Store) (Blueprint, error) {
	srv, err := store.GetServer(ctx)
	if err != nil {
		return Blueprint{}, err
	}
	apps, err := store.ListApps(ctx)
	if err != nil {
		return Blueprint{}, err
	}
	allDomains, _ := store.ListAllActiveDomains(ctx)
	domsByApp := map[string][]string{}
	for _, d := range allDomains {
		domsByApp[d.AppID] = append(domsByApp[d.AppID], d.Hostname)
	}

	bp := Blueprint{
		SchemaVersion:   BlueprintSchemaV1,
		SourceServerID:  srv.ID,
		SourceName:      srv.Name,
		DesiredRevision: srv.DesiredRevision,
		AppliedRevision: srv.AppliedRevision,
		ExportedAt:      state.NowUTC(),
		Apps:            make([]AppBlueprint, 0, len(apps)),
	}
	for _, a := range apps {
		ab := AppBlueprint{
			Name:            a.Name,
			DefaultHost:     a.DefaultHost,
			ActiveReleaseID: a.ActiveReleaseID,
			CustomDomains:   domsByApp[a.ID],
		}
		if a.ActiveReleaseID != "" {
			if rel, err := store.GetRelease(ctx, a.ActiveReleaseID); err == nil {
				ab.ActiveImageID = rel.ImageID
				ab.CommitSHA = rel.CommitSHA
			}
		}
		if cfg, err := store.LatestConfigRevision(ctx, a.ID); err == nil {
			ab.ConfigRevision = cfg.Revision
			ab.ConfigSHA256 = cfg.SHA256
		}
		bp.Apps = append(bp.Apps, ab)
	}
	if svcs, sErr := store.ListServices(ctx, ""); sErr == nil && len(svcs) > 0 {
		bp.Services = make([]ServiceBlueprint, 0, len(svcs))
		for _, sv := range svcs {
			sb := ServiceBlueprint{
				Name:   sv.Name,
				Kind:   sv.Kind,
				Image:  sv.Image,
				DBName: sv.DBName,
				DBUser: sv.DBUser,
			}
			if links, lErr := store.ListServiceLinksByService(ctx, sv.ID); lErr == nil {
				for _, l := range links {
					sb.LinkedApps = append(sb.LinkedApps, l.AppName)
				}
			}
			bp.Services = append(bp.Services, sb)
		}
	}
	return bp, nil
}

// LoadOrCreateRecoveryKey reads a 32-byte hex recovery key from keyPath, or creates one with 0600 permissions.
func LoadOrCreateRecoveryKey(keyPath string) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, err
	}
	if raw, err := os.ReadFile(keyPath); err == nil {
		key, decErr := hex.DecodeString(strings.TrimSpace(string(raw)))
		if decErr != nil || len(key) != 32 {
			return nil, fmt.Errorf("backup: invalid recovery key in %s", keyPath)
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// CreateBundle creates an AES-256-GCM encrypted backup bundle containing a consistent SQLite snapshot,
// versioned server blueprint, optional Postgres pg_dump snapshots, and manifest with SHA-256 member checksums.
func CreateBundle(ctx context.Context, store *state.Store, outputPath, keyPath string, opts ...BundleOption) (Manifest, int64, string, error) {
	var cfg bundleConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	key, err := LoadOrCreateRecoveryKey(keyPath)
	if err != nil {
		return Manifest{}, 0, "", err
	}
	srv, err := store.GetServer(ctx)
	if err != nil {
		return Manifest{}, 0, "", err
	}
	bp, err := ExportBlueprint(ctx, store)
	if err != nil {
		return Manifest{}, 0, "", err
	}
	bpBytes, err := json.MarshalIndent(bp, "", "  ")
	if err != nil {
		return Manifest{}, 0, "", err
	}

	tmpDir, err := os.MkdirTemp("", "aura-bkp-*")
	if err != nil {
		return Manifest{}, 0, "", err
	}
	defer os.RemoveAll(tmpDir)

	snapDB := filepath.Join(tmpDir, "aurad.db")
	if err := store.VacuumInto(ctx, snapDB); err != nil {
		return Manifest{}, 0, "", fmt.Errorf("sqlite snapshot failed: %w", err)
	}
	dbBytes, err := os.ReadFile(snapDB)
	if err != nil {
		return Manifest{}, 0, "", err
	}

	members := []struct {
		name string
		data []byte
	}{
		{name: "blueprint.json", data: bpBytes},
		{name: "aurad.db", data: dbBytes},
	}

	if cfg.pgRuntime != nil {
		dumps, err := dumpAllPostgres(ctx, store, cfg.pgRuntime)
		if err != nil {
			return Manifest{}, 0, "", err
		}
		for _, d := range dumps {
			members = append(members, struct {
				name string
				data []byte
			}{name: d.MemberName, data: d.Data})
		}
	}

	manifest := Manifest{
		SchemaVersion: ManifestSchemaV1,
		ServerID:      srv.ID,
		ServerName:    srv.Name,
		CreatedAt:     state.NowUTC(),
	}
	for _, m := range members {
		sum := sha256.Sum256(m.data)
		manifest.Members = append(manifest.Members, MemberChecksum{
			Name:   m.name,
			SHA256: hex.EncodeToString(sum[:]),
			Size:   int64(len(m.data)),
		})
	}
	manifestBytes, _ := json.MarshalIndent(manifest, "", "  ")

	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	writeEntry := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{
			Name:    name,
			Mode:    0o600,
			Size:    int64(len(data)),
			ModTime: time.Now().UTC(),
		}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := writeEntry("manifest.json", manifestBytes); err != nil {
		return Manifest{}, 0, "", err
	}
	for _, m := range members {
		if err := writeEntry(m.name, m.data); err != nil {
			return Manifest{}, 0, "", err
		}
	}
	if err := tw.Close(); err != nil {
		return Manifest{}, 0, "", err
	}
	if err := gz.Close(); err != nil {
		return Manifest{}, 0, "", err
	}

	encBytes, err := encryptBundle(key, tarBuf.Bytes())
	if err != nil {
		return Manifest{}, 0, "", err
	}

	if err := os.MkdirAll(filepath.Dir(outputPath), 0o700); err != nil {
		return Manifest{}, 0, "", err
	}
	if err := os.WriteFile(outputPath, encBytes, 0o600); err != nil {
		return Manifest{}, 0, "", err
	}

	bundleSum := sha256.Sum256(encBytes)
	return manifest, int64(len(encBytes)), hex.EncodeToString(bundleSum[:]), nil
}

// VerifyBundle decrypts an encrypted backup bundle and validates AEAD authenticity,
// manifest schema, and every member's SHA-256 checksum and byte length.
func VerifyBundle(bundlePath, keyPath string) (Manifest, map[string][]byte, error) {
	key, err := LoadOrCreateRecoveryKey(keyPath)
	if err != nil {
		return Manifest{}, nil, err
	}
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		return Manifest{}, nil, err
	}
	plain, err := decryptBundle(key, raw)
	if err != nil {
		return Manifest{}, nil, err
	}

	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("backup: corrupt gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("backup: corrupt tar: %w", err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return Manifest{}, nil, err
		}
		files[hdr.Name] = b
	}

	mRaw, ok := files["manifest.json"]
	if !ok {
		return Manifest{}, nil, errors.New("backup: missing manifest.json")
	}
	var manifest Manifest
	if err := json.Unmarshal(mRaw, &manifest); err != nil {
		return Manifest{}, nil, fmt.Errorf("backup: invalid manifest.json: %w", err)
	}
	if manifest.SchemaVersion != ManifestSchemaV1 {
		return Manifest{}, nil, fmt.Errorf("backup: unsupported schema_version %q", manifest.SchemaVersion)
	}
	for _, m := range manifest.Members {
		data, exists := files[m.Name]
		if !exists {
			return Manifest{}, nil, fmt.Errorf("backup: missing member %q", m.Name)
		}
		if int64(len(data)) != m.Size {
			return Manifest{}, nil, fmt.Errorf("backup: size mismatch for %q: got %d want %d", m.Name, len(data), m.Size)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != m.SHA256 {
			return Manifest{}, nil, fmt.Errorf("backup: checksum mismatch for %q", m.Name)
		}
	}
	return manifest, files, nil
}

// RestoreIntoNewTarget verifies the bundle and restores into a fresh, non-existent targetDir.
// It never overwrites live data, assigns a new replacement server ID, and marks restored apps paused until handoff.
func RestoreIntoNewTarget(ctx context.Context, bundlePath, keyPath, targetDir string) (Blueprint, state.Server, error) {
	if _, err := os.Stat(filepath.Join(targetDir, "aurad.db")); err == nil {
		return Blueprint{}, state.Server{}, fmt.Errorf("restore refused: %s already contains aurad.db (never overwrite live data)", targetDir)
	}
	_, files, err := VerifyBundle(bundlePath, keyPath)
	if err != nil {
		return Blueprint{}, state.Server{}, err
	}
	var bp Blueprint
	if err := json.Unmarshal(files["blueprint.json"], &bp); err != nil {
		return Blueprint{}, state.Server{}, err
	}

	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return Blueprint{}, state.Server{}, err
	}
	dbPath := filepath.Join(targetDir, "aurad.db")
	if err := os.WriteFile(dbPath, files["aurad.db"], 0o600); err != nil {
		return Blueprint{}, state.Server{}, err
	}
	for name, data := range files {
		if !strings.HasPrefix(name, "services/postgres/") || !strings.HasSuffix(name, ".dump") {
			continue
		}
		clean := filepath.Clean(name)
		if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			continue
		}
		dest := filepath.Join(targetDir, clean)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return Blueprint{}, state.Server{}, err
		}
		if err := os.WriteFile(dest, data, 0o600); err != nil {
			return Blueprint{}, state.Server{}, err
		}
	}

	restoredStore, err := state.Open(ctx, dbPath)
	if err != nil {
		return Blueprint{}, state.Server{}, fmt.Errorf("open restored db: %w", err)
	}
	defer restoredStore.Close()

	// Pause all restored apps & routes until explicit operator handoff (avoid duplicate jobs/emails).
	apps, _ := restoredStore.ListApps(ctx)
	for _, a := range apps {
		_ = restoredStore.SetAppStatus(ctx, a.ID, "paused_restore")
		_ = restoredStore.SetRouteActive(ctx, a.ID, false)
	}

	srv, err := restoredStore.GetServer(ctx)
	if err != nil {
		return Blueprint{}, state.Server{}, err
	}
	// Surface a fresh replacement server identity alongside the blueprint.
	srv.ID = state.NewID("srv")
	return bp, srv, nil
}

// PruneLocalBackups enforces keepCount (default 14), NEVER deleting the last remaining good backup.
func PruneLocalBackups(dir string, keepCount int) ([]string, error) {
	if keepCount < 1 {
		keepCount = 1
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var bundles []os.DirEntry
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".tar.gz.enc") {
			bundles = append(bundles, e)
		}
	}
	if len(bundles) <= keepCount {
		return nil, nil
	}
	// Lexicographical UTC timestamp sort: oldest first.
	sort.Slice(bundles, func(i, j int) bool {
		return bundles[i].Name() < bundles[j].Name()
	})
	toDelete := len(bundles) - keepCount
	var pruned []string
	for i := 0; i < toDelete; i++ {
		p := filepath.Join(dir, bundles[i].Name())
		if err := os.Remove(p); err == nil {
			pruned = append(pruned, bundles[i].Name())
		}
	}
	return pruned, nil
}

func encryptBundle(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plain, []byte(bundleMagic))
	out := make([]byte, 0, len(bundleMagic)+len(nonce)+len(ct))
	out = append(out, []byte(bundleMagic)...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

func decryptBundle(key, raw []byte) ([]byte, error) {
	if len(raw) < len(bundleMagic)+12 {
		return nil, errors.New("backup: file too short")
	}
	if string(raw[:len(bundleMagic)]) != bundleMagic {
		return nil, errors.New("backup: invalid magic header")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := raw[len(bundleMagic) : len(bundleMagic)+gcm.NonceSize()]
	ct := raw[len(bundleMagic)+gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, []byte(bundleMagic))
	if err != nil {
		return nil, fmt.Errorf("backup: authentication/decryption failed: %w", err)
	}
	return plain, nil
}
