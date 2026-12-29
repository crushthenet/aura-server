package backup

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/crushthenet/aura-server/internal/state"
)

func TestBackupVerifyTamperPruneAndRestoreDrill(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	store, err := state.Open(ctx, filepath.Join(tmp, "aurad.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv, _ := store.EnsureServer(ctx, "srv_orig", "prod-01", "")
	app, _ := store.CreateApp(ctx, srv.ID, "hello", "hello.example.com")
	_, _ = store.CommitActiveRelease(ctx, srv.ID, app.ID, "rel_1", "", "hello.example.com", 40100)

	keyPath := filepath.Join(tmp, "recovery.key")
	bkpDir := filepath.Join(tmp, "backups")
	outPath := filepath.Join(bkpDir, "aura-backup-20261228T180000Z.tar.gz.enc")

	// 1. Create & Verify
	manifest, size, sum, err := CreateBundle(ctx, store, outPath, keyPath)
	if err != nil || size == 0 || sum == "" {
		t.Fatalf("CreateBundle failed: err=%v size=%d", err, size)
	}
	if manifest.ServerID != srv.ID || len(manifest.Members) != 2 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	if _, _, err := VerifyBundle(outPath, keyPath); err != nil {
		t.Fatalf("VerifyBundle failed: %v", err)
	}

	// 2. Wrong recovery key must fail
	wrongKey := filepath.Join(tmp, "wrong.key")
	if _, err := LoadOrCreateRecoveryKey(wrongKey); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyBundle(outPath, wrongKey); err == nil {
		t.Fatal("expected VerifyBundle to fail with wrong key")
	}

	// 3. Tampered ciphertext must fail AEAD check
	tampered := filepath.Join(tmp, "tampered.tar.gz.enc")
	raw, _ := os.ReadFile(outPath)
	raw[len(raw)-5] ^= 0xff
	_ = os.WriteFile(tampered, raw, 0o600)
	if _, _, err := VerifyBundle(tampered, keyPath); err == nil {
		t.Fatal("expected VerifyBundle to reject tampered bundle")
	}

	// 4. Prune keeps newest N and never deletes the last good backup
	_ = os.WriteFile(filepath.Join(bkpDir, "aura-backup-20261226T000000Z.tar.gz.enc"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(bkpDir, "aura-backup-20261227T000000Z.tar.gz.enc"), []byte("x"), 0o600)
	pruned, err := PruneLocalBackups(bkpDir, 2)
	if err != nil || len(pruned) != 1 || pruned[0] != "aura-backup-20261226T000000Z.tar.gz.enc" {
		t.Fatalf("unexpected prune result: pruned=%v err=%v", pruned, err)
	}

	// 5. Restore refuses to overwrite live aurad.db
	if _, _, err := RestoreIntoNewTarget(ctx, outPath, keyPath, tmp); err == nil {
		t.Fatal("expected RestoreIntoNewTarget to refuse overwriting live aurad.db")
	}

	// 6. Clean restore drill into fresh directory assigns new server ID & pauses apps until handoff
	restoreDir := filepath.Join(tmp, "restored")
	bp, newSrv, err := RestoreIntoNewTarget(ctx, outPath, keyPath, restoreDir)
	if err != nil {
		t.Fatalf("RestoreIntoNewTarget failed: %v", err)
	}
	if len(bp.Apps) != 1 || bp.Apps[0].Name != "hello" {
		t.Fatalf("unexpected restored blueprint: %+v", bp)
	}
	if newSrv.ID == srv.ID {
		t.Fatalf("expected new replacement server ID, got same %s", newSrv.ID)
	}
	rStore, err := state.Open(ctx, filepath.Join(restoreDir, "aurad.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer rStore.Close()
	rApp, _ := rStore.GetApp(ctx, "hello")
	if rApp.Status != "paused_restore" {
		t.Fatalf("expected restored app status paused_restore, got %q", rApp.Status)
	}
}

func TestBunnyStorageAdapter(t *testing.T) {
	stored := map[string][]byte{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("AccessKey") != "bunny-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodPut:
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			stored[r.URL.Path] = buf.Bytes()
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			b, ok := stored[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)
		}
	}))
	defer ts.Close()

	bunny := NewBunnyStorage(ts.URL, "aura-backups", "bunny-secret")
	if _, err := bunny.Upload(context.Background(), "prod-01/b1.tar.gz.enc", []byte("encrypted-data")); err != nil {
		t.Fatalf("Bunny Upload failed: %v", err)
	}
	got, err := bunny.Download(context.Background(), "prod-01/b1.tar.gz.enc")
	if err != nil || string(got) != "encrypted-data" {
		t.Fatalf("Bunny Download failed: got=%q err=%v", string(got), err)
	}
}

func TestS3StorageAdapter(t *testing.T) {
	stored := map[string][]byte{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); len(auth) == 0 || auth[:16] != "AWS4-HMAC-SHA256" {
			http.Error(w, "missing sigv4", http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			http.Error(w, "missing amz headers", http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodPut:
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			stored[r.URL.Path] = buf.Bytes()
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := stored[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)
		}
	}))
	defer ts.Close()

	s3 := NewS3Storage(ts.URL, "nyc3", "my-backups", "AKIAEXAMPLE", "secretkey", true)
	if _, err := s3.Upload(context.Background(), "prod-01/b1.tar.gz.enc", []byte("s3-encrypted")); err != nil {
		t.Fatalf("S3 Upload failed: %v", err)
	}
	got, err := s3.Download(context.Background(), "prod-01/b1.tar.gz.enc")
	if err != nil || string(got) != "s3-encrypted" {
		t.Fatalf("S3 Download failed: got=%q err=%v", string(got), err)
	}
}
