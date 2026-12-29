package state

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecretBoxAndEncryptedConfigRevision(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	box, err := OpenOrCreateSecretBox(filepath.Join(tmp, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, filepath.Join(tmp, "sec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv, _ := store.EnsureServer(ctx, "srv_s", "s", "unit")
	app, _ := store.CreateApp(ctx, srv.ID, "hello", "hello.localhost")

	rev, err := store.CreateConfigRevision(ctx, app.ID, map[string]string{
		"DATABASE_URL": "postgres://secret",
		"API_KEY":      "sk_live_123",
	}, box)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rev.EnvJSON, "enc:v1:") || strings.Contains(rev.EnvJSON, "sk_live_123") {
		t.Fatalf("config revision was not encrypted at rest: %s", rev.EnvJSON)
	}

	plain, err := DecryptConfigEnv(rev, box)
	if err != nil {
		t.Fatal(err)
	}
	if plain["API_KEY"] != "sk_live_123" || plain["DATABASE_URL"] != "postgres://secret" {
		t.Fatalf("unexpected decrypted env: %+v", plain)
	}
}
