package gitreceive

import (
	"strings"
	"testing"

	"github.com/crushthenet/aura-server/internal/state"
)

func TestValidateReceiveCommand(t *testing.T) {
	if err := ValidateReceiveCommand("git-receive-pack 'hello.git'", "hello"); err != nil {
		t.Fatalf("expected valid receive command, got: %v", err)
	}
	bad := []string{
		"bash -c 'id'",
		"git-upload-pack 'hello.git'",
		"git-receive-pack 'other.git'",
		"git-receive-pack 'hello.git'; rm -rf /",
	}
	for _, cmd := range bad {
		if err := ValidateReceiveCommand(cmd, "hello"); err == nil {
			t.Fatalf("expected %q to be rejected", cmd)
		}
	}
}

func TestValidateSSHKeyAndAuthorizedKeys(t *testing.T) {
	// Valid synthetic ed25519 base64 blob (32 bytes)
	rawKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForUnitTestingOnly1234567890 cal@laptop"
	norm, fp, err := ValidateSSHPublicKey(rawKey)
	if err != nil {
		t.Fatalf("expected valid key, got: %v", err)
	}
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("unexpected fingerprint: %s", fp)
	}
	out := RenderAuthorizedKeys([]state.DeployKey{{
		ID:        "key_1",
		AppID:     "app_1",
		Branch:    "main",
		PublicKey: norm,
	}}, map[string]string{"app_1": "hello"}, "/usr/local/bin/aura", "/var/lib/aura-server")
	if !strings.Contains(out, "no-port-forwarding") || !strings.Contains(out, "--app hello --branch main") {
		t.Fatalf("unexpected authorized_keys output:\n%s", out)
	}
}
