package policy

import (
	"strings"
	"testing"
)

func TestParseManifestValid(t *testing.T) {
	raw := []byte(`
version: 1
name: hello
build:
  dockerfile: Dockerfile
  context: .
web:
  port: 8080
  readiness:
    path: /readyz
    timeout_seconds: 3
    deadline_seconds: 60
    consecutive_successes: 2
resources:
  memory_mb: 256
  cpu_cores: 0.5
`)
	m, err := ParseManifest(raw, "hello", DefaultLimits())
	if err != nil {
		t.Fatalf("expected valid manifest, got: %v", err)
	}
	if m.Web.Port != 8080 || m.Resources.MemoryMB != 256 {
		t.Fatalf("unexpected parsed manifest: %+v", m)
	}
}

func TestParseManifestRejectsUnknownAndTraversal(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "unknown field",
			yaml: "version: 1\nname: hello\nextra_field: bad\n",
		},
		{
			name: "dockerfile traversal",
			yaml: "version: 1\nname: hello\nbuild:\n  dockerfile: ../secret/Dockerfile\n",
		},
		{
			name: "absolute context",
			yaml: "version: 1\nname: hello\nbuild:\n  context: /etc\n",
		},
		{
			name: "exceeds memory ceiling",
			yaml: "version: 1\nname: hello\nresources:\n  memory_mb: 99999\n",
		},
		{
			name: "wrong app name",
			yaml: "version: 1\nname: other\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseManifest([]byte(tc.yaml), "hello", DefaultLimits()); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestRedactSecrets(t *testing.T) {
	in := "Authorization: Bearer aura_tok_1234567890abcdef and API_KEY=supersecretvalue"
	out := RedactSecrets(in)
	if strings.Contains(out, "1234567890abcdef") || strings.Contains(out, "supersecretvalue") {
		t.Fatalf("secrets were not redacted: %s", out)
	}
}
