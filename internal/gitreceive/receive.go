package gitreceive

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/crushthenet/aura-server/internal/state"
)

// ValidateSSHPublicKey validates basic SSH public key syntax and returns a SHA256 fingerprint.
func ValidateSSHPublicKey(pubKey string) (normalized string, fingerprint string, err error) {
	fields := strings.Fields(strings.TrimSpace(pubKey))
	if len(fields) < 2 {
		return "", "", fmt.Errorf("invalid SSH public key: expected '<type> <base64> [comment]'")
	}
	keyType := fields[0]
	switch keyType {
	case "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com":
	default:
		return "", "", fmt.Errorf("unsupported SSH key type %q", keyType)
	}
	raw, decErr := base64.StdEncoding.DecodeString(fields[1])
	if decErr != nil || len(raw) < 16 {
		return "", "", fmt.Errorf("invalid SSH public key base64 payload")
	}
	sum := sha256.Sum256(raw)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	normalized = strings.Join(fields[:2], " ")
	if len(fields) >= 3 {
		normalized += " " + fields[2]
	}
	return normalized, fp, nil
}

// EnsureBareRepo creates (or updates hooks for) the app's bare Git repository under <dataDir>/repos/<app>.git.
func EnsureBareRepo(dataDir, appName, auraBinPath, socketPath, tokenFile string) (string, error) {
	repoPath := filepath.Join(dataDir, "repos", appName+".git")
	if err := os.MkdirAll(filepath.Dir(repoPath), 0o700); err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(repoPath, "HEAD")); os.IsNotExist(err) {
		cmd := exec.Command("git", "init", "--bare", "--initial-branch=main", repoPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("git init --bare: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}

	if auraBinPath == "" {
		auraBinPath = "aura"
	}
	hookPath := filepath.Join(repoPath, "hooks", "post-receive")
	hookScript := fmt.Sprintf(`#!/bin/sh
set -eu
ALLOWED_BRANCH="${AURA_ALLOWED_BRANCH:-main}"
while read oldrev newrev refname; do
  if [ "$refname" != "refs/heads/$ALLOWED_BRANCH" ]; then
    echo "aura: ignoring push to $refname (allowed branch: $ALLOWED_BRANCH)" >&2
    continue
  fi
  if [ "$newrev" = "0000000000000000000000000000000000000000" ]; then
    echo "aura: branch deletion ignored" >&2
    continue
  fi
  echo "aura: accepted commit $newrev on $ALLOWED_BRANCH; queuing deployment..."
  echo "aura: note — an accepted git push can still fail build or readiness checks."
  AURA_ENDPOINT="unix://%s" AURA_TOKEN_FILE="%s" "%s" git-dispatch --app "%s" --repo "%s" --commit "$newrev"
done
`, socketPath, tokenFile, auraBinPath, appName, repoPath)

	if err := os.WriteFile(hookPath, []byte(hookScript), 0o755); err != nil {
		return "", fmt.Errorf("write post-receive hook: %w", err)
	}
	return repoPath, nil
}

// RenderAuthorizedKeys produces restricted OpenSSH authorized_keys entries scoped per app and branch.
func RenderAuthorizedKeys(keys []state.DeployKey, appNamesByID map[string]string, auraBinPath, dataDir string) string {
	if auraBinPath == "" {
		auraBinPath = "/usr/local/bin/aura"
	}
	var b strings.Builder
	b.WriteString("# Managed by aurad — do not edit manually.\n")
	for _, k := range keys {
		appName := appNamesByID[k.AppID]
		if appName == "" {
			continue
		}
		branch := k.Branch
		if branch == "" {
			branch = "main"
		}
		fmt.Fprintf(&b,
			`command="%s git-shell --data-dir %s --app %s --branch %s --key-id %s",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty %s`+"\n",
			auraBinPath, dataDir, appName, branch, k.ID, k.PublicKey,
		)
	}
	return b.String()
}

// ValidateReceiveCommand enforces that SSH_ORIGINAL_COMMAND is strictly `git-receive-pack '<app>.git'`.
func ValidateReceiveCommand(origCmd, expectedApp string) error {
	origCmd = strings.TrimSpace(origCmd)
	parts := strings.Fields(origCmd)
	if len(parts) != 2 || parts[0] != "git-receive-pack" {
		return fmt.Errorf("disallowed SSH command %q: only git-receive-pack is permitted", origCmd)
	}
	target := strings.Trim(parts[1], "'\"")
	target = strings.TrimPrefix(target, "/")
	want := expectedApp + ".git"
	if target != want && target != expectedApp {
		return fmt.Errorf("key is scoped to %q, cannot push to %q", want, target)
	}
	return nil
}
