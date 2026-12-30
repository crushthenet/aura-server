package vps

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type ApplyOptions struct {
	Mode          string // "fresh" or "restore"
	ServerName    string
	AuradBinPath  string
	AuraBinPath   string
	DataDir       string
	TLSInternalCA bool
	EnableTLS     bool
}

// ApplyInstall provisions a fresh Ubuntu 24.04/26.04 host idempotently:
// Docker + docker-buildx + Git + Caddy + systemd aurad.service + UFW (preserving SSH port).
// It refuses to run if PlanInstall detects blockers (e.g., Dokku or unmanaged port 80/443 listeners).
func ApplyInstall(ctx context.Context, opts ApplyOptions) (string, error) {
	if os.Geteuid() != 0 {
		return "", fmt.Errorf("aura install --apply must be run as root (use sudo)")
	}
	snap := InspectHost()
	plan := PlanInstall(snap, opts.Mode)
	if len(plan.Blockers) > 0 {
		return "", fmt.Errorf("install blocked:\n- %s", strings.Join(plan.Blockers, "\n- "))
	}

	if opts.DataDir == "" {
		opts.DataDir = "/var/lib/aura-server"
	}
	if opts.ServerName == "" {
		h, _ := os.Hostname()
		if h == "" {
			h = "aura-vps"
		}
		opts.ServerName = h
	}
	if opts.AuradBinPath == "" {
		opts.AuradBinPath = "/usr/local/bin/aurad"
	}
	if opts.AuraBinPath == "" {
		opts.AuraBinPath = "/usr/local/bin/aura"
	}

	var log strings.Builder
	step := func(msg string) { log.WriteString("==> " + msg + "\n") }

	// 1. Recovery snapshot of SSH config before any changes
	step("Saving recovery snapshot of /etc/ssh to " + filepath.Join(opts.DataDir, "recovery-snapshot"))
	snapDir := filepath.Join(opts.DataDir, "recovery-snapshot")
	_ = os.MkdirAll(snapDir, 0o700)
	_ = runSh(ctx, fmt.Sprintf("cp -a /etc/ssh %s/ssh-orig 2>/dev/null || true", snapDir))

	// 2. Ensure idempotent system identities (aura-manager, aura, aura-git)
	step("Ensuring system users (aura-manager, aura, aura-git)")
	_ = runSh(ctx, `id -u aura-manager >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo aura-manager`)
	_ = runSh(ctx, `id -u aura >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin aura`)
	_ = runSh(ctx, `id -u aura-git >/dev/null 2>&1 && usermod -s /bin/sh aura-git || useradd -m -s /bin/sh aura-git`)

	// 3. Install Docker Engine + docker-buildx + Git + UFW + UTC timezone
	step("Installing Docker, docker-buildx, Git, UFW, and configuring UTC")
	if err := runSh(ctx, `DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ca-certificates curl git gnupg ufw docker.io docker-buildx`); err != nil {
		return log.String(), fmt.Errorf("apt install failed: %w", err)
	}
	_ = runSh(ctx, `timedatectl set-timezone UTC 2>/dev/null || true`)
	if err := runSh(ctx, `systemctl enable --now docker`); err != nil {
		return log.String(), fmt.Errorf("enable docker failed: %w", err)
	}
	_ = runSh(ctx, `usermod -aG docker aura-manager 2>/dev/null || true`)

	// 4. Configure Caddy (Docker host-network container, private admin 127.0.0.1:2019, persistent /var/lib/aura-caddy)
	step("Ensuring managed Caddy reverse proxy")
	_ = os.MkdirAll("/etc/aura-server", 0o750)
	_ = os.MkdirAll("/var/lib/aura-caddy/data", 0o750)
	_ = os.MkdirAll("/var/lib/aura-caddy/config", 0o750)
	initCfg := `{"admin":{"listen":"127.0.0.1:2019"}}` + "\n"
	_ = os.WriteFile("/etc/aura-server/caddy-init.json", []byte(initCfg), 0o640)
	if err := runSh(ctx, `docker ps --format '{{.Names}}' | grep -q '^aura-caddy$' || (docker rm -f aura-caddy >/dev/null 2>&1 || true; docker run -d --name aura-caddy --restart unless-stopped --network host --label aura.managed=true -v /etc/aura-server/caddy-init.json:/etc/caddy/init.json:ro -v /var/lib/aura-caddy/data:/data -v /var/lib/aura-caddy/config:/config caddy:2-alpine caddy run --config /etc/caddy/init.json)`); err != nil {
		return log.String(), fmt.Errorf("start caddy failed: %w", err)
	}

	// 5. Install and start aurad systemd service
	step("Installing and starting aurad.service")
	_ = os.MkdirAll(opts.DataDir, 0o700)
	tlsFlags := ""
	if opts.EnableTLS {
		tlsFlags = " --tls-enabled --tls-https-addr :443 --tls-ask-addr 127.0.0.1:2020"
		if opts.TLSInternalCA {
			tlsFlags += " --tls-internal-ca"
		}
	}
	unit := fmt.Sprintf(`[Unit]
Description=Aura Server Daemon
After=network-online.target docker.service
Requires=docker.service

[Service]
Type=simple
Environment=AURA_BIN=%s
ExecStart=%s --data-dir %s --server-name %s --caddy-admin http://127.0.0.1:2019 --proxy-http 0.0.0.0:80%s
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
`, opts.AuraBinPath, opts.AuradBinPath, opts.DataDir, opts.ServerName, tlsFlags)

	if err := os.WriteFile("/etc/systemd/system/aurad.service", []byte(unit), 0o644); err != nil {
		return log.String(), fmt.Errorf("write aurad.service: %w", err)
	}
	if err := runSh(ctx, `systemctl daemon-reload && systemctl enable --now aurad.service`); err != nil {
		return log.String(), fmt.Errorf("start aurad.service: %w", err)
	}

	// Wait briefly for aurad.sock and dev.token
	sockPath := filepath.Join(opts.DataDir, "aurad.sock")
	for i := 0; i < 20; i++ {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}

	// 6. Wire restricted SSH git-push access for aura-git (forced aura git-shell via authorized_keys)
	step("Configuring restricted SSH Git push (aura-git)")
	authKeysPath := filepath.Join(opts.DataDir, "authorized_keys")
	reposDir := filepath.Join(opts.DataDir, "repos")
	devTokenPath := filepath.Join(opts.DataDir, "dev.token")
	_ = os.MkdirAll(reposDir, 0o750)
	if _, err := os.Stat(authKeysPath); os.IsNotExist(err) {
		_ = os.WriteFile(authKeysPath, []byte("# Managed by aurad — do not edit manually.\n"), 0o640)
	}
	_ = runSh(ctx, fmt.Sprintf(
		`chgrp aura-git %q %q %q %q 2>/dev/null || true; chmod 750 %q; chmod 640 %q %q 2>/dev/null || true; chmod 660 %q 2>/dev/null || true; chown -R aura-git:aura-git %q 2>/dev/null || true`,
		opts.DataDir, authKeysPath, devTokenPath, sockPath,
		opts.DataDir, authKeysPath, devTokenPath, sockPath, reposDir,
	))
	_ = os.MkdirAll("/etc/ssh/sshd_config.d", 0o755)
	gitSSHCfg := fmt.Sprintf("# Managed by aura install\nMatch User aura-git\n    AuthorizedKeysFile %s\n    PasswordAuthentication no\n    AllowTcpForwarding no\n    X11Forwarding no\n", authKeysPath)
	gitDropIn := "/etc/ssh/sshd_config.d/90-aura-git.conf"
	if err := os.WriteFile(gitDropIn, []byte(gitSSHCfg), 0o644); err == nil {
		if err := runSh(ctx, `sshd -t && (systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true)`); err != nil {
			_ = os.Remove(gitDropIn)
		}
	}

	step("Aura Server installed and running (socket: " + sockPath + ")")
	return log.String(), nil
}

// ApplyHarden applies safe UFW rules (always permitting the detected SSH port first)
// and SSH daemon hardening validated with `sshd -t` before reload.
func ApplyHarden(ctx context.Context) (string, error) {
	if os.Geteuid() != 0 {
		return "", fmt.Errorf("aura harden --apply must be run as root (use sudo)")
	}
	snap := InspectHost()
	var log strings.Builder
	step := func(msg string) { log.WriteString("==> " + msg + "\n") }

	// 1. Preserve detected SSH port in UFW BEFORE enabling filtering.
	step(fmt.Sprintf("Configuring UFW (allowing SSH port %d, 80/tcp, 443/tcp)", snap.SSHPort))
	ufwCmd := fmt.Sprintf(
		"ufw default deny incoming && ufw default allow outgoing && ufw allow %d/tcp && ufw allow 80/tcp && ufw allow 443/tcp && ufw --force enable",
		snap.SSHPort,
	)
	if err := runSh(ctx, ufwCmd); err != nil {
		return log.String(), fmt.Errorf("ufw harden failed: %w", err)
	}

	// 2. Write drop-in SSH hardening config and validate with sshd -t before reload.
	step("Writing /etc/ssh/sshd_config.d/00-aura-hardening.conf and validating with sshd -t")
	_ = os.MkdirAll("/etc/ssh/sshd_config.d", 0o755)
	sshCfg := "# Managed by aura harden\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\nMaxAuthTries 4\n"
	dropIn := "/etc/ssh/sshd_config.d/00-aura-hardening.conf"
	if err := os.WriteFile(dropIn, []byte(sshCfg), 0o644); err != nil {
		return log.String(), err
	}
	if err := runSh(ctx, "sshd -t"); err != nil {
		_ = os.Remove(dropIn)
		return log.String(), fmt.Errorf("sshd -t validation failed (reverted drop-in): %w", err)
	}
	_ = runSh(ctx, "systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true")
	step("SSH and UFW hardening applied safely")
	return log.String(), nil
}

func runSh(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "bash", "-c", script)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}
