package vps

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type HostSnapshot struct {
	OSPrettyName    string   `json:"os_pretty_name"`
	Arch            string   `json:"arch"`
	DiskFreeMB      uint64   `json:"disk_free_mb"`
	SSHPort         int      `json:"ssh_port"`
	PermitRootLogin string   `json:"permit_root_login"`
	PasswordAuth    string   `json:"password_auth"`
	CloudInitDone   bool     `json:"cloud_init_done"`
	UFWActive       bool     `json:"ufw_active"`
	HasDocker       bool     `json:"has_docker"`
	HasBuildx       bool     `json:"has_buildx"`
	HasCaddy        bool     `json:"has_caddy"`
	HasGit          bool     `json:"has_git"`
	HasDokku        bool     `json:"has_dokku"`
	HasAuraState    bool     `json:"has_aura_state"`
	Port80InUse     bool     `json:"port_80_in_use"`
	Port443InUse    bool     `json:"port_443_in_use"`
	Warnings        []string `json:"warnings,omitempty"`
}

type InstallPlan struct {
	Mode       string       `json:"mode"`
	Resumable  bool         `json:"resumable"`
	Blockers   []string     `json:"blockers,omitempty"`
	Actions    []string     `json:"actions"`
	Snapshot   HostSnapshot `json:"snapshot"`
}

type Check struct {
	Name        string `json:"name"`
	Category    string `json:"category"` // "deployment", "security", "backup"
	Status      string `json:"status"`   // "pass", "warning", "failure", "unknown"
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

type DoctorReport struct {
	DeploymentReady bool    `json:"deployment_ready"`
	BackupReady     bool    `json:"backup_ready"`
	Checks          []Check `json:"checks"`
}

type AccessChallenge struct {
	ID        string `json:"id"`
	CodeHash  string `json:"code_hash"`
	SSHPort   int    `json:"ssh_port"`
	ExpiresAt string `json:"expires_at"`
	Verified  bool   `json:"verified"`
}

// InspectHost collects read-only host facts without mutating the machine.
func InspectHost() HostSnapshot {
	snap := HostSnapshot{
		OSPrettyName:    readOSPrettyName(),
		Arch:            runtime.GOARCH,
		SSHPort:         22,
		PermitRootLogin: "unknown",
		PasswordAuth:    "unknown",
		CloudInitDone:   true,
	}

	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil {
		snap.DiskFreeMB = (st.Bavail * uint64(st.Bsize)) / (1024 * 1024)
	}

	if _, err := exec.LookPath("docker"); err == nil {
		snap.HasDocker = true
		if err := exec.Command("docker", "buildx", "version").Run(); err == nil {
			snap.HasBuildx = true
		}
	}
	if _, err := exec.LookPath("caddy"); err == nil {
		snap.HasCaddy = true
	}
	if _, err := exec.LookPath("git"); err == nil {
		snap.HasGit = true
	}
	if _, err := exec.LookPath("dokku"); err == nil {
		snap.HasDokku = true
	} else if _, err := os.Stat("/var/lib/dokku"); err == nil {
		snap.HasDokku = true
	}
	if _, err := os.Stat("/var/lib/aura-server/aurad.db"); err == nil {
		snap.HasAuraState = true
	}

	// Best-effort SSH effective config read
	if out, err := exec.Command("sshd", "-T").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			switch strings.ToLower(fields[0]) {
			case "port":
				if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 {
					snap.SSHPort = p
				}
			case "permitrootlogin":
				snap.PermitRootLogin = fields[1]
			case "passwordauthentication":
				snap.PasswordAuth = fields[1]
			}
		}
	}

	if _, err := os.Stat("/run/cloud-init/result.json"); os.IsNotExist(err) {
		if _, err2 := os.Stat("/run/cloud-init"); err2 == nil {
			snap.CloudInitDone = false
		}
	}

	if out, err := exec.Command("ufw", "status").Output(); err == nil {
		if strings.Contains(strings.ToLower(string(out)), "status: active") {
			snap.UFWActive = true
		}
	}

	snap.Port80InUse = tcpPortListening(80)
	snap.Port443InUse = tcpPortListening(443)
	return snap
}

// PlanInstall computes a safe, idempotent installation or hardening plan without modifying the host.
func PlanInstall(snap HostSnapshot, mode string) InstallPlan {
	if mode == "" {
		mode = "fresh"
	}
	plan := InstallPlan{
		Mode:      mode,
		Resumable: snap.HasAuraState,
		Snapshot:  snap,
	}

	if snap.HasDokku {
		plan.Blockers = append(plan.Blockers, "Dokku is installed on this host. Aura Server will never disable or overwrite Dokku; use a clean VPS or migrate explicitly.")
	}
	if (snap.Port80InUse || snap.Port443InUse) && !snap.HasAuraState {
		plan.Blockers = append(plan.Blockers, "Ports 80/443 are already bound by an unmanaged listener. Stop or inspect conflicting services before installing.")
	}
	if snap.DiskFreeMB > 0 && snap.DiskFreeMB < 2048 {
		plan.Blockers = append(plan.Blockers, fmt.Sprintf("Insufficient free disk space (%d MB free; at least 2048 MB recommended).", snap.DiskFreeMB))
	}
	if !snap.CloudInitDone {
		plan.Blockers = append(plan.Blockers, "cloud-init is still running; wait for initial VPS provisioning to complete.")
	}

	plan.Actions = []string{
		"Save pre-change recovery snapshot of /etc/ssh and UFW rules",
		"Ensure operator admin user 'aura-manager', non-login service user 'aura', and restricted 'aura-git' user",
		fmt.Sprintf("Preserve detected SSH port %d in firewall rules before enabling UFW", snap.SSHPort),
		"Require independent second-session SSH verification via 'sudo aura access verify --code <challenge>'",
		"Arm host-side rollback timer before applying SSH hardening (disable root/password SSH only after verification)",
		"Install/verify Docker Engine, Caddy, Git, UTC timezone, bounded journald/Docker logs, and systemd units",
		"Initialize SQLite state under /var/lib/aura-server and issue single-use expiring Ops Capn pairing code",
	}
	if mode == "restore" {
		plan.Actions = append(plan.Actions, "Import server blueprint with new server identity (workers, scheduled jobs, and outbound mail remain paused until explicit handoff)")
	}
	return plan
}

// Doctor audits deployment readiness, optional security posture, and backup readiness separately.
func Doctor(snap HostSnapshot, security bool) DoctorReport {
	var checks []Check
	deployOK := true

	add := func(c Check) {
		checks = append(checks, c)
		if c.Category == "deployment" && c.Status == "failure" {
			deployOK = false
		}
	}

	if snap.HasDocker {
		add(Check{Name: "docker", Category: "deployment", Status: "pass", Detail: "Docker CLI available"})
		if snap.HasBuildx {
			add(Check{Name: "docker_buildx", Category: "deployment", Status: "pass", Detail: "Docker BuildKit (buildx) available"})
		} else {
			add(Check{Name: "docker_buildx", Category: "deployment", Status: "failure", Detail: "docker buildx plugin missing", Remediation: "Install docker-buildx (apt install docker-buildx) or run sudo aura install --apply"})
		}
	} else {
		add(Check{Name: "docker", Category: "deployment", Status: "failure", Detail: "Docker not found", Remediation: "Install Docker Engine or run sudo aura install --apply"})
	}
	if snap.HasGit {
		add(Check{Name: "git", Category: "deployment", Status: "pass", Detail: "Git available"})
	} else {
		add(Check{Name: "git", Category: "deployment", Status: "failure", Detail: "Git not found", Remediation: "Install git package"})
	}
	if snap.DiskFreeMB >= 1024 {
		add(Check{Name: "disk_headroom", Category: "deployment", Status: "pass", Detail: fmt.Sprintf("%d MB free on /", snap.DiskFreeMB)})
	} else {
		add(Check{Name: "disk_headroom", Category: "deployment", Status: "warning", Detail: fmt.Sprintf("Only %d MB free on /", snap.DiskFreeMB), Remediation: "Free disk space or prune unused Docker images"})
	}
	if snap.HasDokku {
		add(Check{Name: "dokku_coexistence", Category: "deployment", Status: "warning", Detail: "Dokku detected on host", Remediation: "Keep Dokku untouched; do not bind Aura Caddy to ports 80/443 on this host"})
	}

	if security {
		switch snap.PermitRootLogin {
		case "no", "prohibit-password":
			add(Check{Name: "ssh_root_login", Category: "security", Status: "pass", Detail: "PermitRootLogin=" + snap.PermitRootLogin})
		case "unknown":
			add(Check{Name: "ssh_root_login", Category: "security", Status: "unknown", Detail: "Requires root privileges to inspect sshd -T", Remediation: "Run sudo aura doctor --security"})
		default:
			add(Check{Name: "ssh_root_login", Category: "security", Status: "warning", Detail: "PermitRootLogin=" + snap.PermitRootLogin, Remediation: "Run sudo aura harden --dry-run to plan safe SSH hardening"})
		}

		switch snap.PasswordAuth {
		case "no":
			add(Check{Name: "ssh_password_auth", Category: "security", Status: "pass", Detail: "PasswordAuthentication=no"})
		case "unknown":
			add(Check{Name: "ssh_password_auth", Category: "security", Status: "unknown", Detail: "Requires root privileges to inspect sshd -T", Remediation: "Run sudo aura doctor --security"})
		default:
			add(Check{Name: "ssh_password_auth", Category: "security", Status: "warning", Detail: "PasswordAuthentication=" + snap.PasswordAuth, Remediation: "Disable password auth after verifying key login"})
		}

		if snap.UFWActive {
			add(Check{Name: "firewall_ufw", Category: "security", Status: "pass", Detail: "UFW active"})
		} else {
			add(Check{Name: "firewall_ufw", Category: "security", Status: "warning", Detail: "UFW not active or unreadable", Remediation: fmt.Sprintf("Allow SSH port %d, 80, 443 and enable UFW via sudo aura harden", snap.SSHPort)})
		}
	}

	// Backup readiness is always reported separately from deployment readiness.
	add(Check{
		Name:        "offhost_backups",
		Category:    "backup",
		Status:      "unknown",
		Detail:      "Backup policy not yet configured (Milestone 4)",
		Remediation: "Configure encrypted off-host backups before migrating production apps",
	})

	return DoctorReport{
		DeploymentReady: deployOK,
		BackupReady:     false,
		Checks:          checks,
	}
}

// CreateAccessChallenge writes a short-lived challenge file for second-session SSH lockout verification.
func CreateAccessChallenge(path string, sshPort int, ttl time.Duration) (code string, ch AccessChallenge, err error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", AccessChallenge{}, err
	}
	code = strings.ToUpper(hex.EncodeToString(b[:]))
	sum := sha256.Sum256([]byte(code))
	ch = AccessChallenge{
		ID:        hex.EncodeToString(sum[:6]),
		CodeHash:  hex.EncodeToString(sum[:]),
		SSHPort:   sshPort,
		ExpiresAt: time.Now().UTC().Add(ttl).Format(time.RFC3339),
	}
	raw, _ := json.MarshalIndent(ch, "", "  ")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return "", AccessChallenge{}, err
	}
	return code, ch, nil
}

// VerifyAccessChallenge validates the operator-entered code against the challenge file before expiry.
func VerifyAccessChallenge(path, code string) (AccessChallenge, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return AccessChallenge{}, fmt.Errorf("read challenge: %w", err)
	}
	var ch AccessChallenge
	if err := json.Unmarshal(raw, &ch); err != nil {
		return AccessChallenge{}, err
	}
	exp, err := time.Parse(time.RFC3339, ch.ExpiresAt)
	if err != nil || time.Now().UTC().After(exp) {
		return AccessChallenge{}, fmt.Errorf("access challenge expired; restart verification to prevent lockout")
	}
	sum := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(code))))
	if hex.EncodeToString(sum[:]) != ch.CodeHash {
		return AccessChallenge{}, fmt.Errorf("invalid verification code")
	}
	ch.Verified = true
	updated, _ := json.MarshalIndent(ch, "", "  ")
	_ = os.WriteFile(path, updated, 0o600)
	return ch, nil
}

func readOSPrettyName() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return runtime.GOOS
}

func tcpPortListening(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
