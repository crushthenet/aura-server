package vps

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPlanInstallBlocksDokkuAndPreservesSSHPort(t *testing.T) {
	snap := HostSnapshot{
		OSPrettyName: "Ubuntu 26.04 LTS",
		Arch:         "amd64",
		DiskFreeMB:   10000,
		SSHPort:      2222,
		CloudInitDone: true,
		HasDokku:     true,
	}
	plan := PlanInstall(snap, "fresh")
	if len(plan.Blockers) == 0 {
		t.Fatal("expected Dokku blocker")
	}
	foundPort := false
	for _, a := range plan.Actions {
		if strings.Contains(a, "2222") {
			foundPort = true
		}
	}
	if !foundPort {
		t.Fatalf("expected SSH port 2222 preserved in actions: %v", plan.Actions)
	}
}

func TestAccessChallengeLifecycle(t *testing.T) {
	p := filepath.Join(t.TempDir(), "challenge.json")
	code, _, err := CreateAccessChallenge(p, 2222, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAccessChallenge(p, "WRONG"); err == nil {
		t.Fatal("expected wrong code to fail")
	}
	ch, err := VerifyAccessChallenge(p, code)
	if err != nil || !ch.Verified || ch.SSHPort != 2222 {
		t.Fatalf("expected valid verification, got ch=%+v err=%v", ch, err)
	}
}

func TestDoctorSeparatesDeploymentAndBackup(t *testing.T) {
	rep := Doctor(HostSnapshot{
		HasDocker:       true,
		HasBuildx:       true,
		HasGit:          true,
		DiskFreeMB:      5000,
		PermitRootLogin: "no",
		PasswordAuth:    "no",
		UFWActive:       true,
	}, true)
	if !rep.DeploymentReady {
		t.Fatal("expected DeploymentReady=true")
	}
	if rep.BackupReady {
		t.Fatal("expected BackupReady=false until Milestone 4 backups are configured")
	}
}
