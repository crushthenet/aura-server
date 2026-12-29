package policy

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var appNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// Limits defines operator-enforced resource ceilings outside the repo manifest.
type Limits struct {
	MaxMemoryMB int
	MaxCPUCores float64
}

func DefaultLimits() Limits {
	return Limits{
		MaxMemoryMB: 4096,
		MaxCPUCores: 4.0,
	}
}

// Manifest represents a versioned aura.yaml file from a source commit.
type Manifest struct {
	Version   int           `yaml:"version" json:"version"`
	Name      string        `yaml:"name" json:"name"`
	Build     BuildSpec     `yaml:"build" json:"build"`
	Web       WebSpec       `yaml:"web" json:"web"`
	Workers   []WorkerSpec  `yaml:"workers,omitempty" json:"workers,omitempty"`
	Volumes   []VolumeSpec  `yaml:"volumes,omitempty" json:"volumes,omitempty"`
	Resources ResourcesSpec `yaml:"resources" json:"resources"`
}

type WorkerSpec struct {
	Name               string   `yaml:"name" json:"name"`
	Command            []string `yaml:"command" json:"command"`
	DrainBeforeReplace bool     `yaml:"drain_before_replace,omitempty" json:"drain_before_replace,omitempty"`
}

type VolumeSpec struct {
	Name         string `yaml:"name" json:"name"`
	MountPath    string `yaml:"mount_path" json:"mount_path"`
	SingleWriter bool   `yaml:"single_writer,omitempty" json:"single_writer,omitempty"`
}

type BuildSpec struct {
	Dockerfile string `yaml:"dockerfile" json:"dockerfile"`
	Context    string `yaml:"context" json:"context"`
}

type WebSpec struct {
	Port      int           `yaml:"port" json:"port"`
	Readiness ReadinessSpec `yaml:"readiness" json:"readiness"`
}

type ReadinessSpec struct {
	Path                 string `yaml:"path" json:"path"`
	TimeoutSeconds       int    `yaml:"timeout_seconds" json:"timeout_seconds"`
	DeadlineSeconds      int    `yaml:"deadline_seconds" json:"deadline_seconds"`
	ConsecutiveSuccesses int    `yaml:"consecutive_successes" json:"consecutive_successes"`
}

type ResourcesSpec struct {
	MemoryMB int     `yaml:"memory_mb" json:"memory_mb"`
	CPUCores float64 `yaml:"cpu_cores" json:"cpu_cores"`
}

// ValidateAppName validates a DNS-safe lowercase app identifier.
func ValidateAppName(name string) error {
	if !appNameRe.MatchString(name) {
		return fmt.Errorf("invalid app name %q: must match ^[a-z][a-z0-9-]{0,62}$", name)
	}
	return nil
}

// ParseManifest strictly decodes and validates aura.yaml against schema v1 and operator ceilings.
func ParseManifest(raw []byte, expectedAppName string, limits Limits) (Manifest, error) {
	if limits.MaxMemoryMB <= 0 {
		limits = DefaultLimits()
	}

	var m Manifest
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("invalid aura.yaml: %w", err)
	}
	// Ensure no trailing unexpected YAML document.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Manifest{}, fmt.Errorf("invalid aura.yaml: multiple YAML documents are not supported")
	}

	if m.Version != 1 {
		return Manifest{}, fmt.Errorf("unsupported aura.yaml version %d: only version 1 is supported", m.Version)
	}
	if err := ValidateAppName(m.Name); err != nil {
		return Manifest{}, err
	}
	if expectedAppName != "" && m.Name != expectedAppName {
		return Manifest{}, fmt.Errorf("manifest app name %q does not match target app %q", m.Name, expectedAppName)
	}

	if m.Build.Dockerfile == "" {
		m.Build.Dockerfile = "Dockerfile"
	}
	if m.Build.Context == "" {
		m.Build.Context = "."
	}
	if err := validateRelativePath("build.dockerfile", m.Build.Dockerfile); err != nil {
		return Manifest{}, err
	}
	if err := validateRelativePath("build.context", m.Build.Context); err != nil {
		return Manifest{}, err
	}

	if m.Web.Port == 0 {
		m.Web.Port = 8080
	}
	if m.Web.Port < 1 || m.Web.Port > 65535 {
		return Manifest{}, fmt.Errorf("web.port must be between 1 and 65535, got %d", m.Web.Port)
	}

	if m.Web.Readiness.Path == "" {
		m.Web.Readiness.Path = "/readyz"
	}
	if !strings.HasPrefix(m.Web.Readiness.Path, "/") || strings.ContainsAny(m.Web.Readiness.Path, " \t\r\n") {
		return Manifest{}, fmt.Errorf("web.readiness.path must start with '/' and contain no whitespace")
	}
	if m.Web.Readiness.TimeoutSeconds == 0 {
		m.Web.Readiness.TimeoutSeconds = 3
	}
	if m.Web.Readiness.TimeoutSeconds < 1 || m.Web.Readiness.TimeoutSeconds > 30 {
		return Manifest{}, fmt.Errorf("web.readiness.timeout_seconds must be 1..30, got %d", m.Web.Readiness.TimeoutSeconds)
	}
	if m.Web.Readiness.DeadlineSeconds == 0 {
		m.Web.Readiness.DeadlineSeconds = 60
	}
	if m.Web.Readiness.DeadlineSeconds < 5 || m.Web.Readiness.DeadlineSeconds > 600 {
		return Manifest{}, fmt.Errorf("web.readiness.deadline_seconds must be 5..600, got %d", m.Web.Readiness.DeadlineSeconds)
	}
	if m.Web.Readiness.ConsecutiveSuccesses == 0 {
		m.Web.Readiness.ConsecutiveSuccesses = 2
	}
	if m.Web.Readiness.ConsecutiveSuccesses < 1 || m.Web.Readiness.ConsecutiveSuccesses > 10 {
		return Manifest{}, fmt.Errorf("web.readiness.consecutive_successes must be 1..10, got %d", m.Web.Readiness.ConsecutiveSuccesses)
	}

	if m.Resources.MemoryMB == 0 {
		m.Resources.MemoryMB = 256
	}
	if m.Resources.MemoryMB < 32 || m.Resources.MemoryMB > limits.MaxMemoryMB {
		return Manifest{}, fmt.Errorf("resources.memory_mb must be 32..%d, got %d", limits.MaxMemoryMB, m.Resources.MemoryMB)
	}
	if m.Resources.CPUCores == 0 {
		m.Resources.CPUCores = 0.5
	}
	if m.Resources.CPUCores < 0.1 || m.Resources.CPUCores > limits.MaxCPUCores {
		return Manifest{}, fmt.Errorf("resources.cpu_cores must be 0.1..%.2f, got %.2f", limits.MaxCPUCores, m.Resources.CPUCores)
	}

	seenWorkers := map[string]bool{}
	for _, w := range m.Workers {
		if err := ValidateAppName(w.Name); err != nil {
			return Manifest{}, fmt.Errorf("invalid worker name %q: %w", w.Name, err)
		}
		if seenWorkers[w.Name] {
			return Manifest{}, fmt.Errorf("duplicate worker name %q", w.Name)
		}
		seenWorkers[w.Name] = true
		if len(w.Command) == 0 {
			return Manifest{}, fmt.Errorf("worker %q must specify a non-empty command", w.Name)
		}
	}

	seenVols := map[string]bool{}
	seenPaths := map[string]bool{}
	for _, v := range m.Volumes {
		if err := ValidateAppName(v.Name); err != nil {
			return Manifest{}, fmt.Errorf("invalid volume name %q: %w", v.Name, err)
		}
		if seenVols[v.Name] {
			return Manifest{}, fmt.Errorf("duplicate volume name %q", v.Name)
		}
		seenVols[v.Name] = true
		if err := validateContainerMountPath(v.MountPath); err != nil {
			return Manifest{}, fmt.Errorf("volume %q: %w", v.Name, err)
		}
		cleanMount := filepath.Clean(v.MountPath)
		if seenPaths[cleanMount] {
			return Manifest{}, fmt.Errorf("duplicate volume mount_path %q", cleanMount)
		}
		seenPaths[cleanMount] = true
	}

	return m, nil
}

func validateContainerMountPath(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("mount_path must be absolute, got %q", p)
	}
	cleaned := filepath.Clean(p)
	if strings.Contains(p, "..") {
		return fmt.Errorf("mount_path must not contain '..': %q", p)
	}
	forbidden := []string{"/", "/etc", "/root", "/proc", "/sys", "/dev", "/var/run", "/run", "/boot", "/usr", "/bin", "/sbin", "/lib"}
	for _, bad := range forbidden {
		if cleaned == bad || (bad != "/" && strings.HasPrefix(cleaned, bad+"/")) {
			return fmt.Errorf("mount_path %q targets sensitive system path %q", cleaned, bad)
		}
	}
	return nil
}

func validateRelativePath(field, p string) error {
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) {
		return fmt.Errorf("%s must be a relative path within the source tree, got %q", field, p)
	}
	cleaned := filepath.Clean(p)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return fmt.Errorf("%s must not traverse outside the source tree, got %q", field, p)
	}
	return nil
}
