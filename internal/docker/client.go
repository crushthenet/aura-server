package docker

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/crushthenet/aura-server/internal/policy"
)

const (
	LabelManaged     = "aura.managed"
	LabelServerID    = "aura.server_id"
	LabelAppID       = "aura.app_id"
	LabelAppName     = "aura.app_name"
	LabelReleaseID   = "aura.release_id"
	LabelDevInstance = "aura.dev_instance"
	LabelServiceID   = "aura.service_id"
	LabelServiceKind = "aura.service_kind"
	LabelServiceName = "aura.service_name"
)

type BuildRequest struct {
	ContextDir string
	Dockerfile string
	Tag        string
	ServerID   string
	AppID      string
	ReleaseID  string
	DevInst    string
}

type VolumeMount struct {
	VolumeName string
	MountPath  string
}

type RunRequest struct {
	ImageID       string
	Name          string
	ContainerPort int
	MemoryMB      int
	CPUCores      float64
	Env           map[string]string
	NetworkName   string
	Volumes       []VolumeMount
	Command       []string
	ServerID      string
	AppID         string
	AppName       string
	ReleaseID     string
	WorkerName    string
	DevInst       string
}

type ServiceRunRequest struct {
	Image       string
	Name        string
	MemoryMB    int
	CPUCores    float64
	Env         map[string]string
	NetworkName string
	Volumes     []VolumeMount
	ServerID    string
	ServiceID   string
	ServiceKind string
	ServiceName string
	DevInst     string
}

type ContainerInfo struct {
	ID          string
	Name        string
	State       string
	AppID       string
	ReleaseID   string
	HostPort    int
	DevInstance string
}

// Runtime abstracts Docker operations for unit testing and clean adapter isolation.
type Runtime interface {
	Build(ctx context.Context, req BuildRequest) (imageID string, output string, err error)
	EnsureNetwork(ctx context.Context, name, serverID, appID, devInst string) error
	ConnectNetwork(ctx context.Context, networkName, containerID string) error
	DisconnectNetwork(ctx context.Context, networkName, containerID string) error
	RemoveNetwork(ctx context.Context, name string) error
	EnsureVolume(ctx context.Context, name, serverID, appID, devInst string) error
	RemoveVolume(ctx context.Context, name string) error
	RunCandidate(ctx context.Context, req RunRequest) (containerID string, hostPort int, err error)
	RunWorker(ctx context.Context, req RunRequest) (containerID string, err error)
	RunService(ctx context.Context, req ServiceRunRequest) (containerID string, err error)
	StartContainer(ctx context.Context, containerID string) error
	StopContainer(ctx context.Context, containerID string, grace time.Duration) error
	StopAndRemove(ctx context.Context, containerID string, grace time.Duration) error
	Exec(ctx context.Context, containerID string, cmd []string) (string, error)
	ExecBytes(ctx context.Context, containerID string, cmd []string) ([]byte, error)
	ExecWithInput(ctx context.Context, containerID string, stdin []byte, cmd []string) (string, error)
	RemoveImage(ctx context.Context, imageID string) error
	ImageExists(ctx context.Context, imageID string) (bool, error)
	ListManagedContainers(ctx context.Context, serverID, devInstance string) ([]ContainerInfo, error)
	Logs(ctx context.Context, containerID string, tail int, since string) (string, error)
}

// CLIRuntime shells out to the local docker CLI with BuildKit enabled.
type CLIRuntime struct {
	Binary string
}

func NewCLIRuntime() *CLIRuntime {
	return &CLIRuntime{Binary: "docker"}
}

func (c *CLIRuntime) bin() string {
	if c.Binary == "" {
		return "docker"
	}
	return c.Binary
}

func (c *CLIRuntime) Build(ctx context.Context, req BuildRequest) (string, string, error) {
	iidFile, err := os.CreateTemp("", "aura-iid-*")
	if err != nil {
		return "", "", err
	}
	iidPath := iidFile.Name()
	_ = iidFile.Close()
	defer os.Remove(iidPath)

	dfPath := filepath.Join(req.ContextDir, req.Dockerfile)
	args := []string{
		"build",
		"--iidfile", iidPath,
		"-f", dfPath,
		"--label", LabelManaged + "=true",
		"--label", LabelServerID + "=" + req.ServerID,
		"--label", LabelAppID + "=" + req.AppID,
		"--label", LabelReleaseID + "=" + req.ReleaseID,
	}
	if req.DevInst != "" {
		args = append(args, "--label", LabelDevInstance+"="+req.DevInst)
	}
	if req.Tag != "" {
		args = append(args, "-t", req.Tag)
	}
	args = append(args, req.ContextDir)

	cmd := exec.CommandContext(ctx, c.bin(), args...)
	cmd.Env = append(os.Environ(), "DOCKER_BUILDKIT=1")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out

	err = cmd.Run()
	redacted := policy.RedactSecrets(truncateTail(out.String(), 32*1024))
	if err != nil {
		return "", redacted, fmt.Errorf("docker build failed: %w: %s", err, redacted)
	}

	rawID, err := os.ReadFile(iidPath)
	if err != nil {
		return "", redacted, fmt.Errorf("read image id: %w", err)
	}
	imageID := strings.TrimSpace(string(rawID))
	if imageID == "" {
		return "", redacted, fmt.Errorf("docker build produced empty image id")
	}
	return imageID, redacted, nil
}

func (c *CLIRuntime) EnsureNetwork(ctx context.Context, name, serverID, appID, devInst string) error {
	if _, err := c.run(ctx, "network", "inspect", name); err == nil {
		return nil
	}
	baseArgs := []string{
		"network", "create",
		"--driver", "bridge",
		"--label", LabelManaged + "=true",
		"--label", LabelServerID + "=" + serverID,
		"--label", LabelAppID + "=" + appID,
	}
	if devInst != "" {
		baseArgs = append(baseArgs, "--label", LabelDevInstance+"="+devInst)
	}
	args := append(append([]string(nil), baseArgs...), name)
	_, err := c.run(ctx, args...)
	if err == nil || strings.Contains(err.Error(), "already exists") {
		return nil
	}
	// If Docker's default ~31-network pool is exhausted, allocate a small /28 in 10.240.0.0/16.
	if strings.Contains(err.Error(), "predefined address pools") {
		seed := int(time.Now().UnixNano() % 4096)
		for attempt := 0; attempt < 8; attempt++ {
			idx := (seed + attempt*37) % 4096
			third := idx / 16
			fourth := (idx % 16) * 16
			subnet := fmt.Sprintf("10.240.%d.%d/28", third, fourth)
			retryArgs := append(append([]string(nil), baseArgs...), "--subnet", subnet, name)
			if _, rErr := c.run(ctx, retryArgs...); rErr == nil || strings.Contains(rErr.Error(), "already exists") {
				return nil
			}
		}
	}
	return err
}

func (c *CLIRuntime) EnsureVolume(ctx context.Context, name, serverID, appID, devInst string) error {
	if _, err := c.run(ctx, "volume", "inspect", name); err == nil {
		return nil
	}
	args := []string{
		"volume", "create",
		"--label", LabelManaged + "=true",
		"--label", LabelServerID + "=" + serverID,
		"--label", LabelAppID + "=" + appID,
	}
	if devInst != "" {
		args = append(args, "--label", LabelDevInstance+"="+devInst)
	}
	args = append(args, name)
	_, err := c.run(ctx, args...)
	return err
}

func (c *CLIRuntime) ConnectNetwork(ctx context.Context, networkName, containerID string) error {
	if networkName == "" || containerID == "" {
		return nil
	}
	_, err := c.run(ctx, "network", "connect", networkName, containerID)
	if err != nil && strings.Contains(err.Error(), "already exists in network") {
		return nil
	}
	return err
}

func (c *CLIRuntime) DisconnectNetwork(ctx context.Context, networkName, containerID string) error {
	if networkName == "" || containerID == "" {
		return nil
	}
	_, err := c.run(ctx, "network", "disconnect", networkName, containerID)
	if err != nil && (strings.Contains(err.Error(), "is not connected") || strings.Contains(err.Error(), "No such container") || strings.Contains(err.Error(), "No such network")) {
		return nil
	}
	return err
}

func (c *CLIRuntime) RemoveNetwork(ctx context.Context, name string) error {
	if name == "" {
		return nil
	}
	_, err := c.run(ctx, "network", "rm", name)
	if err != nil && strings.Contains(err.Error(), "No such network") {
		return nil
	}
	return err
}

func (c *CLIRuntime) RemoveVolume(ctx context.Context, name string) error {
	if name == "" {
		return nil
	}
	_, err := c.run(ctx, "volume", "rm", name)
	if err != nil && strings.Contains(err.Error(), "No such volume") {
		return nil
	}
	return err
}

func (c *CLIRuntime) RunService(ctx context.Context, req ServiceRunRequest) (string, error) {
	memMB := req.MemoryMB
	if memMB <= 0 {
		memMB = 256
	}
	cpus := req.CPUCores
	if cpus <= 0 {
		cpus = 1.0
	}
	args := []string{
		"run", "-d",
		"--restart", "unless-stopped",
		"--name", req.Name,
		"--memory", fmt.Sprintf("%dm", memMB),
		"--cpus", fmt.Sprintf("%.2f", cpus),
		"--log-driver", "json-file",
		"--log-opt", "max-size=10m",
		"--log-opt", "max-file=3",
		"--security-opt", "no-new-privileges:true",
		"--label", LabelManaged + "=true",
		"--label", LabelServerID + "=" + req.ServerID,
		"--label", LabelServiceID + "=" + req.ServiceID,
		"--label", LabelServiceKind + "=" + req.ServiceKind,
		"--label", LabelServiceName + "=" + req.ServiceName,
	}
	if req.NetworkName != "" {
		args = append(args, "--network", req.NetworkName)
	}
	if req.DevInst != "" {
		args = append(args, "--label", LabelDevInstance+"="+req.DevInst)
	}
	for _, v := range req.Volumes {
		args = append(args, "-v", fmt.Sprintf("%s:%s", v.VolumeName, v.MountPath))
	}
	for k, v := range req.Env {
		args = append(args, "-e", fmt.Sprintf("%s=%s", k, v))
	}
	args = append(args, req.Image)

	out, err := c.run(ctx, args...)
	if err != nil {
		return "", fmt.Errorf("docker run service %s failed: %w", req.ServiceName, err)
	}
	return strings.TrimSpace(out), nil
}

func (c *CLIRuntime) StartContainer(ctx context.Context, containerID string) error {
	if containerID == "" {
		return nil
	}
	_, err := c.run(ctx, "start", containerID)
	return err
}

func (c *CLIRuntime) StopContainer(ctx context.Context, containerID string, grace time.Duration) error {
	if containerID == "" {
		return nil
	}
	secs := max(1, int(grace.Seconds()))
	_, err := c.run(ctx, "stop", "-t", strconv.Itoa(secs), containerID)
	if err != nil && strings.Contains(err.Error(), "No such container") {
		return nil
	}
	return err
}

func (c *CLIRuntime) Exec(ctx context.Context, containerID string, cmd []string) (string, error) {
	args := append([]string{"exec", containerID}, cmd...)
	return c.run(ctx, args...)
}

func (c *CLIRuntime) ExecBytes(ctx context.Context, containerID string, cmd []string) ([]byte, error) {
	args := append([]string{"exec", containerID}, cmd...)
	proc := exec.CommandContext(ctx, c.bin(), args...)
	var stdout, stderr bytes.Buffer
	proc.Stdout = &stdout
	proc.Stderr = &stderr
	if err := proc.Run(); err != nil {
		return nil, fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func (c *CLIRuntime) ExecWithInput(ctx context.Context, containerID string, stdin []byte, cmd []string) (string, error) {
	args := append([]string{"exec", "-i", containerID}, cmd...)
	proc := exec.CommandContext(ctx, c.bin(), args...)
	proc.Stdin = bytes.NewReader(stdin)
	var out bytes.Buffer
	proc.Stdout = &out
	proc.Stderr = &out
	if err := proc.Run(); err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

func (c *CLIRuntime) RunCandidate(ctx context.Context, req RunRequest) (string, int, error) {
	args := []string{
		"run", "-d",
		"--restart", "unless-stopped",
		"--name", req.Name,
		"--memory", fmt.Sprintf("%dm", req.MemoryMB),
		"--cpus", fmt.Sprintf("%.2f", req.CPUCores),
		"--log-driver", "json-file",
		"--log-opt", "max-size=10m",
		"--log-opt", "max-file=3",
		"--security-opt", "no-new-privileges:true",
		"-p", fmt.Sprintf("127.0.0.1:0:%d", req.ContainerPort),
		"--label", LabelManaged + "=true",
		"--label", LabelServerID + "=" + req.ServerID,
		"--label", LabelAppID + "=" + req.AppID,
		"--label", LabelAppName + "=" + req.AppName,
		"--label", LabelReleaseID + "=" + req.ReleaseID,
	}
	if req.NetworkName != "" {
		args = append(args, "--network", req.NetworkName)
	}
	if req.DevInst != "" {
		args = append(args, "--label", LabelDevInstance+"="+req.DevInst)
	}
	for _, v := range req.Volumes {
		args = append(args, "-v", fmt.Sprintf("%s:%s", v.VolumeName, v.MountPath))
	}
	for k, v := range req.Env {
		args = append(args, "-e", fmt.Sprintf("%s=%s", k, v))
	}
	args = append(args, req.ImageID)

	out, err := c.run(ctx, args...)
	if err != nil {
		return "", 0, fmt.Errorf("docker run failed: %w", err)
	}
	cid := strings.TrimSpace(out)

	portOut, err := c.run(ctx, "port", cid, fmt.Sprintf("%d/tcp", req.ContainerPort))
	if err != nil {
		_ = c.StopAndRemove(context.Background(), cid, 2*time.Second)
		return "", 0, fmt.Errorf("docker port lookup failed: %w", err)
	}

	hostPort, err := parseMappedPort(portOut)
	if err != nil {
		_ = c.StopAndRemove(context.Background(), cid, 2*time.Second)
		return "", 0, err
	}
	return cid, hostPort, nil
}

func (c *CLIRuntime) RunWorker(ctx context.Context, req RunRequest) (string, error) {
	args := []string{
		"run", "-d",
		"--restart", "unless-stopped",
		"--name", req.Name,
		"--memory", fmt.Sprintf("%dm", req.MemoryMB),
		"--cpus", fmt.Sprintf("%.2f", req.CPUCores),
		"--log-driver", "json-file",
		"--log-opt", "max-size=10m",
		"--log-opt", "max-file=3",
		"--security-opt", "no-new-privileges:true",
		"--label", LabelManaged + "=true",
		"--label", LabelServerID + "=" + req.ServerID,
		"--label", LabelAppID + "=" + req.AppID,
		"--label", LabelAppName + "=" + req.AppName,
		"--label", LabelReleaseID + "=" + req.ReleaseID,
		"--label", "aura.worker=" + req.WorkerName,
	}
	if req.NetworkName != "" {
		args = append(args, "--network", req.NetworkName)
	}
	if req.DevInst != "" {
		args = append(args, "--label", LabelDevInstance+"="+req.DevInst)
	}
	for _, v := range req.Volumes {
		args = append(args, "-v", fmt.Sprintf("%s:%s", v.VolumeName, v.MountPath))
	}
	for k, v := range req.Env {
		args = append(args, "-e", fmt.Sprintf("%s=%s", k, v))
	}
	args = append(args, req.ImageID)
	args = append(args, req.Command...)

	out, err := c.run(ctx, args...)
	if err != nil {
		return "", fmt.Errorf("docker run worker %s failed: %w", req.WorkerName, err)
	}
	return strings.TrimSpace(out), nil
}

func (c *CLIRuntime) StopAndRemove(ctx context.Context, containerID string, grace time.Duration) error {
	if containerID == "" {
		return nil
	}
	secs := max(1, int(grace.Seconds()))
	_, _ = c.run(ctx, "stop", "-t", strconv.Itoa(secs), containerID)
	_, err := c.run(ctx, "rm", "-f", containerID)
	if err != nil && strings.Contains(err.Error(), "No such container") {
		return nil
	}
	return err
}

func (c *CLIRuntime) RemoveImage(ctx context.Context, imageID string) error {
	if imageID == "" {
		return nil
	}
	_, err := c.run(ctx, "rmi", "-f", imageID)
	if err != nil && strings.Contains(err.Error(), "No such image") {
		return nil
	}
	return err
}

func (c *CLIRuntime) ImageExists(ctx context.Context, imageID string) (bool, error) {
	if imageID == "" {
		return false, nil
	}
	_, err := c.run(ctx, "image", "inspect", imageID)
	if err != nil {
		if strings.Contains(err.Error(), "No such image") || strings.Contains(err.Error(), "exit status 1") {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (c *CLIRuntime) ListManagedContainers(ctx context.Context, serverID, devInstance string) ([]ContainerInfo, error) {
	args := []string{
		"ps", "-a",
		"--filter", "label=" + LabelManaged + "=true",
		"--filter", "label=" + LabelServerID + "=" + serverID,
	}
	if devInstance != "" {
		args = append(args, "--filter", "label="+LabelDevInstance+"="+devInstance)
	}
	args = append(args, "--format", `{{.ID}}|{{.Names}}|{{.State}}|{{.Label "aura.app_id"}}|{{.Label "aura.release_id"}}|{{.Label "aura.dev_instance"}}|{{.Ports}}`)

	out, err := c.run(ctx, args...)
	if err != nil {
		return nil, err
	}
	var list []ContainerInfo
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 7 {
			continue
		}
		port, _ := parseMappedPort(parts[6])
		list = append(list, ContainerInfo{
			ID:          parts[0],
			Name:        parts[1],
			State:       parts[2],
			AppID:       parts[3],
			ReleaseID:   parts[4],
			DevInstance: parts[5],
			HostPort:    port,
		})
	}
	return list, nil
}

func (c *CLIRuntime) Logs(ctx context.Context, containerID string, tail int, since string) (string, error) {
	if tail <= 0 || tail > 2000 {
		tail = 100
	}
	args := []string{"logs", "--tail", strconv.Itoa(tail)}
	if since != "" {
		args = append(args, "--since", since)
	}
	args = append(args, containerID)

	out, err := c.run(ctx, args...)
	if err != nil {
		return "", err
	}
	return policy.RedactSecrets(truncateTail(out, 64*1024)), nil
}

func (c *CLIRuntime) run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, c.bin(), args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", redactDockerArgs(args), err, policy.RedactSecrets(strings.TrimSpace(out.String())))
	}
	return out.String(), nil
}

func redactDockerArgs(args []string) string {
	safe := make([]string, len(args))
	copy(safe, args)
	for i := 0; i < len(safe); i++ {
		if (safe[i] == "-e" || safe[i] == "--env") && i+1 < len(safe) {
			if eq := strings.IndexByte(safe[i+1], '='); eq >= 0 {
				safe[i+1] = safe[i+1][:eq+1] + "[REDACTED]"
			}
			i++
		}
	}
	return strings.Join(safe, " ")
}

func parseMappedPort(raw string) (int, error) {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Matches "127.0.0.1:49152" or "127.0.0.1:49152->8080/tcp"
		if idx := strings.Index(line, "->"); idx >= 0 {
			line = line[:idx]
		}
		if colon := strings.LastIndex(line, ":"); colon >= 0 {
			p, err := strconv.Atoi(strings.TrimSpace(line[colon+1:]))
			if err == nil && p > 0 {
				return p, nil
			}
		}
	}
	return 0, fmt.Errorf("could not parse mapped host port from %q", raw)
}

func truncateTail(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return "...[truncated]\n" + s[len(s)-maxBytes:]
}
