package state

import "errors"

var (
	ErrNotFound            = errors.New("state: not found")
	ErrConflict            = errors.New("state: conflict")
	ErrLockHeld            = errors.New("state: app operation lock held")
	ErrIdempotencyConflict = errors.New("state: idempotency key reused with different payload")
)

type Server struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	SchemaVersion   int    `json:"schema_version"`
	DesiredRevision int64  `json:"desired_revision"`
	AppliedRevision int64  `json:"applied_revision"`
	DevInstance     string `json:"dev_instance,omitempty"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

type App struct {
	ID              string `json:"id"`
	ServerID        string `json:"server_id"`
	Name            string `json:"name"`
	DefaultHost     string `json:"default_host"`
	ActiveReleaseID string `json:"active_release_id"`
	DesiredRevision int64  `json:"desired_revision"`
	AppliedRevision int64  `json:"applied_revision"`
	Status          string `json:"status"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

type ConfigRevision struct {
	ID        string `json:"id"`
	AppID     string `json:"app_id"`
	Revision  int64  `json:"revision"`
	EnvJSON   string `json:"-"`
	SHA256    string `json:"sha256"`
	CreatedAt string `json:"created_at"`
}

type Source struct {
	ID          string `json:"id"`
	AppID       string `json:"app_id"`
	CommitSHA   string `json:"commit_sha"`
	Dirty       bool   `json:"dirty"`
	ArchivePath string `json:"-"`
	SHA256      string `json:"sha256"`
	SizeBytes   int64  `json:"size_bytes"`
	CreatedAt   string `json:"created_at"`
}

type Release struct {
	ID               string `json:"id"`
	AppID            string `json:"app_id"`
	Sequence         int64  `json:"sequence"`
	CommitSHA        string `json:"commit_sha"`
	ImageID          string `json:"image_id"`
	ConfigRevisionID string `json:"config_revision_id"`
	ManifestJSON     string `json:"manifest_json,omitempty"`
	ContainerID      string `json:"container_id,omitempty"`
	HostPort         int    `json:"host_port,omitempty"`
	Status           string `json:"status"`
	RollbackEligible bool   `json:"rollback_eligible"`
	CreatedAt        string `json:"created_at"`
	ActivatedAt      string `json:"activated_at,omitempty"`
	RetiredAt        string `json:"retired_at,omitempty"`
}

type Route struct {
	ID           string `json:"id"`
	AppID        string `json:"app_id"`
	Hostname     string `json:"hostname"`
	ReleaseID    string `json:"release_id"`
	UpstreamPort int    `json:"upstream_port"`
	Generation   int64  `json:"generation"`
	Active       bool   `json:"active"`
	UpdatedAt    string `json:"updated_at"`
}

type Operation struct {
	ID                string          `json:"id"`
	ServerID          string          `json:"server_id"`
	AppID             string          `json:"app_id"`
	Type              string          `json:"type"`
	Status            string          `json:"status"`
	Stage             string          `json:"stage"`
	SourceID          string          `json:"source_id,omitempty"`
	TargetReleaseID   string          `json:"target_release_id,omitempty"`
	PreviousReleaseID string          `json:"previous_release_id,omitempty"`
	ErrorCode         string          `json:"error_code,omitempty"`
	ErrorMessage      string          `json:"error_message,omitempty"`
	RecoveryAction    string          `json:"recovery_action,omitempty"`
	Actor             string          `json:"actor,omitempty"`
	CreatedAt         string          `json:"created_at"`
	StartedAt         string          `json:"started_at,omitempty"`
	FinishedAt        string          `json:"finished_at,omitempty"`
	Steps             []OperationStep `json:"steps,omitempty"`
}

type OperationStep struct {
	ID          int64  `json:"id"`
	OperationID string `json:"operation_id"`
	Stage       string `json:"stage"`
	Status      string `json:"status"`
	Message     string `json:"message,omitempty"`
	StartedAt   string `json:"started_at"`
	FinishedAt  string `json:"finished_at,omitempty"`
}

type Event struct {
	ID            int64  `json:"id"`
	ServerID      string `json:"server_id"`
	AppID         string `json:"app_id,omitempty"`
	OperationID   string `json:"operation_id,omitempty"`
	Type          string `json:"type"`
	Stage         string `json:"stage,omitempty"`
	Code          string `json:"code,omitempty"`
	ActiveRelease string `json:"active_release,omitempty"`
	Message       string `json:"message,omitempty"`
	PayloadJSON   string `json:"payload_json,omitempty"`
	CreatedAt     string `json:"created_at"`
}

type AuditEntry struct {
	ID           string `json:"id"`
	ServerID     string `json:"server_id"`
	Actor        string `json:"actor"`
	Action       string `json:"action"`
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
	Result       string `json:"result"`
	RequestID    string `json:"request_id,omitempty"`
	DetailJSON   string `json:"detail_json,omitempty"`
	CreatedAt    string `json:"created_at"`
}

type APIToken struct {
	ID        string
	Principal string
	TokenHash string
	Scopes    []string
	CreatedAt string
	RevokedAt string
}

type IdempotencyRecord struct {
	Principal     string
	Key           string
	Method        string
	Path          string
	PayloadSHA256 string
	StatusCode    int
	ResponseJSON  string
	CreatedAt     string
}
