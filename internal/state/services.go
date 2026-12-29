package state

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// Service represents a managed backing service (e.g. Postgres) owned by aurad.
type Service struct {
	ID              string  `json:"id"`
	ServerID        string  `json:"server_id"`
	Name            string  `json:"name"`
	Kind            string  `json:"kind"`
	Image           string  `json:"image"`
	ContainerName   string  `json:"container_name"`
	ContainerID     string  `json:"container_id,omitempty"`
	VolumeName      string  `json:"volume_name"`
	NetworkName     string  `json:"network_name"`
	DBName          string  `json:"db_name,omitempty"`
	DBUser          string  `json:"db_user,omitempty"`
	PasswordEnc     string  `json:"-"`
	Port            int     `json:"port"`
	MemoryMB        int     `json:"memory_mb"`
	CPUCores        float64 `json:"cpu_cores"`
	Status          string  `json:"status"`
	DesiredRevision int64   `json:"desired_revision"`
	AppliedRevision int64   `json:"applied_revision"`
	CreatedAt       string  `json:"created_at"`
	UpdatedAt       string  `json:"updated_at"`
}

// ServiceLink records an attachment between a Service and an App.
type ServiceLink struct {
	ID          string `json:"id"`
	ServiceID   string `json:"service_id"`
	ServiceName string `json:"service_name,omitempty"`
	AppID       string `json:"app_id"`
	AppName     string `json:"app_name,omitempty"`
	EnvKey      string `json:"env_key"`
	CreatedAt   string `json:"created_at"`
}

// DecryptServicePassword decrypts the stored service password using box.
func DecryptServicePassword(svc Service, box *SecretBox) (string, error) {
	if svc.PasswordEnc == "" {
		return "", nil
	}
	if strings.HasPrefix(svc.PasswordEnc, "enc:v1:") {
		if box == nil {
			return "", errors.New("state: secret box required to decrypt service password")
		}
		plain, err := box.Decrypt(svc.PasswordEnc)
		if err != nil {
			return "", err
		}
		return string(plain), nil
	}
	return svc.PasswordEnc, nil
}

// EncryptServicePassword encrypts a plaintext password with box (or stores plaintext if box == nil in tests).
func EncryptServicePassword(password string, box *SecretBox) (string, error) {
	if box == nil {
		return password, nil
	}
	return box.Encrypt([]byte(password))
}

func (s *Store) CreateService(ctx context.Context, svc Service) (Service, error) {
	now := NowUTC()
	if svc.ID == "" {
		svc.ID = NewID("svc")
	}
	if svc.Status == "" {
		svc.Status = "creating"
	}
	if svc.Port == 0 {
		svc.Port = 5432
	}
	if svc.MemoryMB <= 0 {
		svc.MemoryMB = 256
	}
	if svc.CPUCores <= 0 {
		svc.CPUCores = 1.0
	}
	if svc.DesiredRevision == 0 {
		svc.DesiredRevision = 1
	}
	if svc.CreatedAt == "" {
		svc.CreatedAt = now
	}
	svc.UpdatedAt = now

	_, err := s.db.ExecContext(ctx,
		`INSERT INTO services (
			id, server_id, name, kind, image, container_name, container_id,
			volume_name, network_name, db_name, db_user, password_enc,
			port, memory_mb, cpu_cores, status, desired_revision, applied_revision,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		svc.ID, svc.ServerID, svc.Name, svc.Kind, svc.Image, svc.ContainerName, svc.ContainerID,
		svc.VolumeName, svc.NetworkName, svc.DBName, svc.DBUser, svc.PasswordEnc,
		svc.Port, svc.MemoryMB, svc.CPUCores, svc.Status, svc.DesiredRevision, svc.AppliedRevision,
		svc.CreatedAt, svc.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return Service{}, ErrConflict
		}
		return Service{}, err
	}
	return svc, nil
}

func (s *Store) UpdateServiceRuntime(ctx context.Context, serviceID, containerID, status string, appliedRev int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE services SET container_id = ?, status = ?, applied_revision = ?, updated_at = ? WHERE id = ?`,
		containerID, status, appliedRev, NowUTC(), serviceID,
	)
	return err
}

func (s *Store) GetService(ctx context.Context, idOrName string) (Service, error) {
	var svc Service
	err := s.db.QueryRowContext(ctx,
		`SELECT id, server_id, name, kind, image, container_name, container_id,
		        volume_name, network_name, db_name, db_user, password_enc,
		        port, memory_mb, cpu_cores, status, desired_revision, applied_revision,
		        created_at, updated_at
		 FROM services WHERE id = ? OR name = ?`,
		idOrName, idOrName,
	).Scan(
		&svc.ID, &svc.ServerID, &svc.Name, &svc.Kind, &svc.Image, &svc.ContainerName, &svc.ContainerID,
		&svc.VolumeName, &svc.NetworkName, &svc.DBName, &svc.DBUser, &svc.PasswordEnc,
		&svc.Port, &svc.MemoryMB, &svc.CPUCores, &svc.Status, &svc.DesiredRevision, &svc.AppliedRevision,
		&svc.CreatedAt, &svc.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Service{}, ErrNotFound
	}
	return svc, err
}

func (s *Store) ListServices(ctx context.Context, kind string) ([]Service, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if kind != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, server_id, name, kind, image, container_name, container_id,
			        volume_name, network_name, db_name, db_user, password_enc,
			        port, memory_mb, cpu_cores, status, desired_revision, applied_revision,
			        created_at, updated_at
			 FROM services WHERE kind = ? ORDER BY name ASC`,
			kind,
		)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, server_id, name, kind, image, container_name, container_id,
			        volume_name, network_name, db_name, db_user, password_enc,
			        port, memory_mb, cpu_cores, status, desired_revision, applied_revision,
			        created_at, updated_at
			 FROM services ORDER BY name ASC`,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Service
	for rows.Next() {
		var svc Service
		if err := rows.Scan(
			&svc.ID, &svc.ServerID, &svc.Name, &svc.Kind, &svc.Image, &svc.ContainerName, &svc.ContainerID,
			&svc.VolumeName, &svc.NetworkName, &svc.DBName, &svc.DBUser, &svc.PasswordEnc,
			&svc.Port, &svc.MemoryMB, &svc.CPUCores, &svc.Status, &svc.DesiredRevision, &svc.AppliedRevision,
			&svc.CreatedAt, &svc.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, svc)
	}
	return out, rows.Err()
}

func (s *Store) DeleteService(ctx context.Context, serviceID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM services WHERE id = ?`, serviceID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateServiceLink(ctx context.Context, link ServiceLink) (ServiceLink, error) {
	if link.ID == "" {
		link.ID = NewID("slk")
	}
	if link.EnvKey == "" {
		link.EnvKey = "DATABASE_URL"
	}
	if link.CreatedAt == "" {
		link.CreatedAt = NowUTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO service_links (id, service_id, app_id, env_key, created_at)
		 VALUES (?, ?, ?, ?, ?)`,
		link.ID, link.ServiceID, link.AppID, link.EnvKey, link.CreatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return ServiceLink{}, ErrConflict
		}
		return ServiceLink{}, err
	}
	return link, nil
}

func (s *Store) GetServiceLink(ctx context.Context, serviceID, appID string) (ServiceLink, error) {
	var l ServiceLink
	err := s.db.QueryRowContext(ctx,
		`SELECT sl.id, sl.service_id, sv.name, sl.app_id, a.name, sl.env_key, sl.created_at
		 FROM service_links sl
		 JOIN services sv ON sv.id = sl.service_id
		 JOIN apps a ON a.id = sl.app_id
		 WHERE sl.service_id = ? AND sl.app_id = ?`,
		serviceID, appID,
	).Scan(&l.ID, &l.ServiceID, &l.ServiceName, &l.AppID, &l.AppName, &l.EnvKey, &l.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ServiceLink{}, ErrNotFound
	}
	return l, err
}

func (s *Store) DeleteServiceLink(ctx context.Context, serviceID, appID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM service_links WHERE service_id = ? AND app_id = ?`, serviceID, appID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListServiceLinksByService(ctx context.Context, serviceID string) ([]ServiceLink, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT sl.id, sl.service_id, sv.name, sl.app_id, a.name, sl.env_key, sl.created_at
		 FROM service_links sl
		 JOIN services sv ON sv.id = sl.service_id
		 JOIN apps a ON a.id = sl.app_id
		 WHERE sl.service_id = ?
		 ORDER BY a.name ASC`,
		serviceID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ServiceLink
	for rows.Next() {
		var l ServiceLink
		if err := rows.Scan(&l.ID, &l.ServiceID, &l.ServiceName, &l.AppID, &l.AppName, &l.EnvKey, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) ListServicesForApp(ctx context.Context, appID string) ([]Service, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT sv.id, sv.server_id, sv.name, sv.kind, sv.image, sv.container_name, sv.container_id,
		        sv.volume_name, sv.network_name, sv.db_name, sv.db_user, sv.password_enc,
		        sv.port, sv.memory_mb, sv.cpu_cores, sv.status, sv.desired_revision, sv.applied_revision,
		        sv.created_at, sv.updated_at
		 FROM services sv
		 JOIN service_links sl ON sl.service_id = sv.id
		 WHERE sl.app_id = ?
		 ORDER BY sv.name ASC`,
		appID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Service
	for rows.Next() {
		var svc Service
		if err := rows.Scan(
			&svc.ID, &svc.ServerID, &svc.Name, &svc.Kind, &svc.Image, &svc.ContainerName, &svc.ContainerID,
			&svc.VolumeName, &svc.NetworkName, &svc.DBName, &svc.DBUser, &svc.PasswordEnc,
			&svc.Port, &svc.MemoryMB, &svc.CPUCores, &svc.Status, &svc.DesiredRevision, &svc.AppliedRevision,
			&svc.CreatedAt, &svc.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, svc)
	}
	return out, rows.Err()
}
