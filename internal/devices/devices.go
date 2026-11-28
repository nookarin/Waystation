// Package devices stores enrolled devices and allocates their mesh addresses
// (DEV-1 to DEV-4, NET-1).
package devices

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/nookarin/waystation/internal/tickets"
	"github.com/nookarin/waystation/internal/whistle"
)

// Errors.
var (
	ErrNotFound    = errors.New("device not found")
	ErrNameTaken   = errors.New("you already have a device with that name")
	ErrBadName     = errors.New("device name must be 1-63 characters: lowercase letters, digits and '-'")
	ErrBadKey      = errors.New("invalid public key")
	ErrBadMAC      = errors.New("invalid MAC address")
	ErrBadEndpoint = errors.New("invalid endpoint")
	ErrMeshFull    = errors.New("mesh address range is full")
)

// Device is one enrolled machine. It belongs to exactly one user (DEV-3).
type Device struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	Name       string     `json:"name"`
	WGPublic   string     `json:"wg_public"`
	SignPublic string     `json:"sign_public"`
	MeshIP     string     `json:"mesh_ip"`
	MAC        string     `json:"mac,omitempty"`
	Endpoints  []string   `json:"endpoints"`
	CreatedAt  time.Time  `json:"created_at"`
	LastSeen   time.Time  `json:"last_seen"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// Revoked reports whether the device has been revoked.
func (d *Device) Revoked() bool { return d.RevokedAt != nil }

// Service manages devices.
type Service struct {
	db      *sql.DB
	tickets *tickets.Service
	prefix  netip.Prefix
	now     func() time.Time
}

// NewService builds a Service for the given mesh range (e.g. 10.77.0.0/16).
func NewService(db *sql.DB, t *tickets.Service, meshCIDR string) (*Service, error) {
	p, err := netip.ParsePrefix(meshCIDR)
	if err != nil {
		return nil, fmt.Errorf("mesh range: %w", err)
	}
	p = p.Masked()
	if !p.Addr().Is4() || p.Bits() > 29 || p.Bits() < 8 {
		return nil, errors.New("mesh range must be an IPv4 prefix between /8 and /29")
	}
	return &Service{db: db, tickets: t, prefix: p, now: time.Now}, nil
}

// MeshPrefix returns the mesh range.
func (s *Service) MeshPrefix() netip.Prefix { return s.prefix }

// StationIP is the Station's own mesh address: the first host in the range.
func (s *Service) StationIP() netip.Addr { return s.prefix.Addr().Next() }

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeName lowercases and validates a device name (DNS-label shaped so it
// can become a mesh hostname later, NET-8).
func NormalizeName(n string) (string, error) {
	n = strings.ToLower(strings.TrimSpace(n))
	if !nameRE.MatchString(n) {
		return "", ErrBadName
	}
	return n, nil
}

func checkKey(b64 string) error {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		return ErrBadKey
	}
	return nil
}

// EnrollInput is a validated-on-entry enrollment request.
type EnrollInput struct {
	TicketID, TicketSecret string
	Name                   string
	WGPublic, SignPublic   string
	MAC                    string
	Endpoints              []string
}

// ValidateEndpoints checks a list of host:port endpoints.
func ValidateEndpoints(eps []string) ([]string, error) {
	if len(eps) > 16 {
		return nil, ErrBadEndpoint
	}
	out := make([]string, 0, len(eps))
	for _, e := range eps {
		ap, err := netip.ParseAddrPort(e)
		if err != nil || ap.Port() == 0 || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
			return nil, ErrBadEndpoint
		}
		out = append(out, ap.String())
	}
	return out, nil
}

// Enroll redeems a ticket and registers the device (DEV-2). The ticket is
// consumed only if the whole enrollment commits.
func (s *Service) Enroll(ctx context.Context, in EnrollInput) (*Device, error) {
	name, err := NormalizeName(in.Name)
	if err != nil {
		return nil, err
	}
	if checkKey(in.WGPublic) != nil || checkKey(in.SignPublic) != nil {
		return nil, ErrBadKey
	}
	mac := ""
	if in.MAC != "" {
		hw, err := net.ParseMAC(in.MAC)
		if err != nil || len(hw) != 6 {
			return nil, ErrBadMAC
		}
		mac = hw.String()
	}
	eps, err := ValidateEndpoints(in.Endpoints)
	if err != nil {
		return nil, err
	}
	epJSON, _ := json.Marshal(eps)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	userID, err := s.tickets.Redeem(ctx, tx, in.TicketID, in.TicketSecret)
	if err != nil {
		return nil, err
	}
	ip, err := s.allocate(ctx, tx)
	if err != nil {
		return nil, err
	}
	d := &Device{
		ID: uuid.NewString(), UserID: userID, Name: name, WGPublic: in.WGPublic, SignPublic: in.SignPublic,
		MeshIP: ip.String(), MAC: mac, Endpoints: eps, CreatedAt: s.now(), LastSeen: s.now(),
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO devices(id, user_id, name, wg_public, sign_public, mesh_ip, mac, endpoints, created_at, last_seen)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.UserID, d.Name, d.WGPublic, d.SignPublic, d.MeshIP, d.MAC, string(epJSON),
		d.CreatedAt.Unix(), d.LastSeen.Unix()); err != nil {
		if strings.Contains(err.Error(), "devices_user_name") || strings.Contains(err.Error(), "devices.user_id, devices.name") {
			return nil, ErrNameTaken
		}
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("device keys already enrolled: %w", ErrBadKey)
		}
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return d, nil
}

// allocate picks the lowest free host address. Revoked devices keep their
// address reserved so it is never reused for someone else.
func (s *Service) allocate(ctx context.Context, tx *sql.Tx) (netip.Addr, error) {
	rows, err := tx.QueryContext(ctx, `SELECT mesh_ip FROM devices`)
	if err != nil {
		return netip.Addr{}, err
	}
	used := map[netip.Addr]bool{s.StationIP(): true}
	for rows.Next() {
		var ipStr string
		if err := rows.Scan(&ipStr); err != nil {
			rows.Close()
			return netip.Addr{}, err
		}
		if a, err := netip.ParseAddr(ipStr); err == nil {
			used[a] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return netip.Addr{}, err
	}
	for a := s.StationIP().Next(); s.prefix.Contains(a); a = a.Next() {
		if !s.prefix.Contains(a.Next()) { // skip the broadcast address
			break
		}
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, ErrMeshFull
}

const cols = `id, user_id, name, wg_public, sign_public, mesh_ip, mac, endpoints, created_at, last_seen, revoked_at`

func scan(sc interface{ Scan(...any) error }) (*Device, error) {
	var d Device
	var eps string
	var created, seen int64
	var revoked sql.NullInt64
	if err := sc.Scan(&d.ID, &d.UserID, &d.Name, &d.WGPublic, &d.SignPublic, &d.MeshIP, &d.MAC, &eps,
		&created, &seen, &revoked); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(eps), &d.Endpoints); err != nil || d.Endpoints == nil {
		d.Endpoints = []string{}
	}
	d.CreatedAt, d.LastSeen = time.Unix(created, 0), time.Unix(seen, 0)
	if revoked.Valid {
		t := time.Unix(revoked.Int64, 0)
		d.RevokedAt = &t
	}
	return &d, nil
}

// Get returns a device (revoked or not).
func (s *Service) Get(ctx context.Context, id string) (*Device, error) {
	d, err := scan(s.db.QueryRowContext(ctx, `SELECT `+cols+` FROM devices WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

func (s *Service) list(ctx context.Context, where string, args ...any) ([]*Device, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cols+` FROM devices `+where+` ORDER BY created_at, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Device{}
	for rows.Next() {
		d, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListActive returns every non-revoked device.
func (s *Service) ListActive(ctx context.Context) ([]*Device, error) {
	return s.list(ctx, `WHERE revoked_at IS NULL`)
}

// ListByUser returns a user's non-revoked devices.
func (s *Service) ListByUser(ctx context.Context, userID string) ([]*Device, error) {
	return s.list(ctx, `WHERE user_id = ? AND revoked_at IS NULL`, userID)
}

// Rename changes a device's name.
func (s *Service) Rename(ctx context.Context, id, newName string) error {
	name, err := NormalizeName(newName)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE devices SET name = ? WHERE id = ? AND revoked_at IS NULL`, name, id)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return ErrNameTaken
		}
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

// SetMAC sets or (with "") clears the MAC address Whistle wakes (WOL-1).
func (s *Service) SetMAC(ctx context.Context, id, mac string) error {
	n, err := whistle.NormalizeMAC(mac)
	if err != nil {
		return ErrBadMAC
	}
	res, err := s.db.ExecContext(ctx, `UPDATE devices SET mac = ? WHERE id = ? AND revoked_at IS NULL`, n, id)
	if err != nil {
		return err
	}
	if c, _ := res.RowsAffected(); c != 1 {
		return ErrNotFound
	}
	return nil
}

// FindByName returns a user's active device by (case-insensitive) name.
func (s *Service) FindByName(ctx context.Context, userID, name string) (*Device, error) {
	ds, err := s.list(ctx, `WHERE user_id = ? AND name = ? COLLATE NOCASE AND revoked_at IS NULL`, userID, strings.TrimSpace(name))
	if err != nil {
		return nil, err
	}
	if len(ds) == 0 {
		return nil, ErrNotFound
	}
	return ds[0], nil
}

// Revoke disables a device permanently (DEV-4).
func (s *Service) Revoke(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, s.now().Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}

// SetEndpoints records the endpoints a Rider reported.
func (s *Service) SetEndpoints(ctx context.Context, id string, eps []string) ([]string, error) {
	eps, err := ValidateEndpoints(eps)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(eps)
	res, err := s.db.ExecContext(ctx,
		`UPDATE devices SET endpoints = ?, last_seen = ? WHERE id = ? AND revoked_at IS NULL`,
		string(b), s.now().Unix(), id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrNotFound
	}
	return eps, nil
}

// Touch updates last_seen.
func (s *Service) Touch(ctx context.Context, id string) {
	s.db.ExecContext(ctx, `UPDATE devices SET last_seen = ? WHERE id = ?`, s.now().Unix(), id)
}
