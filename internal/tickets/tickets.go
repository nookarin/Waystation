// Package tickets implements single-use, short-lived device enrollment codes (DEV-1).
package tickets

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Prefix identifies a v1 ticket string.
const Prefix = "wst1."

// DefaultTTL is how long a ticket stays redeemable.
const DefaultTTL = 10 * time.Minute

// ErrInvalid is returned for every redemption failure (unknown, expired,
// used, wrong secret) so callers cannot tell them apart.
var ErrInvalid = errors.New("invalid or expired ticket")

var fingerprintRE = regexp.MustCompile(`^([0-9A-F]{2}:){31}[0-9A-F]{2}$`)

// Payload is what a ticket string carries: where the Station is, the
// Station's Ed25519 signing key (pinned by the Rider so it can authenticate
// everything the Station tells it), and the redemption secret.
type Payload struct {
	Station    string `json:"s"` // control endpoint base URL
	StationKey string `json:"k"` // base64 Ed25519 public key
	ID         string `json:"i"`
	Secret     string `json:"x"` // 128 bits of entropy
	// CA is the SHA-256 fingerprint (colon-separated hex) of the Station's local
	// CA, and Board is the Board's HTTPS address on the mesh. Both are optional
	// and set only when the Station serves HTTPS with its own CA. The Android
	// app pins the CA from here, because it does not trust user-installed CAs.
	CA    string `json:"c,omitempty"`
	Board string `json:"b,omitempty"`
}

// Encode renders the ticket string.
func Encode(p Payload) string {
	b, _ := json.Marshal(p)
	return Prefix + base64.RawURLEncoding.EncodeToString(b)
}

// Decode parses a ticket string.
func Decode(s string) (Payload, error) {
	var p Payload
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, Prefix) {
		return p, errors.New("not a waystation ticket")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, Prefix))
	if err != nil {
		return p, errors.New("malformed ticket")
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, errors.New("malformed ticket")
	}
	u, err := url.Parse(p.Station)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return p, errors.New("ticket has an invalid station address")
	}
	if p.StationKey == "" || p.ID == "" || p.Secret == "" {
		return p, errors.New("malformed ticket")
	}
	if (p.CA == "") != (p.Board == "") {
		return p, errors.New("malformed ticket")
	}
	if p.Board != "" {
		// The Android app opens this address and trusts the CA named here, so it
		// must be an HTTPS address on an IP (a mesh address) and a SHA-256 fingerprint.
		bu, err := url.Parse(p.Board)
		if err != nil || bu.Scheme != "https" || net.ParseIP(bu.Hostname()) == nil || bu.User != nil {
			return p, errors.New("ticket has an invalid board address")
		}
		if !fingerprintRE.MatchString(p.CA) {
			return p, errors.New("ticket has an invalid CA fingerprint")
		}
	}
	return p, nil
}

// Service creates tickets.
type Service struct {
	db  *sql.DB
	now func() time.Time
}

// NewService builds a Service.
func NewService(db *sql.DB) *Service { return &Service{db: db, now: time.Now} }

// SetClock overrides the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func hashSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func random(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Create makes a ticket for userID. Only a hash of the secret is stored.
func (s *Service) Create(ctx context.Context, userID string, ttl time.Duration) (id, secret string, expires time.Time, err error) {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if id, err = random(9); err != nil {
		return
	}
	if secret, err = random(16); err != nil { // 128 bits
		return
	}
	now := s.now()
	expires = now.Add(ttl)
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO tickets(id, secret_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		id, hashSecret(secret), userID, now.Unix(), expires.Unix())
	return
}

// Redeem atomically consumes a ticket inside tx and returns its owner. The
// caller commits tx only if the rest of enrollment succeeds, so a failed
// enrollment does not burn the ticket.
func (s *Service) Redeem(ctx context.Context, tx *sql.Tx, id, secret string) (userID string, err error) {
	var hash string
	var exp int64
	var used sql.NullInt64
	err = tx.QueryRowContext(ctx,
		`SELECT secret_hash, user_id, expires_at, used_at FROM tickets WHERE id = ?`, id).
		Scan(&hash, &userID, &exp, &used)
	if err != nil {
		hashSecret(secret) // keep timing similar for unknown ids
		return "", ErrInvalid
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(hashSecret(secret))) != 1 {
		return "", ErrInvalid
	}
	now := s.now().Unix()
	res, err := tx.ExecContext(ctx,
		`UPDATE tickets SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?`, now, id, now)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", ErrInvalid
	}
	return userID, nil
}
