package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Roles (ACC-9).
const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

// Registration modes (ACC-2).
const (
	RegInviteOnly = "invite-only"
	RegOpen       = "open"
	RegClosed     = "closed"
)

const (
	settingRegMode = "registration_mode"
	// SessionTTL is how long a session lasts.
	SessionTTL = 7 * 24 * time.Hour
	// InviteTTL is the default invite lifetime.
	InviteTTL = 7 * 24 * time.Hour
)

// Errors returned by the service. Auth errors are deliberately generic.
var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrRateLimited        = errors.New("too many attempts, try again later")
	ErrSetupDone          = errors.New("setup already completed")
	ErrRegistrationClosed = errors.New("registration is closed")
	ErrInvalidInvite      = errors.New("invalid or expired invite code")
	ErrUsernameTaken      = errors.New("username is not available")
	ErrNotFound           = errors.New("not found")
	ErrBadUsername        = errors.New("username must be 3-32 characters: letters, digits, '.', '_' or '-'")
)

var usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,31}$`)

// User is an account.
type User struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	Email     string    `json:"email,omitempty"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"created_at"`
}

// IsAdmin reports whether the user is an admin.
func (u *User) IsAdmin() bool { return u.Role == RoleAdmin }

// Session is a logged-in browser session.
type Session struct {
	UserID    string
	CSRF      string
	ExpiresAt time.Time
}

// Settings is the subset of store behaviour the service needs.
type Settings interface {
	GetSetting(ctx context.Context, key, def string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
}

// Service implements account operations over SQLite.
type Service struct {
	db       *sql.DB
	settings Settings
	now      func() time.Time

	ipLimiter      *Limiter // all auth-ish requests per client IP
	accountLimiter *Limiter // failed logins per (client IP, username)
	userLimiter    *Limiter // failed logins per username from anywhere (backstop)
	dummyHash      string   // verified against for unknown users (timing)
}

// NewService builds a Service.
func NewService(db *sql.DB, settings Settings) (*Service, error) {
	dummy, err := HashPassword("waystation-dummy-password")
	if err != nil {
		return nil, err
	}
	return &Service{
		db:             db,
		settings:       settings,
		now:            time.Now,
		ipLimiter:      NewLimiter(30, time.Minute),
		accountLimiter: NewLimiter(5, 15*time.Minute),
		userLimiter:    NewLimiter(50, 15*time.Minute),
		dummyHash:      dummy,
	}, nil
}

// SetClock overrides the clock and limiter clocks (tests).
func (s *Service) SetClock(now func() time.Time) {
	s.now = now
	s.ipLimiter.now = now
	s.accountLimiter.now = now
	s.userLimiter.now = now
}

// AllowIP applies the per-IP limit for unauthenticated endpoints.
func (s *Service) AllowIP(ip string) bool { return s.ipLimiter.Allow(ip) }

// NormalizeUsername lowercases and validates a username.
func NormalizeUsername(name string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	if !usernameRE.MatchString(n) {
		return "", ErrBadUsername
	}
	return n, nil
}

func hashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func randToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func scanUser(sc interface{ Scan(...any) error }) (*User, error) {
	var u User
	var dis int
	var created int64
	if err := sc.Scan(&u.ID, &u.Username, &u.Role, &u.Email, &dis, &created); err != nil {
		return nil, err
	}
	u.Disabled = dis != 0
	u.CreatedAt = time.Unix(created, 0)
	return &u, nil
}

const userCols = `id, username, role, email, disabled, created_at`

// NeedsSetup reports whether no account exists yet (ACC-1).
func (s *Service) NeedsSetup(ctx context.Context) (bool, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return false, err
	}
	return n == 0, nil
}

// Setup creates the first (admin) account. It succeeds only while there are
// no users, atomically.
func (s *Service) Setup(ctx context.Context, username, password string) (*User, error) {
	name, err := NormalizeUsername(username)
	if err != nil {
		return nil, err
	}
	if err := CheckPasswordPolicy(name, password); err != nil {
		return nil, err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	u := &User{ID: uuid.NewString(), Username: name, Role: RoleAdmin, CreatedAt: s.now()}
	// Insert only if the table is empty; one statement, so two racing setups
	// cannot both win.
	res, err := tx.ExecContext(ctx,
		`INSERT INTO users(id, username, password_hash, role, created_at)
		 SELECT ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users)`,
		u.ID, u.Username, hash, u.Role, u.CreatedAt.Unix())
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrSetupDone
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return u, nil
}

// RegistrationMode returns the current mode (default invite-only).
func (s *Service) RegistrationMode(ctx context.Context) (string, error) {
	return s.settings.GetSetting(ctx, settingRegMode, RegInviteOnly)
}

// SetRegistrationMode changes the mode.
func (s *Service) SetRegistrationMode(ctx context.Context, mode string) error {
	switch mode {
	case RegInviteOnly, RegOpen, RegClosed:
		return s.settings.SetSetting(ctx, settingRegMode, mode)
	}
	return fmt.Errorf("unknown registration mode %q", mode)
}

// Register creates a normal user subject to the registration mode.
func (s *Service) Register(ctx context.Context, username, password, inviteCode string) (*User, error) {
	mode, err := s.RegistrationMode(ctx)
	if err != nil {
		return nil, err
	}
	if mode == RegClosed {
		return nil, ErrRegistrationClosed
	}
	if need, err := s.NeedsSetup(ctx); err != nil {
		return nil, err
	} else if need {
		return nil, ErrRegistrationClosed // the first account comes from Setup only
	}
	name, err := NormalizeUsername(username)
	if err != nil {
		return nil, err
	}
	if err := CheckPasswordPolicy(name, password); err != nil {
		return nil, err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	u := &User{ID: uuid.NewString(), Username: name, Role: RoleUser, CreatedAt: s.now()}
	if mode == RegInviteOnly {
		res, err := tx.ExecContext(ctx,
			`UPDATE invites SET used_by = ?, used_at = ? WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?`,
			u.ID, s.now().Unix(), hashToken(strings.TrimSpace(inviteCode)), s.now().Unix())
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil, ErrInvalidInvite
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO users(id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)`,
		u.ID, u.Username, hash, u.Role, u.CreatedAt.Unix()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrUsernameTaken
		}
		return nil, err
	}
	// used_by has no FK, so the invite update above is valid before the insert.
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return u, nil
}

// Authenticate verifies credentials, applying per-account rate limiting.
// Callers apply the per-IP limit separately via AllowIP.
func (s *Service) Authenticate(ctx context.Context, ip, username, password string) (*User, error) {
	key := strings.ToLower(strings.TrimSpace(username))
	// A lockout is per (client IP, username), so a stranger on the LAN cannot lock
	// the admin out; the global per-user limit only stops distributed guessing.
	ipKey := ip + "|" + key
	if s.accountLimiter.Blocked(ipKey) || s.userLimiter.Blocked(key) {
		return nil, ErrRateLimited
	}
	var (
		id, hash, role, email string
		dis                   int
		created               int64
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT id, password_hash, role, email, disabled, created_at FROM users WHERE username = ?`, key).
		Scan(&id, &hash, &role, &email, &dis, &created)
	if errors.Is(err, sql.ErrNoRows) {
		VerifyPassword(password, s.dummyHash) // equalize timing
		s.accountLimiter.Record(ipKey)
		s.userLimiter.Record(key)
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, err
	}
	ok, verr := VerifyPassword(password, hash)
	if verr != nil || !ok || dis != 0 {
		s.accountLimiter.Record(ipKey)
		s.userLimiter.Record(key)
		return nil, ErrInvalidCredentials
	}
	s.accountLimiter.Reset(ipKey)
	s.userLimiter.Reset(key)
	return &User{ID: id, Username: key, Role: role, Email: email, CreatedAt: time.Unix(created, 0)}, nil
}

// CreateSession starts a session and returns the opaque cookie token.
func (s *Service) CreateSession(ctx context.Context, userID string) (token string, sess *Session, err error) {
	token, err = randToken(32)
	if err != nil {
		return "", nil, err
	}
	csrf, err := randToken(24)
	if err != nil {
		return "", nil, err
	}
	now := s.now()
	sess = &Session{UserID: userID, CSRF: csrf, ExpiresAt: now.Add(SessionTTL)}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO sessions(token_hash, user_id, csrf, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		hashToken(token), userID, csrf, now.Unix(), sess.ExpiresAt.Unix())
	if err != nil {
		return "", nil, err
	}
	return token, sess, nil
}

// LookupSession resolves a cookie token to its session and user.
func (s *Service) LookupSession(ctx context.Context, token string) (*Session, *User, error) {
	if token == "" {
		return nil, nil, ErrNotFound
	}
	var sess Session
	var exp int64
	var u User
	var dis int
	var created int64
	err := s.db.QueryRowContext(ctx,
		`SELECT s.user_id, s.csrf, s.expires_at, u.id, u.username, u.role, u.email, u.disabled, u.created_at
		 FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`, hashToken(token)).
		Scan(&sess.UserID, &sess.CSRF, &exp, &u.ID, &u.Username, &u.Role, &u.Email, &dis, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	sess.ExpiresAt = time.Unix(exp, 0)
	if !sess.ExpiresAt.After(s.now()) || dis != 0 {
		s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hashToken(token))
		return nil, nil, ErrNotFound
	}
	u.Disabled = dis != 0
	u.CreatedAt = time.Unix(created, 0)
	return &sess, &u, nil
}

// DeleteSession logs a session out.
func (s *Service) DeleteSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hashToken(token))
	return err
}

// ConstantTimeEqual compares two secrets without leaking length-independent timing.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// CreateInvite makes a single-use invite code (admin only; caller checks).
func (s *Service) CreateInvite(ctx context.Context, adminID string) (code string, expires time.Time, err error) {
	code, err = randToken(18)
	if err != nil {
		return "", time.Time{}, err
	}
	now := s.now()
	expires = now.Add(InviteTTL)
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO invites(code_hash, created_by, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		hashToken(code), adminID, now.Unix(), expires.Unix())
	return code, expires, err
}

// ListUsers returns all users (admin only; caller checks).
func (s *Service) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// GetUser fetches one user.
func (s *Service) GetUser(ctx context.Context, id string) (*User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

// ResetPassword lets an admin set a new password (ACC-6) and ends all of the
// target's sessions. Caller checks the actor is an admin.
func (s *Service) ResetPassword(ctx context.Context, targetID, newPassword string) error {
	target, err := s.GetUser(ctx, targetID)
	if err != nil {
		return err
	}
	if err := CheckPasswordPolicy(target.Username, newPassword); err != nil {
		return err
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, targetID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, targetID); err != nil {
		return err
	}
	s.userLimiter.Reset(target.Username)
	return tx.Commit()
}
